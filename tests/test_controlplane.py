"""Hosted control plane. No network, AWS, Stripe, or git."""

import base64
import hashlib
import hmac
import html
import http.client
import io
import json
import re
import sqlite3
import stat
import threading
import time
import zipfile
from pathlib import Path
from urllib.parse import parse_qs, urlencode, urlsplit

import pytest
from botocore.exceptions import ClientError, EndpointConnectionError

import accounts
import billing
import controlplane
import controlstate
import deploy

ROLE = "arn:aws:iam::123456789012:role/CloudEaseDeploy"
EXTERNAL = "ext-secret-value"
DEPLOYER = "arn:aws:iam::210987654321:role/CloudEaseDeployer"
SITE_URL = "https://d111111abcdef8.cloudfront.net"
STATE_BUCKET = "cloudease-control-example"
TEMPLATE_URL = (
    "https://s3.us-east-1.amazonaws.com/"
    f"{STATE_BUCKET}/templates/cloudease-connect.json"
    "?X-Amz-Expires=604800"
)


def _store(tmp_path: Path) -> accounts.AccountStore:
    return accounts.AccountStore(tmp_path / "control.sqlite")


def _login(store: accounts.AccountStore) -> str:
    return store.register("ada", "password1", "password1")


def _user_id(store: accounts.AccountStore, token: str) -> int:
    found = store.user_for_token(token)
    assert found is not None
    return found[0]


def _cookie(token: str) -> dict[str, str]:
    return {"Cookie": f"{accounts.COOKIE_NAME}={token}"}


def _form(fields: dict[str, str], token: str) -> bytes:
    payload = dict(fields)
    payload[accounts.CSRF_FIELD] = accounts.issue_csrf(token)
    return urlencode(payload).encode()


def _upload(
    token: str,
    filename: str,
    content: bytes,
    fields: dict[str, str] | None = None,
) -> tuple[bytes, dict[str, str]]:
    return _upload_files(token, [(filename, content)], fields)


def _upload_files(
    token: str,
    files: list[tuple[str, bytes]],
    fields: dict[str, str] | None = None,
    headers: list[str] | None = None,
) -> tuple[bytes, dict[str, str]]:
    boundary = "bound"
    payload = dict(fields or {})
    payload[accounts.CSRF_FIELD] = accounts.issue_csrf(token)
    chunks: list[bytes] = []
    for key, value in payload.items():
        chunks.append(
            (
                f"--{boundary}\r\n"
                f'Content-Disposition: form-data; name="{key}"\r\n\r\n'
                f"{value}\r\n"
            ).encode()
        )
    dispositions = headers or [
        f'Content-Disposition: form-data; name="files"; filename="{name}"'
        for name, _content in files
    ]
    for disposition, (_name, content) in zip(dispositions, files, strict=True):
        chunks.append(
            f"--{boundary}\r\n{disposition}\r\n\r\n".encode() + content + b"\r\n"
        )
    chunks.append(f"--{boundary}--\r\n".encode())
    return b"".join(chunks), {
        "Content-Type": f"multipart/form-data; boundary={boundary}"
    }


def _zip_bytes(members: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, content in members.items():
            archive.writestr(name, content)
    return buffer.getvalue()


def _encrypted_zip() -> bytes:
    """A zip whose encryption flag is set. The stdlib cannot write one."""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("index.html", b"secret")
    data = bytearray(buffer.getvalue())
    for signature, flag_at in ((b"PK\x03\x04", 6), (b"PK\x01\x02", 8)):
        start = 0
        while True:
            found = data.find(signature, start)
            if found < 0:
                break
            flags = int.from_bytes(
                data[found + flag_at : found + flag_at + 2], "little"
            )
            data[found + flag_at : found + flag_at + 2] = (flags | 0x1).to_bytes(
                2, "little"
            )
            start = found + 4
    return bytes(data)


def _message(page: str) -> str:
    return page.split('id="message">', 1)[1].split("</p>", 1)[0]


def _callback(store: accounts.AccountStore, token: str, role: str, external: str):
    body = json.dumps(
        {"token": token, "roleArn": role, "externalId": external}
    ).encode()
    return controlplane.control_request(
        "POST", "/connect/callback", body, {}, store=store
    )


def _connect(store: accounts.AccountStore, user_id: int) -> None:
    raw = store.start_connection(user_id)
    status, body, _headers = _callback(store, raw, ROLE, EXTERNAL)
    assert status == 200
    assert body == "saved"


def _sync(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(controlplane, "spawn", lambda fn: fn())


def _location(headers: list[tuple[str, str]]) -> str:
    return dict(headers)["Location"]


def _refresh_content(page: str) -> str:
    marker = 'http-equiv="refresh" content="'
    if marker not in page:
        return ""
    return page.split(marker, 1)[1].split('"', 1)[0]


def _job_page(
    store: accounts.AccountStore, token: str, headers: list[tuple[str, str]]
) -> str:
    status, page, _headers = controlplane.control_request(
        "GET", _location(headers), b"", _cookie(token), store=store
    )
    assert status == 200
    return page


def _shown_url(page: str) -> str:
    block = page.split('id="url"', 1)[1].split("</p>", 1)[0]
    return html.unescape(block.split('href="', 1)[1].split('"', 1)[0])


def _forbid_aws(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(*_args: object, **_kwargs: object) -> None:
        raise AssertionError("aws")

    monkeypatch.setattr(controlplane.boto3, "Session", boom)


def test_connect_url_includes_role_callback_and_token(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("CLOUDEASE_DEPLOYER_ROLE_ARN", DEPLOYER)
    monkeypatch.setenv("CLOUDEASE_CONTROL_PLANE_URL", "https://control.example")
    monkeypatch.setenv("CLOUDEASE_STATE_BUCKET", STATE_BUCKET)
    _forbid_aws(monkeypatch)
    monkeypatch.setattr(controlplane, "connect_template_url", lambda: TEMPLATE_URL)
    monkeypatch.setattr(controlplane.secrets, "token_hex", lambda nbytes: "ab" * nbytes)
    store = _store(tmp_path)
    token = _login(store)
    status, page, _headers = controlplane.control_request(
        "GET", "/", b"", _cookie(token), store=store
    )
    assert status == 200
    href = html.unescape(page.split('id="connect" href="', 1)[1].split('"', 1)[0])
    parts = urlsplit(href)
    assert parts.scheme == "https"
    assert parts.netloc == "console.aws.amazon.com"
    assert parts.path == "/cloudformation/home"
    assert parse_qs(parts.query)["region"] == ["us-east-1"]
    assert parts.fragment.startswith("/stacks/quickcreate?")
    query = parse_qs(parts.fragment.split("?", 1)[1])
    assert query["stackName"] == ["CloudEaseDeploy-abababab"]
    assert query["param_RoleName"] == ["CloudEaseDeploy-abababab"]
    assert query["templateURL"] == [TEMPLATE_URL]
    assert "raw.githubusercontent.com" not in page
    assert "raw.githubusercontent.com" not in href
    assert query["param_DeployerRoleArn"] == [DEPLOYER]
    assert query["param_CallbackUrl"] == ["https://control.example/connect/callback"]
    connection = query["param_ConnectionToken"][0]
    status, body, _headers = _callback(store, connection, ROLE, EXTERNAL)
    assert status == 200
    assert body == "saved"


def test_connect_template_url_signs_a_path_style_get(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("CLOUDEASE_STATE_BUCKET", STATE_BUCKET)
    seen: dict[str, object] = {}

    class _S3:
        def generate_presigned_url(
            self,
            operation: str,
            Params: dict[str, str] | None = None,
            ExpiresIn: int | None = None,
        ) -> str:
            seen["operation"] = operation
            seen["params"] = Params
            seen["expires"] = ExpiresIn
            assert Params is not None
            return (
                "https://s3.us-east-1.amazonaws.com/"
                f"{Params['Bucket']}/{Params['Key']}?X-Amz-Expires={ExpiresIn}"
            )

    class _Session:
        def client(self, name: str, **kwargs: object) -> _S3:
            assert name == "s3"
            seen["client"] = kwargs
            return _S3()

    monkeypatch.setattr(controlplane.boto3, "Session", _Session)
    assert controlplane.connect_template_url() == TEMPLATE_URL
    client = seen["client"]
    assert isinstance(client, dict)
    assert client["region_name"] == "us-east-1"
    assert client["endpoint_url"] == "https://s3.us-east-1.amazonaws.com"
    config = client["config"]
    assert config.signature_version == "s3v4"
    assert config.s3["addressing_style"] == "path"
    assert seen["operation"] == "get_object"
    assert seen["params"] == {
        "Bucket": STATE_BUCKET,
        "Key": "templates/cloudease-connect.json",
    }
    assert seen["expires"] == 604800


def test_connect_template_url_rejects_an_unsupported_host(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("CLOUDEASE_STATE_BUCKET", STATE_BUCKET)

    class _S3:
        def generate_presigned_url(self, *_args: object, **_kwargs: object) -> str:
            return "https://raw.githubusercontent.com/gpu7/CloudEase/main/iam/cloudease-connect.json"

    class _Session:
        def client(self, *_args: object, **_kwargs: object) -> _S3:
            return _S3()

    monkeypatch.setattr(controlplane.boto3, "Session", _Session)
    assert controlplane.connect_template_url() is None


@pytest.mark.parametrize(
    "bucket_name",
    ["", "BUCKET", "ab", "bad_name", "has space", "dot..dot", "cloudease/control"],
)
def test_bad_bucket_does_not_sign(
    monkeypatch: pytest.MonkeyPatch, bucket_name: str
) -> None:
    monkeypatch.setenv("CLOUDEASE_STATE_BUCKET", bucket_name)
    _forbid_aws(monkeypatch)
    assert controlplane.connect_template_url() is None


def test_missing_bucket_disables_connect(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("CLOUDEASE_DEPLOYER_ROLE_ARN", DEPLOYER)
    monkeypatch.setenv("CLOUDEASE_CONTROL_PLANE_URL", "https://control.example")
    monkeypatch.delenv("CLOUDEASE_STATE_BUCKET", raising=False)
    _forbid_aws(monkeypatch)
    store = _store(tmp_path)
    token = _login(store)
    _status, page, _headers = controlplane.control_request(
        "GET", "/", b"", _cookie(token), store=store
    )
    note = page.split('id="connect-note">', 1)[1].split("</p>", 1)[0]
    assert note == controlplane.TEMPLATE_NOTE
    assert '<button id="connect" disabled>' in page
    assert "raw.githubusercontent.com" not in page
    assert "CloudFormation template" not in page
    _assert_connect_steps(page, watch=False)


def test_signing_failure_disables_connect(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("CLOUDEASE_DEPLOYER_ROLE_ARN", DEPLOYER)
    monkeypatch.setenv("CLOUDEASE_CONTROL_PLANE_URL", "https://control.example")
    monkeypatch.setenv("CLOUDEASE_STATE_BUCKET", STATE_BUCKET)

    def boom(*_args: object, **_kwargs: object) -> None:
        raise controlplane.BotoCoreError()

    monkeypatch.setattr(controlplane.boto3, "Session", boom)
    store = _store(tmp_path)
    token = _login(store)
    _status, page, _headers = controlplane.control_request(
        "GET", "/", b"", _cookie(token), store=store
    )
    note = page.split('id="connect-note">', 1)[1].split("</p>", 1)[0]
    assert note == controlplane.TEMPLATE_NOTE
    assert '<button id="connect" disabled>' in page
    assert "raw.githubusercontent.com" not in page
    assert "CloudFormation template" not in page
    _assert_connect_steps(page, watch=False)


@pytest.mark.parametrize(
    "role_value",
    ["", "not-a-role", "arn:aws:iam::123456789012:root"],
)
def test_bad_or_blank_deployer_arn_does_not_build_a_url(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, role_value: str
) -> None:
    if role_value:
        monkeypatch.setenv("CLOUDEASE_DEPLOYER_ROLE_ARN", role_value)
    else:
        monkeypatch.delenv("CLOUDEASE_DEPLOYER_ROLE_ARN", raising=False)
    monkeypatch.setenv("CLOUDEASE_CONTROL_PLANE_URL", "https://control.example")
    store = _store(tmp_path)
    token = _login(store)
    _status, page, _headers = controlplane.control_request(
        "GET", "/", b"", _cookie(token), store=store
    )
    note = page.split('id="connect-note">', 1)[1].split("</p>", 1)[0]
    assert note == controlplane.OPERATOR_NOTE
    assert '<button id="connect" disabled>' in page
    assert "CloudFormation template" not in page
    _assert_connect_steps(page, watch=False)


_CONNECT_STEPS = (
    "Sign in to AWS (or create an account)",
    "Click Connect AWS and tick the IAM acknowledgment box",
    "Wait about 2 minutes, then the page will refresh automatically",
)


def _connection_count(store: accounts.AccountStore) -> int:
    with sqlite3.connect(store.path) as conn:
        row = conn.execute("SELECT COUNT(*) FROM connections").fetchone()
    assert row is not None
    return int(row[0])


def _assert_connect_steps(page: str, *, watch: bool) -> None:
    steps = page.split('id="connect-steps"', 1)[1].split("</ol>", 1)[0]
    if watch:
        assert steps.startswith(' data-watch="1"')
    else:
        assert "data-watch" not in steps
    cursor = 0
    for sentence in _CONNECT_STEPS:
        found = steps.find(sentence, cursor)
        assert found >= cursor
        cursor = found + len(sentence)
    link = page.split('id="aws-account"', 1)[1].split("</a>", 1)[0]
    assert 'href="https://aws.amazon.com/free/"' in link
    assert 'target="_blank"' in link
    assert 'rel="noopener"' in link
    assert ">Need an AWS account?" in link


def _connect_href(page: str) -> str:
    return html.unescape(page.split('id="connect" href="', 1)[1].split('"', 1)[0])


def _quick_create_query(href: str) -> dict[str, list[str]]:
    fragment = urlsplit(href).fragment
    return parse_qs(fragment.split("?", 1)[1])


def test_missing_control_plane_url_uses_the_hosted_origin(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("CLOUDEASE_DEPLOYER_ROLE_ARN", DEPLOYER)
    monkeypatch.delenv("CLOUDEASE_CONTROL_PLANE_URL", raising=False)
    monkeypatch.delenv("CLOUDEASE_PUBLIC_URL", raising=False)
    monkeypatch.delenv("CLOUDEASE_STATE_BUCKET", raising=False)
    _forbid_aws(monkeypatch)
    store = _store(tmp_path)
    token = _login(store)
    _status, page, _headers = controlplane.control_request(
        "GET", "/", b"", _cookie(token), store=store
    )
    note = page.split('id="connect-note">', 1)[1].split("</p>", 1)[0]
    assert note == controlplane.TEMPLATE_NOTE

    monkeypatch.setattr(controlplane, "connect_template_url", lambda: TEMPLATE_URL)
    monkeypatch.setattr(controlplane.secrets, "token_hex", lambda nbytes: "ab" * nbytes)
    hosted = "https://cloudease-control-plane.cloudease.workers.dev"
    _status, page, _headers = controlplane.control_request(
        "GET", "/", b"", _cookie(token), store=store
    )
    query = _quick_create_query(_connect_href(page))
    assert query["stackName"] == ["CloudEaseDeploy-abababab"]
    assert query["param_RoleName"] == ["CloudEaseDeploy-abababab"]
    assert query["param_CallbackUrl"] == [f"{hosted}/connect/callback"]
    assert controlplane.OPERATOR_NOTE not in page

    monkeypatch.setenv("CLOUDEASE_CONTROL_PLANE_URL", "https://control.example")
    monkeypatch.setenv("CLOUDEASE_PUBLIC_URL", "https://public.example")
    _status, page, _headers = controlplane.control_request(
        "GET", "/", b"", _cookie(token), store=store
    )
    query = _quick_create_query(_connect_href(page))
    assert query["param_CallbackUrl"] == ["https://public.example/connect/callback"]
    assert query["stackName"] == ["CloudEaseDeploy-abababab"]


def test_callback_rejects_bad_reused_and_expired_tokens(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    store = _store(tmp_path)
    token = _login(store)
    user_id = _user_id(store, token)
    status, body, _headers = _callback(store, "missing-token", ROLE, EXTERNAL)
    assert status == 400
    assert body == "unknown-token"
    logged = capsys.readouterr().err
    assert "CloudEase callback rejected: unknown-token" in logged
    assert "missing-token" not in logged
    assert store.connection_secrets(user_id) is None

    raw = store.start_connection(user_id)
    status, body, _headers = _callback(store, raw, "not-a-role", EXTERNAL)
    assert status == 400
    assert body == "invalid-role"
    logged = capsys.readouterr().err
    assert "CloudEase callback rejected: invalid-role" in logged
    assert "not-a-role" not in logged
    assert store.connection_secrets(user_id) is None

    status, body, _headers = _callback(store, raw, ROLE, "\n")
    assert status == 400
    assert body == "invalid-external-id"
    assert store.connection_secrets(user_id) is None
    logged = capsys.readouterr().err
    assert "CloudEase callback rejected: invalid-external-id" in logged

    status, body, _headers = _callback(store, raw, ROLE, EXTERNAL)
    assert status == 200
    assert body == "saved"
    assert store.connection_secrets(user_id) == (ROLE, EXTERNAL)

    other = "arn:aws:iam::123456789012:role/Other"
    status, body, _headers = _callback(store, raw, other, "different")
    assert status == 200
    assert body == "replay"
    assert store.connection_secrets(user_id) == (ROLE, EXTERNAL)

    expired = store.start_connection(user_id)
    connection = sqlite3.connect(store.path)
    connection.execute(
        "UPDATE connections SET expires_at = ? WHERE used = 0",
        ("2000-01-01 00:00:00 UTC",),
    )
    connection.commit()
    connection.close()
    status, body, _headers = _callback(store, expired, ROLE, "another")
    assert status == 400
    assert body == "expired"
    logged = capsys.readouterr().err
    assert "CloudEase callback rejected: expired" in logged
    assert "another" not in logged
    assert store.connection_secrets(user_id) == (ROLE, EXTERNAL)

    _status, page, _headers = controlplane.control_request(
        "GET", "/", b"", _cookie(token), store=store
    )
    account = page.split('id="account">', 1)[1].split("</p>", 1)[0]
    assert account == "AWS account 123456789012 is connected."
    assert page.split('id="role">', 1)[1].split("</p>", 1)[0] == "Role CloudEaseDeploy."
    assert ROLE not in page
    assert EXTERNAL not in page


def test_disconnect_forgets_the_role_and_keeps_the_site(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("CLOUDEASE_DEPLOYER_ROLE_ARN", DEPLOYER)
    monkeypatch.setenv("CLOUDEASE_CONTROL_PLANE_URL", "https://control.example")
    monkeypatch.setenv("CLOUDEASE_STATE_BUCKET", STATE_BUCKET)
    _forbid_aws(monkeypatch)
    monkeypatch.setattr(controlplane, "connect_template_url", lambda: TEMPLATE_URL)
    store = _store(tmp_path)
    token = _login(store)
    user_id = _user_id(store, token)
    _connect(store, user_id)
    pending = store.start_connection(user_id)
    site_id = store.add_hosted_site(user_id, "Site", "upload", "", str(tmp_path))
    store.set_hosted_site_url(user_id, site_id, SITE_URL)
    other = store.register("bea", "password1", "password1")
    other_id = _user_id(store, other)
    other_role = "arn:aws:iam::210987654321:role/CloudEaseDeploy-beabeabe"
    other_external = "bea-external-value"
    _connect_as(store, other_id, other_role, other_external)

    status, page, _headers = controlplane.control_request(
        "GET", "/", b"", _cookie(token), store=store
    )
    assert status == 200
    assert 'id="account">AWS account 123456789012 is connected.' in page
    assert 'id="role">Role CloudEaseDeploy.</p>' in page
    assert 'id="disconnect"' in page
    assert "Disconnect AWS" in page
    assert 'id="connect"' not in page
    assert 'id="deploy"' in page
    assert f'id="site-{site_id}"' in page
    assert SITE_URL in page
    assert ROLE not in page
    assert EXTERNAL not in page

    status, page, _headers = controlplane.control_request(
        "GET", "/disconnect", b"", _cookie(token), store=store
    )
    assert status == 404
    assert store.connection_secrets(user_id) == (ROLE, EXTERNAL)

    denied = urlencode({accounts.CSRF_FIELD: "nope"}).encode()
    status, page, _headers = controlplane.control_request(
        "POST", "/disconnect", denied, _cookie(token), store=store
    )
    assert status == 403
    assert accounts.CSRF_EXPIRED in page
    assert store.connection_secrets(user_id) == (ROLE, EXTERNAL)

    anonymous = urlencode({accounts.CSRF_FIELD: accounts.issue_csrf("")}).encode()
    status, page, _headers = controlplane.control_request(
        "POST", "/disconnect", anonymous, {}, store=store
    )
    assert status == 200
    assert "Log in to see your account." in page
    assert store.connection_secrets(user_id) == (ROLE, EXTERNAL)
    assert store.connection_secrets(other_id) == (other_role, other_external)

    status, _body, headers = controlplane.control_request(
        "POST", "/disconnect", _form({}, token), _cookie(token), store=store
    )
    assert status == 303
    assert _location(headers) == "/"
    assert store.connection_secrets(user_id) is None
    assert store.connection_secrets(other_id) == (other_role, other_external)
    saved = store.get_hosted_site(user_id, site_id)
    assert saved is not None
    assert saved.name == "Site"
    assert saved.url == SITE_URL

    status, body, _headers = _callback(store, pending, ROLE, "later-external")
    assert status == 200
    assert body == "replay"
    assert store.connection_secrets(user_id) is None

    status, page, _headers = controlplane.control_request(
        "GET", "/", b"", _cookie(token), store=store
    )
    assert status == 200
    assert 'id="account"' not in page
    assert 'id="connect" href="' in page
    assert "Connect AWS" in page
    assert 'target="_blank"' in page.split('id="connect" href="', 1)[1].split(">", 1)[0]
    assert "What this creates" in page
    assert "tagged cloudease" in page
    assert "Delete the stack to revoke access." in page
    assert ">CloudFormation template</a>" in page
    assert html.escape(TEMPLATE_URL, quote=True) in page
    assert 'id="connect-note"' not in page
    assert f'id="site-{site_id}"' in page
    assert SITE_URL in page
    assert 'id="deploy"' in page
    assert ROLE not in page
    assert EXTERNAL not in page
    assert other_role not in page
    assert other_external not in page
    _assert_connect_steps(page, watch=True)
    assert "reload this page" not in page
    assert "You do not copy a role ARN or an external id." in page


def test_connect_steps_refresh_when_the_stack_finishes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("CLOUDEASE_DEPLOYER_ROLE_ARN", DEPLOYER)
    monkeypatch.setenv("CLOUDEASE_CONTROL_PLANE_URL", "https://control.example")
    monkeypatch.setenv("CLOUDEASE_STATE_BUCKET", STATE_BUCKET)
    _forbid_aws(monkeypatch)
    monkeypatch.setattr(controlplane, "connect_template_url", lambda: TEMPLATE_URL)
    store = _store(tmp_path)
    token = _login(store)
    user_id = _user_id(store, token)

    before = _connection_count(store)
    status, body, headers = controlplane.control_request(
        "GET", "/connect/status", b"", _cookie(token), store=store
    )
    assert status == 200
    assert body == "waiting"
    assert dict(headers)["Cache-Control"] == "no-store"
    assert dict(headers)["Content-Type"].startswith("text/plain")
    status, body, _headers = controlplane.control_request(
        "GET", "/connect/status", b"", _cookie(token), store=store
    )
    assert status == 200
    assert body == "waiting"
    assert _connection_count(store) == before

    status, page, _headers = controlplane.control_request(
        "GET", "/", b"", _cookie(token), store=store
    )
    assert status == 200
    _assert_connect_steps(page, watch=True)
    assert "What this creates" in page
    assert "tagged cloudease" in page
    assert "Delete the stack to revoke access." in page
    assert ">CloudFormation template</a>" in page
    assert html.escape(TEMPLATE_URL, quote=True) in page
    assert "reload this page" not in page
    assert "You do not copy a role ARN or an external id." in page
    anchor = page.split('id="connect" href="', 1)[1].split(">", 1)[0]
    assert 'target="_blank"' in anchor
    assert 'rel="noopener"' in anchor
    assert "<script>" not in page
    minted = _connection_count(store)
    assert minted == before + 1
    status, body, _headers = controlplane.control_request(
        "GET", "/connect/status", b"", _cookie(token), store=store
    )
    assert body == "waiting"
    assert _connection_count(store) == minted

    _connect(store, user_id)
    status, body, headers = controlplane.control_request(
        "GET", "/connect/status", b"", _cookie(token), store=store
    )
    assert status == 200
    assert body == "connected"
    assert ROLE not in body
    assert EXTERNAL not in body
    assert "123456789012" not in body
    assert dict(headers)["Cache-Control"] == "no-store"
    status, page, _headers = controlplane.control_request(
        "GET", "/", b"", _cookie(token), store=store
    )
    assert 'id="connect-steps"' not in page
    assert 'id="aws-account"' not in page
    assert 'class="status ok">Connected' in page

    status, body, headers = controlplane.control_request(
        "GET", "/connect/status", b"", {}, store=store
    )
    assert status == 401
    assert body == "waiting"
    assert dict(headers)["Cache-Control"] == "no-store"
    status, body, headers = controlplane.control_request(
        "HEAD", "/connect/status", b"", _cookie(token), store=store
    )
    assert status == 200
    assert body == ""
    assert dict(headers)["Cache-Control"] == "no-store"
    status, _body, _headers = controlplane.control_request(
        "POST", "/connect/status", b"", _cookie(token), store=store
    )
    assert status == 404

    status, script, _headers = controlplane.control_request(
        "GET", "/upload.js", b"", {}, store=store
    )
    assert status == 200
    assert "/connect/status" in script
    assert "window.location.reload" in script
    assert "data-watch" in script
    assert "<script" not in script


def _connect_as(
    store: accounts.AccountStore, user_id: int, role: str, external: str
) -> None:
    raw = store.start_connection(user_id)
    status, body, _headers = _callback(store, raw, role, external)
    assert status == 200
    assert body == "saved"


def test_callback_accepts_a_padded_body_and_names_bad_json(tmp_path: Path) -> None:
    store = _store(tmp_path)
    token = _login(store)
    user_id = _user_id(store, token)
    raw = store.start_connection(user_id)
    payload = json.dumps(
        {"token": f" {raw} ", "roleArn": f" {ROLE} ", "externalId": f" {EXTERNAL} "}
    ).encode()
    status, body, _headers = controlplane.control_request(
        "POST", "/connect/callback", b"\xef\xbb\xbf" + payload, {}, store=store
    )
    assert status == 200
    assert body == "saved"
    assert store.connection_secrets(user_id) == (ROLE, EXTERNAL)

    status, body, _headers = controlplane.control_request(
        "POST", "/connect/callback", b"not-json", {}, store=store
    )
    assert status == 400
    assert body == "invalid-json"
    status, body, _headers = controlplane.control_request(
        "POST", "/connect/callback", b"[]", {}, store=store
    )
    assert status == 400
    assert body == "invalid-json"
    status, body, _headers = controlplane.control_request(
        "POST", "/connect/callback", b"{}", {}, store=store
    )
    assert status == 400
    assert body == "missing-fields"


def test_callback_failure_returns_http_status(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    store = _store(tmp_path)
    token = _login(store)
    user_id = _user_id(store, token)
    raw = store.start_connection(user_id)

    def boom(*_args: object, **_kwargs: object) -> str:
        raise sqlite3.OperationalError("database")

    monkeypatch.setattr(store, "finish_connection", boom)
    status, body, _headers = _callback(store, raw, ROLE, EXTERNAL)
    assert status == 500
    assert body == "unavailable"
    logged = capsys.readouterr().err
    assert "CloudEase callback failed: OperationalError" in logged
    assert raw not in logged
    assert store.connection_secrets(user_id) is None


def test_upload_deploy_stores_the_cloudfront_url(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _sync(monkeypatch)
    calls: list[dict] = []

    def fake_deploy(folder: Path, **kwargs: object) -> str:
        assert folder.is_dir()
        calls.append({"folder": folder, **kwargs})
        return SITE_URL

    monkeypatch.setattr(deploy, "deploy", fake_deploy)
    store = _store(tmp_path)
    token = _login(store)
    user_id = _user_id(store, token)
    _connect(store, user_id)
    body, headers = _upload(token, "docs/index.html", b"<h1>Hi</h1>", {"name": "docs"})
    headers.update(_cookie(token))
    status, _page, response_headers = controlplane.control_request(
        "POST", "/deploy", body, headers, store=store
    )
    assert status == 303
    page = _job_page(store, token, response_headers)
    assert page.split('id="job">', 1)[1].split("<", 1)[0] == "done"
    assert _shown_url(page) == SITE_URL
    assert calls[0]["waf"] is False
    assert calls[0]["role_arn"] == ROLE
    assert calls[0]["external_id"] == EXTERNAL
    saved = store.list_hosted_sites(user_id)[0]
    assert saved.url == SITE_URL
    assert saved.name == "docs"


def _progress_text(headers: list[tuple[str, str]]) -> str:
    encoded = dict(headers)["X-CloudEase-Progress"]
    return base64.b64decode(encoded).decode()


def test_hosted_deploy_logs_progress_without_secrets(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _sync(monkeypatch)

    def fake_deploy(folder: Path, **kwargs: object) -> str:
        assert folder.is_dir()
        assert kwargs["waf"] is False
        assert kwargs["role_arn"] == ROLE
        assert kwargs["external_id"] == EXTERNAL
        assert kwargs["domain"] is None
        assert callable(kwargs["progress"])
        return SITE_URL

    monkeypatch.setattr(deploy, "deploy", fake_deploy)
    store = _store(tmp_path)
    token = _login(store)
    user_id = _user_id(store, token)
    _connect(store, user_id)
    body, headers = _upload(token, "docs/index.html", b"<h1>Hi</h1>", {"name": "docs"})
    headers.update(_cookie(token))
    status, _page, response_headers = controlplane.control_request(
        "POST", "/deploy", body, headers, store=store
    )
    assert status == 303
    location = _location(response_headers)
    status, page, job_headers = controlplane.control_request(
        "GET", location, b"", _cookie(token), store=store
    )
    assert status == 200
    assert page.split('id="job">', 1)[1].split("<", 1)[0] == "done"
    assert _shown_url(page) == SITE_URL
    logged = capsys.readouterr().err
    progress = _progress_text(job_headers)
    for text in (logged, progress):
        assert "starting deploy" in text
        assert re.search(
            r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z done$", text, re.MULTILINE
        )
        assert ROLE not in text
        assert EXTERNAL not in text
    assert "using role CloudEaseDeploy" in progress
    assert "using role" not in logged
    assert progress.split("\n", 1)[0] == location.rsplit("/", 1)[-1]


def test_hosted_deploy_stores_a_custom_domain(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _sync(monkeypatch)
    seen: list[object] = []
    certificate = "arn:aws:acm:us-east-1:123456789012:certificate/cert-1"

    def fake_deploy(folder: Path, **kwargs: object) -> str:
        seen.append(kwargs["domain"])
        if kwargs["domain"] is not None:
            deploy.save_state(
                folder,
                {
                    "domain": "www.example.com",
                    "certificate_arn": certificate,
                    "validation_name": "_abc.www.example.com.",
                    "validation_value": "_xyz.acm-validations.aws.",
                    "region": "us-east-1",
                },
            )
        return SITE_URL

    monkeypatch.setattr(deploy, "deploy", fake_deploy)
    store = _store(tmp_path)
    token = _login(store)
    user_id = _user_id(store, token)
    _connect(store, user_id)
    body, headers = _upload(
        token,
        "docs/index.html",
        b"<h1>Hi</h1>",
        {"name": "docs", "domain": "www.example.com"},
    )
    headers.update(_cookie(token))
    status, _page, response_headers = controlplane.control_request(
        "POST", "/deploy", body, headers, store=store
    )
    assert status == 303
    location = _location(response_headers)
    status, page, job_headers = controlplane.control_request(
        "GET", location, b"", _cookie(token), store=store
    )
    assert status == 200
    assert page.split('id="job">', 1)[1].split("<", 1)[0] == "done"
    assert seen == ["www.example.com"]
    progress = _progress_text(job_headers)
    assert certificate not in progress
    assert certificate not in capsys.readouterr().err
    saved = store.list_hosted_sites(user_id)[0]
    assert saved.domain == "www.example.com"
    assert saved.certificate_arn == certificate

    status, page, _headers = controlplane.control_request(
        "GET", "/", b"", _cookie(token), store=store
    )
    assert status == 200
    value = page.split('name="domain" value="', 1)[1].split('"', 1)[0]
    assert value == "www.example.com"
    block = html.unescape(
        page.split(f'id="dns-{saved.id}">', 1)[1].split("</pre>", 1)[0]
    )
    assert block == deploy.dns_checklist(
        "www.example.com",
        SITE_URL.removeprefix("https://"),
        "_abc.www.example.com.",
        "_xyz.acm-validations.aws.",
    )

    status, _page, response_headers = controlplane.control_request(
        "POST",
        "/redeploy",
        _form({"site_id": str(saved.id)}, token),
        _cookie(token),
        store=store,
    )
    assert status == 303
    assert (
        _job_page(store, token, response_headers)
        .split('id="job">', 1)[1]
        .split("<", 1)[0]
        == "done"
    )
    assert seen == ["www.example.com", None]
    kept = store.list_hosted_sites(user_id)[0]
    assert kept.domain == "www.example.com"
    assert kept.certificate_arn == certificate


def test_hosted_validation_record_shows_while_the_deploy_runs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    record = "_abc.www.example.com. CNAME _xyz.acm-validations.aws."
    started = threading.Event()
    release = threading.Event()
    calls = {"n": 0}

    def fake_deploy(folder: Path, **kwargs: object) -> str:
        progress = kwargs["progress"]
        assert callable(progress)
        deploy.save_state(
            folder,
            {
                "domain": "www.example.com",
                "certificate_arn": (
                    "arn:aws:acm:us-east-1:123456789012:certificate/cert-1"
                ),
                "validation_name": "_abc.www.example.com.",
                "validation_value": "_xyz.acm-validations.aws.",
                "region": "us-east-1",
            },
        )
        calls["n"] += 1
        if calls["n"] == 1:
            return SITE_URL
        deploy.report(deploy.DNS_NOW, progress)
        deploy.report(record, progress)
        started.set()
        release.wait(5)
        return SITE_URL

    monkeypatch.setattr(deploy, "deploy", fake_deploy)
    real_spawn = controlplane.spawn
    monkeypatch.setattr(controlplane, "spawn", lambda fn: fn())
    store = _store(tmp_path)
    token = _login(store)
    user_id = _user_id(store, token)
    _connect(store, user_id)
    body, headers = _upload(
        token,
        "docs/index.html",
        b"<h1>Hi</h1>",
        {"name": "docs", "domain": "www.example.com"},
    )
    headers.update(_cookie(token))
    status, _page, response_headers = controlplane.control_request(
        "POST", "/deploy", body, headers, store=store
    )
    assert status == 303
    assert (
        _job_page(store, token, response_headers)
        .split('id="job">', 1)[1]
        .split("<", 1)[0]
        == "done"
    )
    site = store.list_hosted_sites(user_id)[0]
    status, dashboard, _headers = controlplane.control_request(
        "GET", "/", b"", _cookie(token), store=store
    )
    assert status == 200
    assert f'id="dns-{site.id}"' in dashboard

    monkeypatch.setattr(controlplane, "spawn", real_spawn)
    location = ""
    try:
        status, _page, response_headers = controlplane.control_request(
            "POST",
            "/redeploy",
            _form(
                {"site_id": str(site.id), "domain": "www.example.com"},
                token,
            ),
            _cookie(token),
            store=store,
        )
        assert status == 303
        location = _location(response_headers)
        assert started.wait(5)
        status, page, _headers = controlplane.control_request(
            "GET", location, b"", _cookie(token), store=store
        )
        assert status == 200
        assert page.split('id="job">', 1)[1].split("<", 1)[0] == "running"
        assert page.split('id="dns-now">', 1)[1].split("<", 1)[0] == deploy.DNS_NOW
        shown = html.unescape(
            page.split('id="dns-record">', 1)[1].split("</pre>", 1)[0]
        )
        assert shown == record
        assert ".cloudease.json" not in page
        assert "run the same command" not in page
        status, dashboard, _headers = controlplane.control_request(
            "GET", "/", b"", _cookie(token), store=store
        )
        assert status == 200
        assert (
            dashboard.split(f'id="dns-now-{site.id}">', 1)[1].split("<", 1)[0]
            == deploy.DNS_NOW
        )
        row = html.unescape(
            dashboard.split(f'id="dns-record-{site.id}">', 1)[1].split("</pre>", 1)[0]
        )
        assert row == record
        assert f'id="dns-{site.id}"' not in dashboard
    finally:
        release.set()
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            with controlplane._jobs_lock:
                busy = (
                    user_id in controlplane._running or user_id in controlplane._waiting
                )
            if not busy:
                break
            time.sleep(0.02)

    assert location
    deadline = time.monotonic() + 5
    page = ""
    while time.monotonic() < deadline:
        status, page, _headers = controlplane.control_request(
            "GET", location, b"", _cookie(token), store=store
        )
        assert status == 200
        if page.split('id="job">', 1)[1].split("<", 1)[0] == "done":
            break
        time.sleep(0.02)
    else:
        raise AssertionError("deploy did not finish")
    assert 'id="dns-now"' not in page
    status, dashboard, _headers = controlplane.control_request(
        "GET", "/", b"", _cookie(token), store=store
    )
    assert status == 200
    assert f'id="dns-now-{site.id}"' not in dashboard
    assert f'id="dns-{site.id}"' in dashboard


def test_hosted_deploy_rejects_a_bad_domain(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _sync(monkeypatch)
    monkeypatch.setattr(deploy, "deploy", lambda *_args, **_kwargs: SITE_URL)
    store = _store(tmp_path)
    token = _login(store)
    _connect(store, _user_id(store, token))
    body, headers = _upload(
        token, "docs/index.html", b"<h1>Hi</h1>", {"domain": "not a host"}
    )
    headers.update(_cookie(token))
    status, page, _headers = controlplane.control_request(
        "POST", "/deploy", body, headers, store=store
    )
    assert status == 400
    assert "hostname" in page


def test_hosted_deploy_error_log_redacts_secrets(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _sync(monkeypatch)

    def fake_deploy(_folder: Path, **_kwargs: object) -> str:
        raise deploy.DeployError(
            f"Could not assume {ROLE} external {EXTERNAL} key AKIAIOSFODNN7EXAMPLE"
        )

    monkeypatch.setattr(deploy, "deploy", fake_deploy)
    store = _store(tmp_path)
    token = _login(store)
    _connect(store, _user_id(store, token))
    body, headers = _upload(token, "docs/index.html", b"<h1>Hi</h1>")
    headers.update(_cookie(token))
    status, _page, response_headers = controlplane.control_request(
        "POST", "/deploy", body, headers, store=store
    )
    assert status == 303
    status, page, job_headers = controlplane.control_request(
        "GET", _location(response_headers), b"", _cookie(token), store=store
    )
    assert status == 200
    assert page.split('id="job">', 1)[1].split("<", 1)[0] == "error"
    logged = capsys.readouterr().err
    progress = _progress_text(job_headers)
    for text in (logged, progress):
        assert re.search(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z error:", text)
        assert ROLE not in text
        assert EXTERNAL not in text
        assert "AKIA" not in text


def test_hosted_aws_error_fails_the_job(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _sync(monkeypatch)

    def fake_deploy(_folder: Path, **_kwargs: object) -> str:
        raise ClientError(
            {
                "Error": {
                    "Code": "AccessDeniedException",
                    "Message": f"User {ROLE} with {EXTERNAL} was denied",
                },
                "ResponseMetadata": {"HTTPStatusCode": 400},
            },
            "CreateWebACL",
        )

    monkeypatch.setattr(deploy, "deploy", fake_deploy)
    store = _store(tmp_path)
    token = _login(store)
    _connect(store, _user_id(store, token))
    body, headers = _upload(token, "docs/index.html", b"<h1>Hi</h1>")
    headers.update(_cookie(token))
    status, _page, response_headers = controlplane.control_request(
        "POST", "/deploy", body, headers, store=store
    )
    assert status == 303
    status, page, job_headers = controlplane.control_request(
        "GET", _location(response_headers), b"", _cookie(token), store=store
    )
    assert status == 200
    assert page.split('id="job">', 1)[1].split("<", 1)[0] == "error"
    message = html.unescape(page.split('id="message">', 1)[1].split("<", 1)[0])
    logged = capsys.readouterr().err
    progress = _progress_text(job_headers)
    assert "AccessDeniedException" in message
    assert "CreateWebACL" in message
    for text in (message, logged, progress):
        assert "error:" in text
        assert ROLE not in text
        assert EXTERNAL not in text


def test_hosted_deploy_error_shows_on_the_job_and_dashboard(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _sync(monkeypatch)
    calls = {"n": 0}

    def fake_deploy(_folder: Path, **_kwargs: object) -> str:
        calls["n"] += 1
        if calls["n"] == 1:
            raise deploy.DeployError(
                "Timed out waiting for the certificate for example.com to be issued. "
                + deploy._RETRY_DNS
            )
        return SITE_URL

    monkeypatch.setattr(deploy, "deploy", fake_deploy)
    store = _store(tmp_path)
    token = _login(store)
    user_id = _user_id(store, token)
    _connect(store, user_id)
    body, headers = _upload(token, "docs/index.html", b"<h1>Hi</h1>", {"name": "docs"})
    headers.update(_cookie(token))
    status, _page, response_headers = controlplane.control_request(
        "POST", "/deploy", body, headers, store=store
    )
    assert status == 303
    page = _job_page(store, token, response_headers)
    message = html.unescape(page.split('id="message">', 1)[1].split("<", 1)[0])
    assert message == (
        "Timed out waiting for the certificate for example.com to be issued. "
        "Add the DNS record, then Redeploy."
    )
    assert ".cloudease.json" not in message
    assert "command" not in message
    status, dashboard, _headers = controlplane.control_request(
        "GET", "/", b"", _cookie(token), store=store
    )
    assert status == 200
    site_id = store.list_hosted_sites(user_id)[0].id
    shown = html.unescape(
        dashboard.split(f'id="site-error-{site_id}">', 1)[1].split("<", 1)[0]
    )
    assert shown == message

    status, _page, response_headers = controlplane.control_request(
        "POST",
        "/redeploy",
        _form({"site_id": str(site_id)}, token),
        _cookie(token),
        store=store,
    )
    assert status == 303
    assert (
        _job_page(store, token, response_headers)
        .split('id="job">', 1)[1]
        .split("<", 1)[0]
        == "done"
    )
    status, dashboard, _headers = controlplane.control_request(
        "GET", "/", b"", _cookie(token), store=store
    )
    assert status == 200
    assert f'id="site-error-{site_id}"' not in dashboard


def test_hosted_destroy_logs_progress_without_secrets(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _sync(monkeypatch)

    def fake_deploy(_folder: Path, **_kwargs: object) -> str:
        return SITE_URL

    def fake_destroy(_folder: Path, **kwargs: object) -> None:
        assert callable(kwargs["progress"])

    monkeypatch.setattr(deploy, "deploy", fake_deploy)
    monkeypatch.setattr(deploy, "destroy", fake_destroy)
    store = _store(tmp_path)
    token = _login(store)
    user_id = _user_id(store, token)
    _connect(store, user_id)
    body, headers = _upload(token, "docs/index.html", b"<h1>Hi</h1>", {"name": "docs"})
    headers.update(_cookie(token))
    status, _page, response_headers = controlplane.control_request(
        "POST", "/deploy", body, headers, store=store
    )
    assert status == 303
    assert (
        _job_page(store, token, response_headers)
        .split('id="job">', 1)[1]
        .split("<", 1)[0]
        == "done"
    )
    capsys.readouterr()
    site_id = store.list_hosted_sites(user_id)[0].id
    status, _page, response_headers = controlplane.control_request(
        "POST",
        "/destroy",
        _form({"site_id": str(site_id), "confirm": "docs"}, token),
        _cookie(token),
        store=store,
    )
    assert status == 303
    location = _location(response_headers)
    status, page, job_headers = controlplane.control_request(
        "GET", location, b"", _cookie(token), store=store
    )
    assert status == 200
    assert page.split('id="job">', 1)[1].split("<", 1)[0] == "done"
    logged = capsys.readouterr().err
    progress = _progress_text(job_headers)
    for text in (logged, progress):
        assert "starting destroy" in text
        assert re.search(
            r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z done$", text, re.MULTILINE
        )
        assert ROLE not in text
        assert EXTERNAL not in text
        assert "AKIAIOSFODNN7EXAMPLE" not in text
    assert "using role CloudEaseDeploy" in progress
    assert "using role" not in logged
    assert progress.split("\n", 1)[0] == location.rsplit("/", 1)[-1]


def test_hosted_destroy_error_log_redacts_secrets(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _sync(monkeypatch)

    def fake_deploy(_folder: Path, **_kwargs: object) -> str:
        return SITE_URL

    def fake_destroy(_folder: Path, **_kwargs: object) -> None:
        raise deploy.DeployError(
            f"Could not delete {ROLE} external {EXTERNAL} key AKIAIOSFODNN7EXAMPLE"
        )

    monkeypatch.setattr(deploy, "deploy", fake_deploy)
    monkeypatch.setattr(deploy, "destroy", fake_destroy)
    store = _store(tmp_path)
    token = _login(store)
    user_id = _user_id(store, token)
    _connect(store, user_id)
    body, headers = _upload(token, "docs/index.html", b"<h1>Hi</h1>")
    headers.update(_cookie(token))
    status, _page, response_headers = controlplane.control_request(
        "POST", "/deploy", body, headers, store=store
    )
    assert status == 303
    capsys.readouterr()
    site_id = store.list_hosted_sites(user_id)[0].id
    status, _page, response_headers = controlplane.control_request(
        "POST",
        "/destroy",
        _form({"site_id": str(site_id), "confirm": "docs"}, token),
        _cookie(token),
        store=store,
    )
    assert status == 303
    status, page, job_headers = controlplane.control_request(
        "GET", _location(response_headers), b"", _cookie(token), store=store
    )
    assert status == 200
    assert page.split('id="job">', 1)[1].split("<", 1)[0] == "error"
    message = html.unescape(page.split('id="message">', 1)[1].split("<", 1)[0])
    logged = capsys.readouterr().err
    progress = _progress_text(job_headers)
    assert re.search(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z error:", logged)
    assert re.search(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z error:", progress)
    for text in (message, logged, progress):
        assert "error:" in text
        assert ROLE not in text
        assert EXTERNAL not in text
        assert "AKIA" not in text
    assert store.list_hosted_sites(user_id)


def test_inactive_deploy_does_not_call_deploy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[object] = []
    monkeypatch.setattr(
        deploy, "deploy", lambda *_args, **_kwargs: calls.append(True) or SITE_URL
    )
    store = _store(tmp_path)
    token = _login(store)
    user_id = _user_id(store, token)
    _connect(store, user_id)
    store.set_plan(user_id, "inactive")
    body, headers = _upload(token, "docs/index.html", b"<h1>Hi</h1>")
    headers.update(_cookie(token))
    status, page, _headers = controlplane.control_request(
        "POST", "/deploy", body, headers, store=store
    )
    assert status == 400
    assert accounts.INACTIVE_MESSAGE in page
    assert calls == []
    assert store.list_hosted_sites(user_id) == []


def test_git_host_is_rejected_before_clone(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def boom(_url: str, _dest: Path) -> None:
        raise AssertionError("clone should not run")

    monkeypatch.setattr(controlplane, "clone_repo", boom)
    store = _store(tmp_path)
    token = _login(store)
    for raw in (
        "https://evil.example/acme/site",
        "http://github.com/acme/site",
        "https://user:secret@github.com/acme/site.git",
        "https://github.com.evil.com/acme/site",
    ):
        status, page, _headers = controlplane.control_request(
            "POST",
            "/deploy",
            _form({"git": raw}, token),
            _cookie(token),
            store=store,
        )
        assert status == 400
        message = page.split('id="message">', 1)[1].split("</p>", 1)[0]
        assert message == "Git URL must be an https GitHub or GitLab repository."


def test_github_url_is_cloned_then_deployed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _sync(monkeypatch)
    seen: list[str] = []

    def fake_clone(url: str, dest: Path) -> None:
        seen.append(url)
        dest.mkdir(parents=True)
        (dest / "index.html").write_text("ok", encoding="utf-8")

    def fake_deploy(_folder: Path, **_kwargs: object) -> str:
        return SITE_URL

    monkeypatch.setattr(controlplane, "clone_repo", fake_clone)
    monkeypatch.setattr(deploy, "deploy", fake_deploy)
    store = _store(tmp_path)
    token = _login(store)
    _connect(store, _user_id(store, token))
    status, _page, headers = controlplane.control_request(
        "POST",
        "/deploy",
        _form({"git": "https://github.com/acme/site.git?token=secret#frag"}, token),
        _cookie(token),
        store=store,
    )
    assert status == 303
    page = _job_page(store, token, headers)
    assert page.split('id="job">', 1)[1].split("<", 1)[0] == "done"
    assert seen == ["https://github.com/acme/site.git"]


def test_upload_path_escape_is_rejected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        deploy,
        "deploy",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(AssertionError("deploy")),
    )
    store = _store(tmp_path)
    token = _login(store)
    user_id = _user_id(store, token)
    _connect(store, user_id)
    body, headers = _upload(token, "../secret.txt", b"nope")
    headers.update(_cookie(token))
    status, page, _headers = controlplane.control_request(
        "POST", "/deploy", body, headers, store=store
    )
    assert status == 400
    message = page.split('id="message">', 1)[1].split("</p>", 1)[0]
    assert message == "Upload path is not allowed."
    assert store.list_hosted_sites(user_id) == []


def test_folder_upload_deploys_static_files_at_the_site_root(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _sync(monkeypatch)
    calls: list[dict] = []

    def fake_deploy(folder: Path, **kwargs: object) -> str:
        assert (folder / "index.html").read_bytes() == b"<h1>Hi</h1>"
        assert (folder / "css" / "site.css").read_bytes() == b"body{}"
        assert (folder / "js" / "app.js").read_bytes() == b"console.log(1)"
        assert (folder / "images" / "logo.png").read_bytes() == b"png"
        assert not (folder / ".cloudease.json").exists()
        assert not (folder / "Site").exists()
        calls.append({"folder": folder, **kwargs})
        return SITE_URL

    monkeypatch.setattr(deploy, "deploy", fake_deploy)
    store = _store(tmp_path)
    token = _login(store)
    user_id = _user_id(store, token)
    _connect(store, user_id)
    body, headers = _upload_files(
        token,
        [
            ("Site/index.html", b"<h1>Hi</h1>"),
            ("Site/css/site.css", b"body{}"),
            ("Site/js/app.js", b"console.log(1)"),
            ("Site/images/logo.png", b"png"),
            ("Site/.cloudease.json", b"{}"),
        ],
    )
    headers.update(_cookie(token))
    status, _page, response_headers = controlplane.control_request(
        "POST", "/deploy", body, headers, store=store
    )
    assert status == 303
    page = _job_page(store, token, response_headers)
    assert page.split('id="job">', 1)[1].split("<", 1)[0] == "done"
    assert calls[0]["waf"] is False
    assert calls[0]["role_arn"] == ROLE
    assert calls[0]["external_id"] == EXTERNAL
    assert store.list_hosted_sites(user_id)[0].name == "Site"


def test_zip_upload_deploys_like_a_folder(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _sync(monkeypatch)
    calls: list[Path] = []

    def fake_deploy(folder: Path, **_kwargs: object) -> str:
        assert (folder / "index.html").read_bytes() == b"<h1>Hi</h1>"
        assert (folder / "css" / "site.css").read_bytes() == b"body{}"
        assert not (folder / "Vacation.ZIP").exists()
        assert not (folder / "Vacation").exists()
        calls.append(folder)
        return SITE_URL

    monkeypatch.setattr(deploy, "deploy", fake_deploy)
    store = _store(tmp_path)
    token = _login(store)
    user_id = _user_id(store, token)
    _connect(store, user_id)
    body, headers = _upload(
        token,
        "Vacation.ZIP",
        _zip_bytes({"index.html": b"<h1>Hi</h1>", "css/site.css": b"body{}"}),
    )
    headers.update(_cookie(token))
    status, _page, response_headers = controlplane.control_request(
        "POST", "/deploy", body, headers, store=store
    )
    assert status == 303
    page = _job_page(store, token, response_headers)
    assert page.split('id="job">', 1)[1].split("<", 1)[0] == "done"
    saved = store.list_hosted_sites(user_id)[0]
    assert saved.source_kind == "upload"
    assert saved.name == "Vacation"
    assert (calls[0] / "index.html").read_bytes() == b"<h1>Hi</h1>"


def test_zip_with_one_top_folder_lands_at_the_site_root(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _sync(monkeypatch)

    def fake_deploy(folder: Path, **_kwargs: object) -> str:
        assert (folder / "index.html").read_bytes() == b"home"
        assert not (folder / "docs").exists()
        return SITE_URL

    monkeypatch.setattr(deploy, "deploy", fake_deploy)
    store = _store(tmp_path)
    token = _login(store)
    _connect(store, _user_id(store, token))
    body, headers = _upload(
        token, "bundle.zip", _zip_bytes({"docs/index.html": b"home"})
    )
    headers.update(_cookie(token))
    status, _page, response_headers = controlplane.control_request(
        "POST", "/deploy", body, headers, store=store
    )
    assert status == 303
    page = _job_page(store, token, response_headers)
    assert page.split('id="job">', 1)[1].split("<", 1)[0] == "done"


def test_zip_inside_a_folder_is_not_extracted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _sync(monkeypatch)
    packed = _zip_bytes({"secret.html": b"hidden"})

    def fake_deploy(folder: Path, **_kwargs: object) -> str:
        assert (folder / "index.html").read_bytes() == b"home"
        assert (folder / "assets" / "pack.zip").read_bytes() == packed
        assert not (folder / "secret.html").exists()
        return SITE_URL

    monkeypatch.setattr(deploy, "deploy", fake_deploy)
    store = _store(tmp_path)
    token = _login(store)
    _connect(store, _user_id(store, token))
    body, headers = _upload_files(
        token,
        [("Site/index.html", b"home"), ("Site/assets/pack.zip", packed)],
    )
    headers.update(_cookie(token))
    status, _page, response_headers = controlplane.control_request(
        "POST", "/deploy", body, headers, store=store
    )
    assert status == 303
    page = _job_page(store, token, response_headers)
    assert page.split('id="job">', 1)[1].split("<", 1)[0] == "done"


def test_zip_symlink_is_not_extracted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _sync(monkeypatch)
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        info = zipfile.ZipInfo("secret-link")
        info.external_attr = (stat.S_IFLNK | 0o777) << 16
        archive.writestr(info, b"/tmp/secret")
        archive.writestr("index.html", b"home")
    packed = buffer.getvalue()

    def fake_deploy(folder: Path, **_kwargs: object) -> str:
        assert (folder / "index.html").read_bytes() == b"home"
        assert not (folder / "secret-link").exists()
        return SITE_URL

    monkeypatch.setattr(deploy, "deploy", fake_deploy)
    store = _store(tmp_path)
    token = _login(store)
    _connect(store, _user_id(store, token))
    body, headers = _upload(token, "site.zip", packed)
    headers.update(_cookie(token))
    status, _page, response_headers = controlplane.control_request(
        "POST", "/deploy", body, headers, store=store
    )
    assert status == 303
    page = _job_page(store, token, response_headers)
    assert page.split('id="job">', 1)[1].split("<", 1)[0] == "done"


def test_zip_upload_rejects_bad_archives(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        deploy,
        "deploy",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(AssertionError("deploy")),
    )
    store = _store(tmp_path)
    token = _login(store)
    user_id = _user_id(store, token)
    _connect(store, user_id)
    whole = _zip_bytes({"index.html": b"hi"})
    directory = io.BytesIO()
    with zipfile.ZipFile(directory, "w") as archive:
        archive.writestr("docs/", b"")
    cases = [
        ([("notes.txt", b"hello")], "Upload a folder or a .zip file."),
        ([("bad.zip", b"not a zip")], "That zip could not be read."),
        ([("cut.zip", whole[: len(whole) // 2])], "That zip could not be read."),
        ([("empty.zip", _zip_bytes({}))], "That zip is empty."),
        ([("dirs.zip", directory.getvalue())], "That zip is empty."),
        ([("locked.zip", _encrypted_zip())], "That zip could not be read."),
        (
            [("slip.zip", _zip_bytes({"../secret.txt": b"nope"}))],
            "Upload path is not allowed.",
        ),
        (
            [
                ("Site/index.html", b"hi"),
                ("site.zip", _zip_bytes({"index.html": b"x"})),
            ],
            "Choose a folder or a .zip file, not both.",
        ),
        (
            [("notes.txt", b"a"), ("readme.md", b"b")],
            "Choose a folder or a .zip file, not both.",
        ),
        (
            [
                ("a.zip", _zip_bytes({"index.html": b"a"})),
                ("b.zip", _zip_bytes({"index.html": b"b"})),
            ],
            "Upload one .zip file.",
        ),
    ]
    for files, expected in cases:
        body, headers = _upload_files(token, files)
        headers.update(_cookie(token))
        status, page, _headers = controlplane.control_request(
            "POST", "/deploy", body, headers, store=store
        )
        assert status == 400, expected
        assert _message(page) == expected
        assert store.list_hosted_sites(user_id) == []


def test_missing_upload_names_a_zip(tmp_path: Path) -> None:
    store = _store(tmp_path)
    token = _login(store)
    _connect(store, _user_id(store, token))
    status, page, _headers = controlplane.control_request(
        "POST", "/deploy", _form({}, token), _cookie(token), store=store
    )
    assert status == 400
    assert _message(page) == "Upload a folder, a .zip file, or paste a Git URL."


def test_zip_over_the_limit_uses_the_same_size_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(controlplane, "UPLOAD_LIMIT", 8)
    monkeypatch.setattr(
        deploy,
        "deploy",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(AssertionError("deploy")),
    )
    store = _store(tmp_path)
    token = _login(store)
    user_id = _user_id(store, token)
    _connect(store, user_id)
    body, headers = _upload(token, "big.zip", _zip_bytes({"index.html": b"0123456789"}))
    headers.update(_cookie(token))
    status, page, _headers = controlplane.control_request(
        "POST", "/deploy", body, headers, store=store
    )
    assert status == 400
    assert _message(page) == "Upload is larger than 20 MB."
    assert store.list_hosted_sites(user_id) == []


def test_redeploy_zip_replaces_the_saved_copy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _sync(monkeypatch)
    seen: dict[str, object] = {}

    def fake_deploy(folder: Path, **_kwargs: object) -> str:
        seen["index"] = (folder / "index.html").read_bytes()
        css = folder / "css" / "site.css"
        seen["css"] = css.read_bytes() if css.is_file() else b""
        seen["zip"] = (folder / "fresh.zip").exists()
        state = folder / ".cloudease.json"
        seen["state"] = state.read_text() if state.is_file() else ""
        return SITE_URL

    monkeypatch.setattr(deploy, "deploy", fake_deploy)
    store = _store(tmp_path)
    token = _login(store)
    user_id = _user_id(store, token)
    _connect(store, user_id)
    body, headers = _upload(token, "docs/index.html", b"old", {"name": "docs"})
    headers.update(_cookie(token))
    status, _page, _response_headers = controlplane.control_request(
        "POST", "/deploy", body, headers, store=store
    )
    assert status == 303
    site = store.list_hosted_sites(user_id)[0]
    folder = Path(site.folder)
    (folder / ".cloudease.json").write_text('{"bucket": "cloudease-test"}\n')

    status, page, _headers = controlplane.control_request(
        "GET", "/", b"", _cookie(token), store=store
    )
    assert status == 200
    item = page.split(f'id="site-{site.id}"', 1)[1].split("</li>", 1)[0]
    assert f'id="zip-note-{site.id}"' in item
    assert controlplane._ZIP_NOTE in item
    assert 'accept=".zip,application/zip"' in item

    body, headers = _upload(
        token,
        "fresh.zip",
        _zip_bytes({"index.html": b"new text", "css/site.css": b"body{}"}),
        {"site_id": str(site.id)},
    )
    headers.update(_cookie(token))
    status, _page, response_headers = controlplane.control_request(
        "POST", "/redeploy", body, headers, store=store
    )
    assert status == 303
    page = _job_page(store, token, response_headers)
    assert page.split('id="job">', 1)[1].split("<", 1)[0] == "done"
    assert "replaced saved site files (2)" in page
    assert seen["index"] == b"new text"
    assert seen["css"] == b"body{}"
    assert seen["zip"] is False
    assert seen["state"] == '{"bucket": "cloudease-test"}\n'
    assert (folder / "index.html").read_bytes() == b"new text"

    body, headers = _upload(token, "bad.zip", b"not a zip", {"site_id": str(site.id)})
    headers.update(_cookie(token))
    status, page, _headers = controlplane.control_request(
        "POST", "/redeploy", body, headers, store=store
    )
    assert status == 400
    assert _message(page) == "That zip could not be read."
    assert (folder / "index.html").read_bytes() == b"new text"


def test_git_redeploy_ignores_a_zip(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _sync(monkeypatch)
    seen: dict[str, object] = {}

    def fake_refresh(folder: Path, url: str) -> None:
        seen["refresh"] = (folder, url)

    def fake_deploy(folder: Path, **_kwargs: object) -> str:
        seen["index"] = (folder / "index.html").read_bytes()
        seen["zip"] = list(folder.glob("*.zip"))
        return SITE_URL

    monkeypatch.setattr(controlplane, "refresh_source", fake_refresh)
    monkeypatch.setattr(deploy, "deploy", fake_deploy)
    store = _store(tmp_path)
    token = _login(store)
    user_id = _user_id(store, token)
    _connect(store, user_id)
    root = controlplane.sites_root_for(store) / "repo"
    root.mkdir()
    (root / ".git").mkdir()
    (root / "index.html").write_bytes(b"from-git")
    site_id = store.add_hosted_site(
        user_id,
        "repo",
        "git",
        "https://github.com/gpu7/CloudEase.git",
        str(root),
    )
    body, headers = _upload(
        token,
        "site.zip",
        _zip_bytes({"index.html": b"from-zip"}),
        {"site_id": str(site_id)},
    )
    headers.update(_cookie(token))
    status, _page, _response_headers = controlplane.control_request(
        "POST", "/redeploy", body, headers, store=store
    )
    assert status == 303
    assert seen["index"] == b"from-git"
    assert seen["zip"] == []
    assert (root / "index.html").read_bytes() == b"from-git"


def test_absolute_upload_prefix_is_stripped(tmp_path: Path) -> None:
    root = tmp_path / "site"
    label = controlplane.write_upload(
        [
            ("/Users/me/Site/index.html", b"home"),
            ("/Users/me/Site/css/site.css", b"css"),
            ("C:\\Users\\me\\Site\\js\\app.js", b"js"),
            ("C:\\Users\\me\\Site\\.cloudease.lock", b"lock"),
        ],
        root,
    )
    assert label == "Site"
    assert (root / "index.html").read_bytes() == b"home"
    assert (root / "css" / "site.css").read_bytes() == b"css"
    assert (root / "js" / "app.js").read_bytes() == b"js"
    assert not (root / ".cloudease.lock").exists()
    assert not (root / "Users").exists()


def test_nested_relative_file_keeps_inner_directories(tmp_path: Path) -> None:
    root = tmp_path / "site"
    label = controlplane.write_upload([("Site/css/site.css", b"css")], root)
    assert label == "Site"
    assert (root / "css" / "site.css").read_bytes() == b"css"


def test_tilde_and_symlink_uploads_stay_inside_the_folder(tmp_path: Path) -> None:
    root = tmp_path / "site"
    with pytest.raises(controlplane.ControlError, match="Upload path is not allowed."):
        controlplane.write_upload([("~/secret.txt", b"no")], root)
    outside = tmp_path / "outside"
    outside.mkdir()
    root.mkdir(exist_ok=True)
    (root / "link").symlink_to(outside, target_is_directory=True)
    with pytest.raises(controlplane.ControlError, match="Upload path is not allowed."):
        controlplane.write_upload(
            [("ok.txt", b"a"), ("link/secret.txt", b"no")],
            root,
        )
    assert not (outside / "secret.txt").exists()


def test_upload_is_deployed_when_a_git_url_is_also_sent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _sync(monkeypatch)

    def boom(_url: str, _dest: Path) -> None:
        raise AssertionError("clone should not run")

    def fake_deploy(folder: Path, **_kwargs: object) -> str:
        assert (folder / "index.html").read_bytes() == b"hi"
        return SITE_URL

    monkeypatch.setattr(controlplane, "clone_repo", boom)
    monkeypatch.setattr(deploy, "deploy", fake_deploy)
    store = _store(tmp_path)
    token = _login(store)
    _connect(store, _user_id(store, token))
    for git in (
        "https://evil.example/acme/site",
        "https://github.com/acme/site.git",
    ):
        body, headers = _upload(token, "Site/index.html", b"hi", {"git": git})
        headers.update(_cookie(token))
        status, _page, response_headers = controlplane.control_request(
            "POST", "/deploy", body, headers, store=store
        )
        assert status == 303
        page = _job_page(store, token, response_headers)
        assert page.split('id="job">', 1)[1].split("<", 1)[0] == "done"


def test_encoded_filename_keeps_the_folder_tree(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _sync(monkeypatch)

    def fake_deploy(folder: Path, **_kwargs: object) -> str:
        assert (folder / "index.html").read_bytes() == b"hi"
        return SITE_URL

    monkeypatch.setattr(deploy, "deploy", fake_deploy)
    store = _store(tmp_path)
    token = _login(store)
    _connect(store, _user_id(store, token))
    body, headers = _upload_files(
        token,
        [("ignored", b"hi")],
        headers=[
            (
                'Content-Disposition: form-data; name="files"; filename=""; '
                "filename*=UTF-8''Site%2Findex.html"
            )
        ],
    )
    headers.update(_cookie(token))
    status, _page, response_headers = controlplane.control_request(
        "POST", "/deploy", body, headers, store=store
    )
    assert status == 303
    page = _job_page(store, token, response_headers)
    assert page.split('id="job">', 1)[1].split("<", 1)[0] == "done"


def test_deploy_form_sends_the_relative_folder_path(tmp_path: Path) -> None:
    store = _store(tmp_path)
    token = _login(store)
    status, page, _headers = controlplane.control_request(
        "GET", "/", b"", _cookie(token), store=store
    )
    assert status == 200
    note = page.split('id="upload-note">', 1)[1].split("</p>", 1)[0]
    assert "index.html" in note
    assert "or a .zip of that folder" in note
    assert "Use a folder or a Git URL, not both." in note
    assert 'id="zip-note"' in page
    assert controlplane._ZIP_NOTE in page
    assert 'accept=".zip,application/zip"' in page
    assert "webkitdirectory" in page
    assert 'src="/upload.js"' in page
    status, script, _headers = controlplane.control_request(
        "GET", "/upload.js", b"", {}, store=store
    )
    assert status == 200
    assert "webkitRelativePath" in script
    assert "querySelectorAll('input[type=\"file\"]')" in script
    assert "data-busy" in script
    assert "Uploading…" in script
    assert "Deploying…" in script
    assert "The upload did not finish. Check your connection and try again." in script


def _mark_email_verified(store: accounts.AccountStore, user_id: int) -> None:
    with sqlite3.connect(store.path) as connection:
        connection.execute(
            "UPDATE users SET email_verified = 1 WHERE id = ?",
            (user_id,),
        )


def test_dashboard_checklist_gates_deploy(tmp_path: Path) -> None:
    store = _store(tmp_path)
    token = store.register("ada", "password1", "password1", "ada@example.com")
    user_id = _user_id(store, token)

    status, page, _headers = controlplane.control_request(
        "GET", "/", b"", _cookie(token), store=store
    )
    assert status == 200
    assert 'id="setup"' in page
    assert 'id="setup-email" class="ok"' not in page
    assert 'id="setup-aws" class="ok"' not in page
    assert 'id="setup-deploy" class="ok"' not in page
    assert ">Verify email</li>" in page
    assert ">Connect AWS</li>" in page
    assert ">Deploy</li>" in page
    form = page.split('id="deploy"', 1)[1].split("</form>", 1)[0]
    assert 'name="files" webkitdirectory multiple disabled' in form
    assert 'accept=".zip,application/zip" disabled' in form
    assert 'name="git"' in form
    assert 'autocomplete="off" disabled' in form
    assert 'type="submit" disabled>Deploy</button>' in form
    assert (
        page.split('id="deploy-blocked">', 1)[1].split("<", 1)[0]
        == controlplane.SETUP_BEFORE_DEPLOY
    )
    status, blocked, _headers = controlplane.control_request(
        "POST", "/deploy", _form({}, token), _cookie(token), store=store
    )
    assert status == 400
    assert (
        blocked.split('id="message">', 1)[1].split("<", 1)[0]
        == controlplane.VERIFY_MESSAGE
    )

    _mark_email_verified(store, user_id)
    root = controlplane.sites_root_for(store)
    folder = root / "docs"
    folder.mkdir()
    site_id = store.add_hosted_site(user_id, "docs", "upload", "docs", str(folder))
    status, page, _headers = controlplane.control_request(
        "GET", "/", b"", _cookie(token), store=store
    )
    assert status == 200
    assert 'id="setup-email" class="ok"' in page
    assert 'id="setup-aws" class="ok"' not in page
    assert 'id="setup-deploy" class="ok"' in page
    assert (
        page.split('id="deploy-blocked">', 1)[1].split("<", 1)[0]
        == controlplane.CONNECT_BEFORE_DEPLOY
    )
    item = page.split(f'id="site-{site_id}"', 1)[1].split("</li>", 1)[0]
    assert 'type="submit" disabled>Redeploy</button>' in item
    assert "webkitdirectory multiple disabled" in item
    assert 'type="submit">Destroy</button>' in item

    store.delete_hosted_site(user_id, site_id)
    _connect(store, user_id)
    status, page, _headers = controlplane.control_request(
        "GET", "/", b"", _cookie(token), store=store
    )
    assert status == 200
    assert 'id="setup"' in page
    assert 'id="setup-email" class="ok"' in page
    assert 'id="setup-aws" class="ok"' in page
    assert 'id="setup-deploy" class="ok"' not in page
    assert 'id="deploy-blocked"' not in page
    form = page.split('id="deploy"', 1)[1].split("</form>", 1)[0]
    assert 'type="submit">Deploy</button>' in form
    assert "disabled" not in form

    store.add_hosted_site(user_id, "docs", "upload", "docs", str(folder))
    status, page, _headers = controlplane.control_request(
        "GET", "/", b"", _cookie(token), store=store
    )
    assert status == 200
    assert 'id="setup"' not in page
    form = page.split('id="deploy"', 1)[1].split("</form>", 1)[0]
    assert 'type="submit">Deploy</button>' in form
    assert "disabled" not in form

    store.set_plan(user_id, "inactive")
    status, page, _headers = controlplane.control_request(
        "GET", "/", b"", _cookie(token), store=store
    )
    assert status == 200
    form = page.split('id="deploy"', 1)[1].split("</form>", 1)[0]
    assert 'type="submit">Deploy</button>' in form
    assert "disabled" not in form


def test_redeploy_and_destroy_use_the_saved_role(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _sync(monkeypatch)
    deploys: list[dict] = []
    destroys: list[dict] = []

    def fake_deploy(_folder: Path, **kwargs: object) -> str:
        deploys.append(kwargs)
        return SITE_URL

    def fake_destroy(_folder: Path, **kwargs: object) -> None:
        destroys.append(kwargs)

    monkeypatch.setattr(deploy, "deploy", fake_deploy)
    monkeypatch.setattr(deploy, "destroy", fake_destroy)
    store = _store(tmp_path)
    token = _login(store)
    user_id = _user_id(store, token)
    _connect(store, user_id)
    body, headers = _upload(token, "docs/index.html", b"hi", {"name": "docs"})
    headers.update(_cookie(token))
    status, _page, response_headers = controlplane.control_request(
        "POST", "/deploy", body, headers, store=store
    )
    assert status == 303
    assert (
        _job_page(store, token, response_headers)
        .split('id="job">', 1)[1]
        .split("<", 1)[0]
        == "done"
    )
    site_id = store.list_hosted_sites(user_id)[0].id

    status, _page, response_headers = controlplane.control_request(
        "POST",
        "/redeploy",
        _form({"site_id": str(site_id)}, token),
        _cookie(token),
        store=store,
    )
    assert status == 303
    assert (
        _job_page(store, token, response_headers)
        .split('id="job">', 1)[1]
        .split("<", 1)[0]
        == "done"
    )
    assert deploys[-1]["waf"] is False
    assert deploys[-1]["role_arn"] == ROLE
    assert deploys[-1]["external_id"] == EXTERNAL

    status, page, _headers = controlplane.control_request(
        "POST",
        "/destroy",
        _form({"site_id": str(site_id)}, token),
        _cookie(token),
        store=store,
    )
    assert status == 200
    assert "Destroy this site" in page
    assert "CloudFront distribution" in page
    assert "S3 bucket" in page
    assert "The WAF" not in page
    assert "The certificate" not in page
    assert "saved upload copy" in page
    assert "cannot be undone" in page
    assert "Type docs to confirm" in page
    assert destroys == []

    status, refused, _headers = controlplane.control_request(
        "POST",
        "/destroy",
        _form({"site_id": str(site_id), "confirm": "yes"}, token),
        _cookie(token),
        store=store,
    )
    assert status == 200
    assert "Type the site name to destroy this site." in refused
    assert destroys == []

    status, _page, response_headers = controlplane.control_request(
        "POST",
        "/destroy",
        _form({"site_id": str(site_id), "confirm": "docs"}, token),
        _cookie(token),
        store=store,
    )
    assert status == 303
    page = _job_page(store, token, response_headers)
    assert page.split('id="job">', 1)[1].split("<", 1)[0] == "done"
    assert len(destroys) == 1
    assert destroys[0]["role_arn"] == ROLE
    assert destroys[0]["external_id"] == EXTERNAL
    assert callable(destroys[0]["progress"])
    assert store.list_hosted_sites(user_id) == []


def test_destroy_confirm_lists_only_attached_resources(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _sync(monkeypatch)
    destroyed: list[Path] = []

    def fake_destroy(folder: Path, **_kwargs: object) -> None:
        destroyed.append(folder)

    monkeypatch.setattr(deploy, "destroy", fake_destroy)
    store = _store(tmp_path)
    token = _login(store)
    user_id = _user_id(store, token)
    _connect(store, user_id)
    root = controlplane.sites_root_for(store)
    certificate = "arn:aws:acm:us-east-1:123456789012:certificate/abc"

    def add(name: str, state: dict[str, str]) -> int:
        folder = root / name
        folder.mkdir()
        if state:
            deploy.save_state(folder, state)
        return store.add_hosted_site(user_id, name, "upload", name, str(folder))

    def open_confirm(site_id: int, typed: str = "") -> tuple[int, str]:
        fields = {"site_id": str(site_id)}
        if typed:
            fields["confirm"] = typed
        status, page, _headers = controlplane.control_request(
            "POST",
            "/destroy",
            _form(fields, token),
            _cookie(token),
            store=store,
        )
        return status, page

    plain = add("plain", {})
    status, page = open_confirm(plain)
    assert status == 200
    assert "The CloudFront distribution" in page
    assert "The S3 bucket" in page
    assert "saved upload copy" in page
    assert "The WAF" not in page
    assert "The certificate" not in page
    assert "Type plain to confirm" in page

    guarded = add("guarded", {"web_acl_name": "cloudease-1", "web_acl_id": "acl-1"})
    status, page = open_confirm(guarded)
    assert status == 200
    assert "The WAF" in page
    assert "The certificate" not in page

    borrowed = add("borrowed", {"certificate_arn": certificate})
    store.set_hosted_site_certificate(
        user_id, borrowed, "docs.example.com", certificate
    )
    status, page = open_confirm(borrowed)
    assert status == 200
    assert "The WAF" not in page
    assert "The certificate" not in page

    named = add(
        "named",
        {"certificate_arn": certificate, "certificate_requested": "true"},
    )
    status, page = open_confirm(named)
    assert status == 200
    assert "The certificate" in page
    assert "The WAF" not in page

    full = add(
        "full",
        {
            "web_acl_name": "cloudease-1",
            "web_acl_id": "acl-1",
            "certificate_arn": certificate,
            "certificate_requested": "true",
        },
    )
    status, page = open_confirm(full, "nope")
    assert status == 200
    assert "The WAF" in page
    assert "The certificate" in page
    assert "Type the site name to destroy this site." in page
    assert "Type full to confirm" in page
    assert destroyed == []

    status, _page, response_headers = controlplane.control_request(
        "POST",
        "/destroy",
        _form({"site_id": str(full), "confirm": "full"}, token),
        _cookie(token),
        store=store,
    )
    assert status == 303
    page = _job_page(store, token, response_headers)
    assert page.split('id="job">', 1)[1].split("<", 1)[0] == "done"
    assert len(destroyed) == 1
    assert store.get_hosted_site(user_id, full) is None


def test_redeploy_folder_replaces_the_saved_copy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _sync(monkeypatch)
    seen: dict[str, object] = {}

    def fake_deploy(folder: Path, **kwargs: object) -> str:
        seen["index"] = (folder / "index.html").read_bytes()
        seen["state"] = (folder / ".cloudease.json").read_text()
        seen["old"] = (folder / "old.js").exists()
        seen["kwargs"] = kwargs
        return SITE_URL

    monkeypatch.setattr(deploy, "deploy", fake_deploy)
    store = _store(tmp_path)
    token = _login(store)
    user_id = _user_id(store, token)
    _connect(store, user_id)
    body, headers = _upload(token, "docs/index.html", b"old", {"name": "docs"})
    headers.update(_cookie(token))
    status, _page, response_headers = controlplane.control_request(
        "POST", "/deploy", body, headers, store=store
    )
    assert status == 303
    site = store.list_hosted_sites(user_id)[0]
    folder = Path(site.folder)
    (folder / ".cloudease.json").write_text('{"bucket": "cloudease-test"}\n')
    (folder / "old.js").write_text("stale", encoding="utf-8")

    status, page, _headers = controlplane.control_request(
        "GET", "/", b"", _cookie(token), store=store
    )
    assert status == 200
    item = page.split(f'id="site-{site.id}"', 1)[1].split("</li>", 1)[0]
    assert "webkitdirectory" in item
    assert 'action="/redeploy"' in item

    body, headers = _upload(
        token, "docs/index.html", b"new text", {"site_id": str(site.id)}
    )
    headers.update(_cookie(token))
    status, _page, response_headers = controlplane.control_request(
        "POST", "/redeploy", body, headers, store=store
    )
    assert status == 303
    page = _job_page(store, token, response_headers)
    assert page.split('id="job">', 1)[1].split("<", 1)[0] == "done"
    assert "replaced saved site files (1)" in page
    assert seen["index"] == b"new text"
    assert seen["state"] == '{"bucket": "cloudease-test"}\n'
    assert seen["old"] is False
    assert seen["kwargs"]["role_arn"] == ROLE

    (folder / "index.html").write_bytes(b"kept")
    status, _page, response_headers = controlplane.control_request(
        "POST",
        "/redeploy",
        _form({"site_id": str(site.id)}, token),
        _cookie(token),
        store=store,
    )
    assert status == 303
    assert seen["index"] == b"kept"


def test_git_redeploy_ignores_an_attached_folder(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _sync(monkeypatch)
    seen: dict[str, object] = {}

    def fake_refresh(folder: Path, url: str) -> None:
        seen["refresh"] = (folder, url)

    def fake_deploy(folder: Path, **_kwargs: object) -> str:
        seen["index"] = (folder / "index.html").read_bytes()
        return SITE_URL

    monkeypatch.setattr(controlplane, "refresh_source", fake_refresh)
    monkeypatch.setattr(deploy, "deploy", fake_deploy)
    store = _store(tmp_path)
    token = _login(store)
    user_id = _user_id(store, token)
    _connect(store, user_id)
    root = controlplane.sites_root_for(store) / "repo"
    root.mkdir()
    (root / ".git").mkdir()
    (root / "index.html").write_bytes(b"from-git")
    site_id = store.add_hosted_site(
        user_id,
        "repo",
        "git",
        "https://github.com/gpu7/CloudEase.git",
        str(root),
    )
    status, page, _headers = controlplane.control_request(
        "GET", "/", b"", _cookie(token), store=store
    )
    assert status == 200
    item = page.split(f'id="site-{site_id}"', 1)[1].split("</li>", 1)[0]
    assert "webkitdirectory" not in item

    body, headers = _upload(
        token, "docs/index.html", b"from-laptop", {"site_id": str(site_id)}
    )
    headers.update(_cookie(token))
    status, _page, _response_headers = controlplane.control_request(
        "POST", "/redeploy", body, headers, store=store
    )
    assert status == 303
    assert seen["index"] == b"from-git"
    assert Path(seen["refresh"][0]).resolve() == root.resolve()
    assert seen["refresh"][1] == "https://github.com/gpu7/CloudEase.git"


def _post_checkout(
    store: accounts.AccountStore, token: str
) -> tuple[int, str, list[tuple[str, str]]]:
    return controlplane.control_request(
        "POST",
        "/billing/checkout",
        _form({}, token),
        _cookie(token),
        store=store,
    )


def test_checkout_uses_the_public_base(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen: dict[str, object] = {}

    def fake_checkout(user_id: int, success: str, cancel: str, **_extra: object) -> str:
        seen["user"] = user_id
        seen["success"] = success
        seen["cancel"] = cancel
        return "https://checkout.stripe.com/c/pay/cs_test_123"

    monkeypatch.setattr(billing, "create_checkout", fake_checkout)
    monkeypatch.delenv("CLOUDEASE_PUBLIC_URL", raising=False)
    monkeypatch.delenv("CLOUDEASE_CONTROL_PLANE_URL", raising=False)
    store = _store(tmp_path)
    token = _login(store)
    hosted = "https://cloudease-control-plane.cloudease.workers.dev"
    status, _page, headers = _post_checkout(store, token)
    assert status == 303
    assert _location(headers) == "https://checkout.stripe.com/c/pay/cs_test_123"
    assert seen["user"] == _user_id(store, token)
    assert seen["success"] == (
        f"{hosted}/billing/return?session_id={{CHECKOUT_SESSION_ID}}"
    )
    assert seen["cancel"] == f"{hosted}/billing/cancel"

    monkeypatch.setenv("CLOUDEASE_CONTROL_PLANE_URL", "https://control.example/")
    status, _page, _headers = _post_checkout(store, token)
    assert status == 303
    assert seen["success"] == (
        "https://control.example/billing/return?session_id={CHECKOUT_SESSION_ID}"
    )
    assert seen["cancel"] == "https://control.example/billing/cancel"

    monkeypatch.setenv("CLOUDEASE_PUBLIC_URL", "https://public.example")
    status, _page, _headers = _post_checkout(store, token)
    assert status == 303
    assert seen["success"] == (
        "https://public.example/billing/return?session_id={CHECKOUT_SESSION_ID}"
    )
    assert seen["cancel"] == "https://public.example/billing/cancel"

    monkeypatch.setenv("CLOUDEASE_PUBLIC_URL", "http://127.0.0.1:8766")
    status, _page, _headers = _post_checkout(store, token)
    assert status == 303
    assert seen["cancel"] == "https://control.example/billing/cancel"


def test_billing_cancel_returns_home_without_changing_the_plan(
    tmp_path: Path,
) -> None:
    store = _store(tmp_path)
    token = _login(store)
    user_id = _user_id(store, token)
    assert store.plan_for(user_id).status == "trial"
    status, page, _headers = controlplane.control_request(
        "GET", "/billing/cancel", b"", {}, store=store
    )
    assert status == 200
    assert "Log in" in page
    status, _page, headers = controlplane.control_request(
        "GET", "/billing/cancel", b"", _cookie(token), store=store
    )
    assert status == 303
    assert _location(headers) == "/"
    assert store.plan_for(user_id).status == "trial"


def test_paid_return_activates_the_plan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = _store(tmp_path)
    token = _login(store)
    user_id = _user_id(store, token)

    def fake_retrieve(session_id: str) -> dict[str, str]:
        assert session_id == "cs_test_paid"
        return {
            "mode": "subscription",
            "status": "complete",
            "payment_status": "paid",
            "client_reference_id": str(user_id),
            "customer": "cus_test",
            "subscription": "sub_test",
        }

    monkeypatch.setattr(billing, "retrieve_checkout", fake_retrieve)
    status, _page, headers = controlplane.control_request(
        "GET",
        "/billing/return?session_id=cs_test_paid",
        b"",
        _cookie(token),
        store=store,
    )
    assert status == 303
    assert _location(headers) == "/"
    assert store.plan_for(user_id).status == "active"
    assert store.stripe_ids(user_id) == ("cus_test", "sub_test")


def test_active_checkout_is_rejected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def fake_checkout(
        _user_id: int, _success: str, _cancel: str, **_extra: object
    ) -> str:
        raise AssertionError("checkout should not run")

    monkeypatch.setattr(billing, "create_checkout", fake_checkout)
    store = _store(tmp_path)
    token = _login(store)
    store.set_plan(_user_id(store, token), "active")
    status, page, _headers = controlplane.control_request(
        "POST",
        "/billing/checkout",
        _form({}, token),
        _cookie(token),
        store=store,
    )
    assert status == 400
    message = page.split('id="message">', 1)[1].split("</p>", 1)[0]
    assert message == "This account already has an active plan."


def test_active_plan_shows_manage_billing(tmp_path: Path) -> None:
    store = _store(tmp_path)
    token = _login(store)
    user_id = _user_id(store, token)
    status, page, _headers = controlplane.control_request(
        "GET", "/", b"", _cookie(token), store=store
    )
    assert status == 200
    assert ">Subscribe</button>" in page
    assert 'href="/billing/portal"' not in page
    assert ">Manage billing</button>" not in page

    store.set_plan(user_id, "active")
    status, page, _headers = controlplane.control_request(
        "GET", "/", b"", _cookie(token), store=store
    )
    assert ">Subscribe</button>" not in page
    assert ">Manage billing</button>" in page
    assert "The billing portal is not configured yet." in page
    assert 'href="/billing/portal"' not in page

    store.set_stripe_billing(
        user_id,
        customer_id="cus_test",
        subscription_id="",
        plan="active",
    )
    status, page, _headers = controlplane.control_request(
        "GET", "/", b"", _cookie(token), store=store
    )
    assert ">Subscribe</button>" not in page
    assert '<a class="primary" href="/billing/portal">Manage billing</a>' in page
    assert "not configured yet" not in page


def test_renewal_line_and_cancel_note(tmp_path: Path) -> None:
    store = _store(tmp_path)
    token = _login(store)
    user_id = _user_id(store, token)

    def page_for() -> str:
        status, page, _headers = controlplane.control_request(
            "GET", "/", b"", _cookie(token), store=store
        )
        assert status == 200
        return page

    trial = page_for()
    assert controlplane._RENEWAL in trial
    assert "Sales tax may be added where required." not in trial
    assert 'id="sales-tax"' not in trial
    assert trial.index(">Subscribe</button>") < trial.index('id="renewal"')
    assert controlplane._AFTER_CANCEL not in trial

    store.set_stripe_billing(
        user_id, customer_id="cus_test", subscription_id="", plan="active"
    )
    active = page_for()
    assert controlplane._RENEWAL in active
    assert "Manage billing" in active
    assert "Sales tax may be added where required." not in active
    assert 'id="sales-tax"' not in active
    assert controlplane._AFTER_CANCEL not in active

    store.set_stripe_billing(
        user_id, customer_id="cus_test", subscription_id="", plan="inactive"
    )
    canceled = page_for()
    assert controlplane._RENEWAL in canceled
    assert "Sales tax may be added where required." not in canceled
    assert canceled.index(">Subscribe</button>") < canceled.index('id="renewal"')
    assert canceled.index("Manage billing") < canceled.index('id="renewal"')
    assert canceled.index('id="renewal"') < canceled.index('id="after-cancel"')
    assert controlplane._AFTER_CANCEL in canceled


def test_delete_account_is_last_on_the_dashboard(tmp_path: Path) -> None:
    store = _store(tmp_path)
    token = _login(store)
    status, page, _headers = controlplane.control_request(
        "GET", "/", b"", _cookie(token), store=store
    )
    assert status == 200
    main = page.split("<main", 1)[1].split(">", 1)[1].split("</main>", 1)[0]
    assert main.lstrip().startswith("<h1>Dashboard</h1>")
    assert main.index("<h1>Dashboard</h1>") < main.index("<h2>Account</h2>")
    assert main.index("<h2>Sites</h2>") < main.index('id="sites"')
    assert main.index('id="sites"') < main.index('id="delete-account"')
    assert main.index('id="delete-account"') == main.rfind('id="delete-account"')
    assert main.strip().endswith("</section>")
    assert page.index("</main>") < page.index('class="site-footer"')
    card = main.split('id="delete-account"', 1)[1]
    assert "Type delete to confirm" in card
    assert 'action="/account/delete"' in card


def test_delete_account_requires_confirmation_and_a_clear_account(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    store = _store(tmp_path)
    token = store.register("ada", "password1", "password1", email="ada@example.com")
    user_id = _user_id(store, token)
    assert (
        store.finish_connection(store.start_connection(user_id), ROLE, EXTERNAL)
        == "saved"
    )
    status, page, _headers = controlplane.control_request(
        "GET", "/", b"", _cookie(token), store=store
    )
    assert status == 200
    assert 'id="delete-account"' in page
    assert "Type delete to confirm" in page

    status, page, _headers = controlplane.control_request(
        "POST",
        "/account/delete",
        urlencode({"confirm": "delete"}).encode(),
        _cookie(token),
        store=store,
    )
    assert status == 403
    assert store.user_for_token(token) is not None

    status, page, _headers = controlplane.control_request(
        "POST",
        "/account/delete",
        _form({"confirm": "nope"}, token),
        _cookie(token),
        store=store,
    )
    assert status == 400
    assert controlplane.DELETE_CONFIRM in page
    assert store.user_for_token(token) is not None

    store.add_hosted_site(user_id, "Docs", "upload", "kept", str(tmp_path / "docs"))
    status, page, _headers = controlplane.control_request(
        "POST",
        "/account/delete",
        _form({"confirm": "delete"}, token),
        _cookie(token),
        store=store,
    )
    assert status == 400
    assert controlplane.DELETE_SITES in page
    assert store.list_hosted_sites(user_id)
    store.delete_hosted_site(user_id, store.list_hosted_sites(user_id)[0].id)

    store.set_stripe_billing(
        user_id,
        customer_id="cus_test",
        subscription_id="sub_test",
        plan="active",
    )
    status, page, _headers = controlplane.control_request(
        "POST",
        "/account/delete",
        _form({"confirm": "delete"}, token),
        _cookie(token),
        store=store,
    )
    assert status == 400
    assert controlplane.DELETE_PLAN in page
    assert "Manage billing" in page
    assert store.user_for_token(token) is not None

    trial_token = store.register(
        "cleo", "password1", "password1", email="cleo@example.com"
    )
    trial_id = _user_id(store, trial_token)
    assert (
        store.finish_connection(store.start_connection(trial_id), ROLE, EXTERNAL)
        == "saved"
    )
    status, page, headers = controlplane.control_request(
        "POST",
        "/account/delete",
        _form({"confirm": "delete"}, trial_token),
        _cookie(trial_token),
        store=store,
    )
    assert status == 200
    assert "Account deleted" in page
    assert "cleo@example.com" not in page
    assert "Max-Age=0" in dict(headers)["Set-Cookie"]
    assert store.user_for_token(trial_token) is None
    assert store.connection_secrets(trial_id) is None
    assert store.user_for_token(token) is not None

    busy = _store(tmp_path / "busy")
    busy_token = busy.register("bea", "password1", "password1")
    busy_id = _user_id(busy, busy_token)
    busy.save_hosted_job("job-running", busy_id, 1, "deploy", "running")
    status, page, _headers = controlplane.control_request(
        "POST",
        "/account/delete",
        _form({"confirm": "delete"}, busy_token),
        _cookie(busy_token),
        store=busy,
    )
    assert status == 400
    assert controlplane.DELETE_BUSY in page
    assert busy.user_for_token(busy_token) is not None

    store.set_stripe_billing(
        user_id,
        customer_id="cus_test",
        subscription_id="sub_test",
        plan="inactive",
    )
    assert store.claim_stripe_event("evt_keep")
    # The busy database replaced the process-wide form key. Sign with this one.
    csrf = accounts.use_csrf(store.csrf_secret)
    try:
        body = _form({"confirm": "delete"}, token)
    finally:
        accounts.reset_csrf(csrf)
    status, page, headers = controlplane.control_request(
        "POST",
        "/account/delete",
        body,
        _cookie(token),
        store=store,
    )
    assert status == 200
    assert "Account deleted" in page
    assert "ada@example.com" not in page
    assert "Max-Age=0" in dict(headers)["Set-Cookie"]
    assert store.user_for_token(token) is None
    assert store.connection_secrets(user_id) is None
    assert store.stripe_event_seen("evt_keep")
    assert store.csrf_secret
    logged = capsys.readouterr().err
    assert logged.count("CloudEase event=account_deleted") == 2
    assert "ada@example.com" not in logged
    assert "cleo@example.com" not in logged
    assert "ada" not in logged
    assert "cleo" not in logged
    assert ROLE not in logged
    assert EXTERNAL not in logged


def test_portal_without_a_customer_explains_that(tmp_path: Path) -> None:
    store = _store(tmp_path)
    token = _login(store)
    status, page, _headers = controlplane.control_request(
        "GET", "/billing/portal", b"", _cookie(token), store=store
    )
    assert status == 400
    message = page.split('id="message">', 1)[1].split("</p>", 1)[0]
    assert message == "No Stripe subscription is stored for this account yet."


def test_webhook_marks_a_deleted_subscription_inactive(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = _store(tmp_path)
    token = _login(store)
    user_id = _user_id(store, token)
    store.set_stripe_billing(
        user_id,
        customer_id="cus_123",
        subscription_id="sub_123",
        plan="active",
    )
    event = {
        "type": "customer.subscription.deleted",
        "data": {
            "object": {
                "id": "sub_123",
                "customer": "cus_123",
                "status": "canceled",
            }
        },
    }
    monkeypatch.setattr(billing, "verify_webhook", lambda _payload, _header: event)
    status, body, _headers = controlplane.control_request(
        "POST",
        "/stripe/webhook",
        b"{}",
        {"Stripe-Signature": "t=1,v1=abc"},
        store=store,
    )
    assert status == 200
    assert body == "ok"
    assert store.plan_for(user_id).status == "inactive"


def test_plan_override_stays_off(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("CLOUDEASE_PLAN_OVERRIDE", raising=False)
    store = _store(tmp_path)
    token = _login(store)
    status, page, _headers = controlplane.control_request(
        "POST",
        "/plan",
        _form({"plan": "active"}, token),
        _cookie(token),
        store=store,
    )
    assert status == 403
    message = page.split('id="message">', 1)[1].split("</p>", 1)[0]
    assert message == accounts.PLAN_OVERRIDE_DENIED
    assert store.plan_for(_user_id(store, token)).status == "trial"


def test_operator_session_names_a_connection_failure(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("CLOUDEASE_DEPLOYER_ROLE_ARN", DEPLOYER)
    sleeps: list[float] = []
    secret = "AKIAIOSFODNN7EXAMPLE"

    class _Sts:
        def get_caller_identity(self) -> dict[str, str]:
            raise EndpointConnectionError(
                endpoint_url="https://sts.us-east-1.amazonaws.com/",
                error=OSError(f"Name or service not known {secret}"),
            )

    class _Session:
        region_name = "us-east-1"

        def client(self, name: str, region_name: str | None = None, config=None):
            assert name == "sts"
            assert config is deploy.CONNECT_CLIENT_CONFIG
            return _Sts()

    monkeypatch.setattr(controlplane.boto3, "Session", _Session)
    monkeypatch.setattr(deploy.time, "sleep", sleeps.append)
    with pytest.raises(
        controlplane.ControlError, match="EndpointConnectionError"
    ) as caught:
        controlplane.operator_session()
    message = str(caught.value)
    assert message.startswith("Could not use the deployer role. ")
    assert "OSError" in message
    assert "during GetCallerIdentity" not in message
    assert secret not in message
    assert DEPLOYER not in message
    assert sleeps == [1, 2, 4]
    logged = capsys.readouterr().err
    assert "EndpointConnectionError" in logged
    assert "during GetCallerIdentity" in logged
    assert secret not in logged


def test_operator_session_is_unused_without_the_env(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("CLOUDEASE_DEPLOYER_ROLE_ARN", raising=False)

    def boom(*_args, **_kwargs):
        raise AssertionError("boto3")

    monkeypatch.setattr(controlplane.boto3, "Session", boom)
    assert controlplane.operator_session() is None


def test_caller_matches_the_deployer_role_or_its_session() -> None:
    role = "arn:aws:iam::210987654321:role/team/CloudEaseDeployer"
    assert controlplane._caller_is_role(role, role)
    assert controlplane._caller_is_role(
        "arn:aws:sts::210987654321:assumed-role/CloudEaseDeployer/cloudease-deploy",
        role,
    )
    assert not controlplane._caller_is_role(
        "arn:aws:iam::210987654321:user/cloudease-control-plane",
        role,
    )
    assert not controlplane._caller_is_role(
        "arn:aws:sts::111122223333:assumed-role/CloudEaseDeployer/cloudease-deploy",
        role,
    )


def test_hosted_deploy_assumes_the_deployer_before_the_customer(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _sync(monkeypatch)
    monkeypatch.setenv("CLOUDEASE_DEPLOYER_ROLE_ARN", DEPLOYER)
    monkeypatch.delenv("CLOUDEASE_STATE_BUCKET", raising=False)
    seen: dict[str, object] = {}

    class _Sts:
        def get_caller_identity(self) -> dict[str, str]:
            return {"Arn": "arn:aws:iam::210987654321:user/cloudease-control-plane"}

    class _Session:
        region_name = "us-east-1"

        def client(
            self, name: str, region_name: str | None = None, config=None
        ) -> _Sts:
            assert name == "sts"
            assert region_name == "us-east-1"
            assert config is deploy.CONNECT_CLIENT_CONFIG
            return _Sts()

    def fake_assume(session, role_arn, external_id, region):
        seen["assume"] = (session, role_arn, external_id, region)
        return "operator-session"

    def fake_deploy(_folder: Path, **kwargs: object) -> str:
        seen["deploy"] = kwargs
        return SITE_URL

    def fake_destroy(_folder: Path, **kwargs: object) -> None:
        seen["destroy"] = kwargs

    monkeypatch.setattr(controlplane.boto3, "Session", _Session)
    monkeypatch.setattr(deploy, "assume_role", fake_assume)
    monkeypatch.setattr(deploy, "deploy", fake_deploy)
    monkeypatch.setattr(deploy, "destroy", fake_destroy)
    store = _store(tmp_path)
    token = _login(store)
    user_id = _user_id(store, token)
    _connect(store, user_id)
    body, headers = _upload(token, "docs/index.html", b"hi", {"name": "docs"})
    headers.update(_cookie(token))
    status, _page, response_headers = controlplane.control_request(
        "POST", "/deploy", body, headers, store=store
    )
    assert status == 303
    assert (
        _job_page(store, token, response_headers)
        .split('id="job">', 1)[1]
        .split("<", 1)[0]
        == "done"
    )
    assert seen["assume"][1:] == (DEPLOYER, None, "us-east-1")
    assert seen["deploy"]["session"] == "operator-session"
    assert seen["deploy"]["role_arn"] == ROLE
    assert seen["deploy"]["external_id"] == EXTERNAL
    assert seen["deploy"]["waf"] is False
    site_id = store.list_hosted_sites(user_id)[0].id
    status, _page, response_headers = controlplane.control_request(
        "POST",
        "/destroy",
        _form({"site_id": str(site_id), "confirm": "docs"}, token),
        _cookie(token),
        store=store,
    )
    assert status == 303
    page = _job_page(store, token, response_headers)
    assert page.split('id="job">', 1)[1].split("<", 1)[0] == "done"
    assert seen["destroy"]["session"] == "operator-session"
    assert seen["destroy"]["role_arn"] == ROLE


def test_hosted_pages_link_back_to_the_marketing_site(tmp_path: Path) -> None:
    store = _store(tmp_path)
    links = (
        'href="https://cloudease.us/"',
        'href="https://cloudease.us/pricing/"',
        'href="https://cloudease.us/contacts/"',
    )
    footer = (
        'class="site-footer"',
        'href="https://cloudease.us/privacy/"',
        'href="https://cloudease.us/terms/"',
        'href="https://cloudease.us/faq/"',
    )
    brand = '<a class="brand" href="https://cloudease.us/">CloudEase</a>'
    status, login, _headers = controlplane.control_request(
        "GET", "/login", b"", {}, store=store
    )
    assert status == 200
    assert 'class="site-nav"' in login
    assert brand in login
    assert all(link in login for link in links)
    assert all(link in login for link in footer)
    assert "richard casey" not in login.lower()
    assert 'href="mailto:cloudease@protonmail.com"' in login
    assert 'class="auth"' in login
    assert "<h1>Sign in to CloudEase</h1>" in login
    assert controlplane.LOGIN_MAIL_NOTE not in login
    assert 'href="https://cloudease.us/faq/"' in login
    assert "Questions? See the" in login
    assert "cloudease.us" not in accounts.login_page()
    assert "Questions? See the" not in accounts.login_page()

    status, register, _headers = controlplane.control_request(
        "GET", "/register", b"", {}, store=store
    )
    assert status == 200
    assert brand in register
    assert all(link in register for link in links)
    assert all(link in register for link in footer)
    assert "richard casey" not in register.lower()
    assert 'class="auth"' in register
    assert "<h1>Create your CloudEase account</h1>" in register
    assert 'href="https://cloudease.us/faq/"' in register

    status, landing, _headers = controlplane.control_request(
        "GET", "/", b"", {}, store=store
    )
    assert status == 200
    assert brand in landing
    assert all(link in landing for link in links)
    assert 'class="site-footer"' not in landing
    assert "richard casey" not in landing.lower()

    token = _login(store)
    status, dashboard, _headers = controlplane.control_request(
        "GET", "/", b"", _cookie(token), store=store
    )
    assert status == 200
    assert brand in dashboard
    assert all(link in dashboard for link in links)
    assert all(link in dashboard for link in footer)
    assert "richard casey" not in dashboard.lower()
    assert 'href="mailto:cloudease@protonmail.com"' in dashboard
    assert (
        dashboard.index('class="brand"')
        < dashboard.index('class="site-nav"')
        < dashboard.index('class="who"')
    )
    assert dashboard.index("</main>") < dashboard.index('class="site-footer"')


def test_logged_out_home_is_a_landing_page(tmp_path: Path) -> None:
    store = _store(tmp_path)
    status, page, _headers = controlplane.control_request(
        "GET", "/", b"", {}, store=store
    )
    assert status == 200
    main = page.split("<main", 1)[1].split(">", 1)[1].split("</main>", 1)[0]
    assert "<h1>Deploy your static site in one click.</h1>" in main
    assert (
        "CloudEase deploys your static site into your own AWS "
        "(Amazon Web Services) account."
    ) in main
    assert "The files go in a private S3 bucket." in main
    assert "Visitors use an HTTPS CloudFront address." in main
    callout = main.split('id="own-account">', 1)[1].split("</p>", 1)[0]
    assert callout == (
        "CloudEase creates the bucket, the CloudFront address, and the "
        "related resources in the AWS account you connect."
    )
    price = main.split('id="home-price">', 1)[1].split("</p>", 1)[0]
    assert price == (
        "7-day free trial, no card needed. Then $7 a month. "
        "AWS bills your account separately."
    )
    assert '<a class="primary" href="/register">Start free trial</a>' in main
    assert '<a class="primary" href="/login">Log in</a>' in main
    assert '<a class="secondary" href="/register">Register</a>' in main
    steps = main.split('<ol class="steps">', 1)[1].split("</ol>", 1)[0]
    connect = steps.index("Connect AWS.")
    upload = steps.index("Upload a folder, a .zip, or a public Git URL.")
    live = steps.index("You get a live HTTPS address.")
    assert connect < upload < live
    assert 'class="site-footer"' not in page

    token = _login(store)
    status, dashboard, _headers = controlplane.control_request(
        "GET", "/", b"", _cookie(token), store=store
    )
    assert status == 200
    assert "<h1>Dashboard</h1>" in dashboard
    assert 'id="own-account"' not in dashboard


def _register_alert(page: str) -> str:
    return html.unescape(
        page.split('id="message"', 1)[1].split(">", 1)[1].split("</p>", 1)[0]
    )


def test_register_shows_rules_and_styles_errors(tmp_path: Path) -> None:
    store = _store(tmp_path)
    status, page, _headers = controlplane.control_request(
        "GET", "/register", b"", {}, store=store
    )
    assert status == 200
    assert 'id="username-rule"' in page
    assert accounts.USERNAME_RULE in page
    assert 'id="password-rule"' in page
    assert accounts.PASSWORD_RULE in page
    assert 'id="message"' not in page

    store.register("ada", "password1", "password1", email="ada@example.com")
    status, taken, _headers = controlplane.control_request(
        "POST",
        "/register",
        _form(
            {
                "username": "ada",
                "email": "new@example.com",
                "password": "password1",
                "confirm": "password1",
            },
            "",
        ),
        {},
        store=store,
    )
    assert status == 400
    assert _register_alert(taken) == "That username is already registered."
    assert "That username is already registered." not in taken.split("<main", 1)[0]
    card = taken.split('<section class="card">', 1)[1]
    assert 'class="alert" id="message" role="alert"' in card
    assert 'id="username-rule"' in card
    assert accounts.USERNAME_RULE in card
    assert 'id="password-rule"' in card
    assert accounts.PASSWORD_RULE in card
    assert "p.alert" in taken

    status, short, _headers = controlplane.control_request(
        "POST",
        "/register",
        _form(
            {
                "username": "bea",
                "email": "bea@example.com",
                "password": "short",
                "confirm": "short",
            },
            "",
        ),
        {},
        store=store,
    )
    assert status == 400
    assert _register_alert(short) == accounts.PASSWORD_RULE
    assert 'class="alert" id="message" role="alert"' in short

    status, used, _headers = controlplane.control_request(
        "POST",
        "/register",
        _form(
            {
                "username": "bea",
                "email": "ada@example.com",
                "password": "password1",
                "confirm": "password1",
            },
            "",
        ),
        {},
        store=store,
    )
    assert status == 400
    assert _register_alert(used) == "That email is already on an account."
    assert 'class="alert" id="message" role="alert"' in used


def test_signed_in_visit_to_login_or_register_goes_to_the_dashboard(
    tmp_path: Path,
) -> None:
    store = _store(tmp_path)
    status, login, _headers = controlplane.control_request(
        "GET", "/login", b"", {}, store=store
    )
    assert status == 200
    assert "<h1>Sign in to CloudEase</h1>" in login
    status, register, _headers = controlplane.control_request(
        "GET", "/register", b"", {}, store=store
    )
    assert status == 200
    assert "<h1>Create your CloudEase account</h1>" in register

    token = _login(store)
    for path in ("/login", "/register"):
        status, page, headers = controlplane.control_request(
            "GET", path, b"", _cookie(token), store=store
        )
        assert status == 303
        assert _location(headers) == "/"
        assert "Set-Cookie" not in dict(headers)
        assert "<h1>Sign in to CloudEase</h1>" not in page
        assert "<h1>Create your CloudEase account</h1>" not in page

    status, login, headers = controlplane.control_request(
        "GET", "/login", b"", _cookie("not-a-session"), store=store
    )
    assert status == 200
    assert "<h1>Sign in to CloudEase</h1>" in login
    assert "Location" not in dict(headers)

    status, page, headers = controlplane.control_request(
        "POST",
        "/login",
        _form({"username": "ada", "password": "wrong-password"}, ""),
        _cookie(token),
        store=store,
    )
    assert status == 400
    assert "Unknown username or password." in page
    assert "Location" not in dict(headers)

    status, body, headers = controlplane.control_request(
        "HEAD", "/login", b"", _cookie(token), store=store
    )
    assert status == 303
    assert body == ""
    assert _location(headers) == "/"


def test_hosted_login_and_logout_set_the_marketing_nav_flag(tmp_path: Path) -> None:
    store = _store(tmp_path)
    hosted = "https://cloudease-control-plane.cloudease.workers.dev"
    dashboard_next = "https://cloudease.us/nav/on?" + urlencode({"next": hosted + "/"})
    login_next = "https://cloudease.us/nav/off?" + urlencode(
        {"next": hosted + "/login"}
    )

    status, page, headers = controlplane.control_request(
        "POST",
        "/login",
        _form({"username": "ada", "password": "password1"}, ""),
        {},
        store=store,
    )
    assert status == 400
    assert "Unknown username or password." in page
    assert "Location" not in dict(headers)

    status, _page, headers = controlplane.control_request(
        "POST",
        "/register",
        _form(
            {
                "username": "ada",
                "email": "ada@example.com",
                "password": "password1",
                "confirm": "password1",
            },
            "",
        ),
        {},
        store=store,
    )
    assert status == 303
    assert _location(headers) == dashboard_next
    cookie = dict(headers)["Set-Cookie"]
    token = cookie.split(";", 1)[0].split("=", 1)[1]
    assert store.user_for_token(token) is not None

    status, _page, headers = controlplane.control_request(
        "POST",
        "/login",
        _form({"username": "ada", "password": "password1"}, ""),
        {},
        store=store,
    )
    assert status == 303
    assert _location(headers) == dashboard_next
    cookie = dict(headers)["Set-Cookie"]
    assert "Max-Age=0" not in cookie
    assert "Secure" in cookie
    token = cookie.split(";", 1)[0].split("=", 1)[1]
    assert store.user_for_token(token) is not None

    status, dashboard, _headers = controlplane.control_request(
        "GET", "/", b"", _cookie(token), store=store
    )
    assert status == 200
    assert ">Dashboard</a>" not in dashboard
    assert "Log out" in dashboard

    status, _page, headers = controlplane.control_request(
        "POST", "/logout", _form({}, token), _cookie(token), store=store
    )
    assert status == 303
    assert _location(headers) == login_next
    assert "Max-Age=0" in dict(headers)["Set-Cookie"]
    assert "Secure" in dict(headers)["Set-Cookie"]
    assert store.user_for_token(token) is None


def test_dashboard_shows_status_words(tmp_path: Path) -> None:
    store = _store(tmp_path)
    token = _login(store)
    user_id = _user_id(store, token)
    status, login, _headers = controlplane.control_request(
        "GET", "/login", b"", {}, store=store
    )
    assert status == 200
    assert login.count('name="viewport"') == 1
    assert "<style>" in login

    status, bare, _headers = controlplane.control_request(
        "GET", "/", b"", _cookie(token), store=store
    )
    assert status == 200
    assert bare.count('name="viewport"') == 1
    assert bare.split('class="status">', 1)[1].split("<", 1)[0] == "Not connected"
    assert '<button id="connect" disabled>' in bare
    assert "No sites yet." in bare

    _connect(store, user_id)
    live = store.add_hosted_site(user_id, "live", "upload", "live", str(tmp_path))
    store.set_hosted_site_url(user_id, live, SITE_URL)
    pending = store.add_hosted_site(
        user_id, "pending", "upload", "pending", str(tmp_path)
    )
    status, page, _headers = controlplane.control_request(
        "GET", "/", b"", _cookie(token), store=store
    )
    assert status == 200
    assert page.split('class="status ok">', 1)[1].split("<", 1)[0] == "Connected"
    live_item = page.split(f'id="site-{live}"', 1)[1].split("</li>", 1)[0]
    pending_item = page.split(f'id="site-{pending}"', 1)[1].split("</li>", 1)[0]
    assert live_item.split('class="status ok">', 1)[1].split("<", 1)[0] == "Deployed"
    assert pending_item.split('class="status">', 1)[1].split("<", 1)[0] == (
        "Not deployed"
    )
    assert 'class="primary" type="submit">Redeploy' in live_item
    assert 'class="danger" type="submit">Destroy' in live_item

    running = controlplane.Job("job-running", user_id)
    running_page = controlplane._job_page(running)
    assert running_page.split('id="job">', 1)[1].split("<", 1)[0] == "running"
    assert 'class="spinner"' in running_page
    assert "Deploying" in running_page
    assert _refresh_content(running_page) == "3"
    assert "refreshes every few seconds" in running_page

    failed = controlplane.Job("job-error", user_id)
    failed.status = "error"
    failed.message = "error: ClientError: AccessDeniedException"
    error_page = controlplane._job_page(failed)
    assert error_page.split('id="job">', 1)[1].split("<", 1)[0] == "error"
    assert _refresh_content(error_page) == ""
    assert error_page.split('class="status bad">', 1)[1].split("<", 1)[0] == "Error"
    shown = html.unescape(error_page.split('id="message">', 1)[1].split("<", 1)[0])
    assert shown == "error: ClientError: AccessDeniedException"
    assert 'class="alert" id="message"' in error_page

    finished = controlplane.Job("job-done", user_id)
    finished.status = "done"
    finished.url = SITE_URL
    done_page = controlplane._job_page(finished)
    assert done_page.split('class="status ok">', 1)[1].split("<", 1)[0] == "Deployed"
    assert _refresh_content(done_page) == ""
    assert "Sites" in done_page
    assert "returns to your sites" not in done_page

    destroyed = controlplane.Job("job-destroyed", user_id)
    destroyed.status = "done"
    destroyed.message = "Destroyed."
    gone = controlplane._job_page(destroyed)
    assert gone.split('class="status ok">', 1)[1].split("<", 1)[0] == "Destroyed"
    assert _refresh_content(gone) == ""
    assert "Sites" in gone

    destroying = controlplane.Job("job-destroying", user_id, "destroy")
    destroying_page = controlplane._job_page(destroying)
    assert "Destroying…" in destroying_page
    assert _refresh_content(destroying_page) == "3"


def test_job_page_shows_readable_progress(tmp_path: Path) -> None:
    store = _store(tmp_path)
    token = _login(store)
    user_id = _user_id(store, token)
    job_id = "job-progress-1"
    store.save_hosted_job(job_id, user_id, 0, "deploy", "running")
    store.append_hosted_job_log(job_id, "2026-12-09T00:00:00Z starting deploy")
    store.append_hosted_job_log(job_id, "2026-12-09T00:00:01Z using role ExampleRole")
    status, page, headers = controlplane.control_request(
        "GET", f"/jobs/{job_id}", b"", _cookie(token), store=store
    )
    assert status == 200
    assert 'class="bar"' in page
    assert "Logged in as ada." in page
    assert 'action="/logout"' in page
    assert page.index('class="brand"') < page.index('class="who"')
    assert page.split('id="job">', 1)[1].split("<", 1)[0] == "running"
    assert 'class="spinner"' in page
    assert _refresh_content(page) == "3"
    progress = page.split('id="progress"', 1)[1].split("</ol>", 1)[0]
    assert "<li>starting deploy</li>" in progress
    assert "<li>using role ExampleRole</li>" in progress
    assert "2026-12-09T00:00:00Z" not in page
    assert "2026-12-09T00:00:01Z" not in page
    assert '<pre id="log">' not in page
    assert "<h2>Log</h2>" not in page
    assert 'class="site-footer"' in page
    assert page.index("</main>") < page.index('class="site-footer"')
    raw = _progress_text(headers)
    assert "2026-12-09T00:00:00Z starting deploy" in raw
    assert "2026-12-09T00:00:01Z using role ExampleRole" in raw


def _site_row(page: str, site_id: int) -> str:
    return page.split(f'id="site-{site_id}"', 1)[1].split("</li>", 1)[0]


def test_site_row_shows_a_running_deploy_from_the_saved_job(tmp_path: Path) -> None:
    store = _store(tmp_path)
    token = _login(store)
    user_id = _user_id(store, token)
    root = controlplane.sites_root_for(store)
    idle_folder = root / "idle"
    idle_folder.mkdir()
    busy_folder = root / "busy"
    busy_folder.mkdir()
    wait_folder = root / "wait"
    wait_folder.mkdir()
    idle = store.add_hosted_site(user_id, "idle", "upload", "idle", str(idle_folder))
    busy = store.add_hosted_site(user_id, "busy", "upload", "busy", str(busy_folder))
    waiting = store.add_hosted_site(user_id, "wait", "upload", "wait", str(wait_folder))
    job_id = "job-running-1"
    queued_id = "job-queued-1"
    store.save_hosted_job(job_id, user_id, busy, "deploy", "running")
    store.save_hosted_job(queued_id, user_id, waiting, "deploy", "queued")
    store.save_hosted_job("job-destroy-1", user_id, idle, "destroy", "running")

    status, page, _headers = controlplane.control_request(
        "GET", "/", b"", _cookie(token), store=store
    )
    assert status == 200
    idle_row = _site_row(page, idle)
    busy_row = _site_row(page, busy)
    assert idle_row.split('class="status">', 1)[1].split("<", 1)[0] == "Not deployed"
    assert "job-link-" not in idle_row
    wait_row = _site_row(page, waiting)
    assert wait_row.split('class="status run">', 1)[1].split("<", 1)[0] == "Waiting…"
    assert f'id="job-link-{waiting}" href="/jobs/{queued_id}"' in wait_row
    assert busy_row.split('class="status run">', 1)[1].split("<", 1)[0] == "Deploying…"
    assert f'id="job-link-{busy}" href="/jobs/{job_id}"' in busy_row
    assert "View progress" in busy_row

    other = accounts.AccountStore(store.path)
    status, again, _headers = controlplane.control_request(
        "GET", "/", b"", _cookie(token), store=other
    )
    assert status == 200
    again_row = _site_row(again, busy)
    assert again_row.split('class="status run">', 1)[1].split("<", 1)[0] == (
        "Deploying…"
    )
    assert f'href="/jobs/{job_id}"' in again_row
    status, job_page, _headers = controlplane.control_request(
        "GET", f"/jobs/{job_id}", b"", _cookie(token), store=other
    )
    assert status == 200
    assert job_page.split('id="job">', 1)[1].split("<", 1)[0] == "running"

    store.update_hosted_job(job_id, status="done", url=SITE_URL, message="")
    store.set_hosted_site_url(user_id, busy, SITE_URL)
    status, page, _headers = controlplane.control_request(
        "GET", "/", b"", _cookie(token), store=store
    )
    assert status == 200
    done_row = _site_row(page, busy)
    assert done_row.split('class="status ok">', 1)[1].split("<", 1)[0] == "Deployed"
    assert f'id="job-link-{busy}"' not in done_row
    assert "Deploying…" not in done_row

    store.update_hosted_job(
        job_id, status="error", url=SITE_URL, message="The deploy failed."
    )
    status, page, _headers = controlplane.control_request(
        "GET", "/", b"", _cookie(token), store=store
    )
    assert status == 200
    failed_row = _site_row(page, busy)
    assert "Deploying…" not in failed_row
    assert f'id="job-link-{busy}"' not in failed_row
    assert failed_row.split('class="status ok">', 1)[1].split("<", 1)[0] == "Deployed"
    assert (
        failed_row.split(f'id="site-error-{busy}">', 1)[1].split("<", 1)[0]
        == "The deploy failed."
    )


def test_dashboard_shows_a_cost_estimate(tmp_path: Path) -> None:
    store = _store(tmp_path)
    token = _login(store)
    user_id = _user_id(store, token)
    root = controlplane.sites_root_for(store)
    waf_folder = root / "priced"
    waf_folder.mkdir()
    acl = "arn:aws:wafv2:us-east-1:123456789012:global/webacl/cloudease-1/id"
    deploy.save_state(waf_folder, {"web_acl_arn": acl, "web_acl_id": "acl-1"})
    priced = store.add_hosted_site(
        user_id, "priced", "upload", "priced", str(waf_folder)
    )
    store.set_hosted_site_url(user_id, priced, SITE_URL)
    plain_folder = root / "plain"
    plain_folder.mkdir()
    plain = store.add_hosted_site(
        user_id, "plain", "upload", "plain", str(plain_folder)
    )
    store.set_hosted_site_url(user_id, plain, SITE_URL)
    waiting = store.add_hosted_site(
        user_id, "waiting", "upload", "waiting", str(root / "waiting")
    )

    status, page, _headers = controlplane.control_request(
        "GET", "/", b"", _cookie(token), store=store
    )
    assert status == 200
    priced_cost = page.split(f'id="cost-{priced}">', 1)[1].split("<", 1)[0]
    plain_cost = page.split(f'id="cost-{plain}">', 1)[1].split("<", 1)[0]
    assert priced_cost == deploy.monthly_cost_brief(waf=True)
    assert plain_cost == deploy.monthly_cost_brief()
    assert f'id="cost-{waiting}"' not in page
    assert "Not a bill." in page
    assert "webacl" not in page
    new_form = page.split('id="deploy"', 1)[1].split("</form>", 1)[0]
    assert "Basic firewall (WAF)" in new_form
    assert 'name="waf" value="yes"' in new_form
    assert "checked" not in new_form
    assert deploy.monthly_cost_brief(False) in new_form
    assert f'data-on="{deploy.monthly_cost_brief(True)}"' in new_form
    assert "Optional, e.g. www.example.com." in new_form
    assert "The DNS record appears on the deploy page as soon as it is ready." in (
        new_form
    )
    assert "Add it while the deploy runs." in new_form
    priced_item = page.split(f'id="site-{priced}"', 1)[1].split("</li>", 1)[0]
    plain_item = page.split(f'id="site-{plain}"', 1)[1].split("</li>", 1)[0]
    assert 'name="waf" value="yes" checked' in priced_item
    assert deploy.monthly_cost_brief(True) in priced_item
    assert 'name="waf" value="yes" checked' not in plain_item
    assert "Optional, e.g. www.example.com." in plain_item


def test_checked_firewall_is_sent_to_deploy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _sync(monkeypatch)
    calls: list[dict] = []

    def fake_deploy(_folder: Path, **kwargs: object) -> str:
        calls.append(kwargs)
        return SITE_URL

    monkeypatch.setattr(deploy, "deploy", fake_deploy)
    store = _store(tmp_path)
    token = _login(store)
    user_id = _user_id(store, token)
    _connect(store, user_id)
    body, headers = _upload(
        token,
        "docs/index.html",
        b"<h1>Hi</h1>",
        {"name": "docs", "waf": "yes"},
    )
    headers.update(_cookie(token))
    status, _page, _headers = controlplane.control_request(
        "POST", "/deploy", body, headers, store=store
    )
    assert status == 303
    assert calls[0]["waf"] is True
    site_id = store.list_hosted_sites(user_id)[0].id
    status, _page, _headers = controlplane.control_request(
        "POST",
        "/redeploy",
        _form({"site_id": str(site_id), "waf": "yes"}, token),
        _cookie(token),
        store=store,
    )
    assert status == 303
    assert calls[0]["drop_web_acl"] is False
    assert calls[-1]["waf"] is True
    assert calls[-1]["drop_web_acl"] is False
    status, _page, _headers = controlplane.control_request(
        "POST",
        "/redeploy",
        _form({"site_id": str(site_id)}, token),
        _cookie(token),
        store=store,
    )
    assert status == 303
    assert calls[-1]["waf"] is False
    assert calls[-1]["drop_web_acl"] is True


def test_dashboard_names_an_open_and_ended_trial(tmp_path: Path) -> None:
    store = _store(tmp_path)
    token = _login(store)
    user_id = _user_id(store, token)
    status, page, _headers = controlplane.control_request(
        "GET", "/", b"", _cookie(token), store=store
    )
    assert status == 200
    plan = store.plan_for(user_id)
    assert plan.status == "trial"
    shown = page.split('id="plan">', 1)[1].split("</p>", 1)[0]
    assert shown == accounts.plan_label(plan)
    assert shown.endswith("Subscribe to keep deploying.")
    assert "days left" in shown
    assert ">Subscribe</button>" in page

    connection = sqlite3.connect(store.path)
    connection.execute(
        "UPDATE users SET trial_ends = ? WHERE id = ?",
        ("2000-01-01 00:00:00 UTC", user_id),
    )
    connection.commit()
    connection.close()
    status, ended, _headers = controlplane.control_request(
        "GET", "/", b"", _cookie(token), store=store
    )
    assert status == 200
    line = ended.split('id="plan">', 1)[1].split("</p>", 1)[0]
    assert line == "Your trial ended. Subscribe to keep deploying."
    assert ">Subscribe</button>" in ended


def test_dashboard_shows_a_test_mode_badge(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv(billing.LIVE_ENV, raising=False)
    store = _store(tmp_path)
    token = _login(store)
    user_id = _user_id(store, token)
    status, page, _headers = controlplane.control_request(
        "GET", "/", b"", _cookie(token), store=store
    )
    assert status == 200
    assert 'id="stripe-mode">Test mode' in page
    assert page.index('id="stripe-mode"') < page.index(">Subscribe</button>")
    assert "Stripe test mode" not in page.split('id="plan">', 1)[1].split("</p>", 1)[0]

    monkeypatch.setenv(billing.LIVE_ENV, "1")
    status, live, _headers = controlplane.control_request(
        "GET", "/", b"", _cookie(token), store=store
    )
    assert status == 200
    assert "Test mode" not in live
    assert ">Subscribe</button>" in live

    monkeypatch.delenv(billing.LIVE_ENV, raising=False)
    store.set_stripe_billing(
        user_id,
        customer_id="cus_test",
        subscription_id="sub_test",
        plan="active",
    )
    status, active, _headers = controlplane.control_request(
        "GET", "/", b"", _cookie(token), store=store
    )
    assert status == 200
    assert 'id="stripe-mode">Test mode' in active
    assert 'href="/billing/portal">Manage billing</a>' in active
    assert active.index('id="stripe-mode"') < active.index("Manage billing")


def test_wrangler_builds_the_image_from_the_repo_root() -> None:
    config = json.loads(
        (
            Path(__file__).resolve().parents[1] / "controlplane" / "wrangler.jsonc"
        ).read_text()
    )
    container = config["containers"][0]
    assert container["image"] == "./Dockerfile"
    assert container["image_build_context"] == ".."
    assert container["instance_type"] == "basic"
    assert container["max_instances"] == 1
    assert "images" not in container


BOT_TOKEN = "bot-token-for-tests-only"
_BOT_UNAUTHORIZED = '{"error":"Unauthorized."}'


def _bot_env(
    monkeypatch: pytest.MonkeyPatch,
    user: str = "ada",
    token: str = BOT_TOKEN,
) -> None:
    monkeypatch.setenv("CLOUDEASE_BOT_TOKEN", token)
    monkeypatch.setenv("CLOUDEASE_BOT_USER", user)


def _bot_call(
    store: accounts.AccountStore,
    method: str,
    path: str,
    body: bytes = b"",
    token: str | None = BOT_TOKEN,
    headers: dict[str, str] | None = None,
):
    sent = dict(headers or {})
    if token is not None:
        sent["Authorization"] = f"Bearer {token}"
    return controlplane.control_request(method, path, body, sent, store=store)


def test_bot_reports_missing_secrets(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("CLOUDEASE_BOT_TOKEN", raising=False)
    monkeypatch.delenv("CLOUDEASE_BOT_USER", raising=False)
    store = _store(tmp_path)
    status, body, headers = controlplane.control_request(
        "GET",
        "/bot/sites",
        b"",
        {"Authorization": f"Bearer {BOT_TOKEN}"},
        store=store,
    )
    assert status == 503
    assert body == '{"error":"Set CLOUDEASE_BOT_TOKEN and CLOUDEASE_BOT_USER."}'
    assert dict(headers)["Content-Type"] == "application/json; charset=utf-8"
    assert BOT_TOKEN not in body

    monkeypatch.setenv("CLOUDEASE_BOT_TOKEN", "short-bot-token")
    monkeypatch.setenv("CLOUDEASE_BOT_USER", "ada")
    status, body, _headers = controlplane.control_request(
        "POST",
        "/bot/deploy",
        b"{}",
        {"Authorization": "Bearer short-bot-token"},
        store=store,
    )
    assert status == 503
    assert body == '{"error":"Set CLOUDEASE_BOT_TOKEN to at least 16 characters."}'
    assert "short-bot-token" not in body

    monkeypatch.setenv("CLOUDEASE_BOT_TOKEN", BOT_TOKEN)
    monkeypatch.delenv("CLOUDEASE_BOT_USER", raising=False)
    status, body, _headers = _bot_call(store, "GET", "/bot/sites")
    assert status == 503
    assert body == '{"error":"Set CLOUDEASE_BOT_USER."}'


def test_bot_rejects_a_wrong_token_without_echoing_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _bot_env(monkeypatch)
    store = _store(tmp_path)
    secret = "not-the-bot-token-value"
    status, body, headers = controlplane.control_request(
        "GET",
        "/bot/sites?token=" + secret,
        json.dumps({"token": secret}).encode(),
        {"Authorization": "Bearer " + secret},
        store=store,
    )
    assert status == 401
    assert body == _BOT_UNAUTHORIZED
    assert secret not in body
    assert dict(headers)["Content-Type"] == "application/json; charset=utf-8"
    captured = capsys.readouterr()
    assert secret not in captured.out
    assert secret not in captured.err

    status, body, _headers = controlplane.control_request(
        "GET",
        "/bot/sites?token=" + BOT_TOKEN,
        json.dumps(
            {"token": BOT_TOKEN, "git": "https://github.com/acme/site.git"}
        ).encode(),
        {},
        store=store,
    )
    assert status == 401
    assert body == _BOT_UNAUTHORIZED
    assert BOT_TOKEN not in body

    status, body, _headers = _bot_call(
        store, "GET", "/bot/sites", token=BOT_TOKEN + "x"
    )
    assert status == 401
    assert body == _BOT_UNAUTHORIZED

    monkeypatch.setenv("CLOUDEASE_BOT_USER", "bad name")
    status, body, _headers = _bot_call(store, "GET", "/bot/sites")
    assert status == 503
    assert body == (
        '{"error":"Username must be 1 to 64 letters, numbers, or . _ @ + -."}'
    )
    with store._connect() as conn:
        assert conn.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0

    monkeypatch.setenv("CLOUDEASE_BOT_USER", "missing-user")
    status, body, _headers = _bot_call(store, "GET", "/bot/sites")
    assert status == 200
    assert json.loads(body) == {"sites": []}
    created = store.find_user_id("missing-user")
    assert created is not None
    assert store.plan_for(created).status == "trial"
    with pytest.raises(accounts.AccountError):
        store.login("missing-user", "password1")


def test_bot_lists_only_that_users_sites(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _bot_env(monkeypatch, user="Ada")
    store = _store(tmp_path)
    ada = _login(store)
    ada_id = _user_id(store, ada)
    bea = store.register("bea", "password1", "password1")
    bea_id = _user_id(store, bea)
    root = controlplane.sites_root_for(store)
    ada_folder = root / "ada-site"
    ada_folder.mkdir()
    acl = "arn:aws:wafv2:us-east-1:123456789012:global/webacl/cloudease-1/id"
    deploy.save_state(ada_folder, {"web_acl_arn": acl, "web_acl_id": "acl-1"})
    ada_site = store.add_hosted_site(ada_id, "docs", "upload", "docs", str(ada_folder))
    store.set_hosted_site_url(ada_id, ada_site, SITE_URL)
    cert = "arn:aws:acm:us-east-1:123456789012:certificate/abc"
    store.set_hosted_site_certificate(ada_id, ada_site, "docs.example.com", cert)
    bea_folder = root / "bea-site"
    bea_folder.mkdir()
    bea_site = store.add_hosted_site(
        bea_id, "secret-site", "upload", "secret-site", str(bea_folder)
    )
    store.set_hosted_site_url(bea_id, bea_site, SITE_URL)
    waiting = store.add_hosted_site(
        ada_id, "waiting", "upload", "waiting", str(root / "waiting")
    )

    status, body, _headers = _bot_call(store, "GET", "/bot/sites")
    assert status == 200
    payload = json.loads(body)
    by_id = {row["id"]: row for row in payload["sites"]}
    assert set(by_id) == {ada_site, waiting}
    assert by_id[ada_site] == {
        "id": ada_site,
        "name": "docs",
        "url": SITE_URL,
        "domain": "docs.example.com",
        "deployed": True,
        "estimate": deploy.monthly_cost_brief(waf=True),
    }
    assert by_id[waiting]["deployed"] is False
    assert by_id[waiting]["estimate"] == ""
    assert cert not in body
    assert acl not in body
    assert "secret-site" not in body
    assert str(bea_folder) not in body
    assert "certificate_arn" not in body

    status, one, _headers = _bot_call(store, "GET", f"/bot/sites/{ada_site}")
    assert status == 200
    assert json.loads(one) == by_id[ada_site]
    status, missing, _headers = _bot_call(store, "GET", f"/bot/sites/{bea_site}")
    assert status == 404
    assert missing == '{"error":"Site was not found."}'
    assert "secret-site" not in missing


def test_bot_git_deploy_and_redeploy_start_a_job(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _sync(monkeypatch)
    _bot_env(monkeypatch)
    cloned: list[str] = []
    refreshed: list[str] = []
    deployed: list[dict[str, object]] = []

    def fake_clone(url: str, dest: Path) -> None:
        cloned.append(url)
        dest.mkdir(parents=True)
        (dest / "index.html").write_text("ok", encoding="utf-8")

    def fake_refresh(_folder: Path, url: str) -> None:
        refreshed.append(url)

    def fake_deploy(_folder: Path, **kwargs: object) -> str:
        deployed.append(kwargs)
        return SITE_URL

    monkeypatch.setattr(controlplane, "clone_repo", fake_clone)
    monkeypatch.setattr(controlplane, "refresh_source", fake_refresh)
    monkeypatch.setattr(deploy, "deploy", fake_deploy)
    store = _store(tmp_path)
    token = _login(store)
    user_id = _user_id(store, token)
    _connect(store, user_id)
    git_url = "https://github.com/acme/site.git"
    body_token = "body-token-must-not-echo"

    status, body, _headers = _bot_call(
        store,
        "POST",
        "/bot/deploy",
        json.dumps({"git": "https://example.com/repo"}).encode(),
    )
    assert status == 400
    assert json.loads(body)["error"] == (
        "Git URL must be an https GitHub or GitLab repository."
    )
    assert cloned == []

    status, body, _headers = _bot_call(
        store,
        "POST",
        "/bot/deploy?token=" + body_token,
        json.dumps(
            {"name": "docs", "git": git_url, "domain": "", "token": body_token}
        ).encode(),
    )
    assert status == 202
    started = json.loads(body)
    assert started["status"] == "done"
    assert body_token not in body
    assert cloned == [git_url]
    assert refreshed == []
    assert deployed[0]["waf"] is True
    assert deployed[0]["drop_web_acl"] is False
    assert deployed[0]["domain"] is None
    captured = capsys.readouterr()
    assert body_token not in captured.out
    assert body_token not in captured.err

    status, body, _headers = _bot_call(store, "GET", f"/bot/jobs/{started['job_id']}")
    job = json.loads(body)
    assert status == 200
    assert job["status"] == "done"
    assert job["url"] == SITE_URL
    assert job["message"] == ""
    assert isinstance(job["lines"], list)
    assert ROLE not in body
    assert EXTERNAL not in body

    status, body, _headers = _bot_call(store, "GET", "/bot/sites")
    sites = json.loads(body)["sites"]
    assert len(sites) == 1
    site_id = sites[0]["id"]
    assert sites[0]["name"] == "docs"
    assert sites[0]["url"] == SITE_URL
    assert sites[0]["estimate"] == deploy.monthly_cost_brief()

    status, body, _headers = _bot_call(
        store,
        "POST",
        "/bot/redeploy",
        json.dumps({"site_id": site_id}).encode(),
    )
    assert status == 202
    assert json.loads(body)["status"] == "done"
    assert refreshed == [git_url]
    assert len(deployed) == 2

    other = controlplane.Job("other-job-id-ok", user_id + 1)
    with controlplane._jobs_lock:
        controlplane._jobs[other.id] = other
    status, body, _headers = _bot_call(store, "GET", "/bot/jobs/other-job-id-ok")
    assert status == 404
    assert body == '{"error":"Job was not found."}'

    store.set_plan(user_id, "inactive")
    status, body, _headers = _bot_call(
        store,
        "POST",
        "/bot/redeploy",
        json.dumps({"site_id": site_id}).encode(),
    )
    assert status == 400
    assert json.loads(body)["error"] == accounts.INACTIVE_MESSAGE
    assert len(deployed) == 2

    store.set_plan(user_id, "trial")
    with controlplane._jobs_lock:
        controlplane._running[user_id] = "held-job-id-ok"
        controlplane._waiting[user_id] = ("held-wait-id-ok", lambda _current: None)
    try:
        status, body, _headers = _bot_call(
            store,
            "POST",
            "/bot/deploy",
            json.dumps({"git": git_url}).encode(),
        )
        assert status == 409
        assert json.loads(body)["error"] == controlplane.BUSY
    finally:
        with controlplane._jobs_lock:
            controlplane._running.pop(user_id, None)
            controlplane._waiting.pop(user_id, None)
    assert len(cloned) == 1


def test_bot_destroy_requires_confirm(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _sync(monkeypatch)
    _bot_env(monkeypatch)
    destroyed: list[Path] = []
    deployed: list[bool] = []

    def fake_destroy(folder: Path, **_kwargs: object) -> None:
        destroyed.append(folder)

    def fake_deploy(_folder: Path, **_kwargs: object) -> str:
        deployed.append(True)
        return SITE_URL

    def fake_refresh(_folder: Path, _url: str) -> None:
        raise AssertionError("refresh")

    monkeypatch.setattr(deploy, "destroy", fake_destroy)
    monkeypatch.setattr(deploy, "deploy", fake_deploy)
    monkeypatch.setattr(controlplane, "refresh_source", fake_refresh)
    store = _store(tmp_path)
    token = _login(store)
    user_id = _user_id(store, token)
    _connect(store, user_id)
    root = controlplane.sites_root_for(store)
    folder = root / "saved"
    folder.mkdir()
    (folder / "index.html").write_text("ok", encoding="utf-8")
    site_id = store.add_hosted_site(user_id, "docs", "upload", "docs", str(folder))
    store.set_hosted_site_url(user_id, site_id, SITE_URL)
    bea = store.register("bea", "password1", "password1")
    bea_id = _user_id(store, bea)
    bea_folder = root / "bea"
    bea_folder.mkdir()
    bea_site = store.add_hosted_site(
        bea_id, "secret-site", "upload", "secret-site", str(bea_folder)
    )

    status, body, _headers = _bot_call(
        store,
        "POST",
        "/bot/redeploy",
        json.dumps({"site_id": str(site_id)}).encode(),
    )
    assert status == 202
    assert json.loads(body)["status"] == "done"
    assert deployed == [True]
    assert destroyed == []

    refused = (
        {"site_id": site_id},
        {"site_id": site_id, "confirm": "yes"},
        {"site_id": site_id, "confirm": "DESTROY"},
    )
    for fields in refused:
        status, body, _headers = _bot_call(
            store, "POST", "/bot/destroy", json.dumps(fields).encode()
        )
        assert status == 400
        assert json.loads(body)["error"] == "Send confirm destroy to delete the site."
    status, body, _headers = _bot_call(
        store,
        "POST",
        "/bot/destroy",
        json.dumps({"site_id": 1.5, "confirm": "destroy"}).encode(),
    )
    assert status == 400
    assert json.loads(body)["error"] == "Send a JSON object."
    status, body, _headers = _bot_call(store, "POST", "/bot/destroy", b"[1]")
    assert status == 400
    assert json.loads(body)["error"] == "Send a JSON object."
    assert destroyed == []
    assert store.get_hosted_site(user_id, site_id) is not None

    status, body, _headers = _bot_call(
        store,
        "POST",
        "/bot/destroy",
        json.dumps({"site_id": bea_site, "confirm": "destroy"}).encode(),
    )
    assert status == 404
    assert body == '{"error":"Site was not found."}'
    assert store.get_hosted_site(bea_id, bea_site) is not None
    assert destroyed == []

    store.set_plan(user_id, "inactive")
    status, body, _headers = _bot_call(
        store,
        "POST",
        "/bot/destroy",
        json.dumps({"site_id": site_id, "confirm": "destroy"}).encode(),
    )
    assert status == 202
    started = json.loads(body)
    assert started["status"] == "done"
    assert len(destroyed) == 1
    assert store.get_hosted_site(user_id, site_id) is None
    status, body, _headers = _bot_call(store, "GET", f"/bot/jobs/{started['job_id']}")
    finished = json.loads(body)
    assert finished["status"] == "done"
    assert finished["message"] == "Destroyed."
    assert isinstance(finished["lines"], list)


def test_worker_passes_bot_settings_into_the_container() -> None:
    root = Path(__file__).resolve().parents[1]
    text = (root / "controlplane" / "worker.js").read_text()
    env_text = (root / "controlplane" / "container-env.mjs").read_text()
    listed = env_text.split("export const SECRET_NAMES = [", 1)[1].split("];", 1)[0]
    names = re.findall(r'"([^"]+)"', listed)
    assert "CLOUDEASE_BOT_TOKEN" in names
    assert "CLOUDEASE_BOT_USER" in names
    assert "CLOUDEASE_DATA_KEY" in names
    for name in (
        "CLOUDEASE_STRIPE_SECRET_KEY",
        "CLOUDEASE_STRIPE_PRICE_ID",
        "CLOUDEASE_STRIPE_WEBHOOK_SECRET",
        "CLOUDEASE_CONTAINER_EPOCH",
    ):
        assert name in names
    assert 'value !== ""' in env_text
    assert "envStamp" in env_text
    entry = text.split("export default", 1)[1]
    assert entry.index("useContainerEnv(containerEnvironment(env))") < entry.index(
        "stub.fetch(request)"
    )
    fetch = text.split("async fetch(request)", 1)[1].split("async forward", 1)[0]
    assert "applyContainerEnv()" in fetch
    assert fetch.index("this.forward(request)") < fetch.index(
        'storage.put("containerEnvStamp"'
    )
    assert fetch.index('storage.put("containerEnvStamp"') < fetch.index("deliverMail")
    assert "return delivered" in fetch
    apply = text.split("async applyContainerEnv()", 1)[1].split(
        "async fetch(request)", 1
    )[0]
    assert "this.requestEnv || containerEnvironment(this.env)" in apply
    assert "this.envVars = next" in apply
    assert "envStamp(next)" in apply
    assert 'storage.get("containerEnvStamp")' in apply
    assert "storage.put" not in apply
    assert apply.index("stored === stamp") < apply.index("this.destroy()")
    assert apply.index("this.destroy()") < apply.index("this.waitUntilStopped()")
    config = (root / "controlplane" / "wrangler.jsonc").read_text()
    assert '"binding": "MAIL"' in config
    assert '"service": "cloudease-mail"' in config
    mail_worker = (root / "mail" / "wrangler.jsonc").read_text()
    email_binding = mail_worker.split('"name": "EMAIL"', 1)[1].split(
        '"name": "RESET"', 1
    )[0]
    reset_binding = mail_worker.split('"name": "RESET"', 1)[1]
    assert "destination_address" in email_binding
    assert "cloudease@protonmail.com" in email_binding
    assert "destination_address" not in reset_binding
    header = (root / "controlplane" / "mail-header.mjs").read_text()
    assert "headers.delete(MAIL_HEADER)" in header
    for line in text.splitlines():
        if "console.log" not in line:
            continue
        assert "CLOUDEASE_STRIPE_SECRET_KEY" not in line
        assert "CLOUDEASE_STRIPE_PRICE_ID" not in line
        assert "CLOUDEASE_STRIPE_WEBHOOK_SECRET" not in line
        assert "CLOUDEASE_DATA_KEY" not in line
        assert "X-CloudEase-Mail" not in line


def test_worker_replaces_a_container_that_rejects_the_bot_user() -> None:
    text = (
        Path(__file__).resolve().parents[1] / "controlplane" / "worker.js"
    ).read_text()
    assert '{"error":"The bot user is not available."}' in text
    assert "this.destroy()" in text
    assert 'const BOT_RETRY = "X-CloudEase-Bot-Retry"' in text
    assert 'headers.set(BOT_RETRY, "1")' in text
    assert 'request.headers.get(BOT_RETRY) === "1"' in text
    for line in text.splitlines():
        if "console.log" not in line:
            continue
        assert "CLOUDEASE_BOT_TOKEN" not in line
        assert "CLOUDEASE_BOT_USER" not in line


def _security(headers: list[tuple[str, str]]) -> None:
    found = dict(headers)
    assert found["Strict-Transport-Security"] == controlplane._HSTS
    assert found["Content-Security-Policy"] == controlplane._CSP
    assert found["X-Content-Type-Options"] == controlplane._NOSNIFF
    assert found["Referrer-Policy"] == controlplane._REFERRER


def _clear_jobs() -> None:
    with controlplane._jobs_lock:
        controlplane._running.clear()
        controlplane._waiting.clear()
        controlplane._jobs.clear()


def test_hosted_responses_send_security_headers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = _store(tmp_path)
    status, page, headers = controlplane.control_request(
        "GET", "/login", b"", {}, store=store
    )
    assert status == 200
    assert 'href="/forgot"' in page
    assert "Forgot password" not in accounts.login_page()
    _security(headers)
    policy = dict(headers)["Content-Security-Policy"]
    assert (
        "form-action 'self' https://cloudease.us https://checkout.stripe.com;" in policy
    )
    assert "script-src 'self';" in policy
    assert "script-src 'self' 'unsafe-inline'" not in policy
    assert "style-src 'self' 'unsafe-inline'" in policy
    assert "billing.stripe.com" not in policy
    assert "*" not in policy.split("form-action", 1)[1].split(";", 1)[0]
    assert "*.stripe.com" not in policy
    assert dict(headers)["Strict-Transport-Security"] == controlplane._HSTS

    token = store.register("ada", "password1", "password1")
    status, page, headers = controlplane.control_request(
        "GET", "/", b"", _cookie(token), store=store
    )
    assert status == 200
    assert 'src="/upload.js"' in page
    assert "<script>" not in page
    _security(headers)
    status, script, headers = controlplane.control_request(
        "GET", "/upload.js", b"", {}, store=store
    )
    assert status == 200
    assert "webkitRelativePath" in script
    assert "<script" not in script
    assert dict(headers)["Content-Type"].startswith("application/javascript")
    _security(headers)
    status, _body, _headers = controlplane.control_request(
        "POST", "/upload.js", b"", {}, store=store
    )
    assert status == 404

    status, body, headers = controlplane.control_request(
        "POST", "/connect/callback", b"not-json", {}, store=store
    )
    assert status == 400
    assert body == "invalid-json"
    assert dict(headers)["Content-Type"].startswith("text/plain")
    _security(headers)

    _bot_env(monkeypatch)
    status, body, headers = _bot_call(store, "GET", "/bot/sites")
    assert status == 200
    assert body == '{"sites":[]}'
    assert dict(headers)["Content-Type"].startswith("application/json")
    _security(headers)

    status, _page, headers = deploy.ui_request("GET", "/login", "", None, store)
    assert status == 200
    local = {name for name, _value in headers}
    assert "Strict-Transport-Security" not in local
    assert "Content-Security-Policy" not in local
    assert "X-Content-Type-Options" not in local
    assert "Referrer-Policy" not in local


def test_login_and_forgot_are_rate_limited(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    store = _store(tmp_path)
    store.register("ada", "password1", "password1", email="ada@example.com")
    store.register("bea", "password1", "password1", email="bea@example.com")

    def post(username: str, password: str, ip: str = "") -> tuple[int, str]:
        headers = {"CF-Connecting-IP": ip} if ip else {}
        status, page, _headers = controlplane.control_request(
            "POST",
            "/login",
            _form({"username": username, "password": password}, ""),
            headers,
            store=store,
        )
        return status, page

    for _attempt in range(accounts.ATTEMPT_LIMIT):
        status, page = post("ada", "wrong-password")
        assert status == 400
        assert "Unknown username or password." in page
    assert "event=login_locked" not in capsys.readouterr().err
    for _attempt in range(accounts.LOGIN_USER_LIMIT - accounts.ATTEMPT_LIMIT):
        status, page = post("ada", "wrong-password")
        assert status == 400
    status, page = post("ada", "wrong-password")
    assert status == 429
    assert controlplane.WAIT_MESSAGE in page
    logged = capsys.readouterr().err
    assert "CloudEase event=login_locked scope=username" in logged
    assert "ada" not in logged
    assert "wrong-password" not in logged
    status, page = post("bea", "wrong-password")
    assert status == 400
    assert "Unknown username or password." in page

    for _attempt in range(6):
        status, page, headers = controlplane.control_request(
            "POST",
            "/forgot",
            _form({"email": "not an email"}, ""),
            {},
            store=store,
        )
        assert status == 400
        assert "Enter an email address." in page
        assert controlplane._MAIL_HEADER not in dict(headers)
    for _attempt in range(accounts.ATTEMPT_LIMIT):
        status, page, headers = controlplane.control_request(
            "POST",
            "/forgot",
            _form({"email": "nobody@example.com"}, ""),
            {},
            store=store,
        )
        assert status == 200
        assert controlplane.RESET_SENT in page
        assert controlplane._MAIL_HEADER not in dict(headers)
    status, page, headers = controlplane.control_request(
        "POST",
        "/forgot",
        _form({"email": "nobody@example.com"}, ""),
        {},
        store=store,
    )
    assert status == 429
    assert controlplane.WAIT_MESSAGE in page
    assert controlplane._MAIL_HEADER not in dict(headers)

    shared = _store(tmp_path / "shared")
    shared.register("ada", "password1", "password1")
    shared.register("bea", "password1", "password1")

    def shared_post(username: str, ip: str) -> tuple[int, str]:
        status, page, _headers = controlplane.control_request(
            "POST",
            "/login",
            _form({"username": username, "password": "wrong-password"}, ""),
            {"CF-Connecting-IP": ip},
            store=shared,
        )
        return status, page

    for _attempt in range(accounts.ATTEMPT_LIMIT):
        status, page = shared_post("ada", "203.0.113.5")
        assert status == 400
    assert "event=login_locked" not in capsys.readouterr().err
    status, page = shared_post("ada", "203.0.113.5")
    logged = capsys.readouterr().err
    assert status == 429
    assert "CloudEase event=login_locked scope=ip" in logged
    assert "scope=username" not in logged
    assert "ada" not in logged
    assert "203.0.113.5" not in logged
    assert "wrong-password" not in logged
    status, page = shared_post("bea", "203.0.113.5")
    logged = capsys.readouterr().err
    assert status == 429
    assert controlplane.WAIT_MESSAGE in page
    assert "CloudEase event=login_locked scope=ip" in logged
    assert "bea" not in logged
    assert "203.0.113.5" not in logged
    status, page = shared_post("ada", "203.0.113.9")
    assert status == 400
    assert "Unknown username or password." in page
    status, page = shared_post("bea", "203.0.113.9")
    assert status == 400
    assert "Unknown username or password." in page

    fresh = _store(tmp_path / "fresh")
    fresh.register("ada", "password1", "password1")
    for _attempt in range(accounts.ATTEMPT_LIMIT - 1):
        status, _page, _headers = controlplane.control_request(
            "POST",
            "/login",
            _form({"username": "ada", "password": "wrong-password"}, ""),
            {},
            store=fresh,
        )
        assert status == 400
    status, _page, headers = controlplane.control_request(
        "POST",
        "/login",
        _form({"username": "ada", "password": "password1"}, ""),
        {},
        store=fresh,
    )
    assert status == 303
    assert "Secure" in dict(headers)["Set-Cookie"]
    for _attempt in range(accounts.LOGIN_USER_LIMIT):
        status, page, _headers = controlplane.control_request(
            "POST",
            "/login",
            _form({"username": "ada", "password": "wrong-password"}, ""),
            {},
            store=fresh,
        )
        assert status == 400
    status, page, _headers = controlplane.control_request(
        "POST",
        "/login",
        _form({"username": "ada", "password": "wrong-password"}, ""),
        {},
        store=fresh,
    )
    assert status == 429


def test_password_reset_mail_hides_the_token(tmp_path: Path) -> None:
    store = _store(tmp_path)
    session = store.register("ada", "password1", "password1", email="Ada@Example.com")
    user_id = _user_id(store, session)
    verify = store.start_email_verification(user_id)
    assert verify is not None
    store.confirm_email(verify)
    status, page, headers = controlplane.control_request(
        "POST",
        "/forgot",
        _form({"email": "ada@example.com"}, ""),
        {},
        store=store,
    )
    assert status == 200
    assert controlplane.RESET_SENT in page
    encoded = dict(headers)[controlplane._MAIL_HEADER]
    payload = json.loads(base64.b64decode(encoded))
    assert payload["kind"] == "reset"
    assert payload["to"] == "ada@example.com"
    assert "one hour" in payload["text"]
    assert "24 hours" not in payload["text"]
    assert "protonmail.com" not in payload["text"]
    assert "richard casey" not in payload["text"].lower()
    token = payload["text"].split("token=", 1)[1].split()[0]
    assert token not in page
    with sqlite3.connect(store.path) as connection:
        row = connection.execute(
            "SELECT token_hash, used FROM password_resets"
        ).fetchone()
    assert row is not None
    assert row[0] == accounts._token_hash(token)
    assert int(row[1]) == 0

    status, form, _headers = controlplane.control_request(
        "GET", f"/reset?token={token}", b"", {}, store=store
    )
    assert status == 200
    assert 'name="token"' in form
    status, mismatch, _headers = controlplane.control_request(
        "POST",
        "/reset",
        _form(
            {"token": token, "password": "new-password", "confirm": "other-password"},
            "",
        ),
        {},
        store=store,
    )
    assert status == 400
    assert "do not match" in mismatch
    status, updated, _headers = controlplane.control_request(
        "POST",
        "/reset",
        _form(
            {"token": token, "password": "new-password", "confirm": "new-password"},
            "",
        ),
        {},
        store=store,
    )
    assert status == 200
    assert "Password updated" in updated
    assert token not in updated
    assert store.user_for_token(session) is None
    status, again, _headers = controlplane.control_request(
        "POST",
        "/reset",
        _form(
            {
                "token": token,
                "password": "another-password",
                "confirm": "another-password",
            },
            "",
        ),
        {},
        store=store,
    )
    assert status == 400
    assert controlplane.RESET_BAD in again
    assert token not in again
    status, _page, headers = controlplane.control_request(
        "POST",
        "/login",
        _form({"username": "ada", "password": "new-password"}, ""),
        {},
        store=store,
    )
    assert status == 303
    signed_in = dict(headers)["Set-Cookie"].split(";", 1)[0].split("=", 1)[1]
    assert _user_id(store, signed_in) == user_id
    with pytest.raises(accounts.AccountError):
        store.login("ada", "password1")


def test_one_account_can_queue_one_deploy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    held: list[object] = []
    monkeypatch.setattr(controlplane, "spawn", lambda fn: held.append(fn))

    def fake_deploy(_folder: Path, **_kwargs: object) -> str:
        return SITE_URL

    monkeypatch.setattr(deploy, "deploy", fake_deploy)
    store = _store(tmp_path)
    ada = _login(store)
    ada_id = _user_id(store, ada)
    _connect(store, ada_id)
    bea = store.register("bea", "password1", "password1")
    bea_id = _user_id(store, bea)
    _connect_as(
        store,
        bea_id,
        "arn:aws:iam::210987654321:role/CloudEaseDeploy-beabeabe",
        "bea-external-value",
    )
    _bot_env(monkeypatch)
    try:
        body, headers = _upload(
            ada, "docs/index.html", b"<h1>Hi</h1>", {"name": "docs"}
        )
        headers.update(_cookie(ada))
        status, _page, started = controlplane.control_request(
            "POST", "/deploy", body, headers, store=store
        )
        assert status == 303
        assert len(held) == 1
        running = _job_page(store, ada, started)
        assert "Deploying" in running
        assert _refresh_content(running) == "3"
        site_id = store.list_hosted_sites(ada_id)[0].id

        status, queued_body, _headers = _bot_call(
            store,
            "POST",
            "/bot/redeploy",
            json.dumps({"site_id": site_id}).encode(),
        )
        assert status == 202
        queued = json.loads(queued_body)
        assert queued["status"] == "queued"
        assert len(held) == 1
        status, waiting, _headers = controlplane.control_request(
            "GET", f"/jobs/{queued['job_id']}", b"", _cookie(ada), store=store
        )
        assert status == 200
        assert "Waiting…" in waiting
        assert 'id="job">queued' in waiting
        assert _refresh_content(waiting) == "3"

        status, busy, _headers = controlplane.control_request(
            "POST",
            "/redeploy",
            _form({"site_id": str(site_id)}, ada),
            _cookie(ada),
            store=store,
        )
        assert status == 409
        assert controlplane.BUSY in busy
        assert len(store.list_hosted_sites(ada_id)) == 1
        status, body, _headers = _bot_call(
            store,
            "POST",
            "/bot/deploy",
            json.dumps({"git": "https://github.com/acme/site.git"}).encode(),
        )
        assert status == 409
        assert json.loads(body)["error"] == controlplane.BUSY

        bea_body, bea_headers = _upload(
            bea, "docs/index.html", b"<h1>Bea</h1>", {"name": "bea"}
        )
        bea_headers.update(_cookie(bea))
        status, _page, _headers = controlplane.control_request(
            "POST", "/deploy", bea_body, bea_headers, store=store
        )
        assert status == 303
        assert len(held) == 2

        held[0]()
        assert len(held) == 3
        status, moved, _headers = controlplane.control_request(
            "GET", f"/jobs/{queued['job_id']}", b"", _cookie(ada), store=store
        )
        assert status == 200
        assert 'id="job">running' in moved
        held[-1]()
        status, done, _headers = controlplane.control_request(
            "GET", f"/jobs/{queued['job_id']}", b"", _cookie(ada), store=store
        )
        assert status == 200
        assert 'id="job">done' in done
    finally:
        _clear_jobs()


def test_csrf_secret_survives_reopening_the_database(tmp_path: Path) -> None:
    path = tmp_path / "control.sqlite"
    store = accounts.AccountStore(path)
    first = store.csrf_secret
    store.register("ada", "password1", "password1")
    minted = accounts.issue_csrf("")
    other = accounts.AccountStore(tmp_path / "other.sqlite")
    assert other.csrf_secret != first
    handle = accounts.use_csrf(first)
    try:
        assert accounts.csrf_valid("", minted)
    finally:
        accounts.reset_csrf(handle)
    status, page, _headers = controlplane.control_request(
        "POST",
        "/login",
        urlencode(
            {
                "username": "ada",
                "password": "wrong-password",
                accounts.CSRF_FIELD: minted,
            }
        ).encode(),
        {},
        store=store,
    )
    assert status == 400
    assert "Unknown username or password." in page
    reopened = accounts.AccountStore(path)
    assert reopened.csrf_secret == first
    handle = accounts.use_csrf(reopened.csrf_secret)
    try:
        again = accounts.issue_csrf("")
    finally:
        accounts.reset_csrf(handle)
    status, page, _headers = controlplane.control_request(
        "POST",
        "/login",
        urlencode(
            {
                "username": "ada",
                "password": "wrong-password",
                accounts.CSRF_FIELD: again,
            }
        ).encode(),
        {},
        store=reopened,
    )
    assert status == 400
    assert "Unknown username or password." in page


def test_worker_keeps_the_container_awake_while_a_job_is_busy() -> None:
    text = (
        Path(__file__).resolve().parents[1] / "controlplane" / "worker.js"
    ).read_text()
    assert 'sleepAfter = "10m"' in text
    assert "X-CloudEase-Busy" in text
    assert "renewActivityTimeout()" in text
    assert "http://container/stay" in text
    assert "super.alarm" in text
    assert "scheduleBusyAlarm" in text


def test_stay_reports_busy_without_job_details(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _clear_jobs()
    held: list[object] = []
    monkeypatch.setattr(controlplane, "spawn", lambda fn: held.append(fn))

    def fake_deploy(_folder: Path, **_kwargs: object) -> str:
        return SITE_URL

    monkeypatch.setattr(deploy, "deploy", fake_deploy)
    store = _store(tmp_path)
    token = _login(store)
    user_id = _user_id(store, token)
    _connect(store, user_id)
    status, body, headers = controlplane.control_request(
        "GET", "/stay", b"", {}, store=store
    )
    assert status == 200
    assert body == "idle"
    assert "X-CloudEase-Busy" not in dict(headers)
    upload, upload_headers = _upload(
        token, "docs/index.html", b"<h1>Hi</h1>", {"name": "docs"}
    )
    upload_headers.update(_cookie(token))
    status, _page, _started = controlplane.control_request(
        "POST", "/deploy", upload, upload_headers, store=store
    )
    assert status == 303
    assert len(held) == 1
    status, body, headers = controlplane.control_request(
        "GET", "/stay", b"", {}, store=store
    )
    assert status == 200
    assert body == "busy"
    assert dict(headers)["X-CloudEase-Busy"] == "1"
    assert str(user_id) not in body
    assert "docs" not in body
    assert ROLE not in body
    _clear_jobs()


def test_saved_job_survives_a_restart(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[Path] = []

    def fake_deploy(folder: Path, **_kwargs: object) -> str:
        calls.append(folder)
        return SITE_URL

    monkeypatch.setattr(deploy, "deploy", fake_deploy)
    monkeypatch.setattr(controlplane, "operator_session", lambda *_a, **_k: None)
    _sync(monkeypatch)
    store = _store(tmp_path)
    token = _login(store)
    user_id = _user_id(store, token)
    _connect(store, user_id)
    folder = controlplane.sites_root_for(store) / "ada" / "docs"
    folder.mkdir(parents=True)
    (folder / "index.html").write_text("hello", encoding="utf-8")
    site_id = store.add_hosted_site(user_id, "docs", "upload", "docs", str(folder))
    job_id = "saved-job-1"
    store.save_hosted_job(job_id, user_id, site_id, "deploy", "running")
    store.append_hosted_job_log(job_id, "2026-12-09T00:00:00Z starting deploy")
    _clear_jobs()
    status, page, _headers = controlplane.control_request(
        "GET", f"/jobs/{job_id}", b"", _cookie(token), store=store
    )
    assert status == 200
    assert "Deploying" in page
    assert "starting deploy" in page
    assert calls == []

    controlplane.resume_hosted_jobs(store)
    assert calls == [folder.resolve()]
    saved = store.hosted_job(user_id, job_id)
    assert saved is not None
    assert saved.status == "done"
    assert saved.url == SITE_URL
    status, page, _headers = controlplane.control_request(
        "GET", f"/jobs/{job_id}", b"", _cookie(token), store=store
    )
    assert status == 200
    assert SITE_URL in page
    _clear_jobs()


def test_backup_failure_does_not_fail_the_job(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    import controlstate

    def boom() -> bool:
        raise OSError("secret-site-path")

    monkeypatch.setattr(controlstate, "backup", boom)
    _sync(monkeypatch)
    store = _store(tmp_path)
    token = _login(store)
    user_id = _user_id(store, token)
    folder = controlplane.sites_root_for(store) / "ada" / "docs"
    folder.mkdir(parents=True)
    site_id = store.add_hosted_site(user_id, "docs", "upload", "docs", str(folder))

    def work(job_id: str) -> None:
        controlplane._finish_job(job_id, "done", SITE_URL, "")

    job_id = controlplane._start_job(user_id, work, store=store, site_id=site_id)
    assert job_id is not None
    saved = store.hosted_job(user_id, job_id)
    assert saved is not None
    assert saved.status == "done"
    logged = capsys.readouterr().err
    assert "CloudEase backup failed event=backup_failed error=OSError" in logged
    assert "secret-site-path" not in logged
    assert str(folder) not in logged
    _clear_jobs()


def test_webhook_signature_failure_is_logged(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    store = _store(tmp_path)
    monkeypatch.setenv(billing.WEBHOOK_ENV, "whsec_test")
    signature = "t=1,v1=" + ("ab" * 32)
    status, body, _headers = controlplane.control_request(
        "POST",
        "/stripe/webhook",
        b"{}",
        {"Stripe-Signature": signature},
        store=store,
    )
    assert status == 400
    assert body == "Stripe webhook timestamp is too old."
    logged = capsys.readouterr().err
    assert "CloudEase event=webhook_signature" in logged
    assert signature not in logged
    assert "whsec_test" not in logged
    assert "{}" not in logged

    monkeypatch.delenv(billing.WEBHOOK_ENV, raising=False)
    status, body, _headers = controlplane.control_request(
        "POST",
        "/stripe/webhook",
        b"{}",
        {"Stripe-Signature": signature},
        store=store,
    )
    assert status == 400
    assert "CLOUDEASE_STRIPE_WEBHOOK_SECRET" in body
    assert "event=webhook_signature" not in capsys.readouterr().err

    monkeypatch.setenv(billing.WEBHOOK_ENV, "whsec_test")
    payload = b"not-json"
    stamp = int(time.time())
    digest = hmac.new(
        b"whsec_test", f"{stamp}.".encode() + payload, hashlib.sha256
    ).hexdigest()
    signed = f"t={stamp},v1={digest}"
    status, body, _headers = controlplane.control_request(
        "POST",
        "/stripe/webhook",
        payload,
        {"Stripe-Signature": signed},
        store=store,
    )
    assert status == 400
    assert body == "Stripe webhook body is not JSON."
    logged = capsys.readouterr().err
    assert "event=webhook_signature" not in logged
    assert signed not in logged


def _signed_event(event: dict) -> tuple[bytes, str]:
    payload = json.dumps(event).encode()
    stamp = int(time.time())
    digest = hmac.new(
        b"whsec_test", f"{stamp}.".encode() + payload, hashlib.sha256
    ).hexdigest()
    return payload, f"t={stamp},v1={digest}"


def test_hosted_webhook_logs_a_refund_and_retries_a_failed_apply(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    store = _store(tmp_path)
    token = store.register("ada", "password1", "password1", email="ada@example.com")
    user_id = _user_id(store, token)
    store.set_stripe_billing(
        user_id,
        customer_id="cus_123",
        subscription_id="sub_123",
        plan="active",
    )
    monkeypatch.setenv(billing.WEBHOOK_ENV, "whsec_test")
    charge = "ch_hosted_secret"
    payload, signature = _signed_event(
        {
            "id": "evt_hosted_refund",
            "type": "charge.refunded",
            "data": {
                "object": {
                    "id": charge,
                    "customer": "cus_123",
                    "amount": 4242,
                    "amount_refunded": 700,
                }
            },
        }
    )
    status, body, _headers = controlplane.control_request(
        "POST",
        "/stripe/webhook",
        payload,
        {"Stripe-Signature": signature},
        store=store,
    )
    assert status == 200
    assert body == "ok"
    logged = capsys.readouterr().err
    assert "CloudEase event=stripe_refund type=charge.refunded" in logged
    assert "email=ada@example.com" in logged
    assert "amount_cents=700" in logged
    assert charge not in logged
    assert "4242" not in logged
    assert "cus_123" not in logged
    assert store.plan_for(user_id).status == "active"
    dispute = "dp_hosted_secret"
    payload, signature = _signed_event(
        {
            "id": "evt_hosted_dispute",
            "type": "charge.dispute.created",
            "data": {
                "object": {
                    "id": dispute,
                    "charge": charge,
                    "customer": "cus_123",
                    "amount": 700,
                }
            },
        }
    )
    status, body, _headers = controlplane.control_request(
        "POST",
        "/stripe/webhook",
        payload,
        {"Stripe-Signature": signature},
        store=store,
    )
    assert status == 200
    assert body == "ok"
    logged = capsys.readouterr().err
    assert "CloudEase event=stripe_dispute type=charge.dispute.created" in logged
    assert "email=ada@example.com" in logged
    assert "amount_cents=700" in logged
    assert charge not in logged
    assert dispute not in logged
    assert "cus_123" not in logged
    assert store.plan_for(user_id).status == "active"
    payload, signature = _signed_event(
        {
            "id": "evt_hosted_refund",
            "type": "charge.refunded",
            "data": {"object": {"id": charge}},
        }
    )
    status, body, _headers = controlplane.control_request(
        "POST",
        "/stripe/webhook",
        payload,
        {"Stripe-Signature": signature},
        store=store,
    )
    assert status == 200
    assert capsys.readouterr().err == ""

    calls = {"n": 0}
    real = store.set_stripe_billing

    def fail_once(*args: object, **kwargs: object) -> None:
        calls["n"] += 1
        if calls["n"] == 1:
            raise sqlite3.Error("disk")
        real(*args, **kwargs)

    monkeypatch.setattr(store, "set_stripe_billing", fail_once)
    payload, signature = _signed_event(
        {
            "id": "evt_hosted_fail",
            "type": "customer.subscription.updated",
            "data": {
                "object": {
                    "id": "sub_123",
                    "customer": "cus_123",
                    "status": "canceled",
                }
            },
        }
    )
    status, body, _headers = controlplane.control_request(
        "POST",
        "/stripe/webhook",
        payload,
        {"Stripe-Signature": signature},
        store=store,
    )
    assert status == 500
    assert body == "unavailable"
    assert "disk" not in body
    assert "disk" not in capsys.readouterr().err
    assert store.stripe_event_seen("evt_hosted_fail") is False
    assert store.plan_for(user_id).status == "active"
    status, body, _headers = controlplane.control_request(
        "POST",
        "/stripe/webhook",
        payload,
        {"Stripe-Signature": signature},
        store=store,
    )
    assert status == 200
    assert body == "ok"
    assert store.plan_for(user_id).status == "inactive"
    assert store.stripe_event_seen("evt_hosted_fail") is True


def test_live_mode_refuses_to_start_without_a_data_key(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("CLOUDEASE_STRIPE_LIVE", "1")

    def started() -> tuple[str, int]:
        raise AssertionError("started")

    monkeypatch.setattr(controlplane, "listen_address", started)
    for raw in (None, "abcd"):
        if raw is None:
            monkeypatch.delenv("CLOUDEASE_DATA_KEY", raising=False)
        else:
            monkeypatch.setenv("CLOUDEASE_DATA_KEY", raw)
        with pytest.raises(SystemExit):
            controlplane.main()
        logged = capsys.readouterr().err
        assert "event=data_key_missing" in logged
        assert "CLOUDEASE_DATA_KEY" in logged
        assert "abcd" not in logged


def test_startup_logs_how_many_connections_were_sealed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    key = base64.b64encode(b"k" * 32).decode()
    database = tmp_path / "control.sqlite"
    monkeypatch.setenv("CLOUDEASE_CONTROL_DB", str(database))
    monkeypatch.delenv("CLOUDEASE_DATA_KEY", raising=False)
    monkeypatch.delenv("CLOUDEASE_STRIPE_LIVE", raising=False)
    monkeypatch.delenv("CLOUDEASE_STATE_BUCKET", raising=False)
    store = accounts.AccountStore(database)
    session = store.register("ada", "password1", "password1")
    found = store.user_for_token(session)
    assert found is not None
    user_id, _username = found
    assert (
        store.finish_connection(store.start_connection(user_id), ROLE, EXTERNAL)
        == "saved"
    )
    monkeypatch.setenv("CLOUDEASE_DATA_KEY", key)
    monkeypatch.setenv("CLOUDEASE_STRIPE_LIVE", "true")
    monkeypatch.setattr(controlplane, "resume_hosted_jobs", lambda _store: None)

    class _Idle:
        def serve_forever(self) -> None:
            return

    monkeypatch.setattr(controlplane, "make_server", lambda *_args, **_kwargs: _Idle())
    controlplane.main()
    logged = capsys.readouterr().err
    assert "event=connections_sealed count=1" in logged
    assert "event=data_key_missing" not in logged
    assert key not in logged
    assert ROLE not in logged
    assert EXTERNAL not in logged
    controlplane.main()
    logged = capsys.readouterr().err
    assert "event=connections_sealed count=0" in logged
    assert key not in logged


def test_missing_data_key_still_starts_outside_live_mode(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.delenv("CLOUDEASE_STRIPE_LIVE", raising=False)
    monkeypatch.delenv("CLOUDEASE_DATA_KEY", raising=False)
    monkeypatch.delenv("CLOUDEASE_STATE_BUCKET", raising=False)
    monkeypatch.setenv("CLOUDEASE_CONTROL_DB", str(tmp_path / "control.sqlite"))
    monkeypatch.setattr(controlplane, "resume_hosted_jobs", lambda _store: None)

    class _Idle:
        def serve_forever(self) -> None:
            return

    monkeypatch.setattr(controlplane, "make_server", lambda *_args, **_kwargs: _Idle())
    controlplane.main()
    logged = capsys.readouterr().err
    assert "event=data_key_missing" not in logged
    assert "event=connections_sealed" not in logged


def test_hosted_grace_keeps_manage_billing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = _store(tmp_path)
    token = _login(store)
    user_id = _user_id(store, token)
    store.set_stripe_billing(
        user_id,
        customer_id="cus_123",
        subscription_id="sub_123",
        plan="active",
    )
    event = {
        "id": "evt_grace",
        "type": "customer.subscription.updated",
        "data": {
            "object": {
                "id": "sub_123",
                "customer": "cus_123",
                "status": "past_due",
            }
        },
    }
    monkeypatch.delenv(billing.SECRET_ENV, raising=False)
    monkeypatch.delenv(billing.LIVE_ENV, raising=False)
    monkeypatch.setattr(
        billing,
        "retrieve_subscription",
        lambda _subscription_id: {
            "id": "sub_123",
            "customer": "cus_123",
            "status": "past_due",
        },
    )
    monkeypatch.setattr(billing, "verify_webhook", lambda _payload, _header: event)
    status, body, _headers = controlplane.control_request(
        "POST",
        "/stripe/webhook",
        b"{}",
        {"Stripe-Signature": "t=1,v1=abc"},
        store=store,
    )
    assert status == 200
    assert body == "ok"
    plan = store.plan_for(user_id)
    assert plan.status == "active"
    assert plan.grace_until
    assert store.can_deploy(user_id) is True
    status, page, _headers = controlplane.control_request(
        "GET", "/", b"", _cookie(token), store=store
    )
    assert status == 200
    assert "Your last payment did not go through." in page
    assert "Manage billing" in page
    assert 'id="stripe-mode">Test mode' in page
    paid = {
        "id": "evt_paid",
        "type": "customer.subscription.updated",
        "data": {
            "object": {
                "id": "sub_123",
                "customer": "cus_123",
                "status": "active",
            }
        },
    }
    monkeypatch.setattr(billing, "verify_webhook", lambda _payload, _header: paid)
    status, _body, _headers = controlplane.control_request(
        "POST",
        "/stripe/webhook",
        b"{}",
        {"Stripe-Signature": "t=1,v1=abc"},
        store=store,
    )
    assert status == 200
    assert store.plan_for(user_id).grace_until == ""
    monkeypatch.setattr(billing, "verify_webhook", lambda _payload, _header: event)
    status, body, _headers = controlplane.control_request(
        "POST",
        "/stripe/webhook",
        b"{}",
        {"Stripe-Signature": "t=1,v1=abc"},
        store=store,
    )
    assert status == 200
    assert body == "ok"
    assert store.plan_for(user_id).status == "active"
    assert store.plan_for(user_id).grace_until == ""


def _mail_payload(headers: list[tuple[str, str]]) -> dict[str, str]:
    encoded = dict(headers)[controlplane._MAIL_HEADER]
    payload = json.loads(base64.b64decode(encoded))
    assert isinstance(payload, dict)
    return payload


def _mail_token(payload: dict[str, str]) -> str:
    return payload["text"].split("token=", 1)[1].split()[0]


def test_health_needs_no_login(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("CLOUDEASE_STATE_BUCKET", raising=False)
    store = _store(tmp_path)
    status, body, headers = controlplane.control_request(
        "GET", "/health", b"", {}, store=store
    )
    assert status == 200
    assert body == '{"status":"ok","database_ok":true,"backup_age_seconds":null}'
    assert dict(headers)["Content-Type"].startswith("application/json")
    assert "Set-Cookie" not in dict(headers)
    _security(headers)

    home, _page, _home_headers = controlplane.control_request(
        "GET", "/", b"", {}, store=store
    )
    status, body, headers = controlplane.control_request(
        "HEAD", "/", b"", {}, store=store
    )
    assert status == home
    assert body == ""
    assert "Set-Cookie" not in dict(headers)

    status, body, headers = controlplane.control_request(
        "HEAD", "/health", b"", {}, store=store
    )
    assert status == 200
    assert body == ""
    assert dict(headers)["Content-Type"].startswith("application/json")
    assert "Set-Cookie" not in dict(headers)

    status, _page, _headers = controlplane.control_request(
        "POST", "/health", b"", {}, store=store
    )
    assert status == 404
    status, _page, _headers = controlplane.control_request(
        "HEAD", "/stripe/webhook", b"", {}, store=store
    )
    assert status == 404

    server = controlplane.make_server(store, "127.0.0.1", 0)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    host, port = server.server_address[:2]
    try:
        connection = http.client.HTTPConnection(host, port, timeout=5)
        connection.request("HEAD", "/health")
        response = connection.getresponse()
        assert response.status == 200
        assert response.read() == b""
        assert response.getheader("Content-Length") == "0"
        connection.close()
        other = http.client.HTTPConnection(host, port, timeout=5)
        other.request("HEAD", "/login")
        login = other.getresponse()
        assert login.status == 200
        assert login.read() == b""
        assert login.getheader("Content-Length") == "0"
        other.close()
        missing = http.client.HTTPConnection(host, port, timeout=5)
        missing.request("HEAD", "/no-such")
        gone = missing.getresponse()
        assert gone.status == 404
        assert gone.read() == b""
        missing.close()
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def test_health_reports_a_stale_backup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("CLOUDEASE_STATE_BUCKET", STATE_BUCKET)
    monkeypatch.setattr(controlstate.time, "time", lambda: 1_000_000.0)
    store = _store(tmp_path)
    stamp = controlstate.backup_stamp(store.path)

    stamp.write_text(f"{1_000_000 - 30}\n", encoding="utf-8")
    status, body, headers = controlplane.control_request(
        "GET", "/health", b"", {}, store=store
    )
    assert status == 200
    assert json.loads(body) == {
        "status": "ok",
        "database_ok": True,
        "backup_age_seconds": 30,
    }
    assert "Set-Cookie" not in dict(headers)
    assert STATE_BUCKET not in body

    status, body, _headers = controlplane.control_request(
        "HEAD", "/health", b"", {}, store=store
    )
    assert status == 200
    assert body == ""

    stamp.write_text(f"{1_000_000 - 600}\n", encoding="utf-8")
    status, body, _headers = controlplane.control_request(
        "GET", "/health", b"", {}, store=store
    )
    assert status == 503
    assert json.loads(body) == {
        "status": "degraded",
        "database_ok": True,
        "backup_age_seconds": 600,
        "reason": "backup stale",
    }
    status, body, _headers = controlplane.control_request(
        "HEAD", "/health", b"", {}, store=store
    )
    assert status == 503
    assert body == ""

    stamp.unlink()
    status, body, _headers = controlplane.control_request(
        "GET", "/health", b"", {}, store=store
    )
    assert status == 503
    assert json.loads(body) == {
        "status": "degraded",
        "database_ok": True,
        "backup_age_seconds": None,
        "reason": "backup missing",
    }

    monkeypatch.setattr(store, "database_ok", lambda: False)
    stamp.write_text(f"{1_000_000 - 30}\n", encoding="utf-8")
    status, body, _headers = controlplane.control_request(
        "GET", "/health", b"", {}, store=store
    )
    assert status == 503
    payload = json.loads(body)
    assert payload["database_ok"] is False
    assert payload["status"] == "degraded"
    assert payload["reason"] == "database"


def test_email_verification_blocks_reset_and_deploy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    started: list[bool] = []

    def fake_deploy(_folder: Path, **_kwargs: object) -> str:
        started.append(True)
        return SITE_URL

    monkeypatch.setattr(deploy, "deploy", fake_deploy)
    monkeypatch.delenv("CLOUDEASE_PLAN_OVERRIDE", raising=False)
    _sync(monkeypatch)
    store = _store(tmp_path)
    status, page, headers = controlplane.control_request(
        "POST",
        "/register",
        _form(
            {
                "username": "ada",
                "email": "ada@example.com",
                "password": "password1",
                "confirm": "password1",
            },
            "",
        ),
        {},
        store=store,
    )
    assert status == 303
    assert "nav/on" in _location(headers)
    assert page == ""
    payload = _mail_payload(headers)
    assert payload["kind"] == "verify"
    assert payload["to"] == "ada@example.com"
    assert "24 hours" in payload["text"]
    assert "one hour" not in payload["text"]
    assert "protonmail.com" not in payload["text"]
    assert "richard casey" not in payload["text"].lower()
    first = _mail_token(payload)
    assert first not in page
    assert first not in _location(headers)
    cookie = dict(headers)["Set-Cookie"]
    session = cookie.split(";", 1)[0].split("=", 1)[1]
    user_id = _user_id(store, session)
    assert store.email_is_verified(user_id) is False
    with sqlite3.connect(store.path) as connection:
        row = connection.execute(
            "SELECT token_hash, used FROM email_verifications"
        ).fetchone()
    assert row is not None
    assert row[0] == accounts._token_hash(first)
    assert int(row[1]) == 0

    status, login, _headers = controlplane.control_request(
        "GET", "/login", b"", {}, store=store
    )
    assert status == 200
    assert controlplane.LOGIN_MAIL_NOTE not in login
    assert controlplane.LOGIN_MAIL_NOTE not in accounts.login_page()
    assert controlplane.LOGIN_MAIL_NOTE in controlplane._hosted_login(mail_note=True)

    status, forgot, headers = controlplane.control_request(
        "POST",
        "/forgot",
        _form({"email": "ada@example.com"}, ""),
        {},
        store=store,
    )
    assert status == 400
    assert "Verify your email before you reset the password." in forgot
    assert controlplane.RESET_SENT not in forgot
    assert controlplane._MAIL_HEADER not in dict(headers)

    status, dashboard, _headers = controlplane.control_request(
        "GET", "/", b"", _cookie(session), store=store
    )
    assert status == 200
    assert 'id="verify-email"' in dashboard
    assert 'action="/verify/resend"' in dashboard
    assert 'id="after-cancel"' not in dashboard
    assert controlplane._AFTER_CANCEL not in dashboard
    assert controlplane._RENEWAL in dashboard

    status, blocked, headers = controlplane.control_request(
        "POST", "/deploy", _form({}, session), _cookie(session), store=store
    )
    assert status == 400
    assert controlplane.VERIFY_MESSAGE in blocked
    assert "Location" not in dict(headers)
    assert started == []

    status, blocked, headers = controlplane.control_request(
        "POST",
        "/redeploy",
        _form({"site_id": "1"}, session),
        _cookie(session),
        store=store,
    )
    assert status == 400
    assert controlplane.VERIFY_MESSAGE in blocked
    assert started == []

    _bot_env(monkeypatch, user="ada")
    status, body, _headers = _bot_call(
        store,
        "POST",
        "/bot/deploy",
        json.dumps({"git": "https://github.com/example/repo"}).encode(),
    )
    assert status == 400
    assert json.loads(body)["error"] == controlplane.VERIFY_MESSAGE
    assert started == []
    assert store.email_is_verified(store.ensure_user("bot")) is True

    last = ""
    for _attempt in range(accounts.ATTEMPT_LIMIT):
        status, resent, headers = controlplane.control_request(
            "POST",
            "/verify/resend",
            _form({}, session),
            _cookie(session),
            store=store,
        )
        assert status == 200
        assert controlplane.VERIFY_RESENT in resent
        payload = _mail_payload(headers)
        assert payload["kind"] == "verify"
        last = _mail_token(payload)
        assert last not in resent
    status, limited, headers = controlplane.control_request(
        "POST",
        "/verify/resend",
        _form({}, session),
        _cookie(session),
        store=store,
    )
    assert status == 429
    assert controlplane.WAIT_MESSAGE in limited
    assert controlplane._MAIL_HEADER not in dict(headers)

    status, form, _headers = controlplane.control_request(
        "GET", f"/verify?token={last}", b"", {}, store=store
    )
    assert status == 200
    assert f'value="{last}"' in form
    assert store.email_is_verified(user_id) is False
    status, done, _headers = controlplane.control_request(
        "POST",
        "/verify",
        _form({"token": last}, ""),
        {},
        store=store,
    )
    assert status == 200
    assert "Email verified" in done
    assert last not in done
    assert store.email_is_verified(user_id) is True
    status, again, _headers = controlplane.control_request(
        "POST",
        "/verify",
        _form({"token": last}, ""),
        {},
        store=store,
    )
    assert status == 400
    assert controlplane.VERIFY_BAD in again

    status, home, _headers = controlplane.control_request(
        "GET", "/", b"", _cookie(session), store=store
    )
    assert 'id="verify-email"' not in home

    try:
        _connect(store, user_id)
        body_bytes, upload_headers = _upload(
            session, "docs/index.html", b"<h1>Hi</h1>", {"name": "docs"}
        )
        upload_headers.update(_cookie(session))
        status, _page, response_headers = controlplane.control_request(
            "POST", "/deploy", body_bytes, upload_headers, store=store
        )
        assert status == 303
        assert started == [True]
        assert "/jobs/" in _location(response_headers)

        store.set_stripe_billing(
            user_id,
            customer_id="cus_test",
            subscription_id="",
            plan="inactive",
        )
        status, canceled, _headers = controlplane.control_request(
            "GET", "/", b"", _cookie(session), store=store
        )
        assert status == 200
        assert 'id="after-cancel"' in canceled
        assert controlplane._AFTER_CANCEL in canceled
    finally:
        _clear_jobs()
