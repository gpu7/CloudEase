"""Hosted control plane. No network, AWS, Stripe, or git."""

import html
import json
import sqlite3
from pathlib import Path
from urllib.parse import parse_qs, urlencode, urlsplit

import pytest

import accounts
import billing
import controlplane
import deploy

ROLE = "arn:aws:iam::123456789012:role/CloudEaseDeploy"
EXTERNAL = "ext-secret-value"
DEPLOYER = "arn:aws:iam::210987654321:role/CloudEaseDeployer"
SITE_URL = "https://d111111abcdef8.cloudfront.net"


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
    chunks.append(
        (
            f"--{boundary}\r\n"
            f'Content-Disposition: form-data; name="files"; filename="{filename}"\r\n'
            "\r\n"
        ).encode()
        + content
        + b"\r\n"
    )
    chunks.append(f"--{boundary}--\r\n".encode())
    return b"".join(chunks), {
        "Content-Type": f"multipart/form-data; boundary={boundary}"
    }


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


def _job_page(
    store: accounts.AccountStore, token: str, headers: list[tuple[str, str]]
) -> str:
    status, page, _headers = controlplane.control_request(
        "GET", _location(headers), b"", _cookie(token), store=store
    )
    assert status == 200
    return page


def test_connect_url_includes_role_callback_and_token(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("CLOUDEASE_DEPLOYER_ROLE_ARN", DEPLOYER)
    monkeypatch.setenv("CLOUDEASE_CONTROL_PLANE_URL", "https://control.example")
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
    assert query["stackName"] == ["CloudEaseDeploy"]
    assert query["templateURL"] == [controlplane.CONNECT_TEMPLATE]
    assert query["param_DeployerRoleArn"] == [DEPLOYER]
    assert query["param_CallbackUrl"] == ["https://control.example/connect/callback"]
    connection = query["param_ConnectionToken"][0]
    status, body, _headers = _callback(store, connection, ROLE, EXTERNAL)
    assert status == 200
    assert body == "saved"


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


def test_missing_control_plane_url_disables_connect(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("CLOUDEASE_DEPLOYER_ROLE_ARN", DEPLOYER)
    monkeypatch.delenv("CLOUDEASE_CONTROL_PLANE_URL", raising=False)
    store = _store(tmp_path)
    token = _login(store)
    _status, page, _headers = controlplane.control_request(
        "GET", "/", b"", _cookie(token), store=store
    )
    note = page.split('id="connect-note">', 1)[1].split("</p>", 1)[0]
    assert note == controlplane.OPERATOR_NOTE


def test_callback_rejects_bad_reused_and_expired_tokens(tmp_path: Path) -> None:
    store = _store(tmp_path)
    token = _login(store)
    user_id = _user_id(store, token)
    status, body, _headers = _callback(store, "missing-token", ROLE, EXTERNAL)
    assert status == 400
    assert body == "rejected"
    assert store.connection_secrets(user_id) is None

    raw = store.start_connection(user_id)
    status, body, _headers = _callback(store, raw, "not-a-role", EXTERNAL)
    assert status == 400
    assert body == "rejected"
    assert store.connection_secrets(user_id) is None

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
    assert body == "rejected"
    assert store.connection_secrets(user_id) == (ROLE, EXTERNAL)

    _status, page, _headers = controlplane.control_request(
        "GET", "/", b"", _cookie(token), store=store
    )
    account = page.split('id="account">', 1)[1].split("</p>", 1)[0]
    assert account == "AWS account 123456789012 is connected."
    assert ROLE not in page
    assert EXTERNAL not in page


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
    href = html.unescape(page.split('href="', 1)[1].split('"', 1)[0])
    assert href == SITE_URL
    assert calls[0]["waf"] is True
    assert calls[0]["role_arn"] == ROLE
    assert calls[0]["external_id"] == EXTERNAL
    saved = store.list_hosted_sites(user_id)[0]
    assert saved.url == SITE_URL
    assert saved.name == "docs"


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
    assert deploys[-1]["waf"] is True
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
    assert destroys == []

    status, _page, response_headers = controlplane.control_request(
        "POST",
        "/destroy",
        _form({"site_id": str(site_id), "confirm": "yes"}, token),
        _cookie(token),
        store=store,
    )
    assert status == 303
    page = _job_page(store, token, response_headers)
    assert page.split('id="job">', 1)[1].split("<", 1)[0] == "done"
    assert destroys == [{"role_arn": ROLE, "external_id": EXTERNAL}]
    assert store.list_hosted_sites(user_id) == []


def test_checkout_uses_the_public_base(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("CLOUDEASE_CONTROL_PLANE_URL", "https://control.example/")
    seen: dict[str, object] = {}

    def fake_checkout(user_id: int, success: str, cancel: str) -> str:
        seen["user"] = user_id
        seen["success"] = success
        seen["cancel"] = cancel
        return "https://checkout.stripe.com/c/pay/cs_test_123"

    monkeypatch.setattr(billing, "create_checkout", fake_checkout)
    store = _store(tmp_path)
    token = _login(store)
    status, _page, headers = controlplane.control_request(
        "POST",
        "/billing/checkout",
        _form({}, token),
        _cookie(token),
        store=store,
    )
    assert status == 303
    assert _location(headers) == "https://checkout.stripe.com/c/pay/cs_test_123"
    assert seen["user"] == _user_id(store, token)
    assert seen["success"] == (
        "https://control.example/billing/return?session_id={CHECKOUT_SESSION_ID}"
    )
    assert seen["cancel"] == "https://control.example/"


def test_active_checkout_is_rejected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def fake_checkout(_user_id: int, _success: str, _cancel: str) -> str:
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
