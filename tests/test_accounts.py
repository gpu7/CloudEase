import base64
import html
import http.client
import os
import secrets
import sqlite3
import threading
from datetime import UTC, datetime, timedelta
from pathlib import Path
from urllib.parse import urlencode

import pytest

import accounts
import deploy

ROLE = "arn:aws:iam::123456789012:role/CloudEaseDeploy"
OTHER = "arn:aws:iam::123456789012:role/Other"
PASSWORD = "s3cret-pass"
DEPLOY_URL = "https://d111.cloudfront.net"
SECOND_URL = "https://d222.cloudfront.net"


def _store(tmp_path: Path) -> accounts.AccountStore:
    return accounts.AccountStore(tmp_path / "accounts.sqlite")


def _site(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    site = tmp_path / "notes"
    site.mkdir()
    monkeypatch.setattr(deploy.Path, "home", lambda: tmp_path)
    return site


def _cookie(token: str) -> str:
    return f"{accounts.COOKIE_NAME}={token}"


def _body(fields: dict[str, str], session: str = "") -> str:
    payload = dict(fields)
    payload[accounts.CSRF_FIELD] = accounts.issue_csrf(session)
    return urlencode(payload)


def _csrf_from(page: str) -> str:
    return page.split('name="csrf" value="', 1)[1].split('"', 1)[0]


def _message(page: str) -> str:
    if 'id="message"' in page:
        return html.unescape(
            page.split('id="message"', 1)[1].split(">", 1)[1].split("</p>", 1)[0]
        )
    return page.split("<p>", 2)[2].split("</p>", 1)[0]


def _user(store: accounts.AccountStore, token: str) -> tuple[int, str]:
    user = store.user_for_token(token)
    assert user is not None
    return user


def test_register_and_login_hide_the_password(tmp_path: Path) -> None:
    store = _store(tmp_path)
    token = store.register("Ada", PASSWORD, PASSWORD)
    user_id, username = _user(store, token)
    assert username == "ada"
    blob = (tmp_path / "accounts.sqlite").read_bytes()
    assert PASSWORD.encode() not in blob
    assert token.encode() not in blob

    status, _page, headers = deploy.ui_request(
        "POST",
        "/login",
        _body({"username": "ADA", "password": PASSWORD}),
        None,
        store,
    )
    assert status == 303
    assert dict(headers)["Location"] == "/account"
    again = dict(headers)["Set-Cookie"].split(";", 1)[0].split("=", 1)[1]
    assert _user(store, again)[0] == user_id
    assert again.encode() not in (tmp_path / "accounts.sqlite").read_bytes()
    store.logout(again)
    assert store.user_for_token(again) is None


def test_register_stores_an_email_and_still_allows_a_blank_one(
    tmp_path: Path,
) -> None:
    store = _store(tmp_path)
    store.register("ada", PASSWORD, PASSWORD, email=" Ada@Example.com ")
    with sqlite3.connect(store.path) as conn:
        saved = conn.execute(
            "SELECT email FROM users WHERE username = 'ada'"
        ).fetchone()
    assert saved is not None
    assert saved[0] == "Ada@Example.com"
    store.register("bea", PASSWORD, PASSWORD)
    with sqlite3.connect(store.path) as conn:
        blank = conn.execute(
            "SELECT email FROM users WHERE username = 'bea'"
        ).fetchone()
    assert blank is not None
    assert blank[0] == ""
    with pytest.raises(accounts.AccountError, match="email address"):
        store.register("cy", PASSWORD, PASSWORD, email="not an email")

    status, page, _headers = deploy.ui_request(
        "POST",
        "/register",
        _body({"username": "dee", "password": PASSWORD, "confirm": PASSWORD}),
        None,
        store,
    )
    assert status == 400
    assert _message(page) == "Enter an email address."
    assert "<h1>Create your CloudEase account</h1>" in page
    assert (
        "A new account starts a 7-day trial. "
        "Subscribe before it ends to keep deploying."
    ) in page
    assert 'autocomplete="email"' in page
    assert 'autocomplete="new-password"' in page
    assert 'href="https://cloudease.us/terms/"' in page
    assert 'href="https://cloudease.us/privacy/"' in page
    assert "By registering you agree to the" in page
    login = accounts.login_page()
    assert 'autocomplete="username"' in login
    assert 'autocomplete="current-password"' in login
    assert 'autocomplete="off"' not in login

    older = tmp_path / "older.sqlite"
    conn = sqlite3.connect(older)
    conn.execute(
        """
        CREATE TABLE users (
            id INTEGER PRIMARY KEY,
            username TEXT NOT NULL UNIQUE,
            salt TEXT NOT NULL,
            password_hash TEXT NOT NULL
        )
        """
    )
    conn.commit()
    conn.close()
    migrated = accounts.AccountStore(older)
    migrated.register("ada", PASSWORD, PASSWORD, email="ada@example.com")
    with sqlite3.connect(older) as conn:
        row = conn.execute("SELECT email FROM users").fetchone()
    assert row is not None
    assert row[0] == "ada@example.com"


def test_register_rejects_short_mismatch_and_duplicate(tmp_path: Path) -> None:
    store = _store(tmp_path)
    with pytest.raises(accounts.AccountError, match="at least 8"):
        store.register("ada", "short", "short")
    with pytest.raises(accounts.AccountError, match="do not match"):
        store.register("ada", PASSWORD, PASSWORD + "x")

    status, page, _headers = deploy.ui_request(
        "POST",
        "/register",
        _body(
            {
                "username": "bea",
                "email": "bea@example.com",
                "password": "short",
                "confirm": "short",
            }
        ),
        None,
        store,
    )
    assert status == 400
    assert _message(page) == "Password must be at least 8 characters."

    status, page, _headers = deploy.ui_request(
        "POST",
        "/register",
        _body(
            {
                "username": "bea",
                "email": "bea@example.com",
                "password": PASSWORD,
                "confirm": "otherpass",
            }
        ),
        None,
        store,
    )
    assert status == 400
    assert _message(page) == "Those passwords do not match."

    status, _page, headers = deploy.ui_request(
        "POST",
        "/register",
        _body(
            {
                "username": "Ada",
                "email": "ada@example.com",
                "password": PASSWORD,
                "confirm": PASSWORD,
            }
        ),
        None,
        store,
    )
    assert status == 303
    assert _user(store, dict(headers)["Set-Cookie"].split("=", 1)[1].split(";", 1)[0])[
        1
    ] == ("ada")

    status, page, _headers = deploy.ui_request(
        "POST",
        "/register",
        _body(
            {
                "username": "ada",
                "email": "ada@example.com",
                "password": PASSWORD,
                "confirm": PASSWORD,
            }
        ),
        None,
        store,
    )
    assert status == 400
    assert _message(page) == (
        "That username is already registered. That email is already on an account. "
        "Log in to request the verification email again."
    )

    wrong = _body({"username": "ada", "password": "wrong-password"})
    missing = _body({"username": "nobody", "password": PASSWORD})
    bad_name = _body({"username": "bad name", "password": PASSWORD})
    messages = []
    for body in (wrong, missing, bad_name):
        status, page, _headers = deploy.ui_request("POST", "/login", body, None, store)
        assert status == 400
        messages.append(_message(page))
    assert messages == ["Unknown username or password."] * 3


def test_register_names_a_taken_username_and_keeps_a_shared_email(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    store = _store(tmp_path)
    store.register("ada", PASSWORD, PASSWORD, email="ada@example.com")
    capsys.readouterr()

    with pytest.raises(
        accounts.AccountError, match="That username is already registered.$"
    ):
        store.register("ada", PASSWORD, PASSWORD, email="new@example.com")
    logged = capsys.readouterr().err
    assert logged.strip() == "CloudEase event=register_failed reason=username_taken"
    assert "ada@example.com" not in logged
    assert "new@example.com" not in logged
    assert "ada" not in logged.split("reason=", 1)[-1]

    status, page, _headers = deploy.ui_request(
        "POST",
        "/register",
        _body(
            {
                "username": "ada",
                "email": "ada@example.com",
                "password": PASSWORD,
                "confirm": PASSWORD,
            }
        ),
        None,
        store,
    )
    assert status == 400
    assert "That email is already on an account." in _message(page)
    logged = capsys.readouterr().err
    assert (
        logged.strip()
        == "CloudEase event=register_failed reason=username_taken email_taken=1"
    )
    assert "ada@example.com" not in logged

    status, page, _headers = deploy.ui_request(
        "POST",
        "/register",
        _body(
            {
                "username": "bea",
                "email": "ADA@example.com",
                "password": PASSWORD,
                "confirm": PASSWORD,
            }
        ),
        None,
        store,
    )
    assert status == 400
    assert _message(page) == "That email is already on an account."
    logged = capsys.readouterr().err
    assert (
        logged.strip()
        == "CloudEase event=register_failed reason=email_taken email_taken=1"
    )
    assert "ada@example.com" not in logged
    assert "ADA@example.com" not in logged
    assert "bea" not in logged

    fresh = _store(tmp_path / "constraint")
    fresh.register("ada", PASSWORD, PASSWORD, email="ada@example.com")
    with sqlite3.connect(fresh.path) as conn:
        conn.execute(
            "CREATE UNIQUE INDEX users_customer_once ON users(stripe_customer_id)"
        )
    capsys.readouterr()
    with pytest.raises(accounts.AccountError, match="Could not register that account."):
        fresh.register("cy", PASSWORD, PASSWORD, email="other@example.com")
    logged = capsys.readouterr().err
    assert logged.strip() == (
        "CloudEase event=register_failed reason=constraint "
        "column=users.stripe_customer_id"
    )
    assert "other@example.com" not in logged
    assert "cy" not in logged


def test_saved_role_deploys_only_for_its_user(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = _store(tmp_path)
    site = _site(tmp_path, monkeypatch)
    ada = store.register("ada", PASSWORD, PASSWORD)
    bea = store.register("bea", PASSWORD, PASSWORD)
    ada_id, ada_name = _user(store, ada)
    bea_id, bea_name = _user(store, bea)

    status, page, _headers = deploy.ui_request(
        "POST",
        "/account",
        _body({"name": "prod", "role_arn": "nope", "external_id": "ext<id"}, ada),
        _cookie(ada),
        store,
    )
    assert status == 400
    assert 'value="nope"' in page
    assert 'value="ext&lt;id"' in page
    assert store.list_roles(ada_id) == []

    status, _page, headers = deploy.ui_request(
        "POST",
        "/account",
        _body(
            {"name": "prod", "role_arn": f"  {ROLE}  ", "external_id": "ext<id"}, ada
        ),
        _cookie(ada),
        store,
    )
    assert status == 303
    assert dict(headers)["Location"] == "/account"
    status, page, _headers = deploy.ui_request(
        "GET", "/account", "", _cookie(ada), store
    )
    roles = page.split('id="roles">', 1)[1].split("</ul>", 1)[0]
    assert roles.split("<li>", 1)[1].split("</li>", 1)[0] == f"prod {ROLE}"
    assert "ext&lt;id" not in roles
    status, page, _headers = deploy.ui_request(
        "GET", "/account", "", _cookie(bea), store
    )
    assert "No saved roles yet." in page
    assert 'id="roles"' not in page

    role_id = store.list_roles(ada_id)[0].id
    status, page, _headers = deploy.ui_request("GET", "/", "", _cookie(ada), store)
    option = page.split('name="saved_role">', 1)[1].split("</select>", 1)[0]
    assert option.split(f'value="{role_id}">', 1)[1].split("</option>", 1)[0] == "prod"
    assert 'name="role_arn" value=""' in page

    seen: dict[str, object] = {}

    def fake_deploy(folder: Path, **kwargs: object) -> str:
        seen["folder"] = folder
        seen["role_arn"] = kwargs["role_arn"]
        seen["external_id"] = kwargs["external_id"]
        print("uploaded")
        return DEPLOY_URL

    monkeypatch.setattr(deploy, "deploy", fake_deploy)
    status, page = deploy.form_response(
        "POST",
        _body(
            {
                "folder": str(site),
                "saved_role": str(role_id),
                "role_arn": OTHER,
                "external_id": "typed",
            },
            ada,
        ),
        user_id=ada_id,
        username=ada_name,
        store=store,
        session_token=ada,
    )
    assert status == 200
    assert seen["folder"] == Path(os.path.realpath(site))
    assert seen["role_arn"] == ROLE
    assert seen["external_id"] == "ext<id"
    assert page.split('id="url">', 1)[1].split("</p>", 1)[0] == DEPLOY_URL

    status, page, _headers = deploy.ui_request(
        "GET", "/account", "", _cookie(ada), store
    )
    item = page.split('id="deploys">', 1)[1].split("</ul>", 1)[0]
    assert item.split('class="site">', 1)[1].split("</span>", 1)[0] == "notes"
    anchor = item.split("<a ", 1)[1]
    assert anchor.split('href="', 1)[1].split('"', 1)[0] == DEPLOY_URL
    assert anchor.split(">", 1)[1].split("</a>", 1)[0] == DEPLOY_URL
    when = item.split("<time>", 1)[1].split("</time>", 1)[0]
    assert when == store.list_deploys(ada_id)[0].deployed_at
    assert when.endswith(" UTC")
    assert store.list_deploys(bea_id) == []

    calls = {"n": 0}

    def rejected(_folder: Path, **_kwargs: object) -> str:
        calls["n"] += 1
        return DEPLOY_URL

    monkeypatch.setattr(deploy, "deploy", rejected)
    status, page = deploy.form_response(
        "POST",
        _body({"folder": str(site), "saved_role": str(role_id)}, bea),
        user_id=bea_id,
        username=bea_name,
        store=store,
        session_token=bea,
    )
    assert status == 400
    assert calls["n"] == 0
    assert "Saved role was not found." in page

    status, page = deploy.form_response(
        "POST",
        _body({"folder": str(site), "saved_role": "nope"}, ada),
        user_id=ada_id,
        username=ada_name,
        store=store,
        session_token=ada,
    )
    assert status == 400
    assert calls["n"] == 0
    assert "Saved role was not found." in page
    assert len(store.list_deploys(ada_id)) == 1


def test_anonymous_deploy_writes_no_account_row(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = _store(tmp_path)
    site = _site(tmp_path, monkeypatch)
    ada = store.register("ada", PASSWORD, PASSWORD)
    ada_id, _name = _user(store, ada)

    def fake_deploy(_folder: Path, **kwargs: object) -> str:
        assert kwargs["role_arn"] is None
        assert kwargs["external_id"] is None
        print("uploaded")
        return DEPLOY_URL

    monkeypatch.setattr(deploy, "deploy", fake_deploy)
    status, page = deploy.form_response(
        "POST", _body({"folder": str(site)}), store=store
    )
    assert status == 200
    assert page.split('id="url">', 1)[1].split("</p>", 1)[0] == DEPLOY_URL
    assert store.list_deploys(ada_id) == []
    assert 'href="/register"' in page

    server = deploy.make_server("127.0.0.1", 0, accounts=store)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    host, port = server.server_address[:2]
    try:
        conn = http.client.HTTPConnection(host, port, timeout=5)
        conn.request("POST", "/", _body({"folder": str(site)}).encode())
        response = conn.getresponse()
        body = response.read().decode()
        assert response.status == 200
        conn.close()
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
    assert body.split('id="url">', 1)[1].split("</p>", 1)[0] == DEPLOY_URL
    assert store.list_deploys(ada_id) == []


def test_failed_deploy_is_not_recorded(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = _store(tmp_path)
    site = _site(tmp_path, monkeypatch)
    token = store.register("ada", PASSWORD, PASSWORD)
    user_id, username = _user(store, token)

    def fake_deploy(_folder: Path, **_kwargs: object) -> str:
        raise deploy.DeployError("AWS said no")

    monkeypatch.setattr(deploy, "deploy", fake_deploy)
    status, page = deploy.form_response(
        "POST",
        _body({"folder": str(site)}, token),
        user_id=user_id,
        username=username,
        store=store,
        session_token=token,
    )
    assert status == 400
    assert "AWS said no" in page
    assert store.list_deploys(user_id) == []


def test_logout_shows_the_login_page(tmp_path: Path) -> None:
    store = _store(tmp_path)
    token = store.register("ada", PASSWORD, PASSWORD)
    status, _page, headers = deploy.ui_request(
        "POST", "/logout", _body({}, token), _cookie(token), store
    )
    assert status == 303
    header_map = dict(headers)
    assert header_map["Location"] == "/login"
    assert "Max-Age=0" in header_map["Set-Cookie"]
    status, page, _headers = deploy.ui_request(
        "GET", "/account", "", _cookie(token), store
    )
    assert status == 200
    assert _message(page) == "Log in to see your account."
    status, page, _headers = deploy.ui_request("GET", "/account", "", None, store)
    assert _message(page) == "Log in to see your account."


def test_deploy_history_is_newest_first(tmp_path: Path) -> None:
    store = _store(tmp_path)
    user_id, _name = _user(store, store.register("ada", PASSWORD, PASSWORD))
    older = "https://d1.cloudfront.net"
    newer = "https://d2.cloudfront.net"
    store.record_deploy(user_id, "older", "/sites/older", older)
    store.record_deploy(user_id, "newer", "/sites/newer", newer)
    rows = store.list_deploys(user_id)
    assert [row.site_name for row in rows] == ["newer", "older"]
    assert rows[0].url == newer
    assert rows[1].url == older
    store.record_deploy(user_id, "newer", "/sites/newer", newer, waf=False)
    again = store.list_deploys(user_id)
    assert [row.site_name for row in again] == ["newer", "older"]
    assert again[0].url == newer
    assert again[0].waf is False
    for number in range(20):
        store.record_deploy(user_id, "extra", f"/sites/extra-{number}", newer)
    listed = store.list_deploys(user_id)
    assert len(listed) == 20
    assert listed[0].site_name == "extra"


def _site_item(page: str) -> str:
    return page.split('id="deploys">', 1)[1].split("</ul>", 1)[0]


def test_redeploy_uses_the_saved_site(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = _store(tmp_path)
    site = _site(tmp_path, monkeypatch)
    ada = store.register("ada", PASSWORD, PASSWORD)
    bea = store.register("bea", PASSWORD, PASSWORD)
    ada_id, ada_name = _user(store, ada)
    bea_id, _bea_name = _user(store, bea)
    role_id = store.add_role(ada_id, "prod", ROLE, "ext<id")
    calls: list[dict[str, object]] = []
    urls = [DEPLOY_URL, DEPLOY_URL, SECOND_URL]

    def fake_deploy(folder: Path, **kwargs: object) -> str:
        calls.append({"folder": folder, **kwargs})
        print("uploaded")
        return urls.pop(0)

    monkeypatch.setattr(deploy, "deploy", fake_deploy)
    body = _body(
        {
            "folder": str(site),
            "saved_role": str(role_id),
            "waf": "1",
        },
        ada,
    )
    status, _page = deploy.form_response(
        "POST",
        body,
        user_id=ada_id,
        username=ada_name,
        store=store,
        session_token=ada,
    )
    assert status == 200
    status, _page = deploy.form_response(
        "POST",
        body,
        user_id=ada_id,
        username=ada_name,
        store=store,
        session_token=ada,
    )
    assert status == 200
    assert len(store.list_deploys(ada_id)) == 1
    saved = store.list_deploys(ada_id)[0]
    assert saved.site_name == "notes"
    assert saved.folder == os.path.realpath(site)
    assert saved.url == DEPLOY_URL
    assert saved.waf is True
    assert saved.role_arn == ROLE
    assert saved.external_id == "ext<id"

    status, page, _headers = deploy.ui_request(
        "GET", "/account", "", _cookie(ada), store
    )
    item = _site_item(page)
    assert item.split('class="site">', 1)[1].split("</span>", 1)[0] == "notes"
    assert item.split('class="folder">', 1)[1].split("</span>", 1)[0] == saved.folder
    anchor = item.split("<a ", 1)[1]
    assert anchor.split('href="', 1)[1].split('"', 1)[0] == DEPLOY_URL
    assert anchor.split(">", 1)[1].split("</a>", 1)[0] == DEPLOY_URL
    assert item.split("<time>", 1)[1].split("</time>", 1)[0] == saved.deployed_at
    assert item.split('class="waf">', 1)[1].split("</span>", 1)[0] == "WAF on"
    assert item.split('type="submit">', 1)[1].split("</button>", 1)[0] == "Redeploy"
    deploy_id = item.split('name="deploy_id" value="', 1)[1].split('"', 1)[0]

    before = len(calls)
    status, page, _headers = deploy.ui_request(
        "POST",
        "/redeploy",
        _body({"deploy_id": deploy_id}, ada),
        _cookie(ada),
        store,
    )
    assert status == 200
    assert "Redeployed." in page
    assert len(calls) == before + 1
    redeploy = calls[-1]
    assert redeploy["folder"] == Path(saved.folder)
    assert redeploy["role_arn"] == ROLE
    assert redeploy["external_id"] == "ext<id"
    assert redeploy["waf"] is True
    assert redeploy["domain"] is None
    assert len(store.list_deploys(ada_id)) == 1
    updated = store.list_deploys(ada_id)[0]
    assert updated.url == SECOND_URL
    item = _site_item(page)
    assert item.split("<a ", 1)[1].split(">", 1)[1].split("</a>", 1)[0] == SECOND_URL

    before = len(calls)
    status, page, _headers = deploy.ui_request(
        "POST",
        "/redeploy",
        _body({"deploy_id": deploy_id}, bea),
        _cookie(bea),
        store,
    )
    assert status == 400
    assert "Site was not found." in page
    assert len(calls) == before
    status, page, _headers = deploy.ui_request(
        "POST",
        "/redeploy",
        _body({"deploy_id": "nope"}, ada),
        _cookie(ada),
        store,
    )
    assert status == 400
    assert "Site was not found." in page
    assert len(calls) == before
    status, page, _headers = deploy.ui_request(
        "POST", "/redeploy", _body({"deploy_id": deploy_id}), None, store
    )
    assert status == 200
    assert _message(page) == "Log in to see your account."
    assert len(calls) == before
    assert store.list_deploys(bea_id) == []

    outside = store.record_deploy(ada_id, "etc", "/etc", DEPLOY_URL, role_arn=ROLE)
    assert outside is None
    outside_id = store.list_deploys(ada_id)[0].id
    status, page, _headers = deploy.ui_request(
        "POST",
        "/redeploy",
        _body({"deploy_id": str(outside_id)}, ada),
        _cookie(ada),
        store,
    )
    assert status == 400
    assert "home directory" in page
    assert len(calls) == before

    missing = tmp_path / "gone"
    store.record_deploy(ada_id, "gone", str(missing), DEPLOY_URL, role_arn=ROLE)
    missing_id = next(
        row.id for row in store.list_deploys(ada_id) if row.site_name == "gone"
    )
    status, page, _headers = deploy.ui_request(
        "POST",
        "/redeploy",
        _body({"deploy_id": str(missing_id)}, ada),
        _cookie(ada),
        store,
    )
    assert status == 400
    assert "No such folder" in page
    assert len(calls) == before


def test_redeploy_keeps_waf_off(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = _store(tmp_path)
    site = _site(tmp_path, monkeypatch)
    token = store.register("ada", PASSWORD, PASSWORD)
    user_id, username = _user(store, token)
    seen: dict[str, object] = {}

    def fake_deploy(_folder: Path, **kwargs: object) -> str:
        seen["waf"] = kwargs["waf"]
        print("uploaded")
        return DEPLOY_URL

    monkeypatch.setattr(deploy, "deploy", fake_deploy)
    status, _page = deploy.form_response(
        "POST",
        _body({"folder": str(site)}, token),
        user_id=user_id,
        username=username,
        store=store,
        session_token=token,
    )
    assert status == 200
    status, page, _headers = deploy.ui_request(
        "GET", "/account", "", _cookie(token), store
    )
    item = _site_item(page)
    assert item.split('class="waf">', 1)[1].split("</span>", 1)[0] == "WAF off"
    deploy_id = item.split('name="deploy_id" value="', 1)[1].split('"', 1)[0]
    status, _page, _headers = deploy.ui_request(
        "POST",
        "/redeploy",
        _body({"deploy_id": deploy_id}, token),
        _cookie(token),
        store,
    )
    assert status == 200
    assert seen["waf"] is False


def test_old_deploy_rows_have_no_redeploy_button(tmp_path: Path) -> None:
    path = tmp_path / "accounts.sqlite"
    connection = sqlite3.connect(path)
    connection.execute(
        """
        CREATE TABLE deploys (
            id INTEGER PRIMARY KEY,
            user_id INTEGER NOT NULL,
            site_name TEXT NOT NULL,
            url TEXT NOT NULL,
            deployed_at TEXT NOT NULL
        )
        """
    )
    old_url = "https://dold.cloudfront.net"
    connection.execute(
        """
        INSERT INTO deploys (user_id, site_name, url, deployed_at)
        VALUES (1, 'old', ?, '2020-01-01 00:00:00 UTC')
        """,
        (old_url,),
    )
    connection.commit()
    connection.close()

    store = accounts.AccountStore(path)
    row = store.list_deploys(1)[0]
    assert row.site_name == "old"
    assert row.folder == ""
    assert row.url == old_url
    assert row.waf is True
    item = _site_item(accounts.account_page("ada", [], store.list_deploys(1)))
    assert item.split('class="site">', 1)[1].split("</span>", 1)[0] == "old"
    assert item.split("<a ", 1)[1].split(">", 1)[1].split("</a>", 1)[0] == old_url
    assert "Redeploy" not in item
    assert "Destroy" not in item


def test_anonymous_http_does_not_open_the_account_file(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def boom() -> Path:
        raise AssertionError("account file should stay closed")

    monkeypatch.setattr(deploy, "default_db_path", boom)
    server = deploy.make_server("127.0.0.1", 0)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    host, port = server.server_address[:2]
    try:
        conn = http.client.HTTPConnection(host, port, timeout=5)
        conn.request("GET", "/")
        response = conn.getresponse()
        page = response.read().decode()
        assert response.status == 200
        assert 'href="/register"' in page
        assert 'href="/login"' in page
        conn.close()
        conn = http.client.HTTPConnection(host, port, timeout=5)
        conn.request("POST", "/", urlencode({"folder": "  "}).encode())
        response = conn.getresponse()
        assert response.status == 403
        denied = response.read().decode()
        assert accounts.CSRF_EXPIRED in denied
        conn.close()
        conn = http.client.HTTPConnection(host, port, timeout=5)
        conn.request("POST", "/", _body({"folder": "  "}).encode())
        response = conn.getresponse()
        assert response.status == 400
        response.read()
        conn.close()
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def test_http_register_and_logout(tmp_path: Path) -> None:
    store = _store(tmp_path)
    server = deploy.make_server("127.0.0.1", 0, accounts=store)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    host, port = server.server_address[:2]

    def request(
        method: str, path: str, body: bytes | None = None, cookie: str | None = None
    ) -> tuple[int, str, str | None]:
        conn = http.client.HTTPConnection(host, port, timeout=5)
        headers = {}
        if cookie is not None:
            headers["Cookie"] = cookie
        conn.request(method, path, body=body, headers=headers)
        response = conn.getresponse()
        payload = response.read().decode()
        set_cookie = response.getheader("Set-Cookie")
        status = response.status
        conn.close()
        return status, payload, set_cookie

    try:
        status, page, set_cookie = request("GET", "/register")
        assert status == 200
        assert 'action="/register"' in page
        assert "placeholder" not in page
        assert "<h1>Create your CloudEase account</h1>" in page
        assert 'autocomplete="username"' in page
        assert 'autocomplete="current-password"' not in page
        assert 'autocomplete="off"' not in page
        assert set_cookie is None
        status, _page, set_cookie = request(
            "POST",
            "/register",
            _body(
                {
                    "username": "ada",
                    "email": "ada@example.com",
                    "password": PASSWORD,
                    "confirm": PASSWORD,
                }
            ).encode(),
        )
        assert status == 303
        assert set_cookie is not None
        session = set_cookie.split(";", 1)[0]
        assert session.startswith(f"{accounts.COOKIE_NAME}=")
        status, page, _set_cookie = request("GET", "/account", cookie=session)
        assert status == 200
        assert "Logged in as ada." in page
        assert "No saved roles yet." in page
        assert "No sites yet." in page
        status, _page, set_cookie = request(
            "POST",
            "/logout",
            urlencode({accounts.CSRF_FIELD: _csrf_from(page)}).encode(),
            cookie=session,
        )
        assert status == 303
        assert set_cookie is not None
        assert "Max-Age=0" in set_cookie
        status, page, _set_cookie = request("GET", "/account")
        assert status == 200
        assert _message(page) == "Log in to see your account."
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def _plan_text(page: str) -> str:
    return page.split('id="plan">', 1)[1].split("</p>", 1)[0]


def _trial_window(trial_ends: str) -> timedelta:
    ends = datetime.strptime(trial_ends, "%Y-%m-%d %H:%M:%S UTC").replace(tzinfo=UTC)
    return ends - datetime.now(UTC)


def test_new_user_starts_on_a_trial(tmp_path: Path) -> None:
    store = _store(tmp_path)
    token = store.register("ada", PASSWORD, PASSWORD)
    user_id, _username = _user(store, token)
    plan = store.plan_for(user_id)
    assert plan.status == "trial"
    assert plan.expired is False
    assert store.can_deploy(user_id)
    window = _trial_window(plan.trial_ends)
    assert timedelta(days=6, hours=23) < window < timedelta(days=7, minutes=1)

    status, page, _headers = deploy.ui_request(
        "GET", "/account", "", _cookie(token), store
    )
    assert status == 200
    assert _plan_text(page) == accounts.plan_label(plan)
    assert 'name="plan"' not in page
    assert ">Subscribe</button>" in page
    assert "Manage billing" not in page
    status, page, _headers = deploy.ui_request("GET", "/", "", _cookie(token), store)
    assert status == 200
    deploy_form = page.split('action="/"', 1)[1].split("</form>", 1)[0]
    assert '<button type="submit">Deploy</button>' in deploy_form
    assert "disabled" not in deploy_form


def test_inactive_plan_blocks_deploy_and_redeploy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = _store(tmp_path)
    site = _site(tmp_path, monkeypatch)
    token = store.register("ada", PASSWORD, PASSWORD)
    user_id, username = _user(store, token)
    calls: list[Path] = []

    def fake_deploy(folder: Path, **_kwargs: object) -> str:
        calls.append(folder)
        print("uploaded")
        return DEPLOY_URL

    monkeypatch.setattr(deploy, "deploy", fake_deploy)
    body = _body({"folder": str(site), "waf": "1"}, token)
    anon = _body({"folder": str(site), "waf": "1"})
    status, _page = deploy.form_response(
        "POST",
        body,
        user_id=user_id,
        username=username,
        store=store,
        session_token=token,
    )
    assert status == 200
    assert len(calls) == 1
    deploy_id = store.list_deploys(user_id)[0].id

    status, page, _headers = deploy.ui_request(
        "POST", "/plan", _body({"plan": "inactive"}, token), _cookie(token), store
    )
    assert status == 403
    assert page.split("<p>", 3)[3].split("</p>", 1)[0] == accounts.PLAN_OVERRIDE_DENIED
    assert store.plan_for(user_id).status == "trial"
    store.set_plan(user_id, "inactive")
    plan = store.plan_for(user_id)
    assert plan.status == "inactive"
    assert plan.expired is False
    assert plan.trial_ends == ""

    status, page, _headers = deploy.ui_request("GET", "/", "", _cookie(token), store)
    assert status == 200
    assert '<button type="submit" disabled>Deploy</button>' in page
    assert page.split('id="plan-block">', 1)[1].split("</p>", 1)[0] == (
        accounts.INACTIVE_MESSAGE
    )
    status, page, _headers = deploy.ui_request(
        "GET", "/account", "", _cookie(token), store
    )
    assert _plan_text(page) == accounts.plan_label(plan)
    assert '<button type="submit" disabled>Redeploy</button>' in page

    before = len(calls)
    status, page = deploy.form_response(
        "POST",
        body,
        user_id=user_id,
        username=username,
        store=store,
        session_token=token,
    )
    assert status == 400
    assert page.split('id="plan-block">', 1)[1].split("</p>", 1)[0] == (
        accounts.INACTIVE_MESSAGE
    )
    assert '<button type="submit" disabled>Deploy</button>' in page
    status, page, _headers = deploy.ui_request(
        "POST",
        "/redeploy",
        _body({"deploy_id": str(deploy_id)}, token),
        _cookie(token),
        store,
    )
    assert status == 400
    assert page.split("<p>", 3)[3].split("</p>", 1)[0] == accounts.INACTIVE_MESSAGE
    assert len(calls) == before

    status, page = deploy.form_response("POST", anon)
    assert status == 200
    assert len(calls) == before + 1

    monkeypatch.setenv("CLOUDEASE_PLAN_OVERRIDE", "1")
    status, _page, headers = deploy.ui_request(
        "POST", "/plan", _body({"plan": "active"}, token), _cookie(token), store
    )
    assert status == 303
    assert dict(headers)["Location"] == "/account"
    active = store.plan_for(user_id)
    assert active.status == "active"
    assert active.trial_ends == ""
    status, page, _headers = deploy.ui_request(
        "GET", "/account", "", _cookie(token), store
    )
    assert _plan_text(page) == accounts.plan_label(active)
    assert '<button type="submit">Redeploy</button>' in page
    status, _page = deploy.form_response(
        "POST",
        body,
        user_id=user_id,
        username=username,
        store=store,
        session_token=token,
    )
    assert status == 200
    assert len(calls) == before + 2

    status, _page, headers = deploy.ui_request(
        "POST", "/plan", _body({"plan": "trial"}, token), _cookie(token), store
    )
    assert status == 303
    assert dict(headers)["Location"] == "/account"
    renewed = store.plan_for(user_id)
    assert renewed.status == "trial"
    assert renewed.expired is False
    renewed_window = _trial_window(renewed.trial_ends)
    assert timedelta(days=6, hours=23) < renewed_window < timedelta(days=7, minutes=1)


def test_expired_trial_is_inactive(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = _store(tmp_path)
    site = _site(tmp_path, monkeypatch)
    token = store.register("ada", PASSWORD, PASSWORD)
    user_id, username = _user(store, token)
    ended = "2000-01-01 00:00:00 UTC"
    connection = sqlite3.connect(store.path)
    connection.execute(
        "UPDATE users SET trial_ends = ? WHERE id = ?",
        (ended, user_id),
    )
    connection.commit()
    connection.close()

    plan = store.plan_for(user_id)
    assert plan.status == "inactive"
    assert plan.expired is True
    assert plan.trial_ends == ended
    assert store.can_deploy(user_id) is False
    status, page, _headers = deploy.ui_request(
        "GET", "/account", "", _cookie(token), store
    )
    assert _plan_text(page) == accounts.plan_label(plan)

    def fake_deploy(_folder: Path, **_kwargs: object) -> str:
        raise AssertionError("expired trial must not deploy")

    monkeypatch.setattr(deploy, "deploy", fake_deploy)
    status, page = deploy.form_response(
        "POST",
        _body({"folder": str(site)}, token),
        user_id=user_id,
        username=username,
        store=store,
        session_token=token,
    )
    assert status == 400
    assert page.split('id="plan-block">', 1)[1].split("</p>", 1)[0] == (
        accounts.INACTIVE_MESSAGE
    )


def test_plan_choice_must_be_known(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("CLOUDEASE_PLAN_OVERRIDE", "1")
    store = _store(tmp_path)
    token = store.register("ada", PASSWORD, PASSWORD)
    user_id, _username = _user(store, token)
    before = store.plan_for(user_id)
    status, page, _headers = deploy.ui_request(
        "POST", "/plan", _body({"plan": "paid"}, token), _cookie(token), store
    )
    assert status == 400
    assert page.split("<p>", 3)[3].split("</p>", 1)[0] == (
        "Plan must be trial, active, or inactive."
    )
    assert store.plan_for(user_id) == before
    status, page, _headers = deploy.ui_request(
        "GET", "/plan", "", _cookie(token), store
    )
    assert status == 404
    assert page.split("<p>", 1)[1].split("</p>", 1)[0] == "Not found."


def test_anonymous_plan_post_asks_for_login(tmp_path: Path) -> None:
    store = _store(tmp_path)
    status, page, headers = deploy.ui_request(
        "POST", "/plan", _body({"plan": "active"}), None, store
    )
    assert status == 200
    assert headers == []
    assert _message(page) == "Log in to see your account."


def test_cli_does_not_open_the_account_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    site = tmp_path / "notes"
    site.mkdir()
    calls: list[Path] = []

    def boom() -> Path:
        raise AssertionError("account file should stay closed")

    def fake_deploy(folder: Path, **_kwargs: object) -> str:
        calls.append(folder)
        return DEPLOY_URL

    monkeypatch.setattr(deploy, "default_db_path", boom)
    monkeypatch.setattr(deploy, "deploy", fake_deploy)
    assert deploy.main([str(site)]) == 0
    assert calls == [site]


def test_old_user_rows_start_a_trial(tmp_path: Path) -> None:
    path = tmp_path / "accounts.sqlite"
    connection = sqlite3.connect(path)
    connection.execute(
        """
        CREATE TABLE users (
            id INTEGER PRIMARY KEY,
            username TEXT NOT NULL UNIQUE,
            salt TEXT NOT NULL,
            password_hash TEXT NOT NULL
        )
        """
    )
    connection.execute(
        """
        INSERT INTO users (username, salt, password_hash)
        VALUES ('ada', 'aa', 'bb')
        """
    )
    connection.commit()
    connection.close()
    store = accounts.AccountStore(path)
    plan = store.plan_for(1)
    assert plan.status == "trial"
    assert plan.expired is False
    assert store.stripe_ids(1) == ("", "")
    window = _trial_window(plan.trial_ends)
    assert timedelta(days=6, hours=23) < window < timedelta(days=7, minutes=1)


def test_destroy_button_removes_the_saved_site(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = _store(tmp_path)
    site = _site(tmp_path, monkeypatch)
    token = store.register("ada", PASSWORD, PASSWORD)
    user_id, _username = _user(store, token)
    bea = store.register("bea", PASSWORD, PASSWORD)
    calls: list[dict[str, object]] = []

    def fake_destroy(folder: Path, **kwargs: object) -> None:
        calls.append({"folder": folder, **kwargs})

    monkeypatch.setattr(deploy, "destroy", fake_destroy)
    store.record_deploy(
        user_id,
        "notes",
        os.path.realpath(site),
        DEPLOY_URL,
        role_arn=ROLE,
        external_id="ext-id",
    )
    status, page, _headers = deploy.ui_request(
        "GET", "/account", "", _cookie(token), store
    )
    item = _site_item(page)
    assert item.split('type="submit">', 1)[1].split("</button>", 1)[0] == "Redeploy"
    assert '<button type="submit">Destroy</button>' in item
    deploy_id = item.split('name="deploy_id" value="', 1)[1].split('"', 1)[0]

    status, page, _headers = deploy.ui_request(
        "POST",
        "/destroy",
        _body({"deploy_id": deploy_id}, token),
        _cookie(token),
        store,
    )
    assert status == 200
    assert calls == []
    assert page.split('id="confirm-site">', 1)[1].split("</p>", 1)[0] == "notes"
    assert "Delete this deployment" in page
    assert store.list_deploys(user_id)

    status, page, _headers = deploy.ui_request(
        "POST",
        "/destroy",
        _body({"deploy_id": deploy_id, "confirm": "yes"}, token),
        _cookie(token),
        store,
    )
    assert status == 200
    assert page.split("<p>", 3)[3].split("</p>", 1)[0] == "Removed the deployment."
    assert "No sites yet." in page
    assert calls == [
        {
            "folder": Path(os.path.realpath(site)),
            "role_arn": ROLE,
            "external_id": "ext-id",
        }
    ]
    assert store.list_deploys(user_id) == []

    store.record_deploy(
        user_id,
        "notes",
        os.path.realpath(site),
        DEPLOY_URL,
        role_arn=ROLE,
        external_id="ext-id",
    )
    saved_id = store.list_deploys(user_id)[0].id

    def fail_destroy(_folder: Path, **_kwargs: object) -> None:
        raise deploy.DeployError("still in use")

    monkeypatch.setattr(deploy, "destroy", fail_destroy)
    status, page, _headers = deploy.ui_request(
        "POST",
        "/destroy",
        _body({"deploy_id": str(saved_id), "confirm": "yes"}, token),
        _cookie(token),
        store,
    )
    assert status == 400
    assert "still in use" in page
    assert store.list_deploys(user_id)[0].id == saved_id

    status, page, _headers = deploy.ui_request(
        "POST",
        "/destroy",
        _body({"deploy_id": str(saved_id)}, bea),
        _cookie(bea),
        store,
    )
    assert status == 400
    assert page.split("<p>", 3)[3].split("</p>", 1)[0] == "Site was not found."
    assert store.list_deploys(user_id)[0].id == saved_id

    store.record_deploy(user_id, "etc", "/etc", DEPLOY_URL, role_arn=ROLE)
    outside_id = next(
        row.id for row in store.list_deploys(user_id) if row.site_name == "etc"
    )
    status, page, _headers = deploy.ui_request(
        "POST",
        "/destroy",
        _body({"deploy_id": str(outside_id)}, token),
        _cookie(token),
        store,
    )
    assert status == 400
    assert "home directory" in page
    assert len(calls) == 1

    store.set_plan(user_id, "inactive")
    status, page, _headers = deploy.ui_request(
        "GET", "/account", "", _cookie(token), store
    )
    assert '<button type="submit" disabled>Redeploy</button>' in page
    assert '<button type="submit">Destroy</button>' in page
    monkeypatch.setattr(deploy, "destroy", fake_destroy)
    status, page, _headers = deploy.ui_request(
        "POST",
        "/destroy",
        _body({"deploy_id": str(saved_id), "confirm": "yes"}, token),
        _cookie(token),
        store,
    )
    assert status == 200
    assert page.split("<p>", 3)[3].split("</p>", 1)[0] == "Removed the deployment."
    assert len(calls) == 2
    assert store.get_deploy(user_id, saved_id) is None

    status, page, headers = deploy.ui_request(
        "POST", "/destroy", _body({"deploy_id": "1"}), None, store
    )
    assert status == 200
    assert headers == []
    assert _message(page) == "Log in to see your account."
    status, page, _headers = deploy.ui_request(
        "GET", "/destroy", "", _cookie(token), store
    )
    assert status == 404
    assert page.split("<p>", 1)[1].split("</p>", 1)[0] == "Not found."

    store.record_deploy(
        user_id, "notes", os.path.realpath(site), DEPLOY_URL, role_arn=ROLE
    )
    folder = os.path.realpath(site)
    locked_id = next(
        row.id for row in store.list_deploys(user_id) if row.folder == folder
    )
    deploy._deploy_lock.acquire()
    try:
        status, page, _headers = deploy.ui_request(
            "POST",
            "/destroy",
            _body({"deploy_id": str(locked_id), "confirm": "yes"}, token),
            _cookie(token),
            store,
        )
        assert status == 409
        assert deploy._DEPLOY_BUSY in page
        assert len(calls) == 2
    finally:
        deploy._deploy_lock.release()


def test_session_expires_and_cookie_sets_max_age(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = _store(tmp_path)
    assert (store.path.stat().st_mode & 0o777) == 0o600
    assert (store.path.parent.stat().st_mode & 0o777) == 0o700
    store.register("ada", PASSWORD, PASSWORD)
    status, _page, headers = deploy.ui_request(
        "POST",
        "/login",
        _body({"username": "ada", "password": PASSWORD}),
        None,
        store,
    )
    assert status == 303
    cookie = dict(headers)["Set-Cookie"]
    assert "Max-Age=86400" in cookie
    assert "HttpOnly" in cookie
    assert "SameSite=Lax" in cookie
    assert "Secure" not in cookie
    fresh = cookie.split(";", 1)[0].split("=", 1)[1]
    assert store.user_for_token(fresh) == _user(store, fresh)

    connection = sqlite3.connect(store.path)
    connection.execute("UPDATE sessions SET expires_at = ''")
    connection.commit()
    connection.close()
    assert store.user_for_token(fresh) is None
    status, page, _headers = deploy.ui_request(
        "GET", "/account", "", _cookie(fresh), store
    )
    assert status == 200
    assert _message(page) == "Log in to see your account."

    monkeypatch.setenv("CLOUDEASE_SESSION_HOURS", "nope")
    assert accounts.session_hours() == 24
    assert "Max-Age=86400" in accounts.set_cookie_header("token")
    monkeypatch.setenv("CLOUDEASE_SESSION_HOURS", "48")
    assert accounts.session_hours() == 48
    assert "Max-Age=172800" in accounts.set_cookie_header("token")
    later = store.login("ada", PASSWORD)
    connection = sqlite3.connect(store.path)
    row = connection.execute(
        "SELECT expires_at FROM sessions WHERE token_hash = ?",
        (accounts._token_hash(later),),
    ).fetchone()
    connection.close()
    assert row is not None
    window = _trial_window(str(row[0]))
    assert timedelta(hours=47) < window < timedelta(hours=48, minutes=1)


def test_csrf_blocks_plan_changes_and_logout(tmp_path: Path) -> None:
    store = _store(tmp_path)
    token = store.register("ada", PASSWORD, PASSWORD)
    user_id, _username = _user(store, token)
    before = store.plan_for(user_id)
    status, page, _headers = deploy.ui_request(
        "POST",
        "/plan",
        urlencode({"plan": "inactive"}),
        _cookie(token),
        store,
    )
    assert status == 403
    assert accounts.CSRF_EXPIRED in page
    assert store.plan_for(user_id) == before
    status, _page, _headers = deploy.ui_request(
        "POST", "/logout", "", _cookie(token), store
    )
    assert status == 403
    assert store.user_for_token(token) is not None

    foreign = accounts.issue_csrf("other-session")
    status, page, _headers = deploy.ui_request(
        "POST",
        "/plan",
        urlencode({"plan": "inactive", accounts.CSRF_FIELD: foreign}),
        _cookie(token),
        store,
    )
    assert status == 403
    assert store.plan_for(user_id) == before
    minted = accounts.issue_csrf(token, now=0)
    assert accounts.csrf_valid(token, minted, now=0)
    assert not accounts.csrf_valid(token, minted, now=accounts.session_max_age() + 5)
    assert not accounts.csrf_valid("other-session", minted, now=0)


def test_active_plan_requires_the_local_override(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = _store(tmp_path)
    token = store.register("ada", PASSWORD, PASSWORD)
    user_id, _username = _user(store, token)
    status, page, _headers = deploy.ui_request(
        "POST",
        "/plan",
        _body({"plan": "active"}, token),
        _cookie(token),
        store,
    )
    assert status == 403
    assert page.split("<p>", 3)[3].split("</p>", 1)[0] == accounts.PLAN_OVERRIDE_DENIED
    assert store.plan_for(user_id).status == "trial"
    status, page, _headers = deploy.ui_request(
        "GET", "/account", "", _cookie(token), store
    )
    assert 'name="plan" value="active"' not in page

    monkeypatch.setenv("CLOUDEASE_PLAN_OVERRIDE", "true")
    status, page, _headers = deploy.ui_request(
        "GET", "/account", "", _cookie(token), store
    )
    assert 'name="plan" value="active"' in page
    assert ">Subscribe</button>" not in page
    assert "Plan override is on. Active does not charge a card." in page
    status, _page, headers = deploy.ui_request(
        "POST",
        "/plan",
        _body({"plan": "active"}, token),
        _cookie(token),
        store,
    )
    assert status == 303
    assert dict(headers)["Location"] == "/account"
    assert store.plan_for(user_id).status == "active"


def test_attempt_limit_expires(tmp_path: Path) -> None:
    store = _store(tmp_path)
    for offset in range(accounts.ATTEMPT_LIMIT):
        store.note_attempt("login-user", "ada", now=float(offset))
    assert store.attempts_limited("login-user", "ada", now=100)
    assert not store.attempts_limited(
        "login-user", "ada", now=accounts.ATTEMPT_WINDOW + 5
    )
    store.clear_attempts("login-user", "ada")
    assert not store.attempts_limited("login-user", "ada", now=100)


def test_password_reset_is_single_use(tmp_path: Path) -> None:
    store = _store(tmp_path)
    token = store.register("ada", PASSWORD, PASSWORD, email="Ada@Example.com")
    user_id, _username = store.user_for_token(token)
    assert store.email_is_verified(user_id) is False
    with pytest.raises(
        accounts.AccountError, match="Verify your email before you reset"
    ):
        store.start_email_reset("ada@example.com")
    with sqlite3.connect(store.path) as connection:
        count = connection.execute("SELECT COUNT(*) FROM password_resets").fetchone()
    assert count is not None
    assert int(count[0]) == 0
    raw = "reset-token"
    with sqlite3.connect(store.path) as connection:
        connection.execute(
            """
            INSERT INTO password_resets (user_id, token_hash, expires_at, used)
            VALUES (?, ?, '2999-01-01 00:00:00 UTC', 0)
            """,
            (user_id, accounts._token_hash(raw)),
        )
    with pytest.raises(accounts.AccountError, match="invalid or expired"):
        store.reset_password(raw, "new-password", "new-password")
    with sqlite3.connect(store.path) as connection:
        connection.execute("DELETE FROM password_resets WHERE user_id = ?", (user_id,))
    verify = store.start_email_verification(user_id)
    assert verify is not None
    with sqlite3.connect(store.path) as connection:
        expires = connection.execute(
            "SELECT expires_at FROM email_verifications"
        ).fetchone()
    assert expires is not None
    when = datetime.strptime(expires[0], "%Y-%m-%d %H:%M:%S UTC").replace(tzinfo=UTC)
    window = when - datetime.now(UTC)
    assert timedelta(hours=23) < window < timedelta(hours=24, minutes=1)
    store.confirm_email(verify)
    assert store.email_is_verified(user_id) is True
    assert store.start_email_reset("nobody@example.com") is None
    reset = store.start_email_reset("ada@example.com")
    assert reset is not None
    with sqlite3.connect(store.path) as connection:
        row = connection.execute(
            "SELECT token_hash, used FROM password_resets"
        ).fetchone()
    assert row is not None
    assert row[0] == accounts._token_hash(reset)
    assert int(row[1]) == 0
    with pytest.raises(accounts.AccountError, match="do not match"):
        store.reset_password(reset, "new-password", "other-password")
    with pytest.raises(accounts.AccountError, match="at least 8"):
        store.reset_password(reset, "short", "short")
    store.reset_password(reset, "new-password", "new-password")
    assert store.user_for_token(token) is None
    with pytest.raises(accounts.AccountError, match="invalid or expired"):
        store.reset_password(reset, "another-password", "another-password")
    fresh = store.login("ada", "new-password")
    assert store.user_for_token(fresh) is not None
    with pytest.raises(accounts.AccountError):
        store.login("ada", PASSWORD)


def test_shared_email_reset_uses_the_verified_account(tmp_path: Path) -> None:
    store = _store(tmp_path)
    token = store.register("ada", PASSWORD, PASSWORD, email="ada@example.com")
    user_id, _username = store.user_for_token(token)
    verify = store.start_email_verification(user_id)
    assert verify is not None
    store.confirm_email(verify)
    with sqlite3.connect(store.path) as connection:
        connection.execute(
            """
            INSERT INTO users (username, salt, password_hash, email, email_verified)
            SELECT 'bea', salt, password_hash, email, 0 FROM users WHERE id = ?
            """,
            (user_id,),
        )
    reset = store.start_email_reset("ada@example.com")
    assert reset is not None
    with sqlite3.connect(store.path) as connection:
        owner = connection.execute("SELECT user_id FROM password_resets").fetchone()
    assert owner is not None
    assert int(owner[0]) == user_id


def test_existing_accounts_stay_verified(tmp_path: Path) -> None:
    path = tmp_path / "accounts.sqlite"
    with sqlite3.connect(path) as connection:
        connection.execute(
            """
            CREATE TABLE users (
                id INTEGER PRIMARY KEY,
                username TEXT NOT NULL UNIQUE,
                salt TEXT NOT NULL,
                password_hash TEXT NOT NULL,
                plan TEXT NOT NULL DEFAULT 'trial',
                trial_ends TEXT NOT NULL DEFAULT '',
                stripe_customer_id TEXT NOT NULL DEFAULT '',
                stripe_subscription_id TEXT NOT NULL DEFAULT '',
                email TEXT NOT NULL DEFAULT '',
                billing_grace_until TEXT NOT NULL DEFAULT ''
            )
            """
        )
        connection.execute(
            """
            INSERT INTO users (username, salt, password_hash, email)
            VALUES ('ada', 'aa', 'bb', 'ada@example.com')
            """
        )
    store = accounts.AccountStore(path)
    ada = store.find_user_id("ada")
    assert ada is not None
    assert store.email_is_verified(ada) is True
    assert store.start_email_reset("ada@example.com") is not None
    session = store.register("bea", PASSWORD, PASSWORD, email="bea@example.com")
    bea, _username = store.user_for_token(session)
    assert store.email_is_verified(bea) is False
    with pytest.raises(
        accounts.AccountError, match="Verify your email before you reset"
    ):
        store.start_email_reset("bea@example.com")
    assert store.email_is_verified(store.ensure_user("bot")) is True


def test_connection_secrets_stay_encrypted_at_rest(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("CLOUDEASE_DATA_KEY", raising=False)
    path = tmp_path / "accounts.sqlite"
    store = accounts.AccountStore(path)
    assert store.connections_sealed == 0
    session = store.register("ada", PASSWORD, PASSWORD)
    user_id, _username = store.user_for_token(session)
    external = "ext-secret-value"
    assert store.finish_connection(store.start_connection(user_id), ROLE, external) == (
        "saved"
    )
    store.add_role(user_id, "local", ROLE, external)
    with sqlite3.connect(path) as connection:
        row = connection.execute(
            "SELECT role_arn, external_id FROM connections"
        ).fetchone()
        local = connection.execute("SELECT role_arn FROM roles").fetchone()
    assert row is not None and local is not None
    assert row[0] == ROLE
    assert row[1] == external
    assert local[0] == ROLE

    key = base64.b64encode(secrets.token_bytes(32)).decode()
    monkeypatch.setenv("CLOUDEASE_DATA_KEY", key)
    sealed = accounts.AccountStore(path)
    assert sealed.connections_sealed == 1
    assert sealed.connection_secrets(user_id) == (ROLE, external)
    again = accounts.AccountStore(path)
    assert again.connections_sealed == 0
    assert again.connection_secrets(user_id) == (ROLE, external)
    sealed.add_role(user_id, "later", ROLE, external)
    with sqlite3.connect(path) as connection:
        row = connection.execute(
            "SELECT role_arn, external_id FROM connections WHERE role_arn != ''"
        ).fetchone()
        local = connection.execute("SELECT role_arn FROM roles").fetchone()
    assert row is not None and local is not None
    assert str(row[0]).startswith("enc1:")
    assert ROLE not in str(row[0])
    assert external not in str(row[1])
    assert local[0] == ROLE
    saved_role, saved_external = str(row[0]), str(row[1])

    monkeypatch.setenv(
        "CLOUDEASE_DATA_KEY", base64.b64encode(secrets.token_bytes(32)).decode()
    )
    broken = accounts.AccountStore(path)
    assert broken.connections_sealed == 0
    assert broken.connection_secrets(user_id) is None
    with sqlite3.connect(path) as connection:
        row = connection.execute(
            "SELECT role_arn, external_id FROM connections WHERE role_arn != ''"
        ).fetchone()
    assert row is not None
    assert row[0] == saved_role
    assert row[1] == saved_external
    broken.disconnect_aws(user_id)
    with sqlite3.connect(path) as connection:
        blanks = connection.execute(
            "SELECT role_arn, external_id FROM connections"
        ).fetchall()
    assert blanks
    assert all(role == "" and other == "" for role, other in blanks)
