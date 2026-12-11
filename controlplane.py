"""Hosted CloudEase control plane.

A Cloudflare Worker proxies to this process. The process signs customers in,
stores an AWS connection, and calls the existing deploy and billing modules.
Local ``python deploy.py`` and ``--ui`` do not import this module.
"""

from __future__ import annotations

import base64
import html
import io
import json
import os
import re
import secrets
import shutil
import sqlite3
import stat
import subprocess
import sys
import tempfile
import threading
import zipfile
import zlib
from collections.abc import Callable
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, quote, unquote, urlencode, urlsplit, urlunsplit

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

import billing
import controlstate
import deploy
from accounts import (
    CSRF_EXPIRED,
    INACTIVE_MESSAGE,
    LOGIN_USER_LIMIT,
    PLAN_OVERRIDE_DENIED,
    AccountError,
    AccountStore,
    HostedJob,
    HostedSite,
    _data_key,
    clear_cookie_header,
    cookie_token,
    csrf_input,
    csrf_valid,
    login_page,
    plan_label,
    plan_override_enabled,
    register_page,
    require_email,
    reset_csrf,
    set_cookie_header,
    use_csrf,
)

HOST = "127.0.0.1"
PORT = 8766
UPLOAD_LIMIT = 20_000_000
MAX_BODY = UPLOAD_LIMIT + 1_000_000
CONNECT_TEMPLATE_KEY = "templates/cloudease-connect.json"
CONNECT_TEMPLATE_TTL = 7 * 24 * 60 * 60
CONNECT_ROLE_PREFIX = "CloudEaseDeploy-"
OPERATOR_NOTE = "The operator has not published the deployer role."
TEMPLATE_NOTE = "The operator has not published the connect template."
BUSY = (
    "A deploy is already waiting for this account. "
    "Refreshing the page does not cancel it."
)
WAIT_MESSAGE = "Please wait a few minutes before trying again."
RESET_SENT = "If that email is on an account, we sent a reset link."
RESET_BAD = "That reset link is invalid or expired."
VERIFY_BAD = "That verification link is invalid or expired."
VERIFY_MESSAGE = "Verify your email before you deploy."
CONNECT_BEFORE_DEPLOY = "Connect AWS before you deploy."
SETUP_BEFORE_DEPLOY = "Verify your email and connect AWS before you deploy."
VERIFY_RESENT = "We sent another verification email."
LOGIN_MAIL_NOTE = "Didn't get the email? Check spam or request again."
DELETE_SITES = "Destroy your sites before deleting the account."
DELETE_PLAN = "Cancel the subscription in Manage billing before deleting the account."
DELETE_BUSY = "Wait until the current deploy or destroy finishes."
DELETE_CONFIRM = "Type delete to confirm."
_MAIL_HEADER = "X-CloudEase-Mail"
_GIT_HOSTS = frozenset({"github.com", "www.github.com", "gitlab.com", "www.gitlab.com"})
_BUCKET_NAME = re.compile(r"^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$")
_JOB_ID = re.compile(r"[A-Za-z0-9_-]{8,}")
_DISPOSITION_NAME = re.compile(r"""name="([^"]*)\"""")
_DISPOSITION_FILE = re.compile(r"""filename="([^"]*)\"""")
_FILENAME_STAR = re.compile(r"""filename\*\s*=\s*([^;]+)""", re.IGNORECASE)
_SKIP_UPLOAD = frozenset({".cloudease.json", ".cloudease.lock"})
_EMPTY_UPLOAD = "Upload a folder, a .zip file, or paste a Git URL."
_ZIP_NOTE = (
    "On a phone or iPad, upload a .zip. "
    "The folder picker does not work on iOS or iPadOS."
)
_ZIP_READ_ERRORS = (
    zipfile.BadZipFile,
    zipfile.LargeZipFile,
    RuntimeError,
    ValueError,
    EOFError,
    OSError,
    zlib.error,
)


class ControlError(Exception):
    """A hosted request that should be shown to the customer."""


class Job:
    def __init__(self, job_id: str, user_id: int, kind: str = "deploy") -> None:
        self.id = job_id
        self.user_id = user_id
        self.kind = kind
        self.status = "running"
        self.url = ""
        self.message = ""
        self.lines: list[str] = []
        self.store: AccountStore | None = None
        self.site_id = 0
        self.waf = True
        self.domain = ""
        self.refresh = False


_jobs_lock = threading.Lock()
_jobs: dict[str, Job] = {}
_running: dict[int, str] = {}
_waiting: dict[int, tuple[str, Callable[[str], None]]] = {}


def spawn(fn: Callable[[], None]) -> None:
    """Start work. Tests replace this with a call that runs immediately."""
    threading.Thread(target=fn, daemon=True).start()


def db_path() -> Path:
    raw = os.environ.get("CLOUDEASE_CONTROL_DB", "").strip()
    if raw:
        return Path(raw).expanduser()
    return Path.home() / ".cloudease" / "control.sqlite"


def sites_root_for(store: AccountStore) -> Path:
    root = store.path.parent / "sites"
    root.mkdir(parents=True, exist_ok=True)
    return root


HOSTED_ORIGIN = "https://cloudease-control-plane.cloudease.workers.dev"
MARKETING_ORIGIN = "https://cloudease.us"


def _nav_handoff(on: bool) -> str:
    """Marketing URL that records the header flag, then returns here."""
    target = HOSTED_ORIGIN + ("/" if on else "/login")
    path = "/nav/on" if on else "/nav/off"
    return f"{MARKETING_ORIGIN}{path}?{urlencode({'next': target})}"


def _https_origin(raw: str) -> str | None:
    parts = urlsplit(raw.strip())
    if parts.scheme != "https" or not parts.netloc:
        return None
    if parts.username or parts.password or parts.query or parts.fragment:
        return None
    if parts.path not in ("", "/"):
        return None
    return "https://" + parts.netloc


def public_base() -> str:
    for name in ("CLOUDEASE_PUBLIC_URL", "CLOUDEASE_CONTROL_PLANE_URL"):
        origin = _https_origin(os.environ.get(name, ""))
        if origin:
            return origin
    return HOSTED_ORIGIN


def deployer_role() -> str | None:
    try:
        return deploy.hosted_deployer_role_arn()
    except deploy.DeployError:
        return None


def _caller_is_role(caller_arn: str, role_arn: str) -> bool:
    """True when the caller is the role or a session assumed from it."""
    if caller_arn == role_arn:
        return True
    role_match = re.fullmatch(r"arn:aws:iam::(\d{12}):role/(.+)", role_arn)
    assumed_match = re.fullmatch(
        r"arn:aws:sts::(\d{12}):assumed-role/([^/]+)/.+", caller_arn
    )
    if role_match is None or assumed_match is None:
        return False
    role_name = role_match.group(2).split("/")[-1]
    return (
        assumed_match.group(1) == role_match.group(1)
        and assumed_match.group(2) == role_name
    )


def operator_session(progress: Callable[[str], None] | None = None):
    """Session that may assume a customer role, or None on a local run.

    Local deploy and ``--ui`` do not call this. A hosted process that is not
    already ``CLOUDEASE_DEPLOYER_ROLE_ARN`` assumes that role with its own
    credentials. The customer role trusts the deployer role, not the user key.
    """
    role = deployer_role()
    if role is None:
        return None
    try:
        session = boto3.Session()
        region = session.region_name or "us-east-1"

        def identity() -> str:
            client = deploy.aws_client(
                session, "sts", region, config=deploy.CONNECT_CLIENT_CONFIG
            )
            return client.get_caller_identity()["Arn"]

        caller = deploy.call_with_backoff("GetCallerIdentity", identity, progress)
        if _caller_is_role(caller, role):
            return session
        deploy.report("assuming role", progress)
        return deploy.assume_role(session, role, None, region)
    except (deploy.DeployError, BotoCoreError, ClientError) as exc:
        detail = deploy.failure_text(exc)
        if not isinstance(exc, deploy.CONNECT_ERRORS):
            deploy.report(detail, progress)
        raise ControlError(f"Could not use the deployer role. {detail}") from exc


def _with_operator(fn, folder: Path, role_arn: str, external_id: str, **extra):
    kwargs = {"role_arn": role_arn, "external_id": external_id, **extra}
    session = operator_session(extra.get("progress"))
    if session is not None:
        kwargs["session"] = session
    return fn(folder, **kwargs)


def state_bucket() -> str | None:
    raw = os.environ.get("CLOUDEASE_STATE_BUCKET", "").strip()
    if _BUCKET_NAME.fullmatch(raw) is None or ".." in raw:
        return None
    return raw


def connect_template_url() -> str | None:
    """Presign the connect template, or None when it is not published.

    The signed URL is a credential. Do not log it.
    """
    bucket = state_bucket()
    if bucket is None:
        return None
    try:
        client = boto3.Session().client(
            "s3",
            region_name="us-east-1",
            endpoint_url="https://s3.us-east-1.amazonaws.com",
            config=Config(
                signature_version="s3v4",
                s3={"addressing_style": "path"},
            ),
        )
        signed = client.generate_presigned_url(
            "get_object",
            Params={"Bucket": bucket, "Key": CONNECT_TEMPLATE_KEY},
            ExpiresIn=CONNECT_TEMPLATE_TTL,
        )
    except (BotoCoreError, ClientError, ValueError):
        return None
    prefix = f"https://s3.us-east-1.amazonaws.com/{bucket}/{CONNECT_TEMPLATE_KEY}?"
    if not isinstance(signed, str) or not signed.startswith(prefix):
        return None
    return signed


def connect_role_name() -> str:
    """One physical role and stack name. Each launch gets a new suffix."""
    return CONNECT_ROLE_PREFIX + secrets.token_hex(4)


def connect_launch_url(token: str) -> str | None:
    """Quick-create URL, or None when the role or template is unpublished."""
    role = deployer_role()
    origin = public_base()
    template = connect_template_url()
    if not role or not origin or not token or not template:
        return None
    name = connect_role_name()
    query = urlencode(
        {
            "stackName": name,
            "templateURL": template,
            "param_DeployerRoleArn": role,
            "param_CallbackUrl": origin + "/connect/callback",
            "param_ConnectionToken": token,
            "param_RoleName": name,
        }
    )
    return (
        "https://console.aws.amazon.com/cloudformation/home"
        f"?region=us-east-1#/stacks/quickcreate?{query}"
    )


def parse_git_url(value: str) -> str:
    """Return a cleaned https GitHub or GitLab URL, or raise ControlError."""
    parts = urlsplit(value.strip())
    host = parts.hostname or ""
    path = parts.path
    if (
        parts.scheme != "https"
        or parts.username
        or parts.password
        or host not in _GIT_HOSTS
        or not path
        or path == "/"
        or "\\" in path
        or any(char.isspace() or ord(char) < 32 for char in path)
    ):
        raise ControlError("Git URL must be an https GitHub or GitLab repository.")
    return urlunsplit(("https", host, path, "", ""))


def clone_repo(url: str, dest: Path) -> None:
    """Shallow-clone one branch. Tests replace this function."""
    parsed = parse_git_url(url)
    dest.parent.mkdir(parents=True, exist_ok=True)
    try:
        subprocess.run(
            [
                "git",
                "clone",
                "--depth",
                "1",
                "--single-branch",
                parsed,
                os.fspath(dest),
            ],
            check=True,
            capture_output=True,
        )
    except (OSError, subprocess.CalledProcessError) as exc:
        raise ControlError("Could not clone that repository.") from exc
    _enforce_size(dest)


def refresh_source(folder: Path, url: str) -> None:
    """Update a saved checkout without removing CloudEase state. Tests replace this."""
    parse_git_url(url)
    if not (folder / ".git").is_dir():
        raise ControlError("Saved Git checkout is missing.")
    try:
        subprocess.run(
            ["git", "-C", os.fspath(folder), "pull", "--ff-only"],
            check=True,
            capture_output=True,
        )
    except (OSError, subprocess.CalledProcessError) as exc:
        raise ControlError("Could not update that repository.") from exc
    _enforce_size(folder)


_HSTS = "max-age=31536000; includeSubDomains"
_NOSNIFF = "nosniff"
_REFERRER = "strict-origin-when-cross-origin"
# 'self' lets login, register, and the other same-origin forms post.
# Chrome and Safari also apply form-action to the 303 and then name the
# form URL in the console. Login, register, and logout redirect to
# https://cloudease.us. Subscribe redirects to Checkout.
_CSP = (
    "default-src 'self'; style-src 'self' 'unsafe-inline'; "
    "script-src 'self'; "
    "form-action 'self' https://cloudease.us https://checkout.stripe.com; "
    "base-uri 'self'; frame-ancestors 'none'"
)
# GET-shaped pages. HEAD replays these as GET and drops the body.
# Routes that write or call Stripe stay on their real method.
_HEAD_ROUTES = frozenset(
    {
        "/",
        "/billing/cancel",
        "/connect/status",
        "/forgot",
        "/health",
        "/login",
        "/plan",
        "/register",
        "/reset",
        "/stay",
        "/upload.js",
        "/verify",
    }
)


def _request_route(path: str) -> str:
    target = path.split("?", 1)[0]
    if len(target) > 1:
        target = target.rstrip("/")
    return target or "/"


def _allows_head(route: str) -> bool:
    return route in _HEAD_ROUTES or route.startswith("/jobs/")


def _with_security(
    headers: list[tuple[str, str]],
) -> list[tuple[str, str]]:
    """Add browser headers to one hosted response. Local UI does not call this."""
    present = {name.lower() for name, _value in headers}
    extra: list[tuple[str, str]] = []
    if "strict-transport-security" not in present:
        extra.append(("Strict-Transport-Security", _HSTS))
    if "content-security-policy" not in present:
        extra.append(("Content-Security-Policy", _CSP))
    if "x-content-type-options" not in present:
        extra.append(("X-Content-Type-Options", _NOSNIFF))
    if "referrer-policy" not in present:
        extra.append(("Referrer-Policy", _REFERRER))
    return [*headers, *extra]


def control_request(
    method: str,
    path: str,
    body: bytes = b"",
    headers: dict[str, str] | None = None,
    *,
    store: AccountStore,
) -> tuple[int, str, list[tuple[str, str]]]:
    """Handle one hosted request. Tests call this instead of opening a socket."""
    csrf_token = use_csrf(store.csrf_secret)
    served = method
    route = _request_route(path)
    if method == "HEAD" and _allows_head(route):
        method = "GET"
    try:
        status, response, response_headers = _control_request(
            method, path, body, headers, store=store
        )
    finally:
        reset_csrf(csrf_token)
    if served == "HEAD" and _allows_head(route):
        response = ""
    secured = _with_security(response_headers)
    if _container_busy():
        names = {name.lower() for name, _value in secured}
        if "x-cloudease-busy" not in names:
            secured.append(("X-CloudEase-Busy", "1"))
    return status, response, secured


def _control_request(
    method: str,
    path: str,
    body: bytes = b"",
    headers: dict[str, str] | None = None,
    *,
    store: AccountStore,
) -> tuple[int, str, list[tuple[str, str]]]:
    received = headers or {}
    route = _request_route(path)
    if route == "/health":
        return _health(method, store)
    if route == "/upload.js":
        return _upload_js(method)
    if route == "/connect/callback":
        return _callback(method, body, store)
    if route == "/connect/status":
        return _connect_status(method, received, store)
    if route == "/stripe/webhook":
        return _webhook(method, body, received, store)
    if route == "/stay":
        return _stay(method)
    if route == "/":
        return _home(method, store, received)
    if route == "/register":
        return _register(method, body, received, store)
    if route == "/login":
        return _login(method, body, received, store)
    if route == "/forgot":
        return _forgot(method, body, received, store)
    if route == "/reset":
        return _reset(method, path, body, received, store)
    if route == "/verify":
        return _verify(method, path, body, received, store)
    if route == "/verify/resend":
        return _verify_resend(method, body, received, store)
    if route == "/logout":
        return _logout(method, body, received, store)
    if route == "/disconnect":
        return _disconnect(method, body, received, store)
    if route == "/account/delete":
        return _delete_account(method, body, received, store)
    if route == "/plan":
        return _plan(method, body, received, store)
    if route == "/billing/checkout":
        return _checkout(method, body, received, store)
    if route == "/billing/return":
        return _billing_return(method, path, received, store)
    if route == "/billing/cancel":
        return _billing_cancel(method, received, store)
    if route == "/billing/portal":
        return _portal(method, received, store)
    if route == "/deploy":
        return _deploy(method, body, received, store)
    if route == "/redeploy":
        return _redeploy(method, body, received, store)
    if route == "/destroy":
        return _destroy(method, body, received, store)
    if route.startswith("/jobs/"):
        return _job(method, route[len("/jobs/") :], received, store)
    if route == "/bot" or route.startswith("/bot/"):
        return _bot(method, route, body, received, store)
    return _missing()


def listen_address() -> tuple[str, int]:
    raw = os.environ.get("PORT", "").strip()
    if not raw:
        return HOST, PORT
    try:
        port = int(raw)
    except ValueError as exc:
        raise SystemExit("PORT must be a TCP port.") from exc
    if port < 1 or port > 65535:
        raise SystemExit("PORT must be a TCP port.")
    return "0.0.0.0", port


class ControlServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = False
    block_on_close = False
    store: AccountStore


def make_server(
    store: AccountStore,
    host: str = HOST,
    port: int = PORT,
) -> ControlServer:
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.0"

        def do_GET(self) -> None:
            self._handle("GET", b"")

        def do_HEAD(self) -> None:
            self._handle("HEAD", b"")

        def do_POST(self) -> None:
            try:
                length = int(self.headers.get("Content-Length") or "0")
            except ValueError:
                self._respond(*_html(400, _page("CloudEase", "<p>Bad request.</p>")))
                return
            if length < 0 or length > MAX_BODY:
                self._respond(
                    *_html(400, _page("CloudEase", "<p>That upload is too large.</p>"))
                )
                return
            body = self.rfile.read(length) if length else b""
            self._handle("POST", body)

        def _handle(self, method: str, body: bytes) -> None:
            server: ControlServer = self.server  # type: ignore[assignment]
            headers = {key: value for key, value in self.headers.items()}
            self._respond(
                *control_request(method, self.path, body, headers, store=server.store)
            )

        def _respond(
            self,
            status: int,
            body: str,
            headers: list[tuple[str, str]],
        ) -> None:
            head = self.command == "HEAD"
            data = b"" if head else body.encode()
            self.send_response(status)
            for key, value in headers:
                self.send_header(key, value)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            if not head:
                self.wfile.write(data)

        def log_message(self, format: str, *args: object) -> None:
            return

    server = ControlServer((host, port), Handler)
    server.store = store
    return server


def main() -> None:
    if billing.live_mode() and _data_key() is None:
        print(
            "CloudEase refusing to start without CLOUDEASE_DATA_KEY. "
            "event=data_key_missing",
            file=sys.stderr,
            flush=True,
        )
        raise SystemExit(1)
    host, port = listen_address()
    store = AccountStore(db_path())
    if _data_key() is not None:
        print(
            f"CloudEase event=connections_sealed count={store.connections_sealed}",
            file=sys.stderr,
            flush=True,
        )
    resume_hosted_jobs(store)
    # The first backup lands one watch interval after start, so /health stays
    # degraded until that upload succeeds.
    _start_state_watch()
    server = make_server(store, host, port)
    print(f"CloudEase control plane at http://{host}:{port}", flush=True)
    server.serve_forever()


def _home(
    method: str,
    store: AccountStore,
    headers: dict[str, str],
) -> tuple[int, str, list[tuple[str, str]]]:
    if method != "GET":
        return _missing()
    user_id, username, token = _session(store, headers)
    if user_id is None:
        return _html(200, _landing())
    _refresh_stripe(store, user_id)
    return _dashboard(200, store, user_id, username, token, "")


def _register(
    method: str,
    body: bytes,
    headers: dict[str, str],
    store: AccountStore,
) -> tuple[int, str, list[tuple[str, str]]]:
    if method == "GET":
        user_id, _username, _token = _session(store, headers)
        if user_id is not None:
            return _redirect("/")
        return _html(200, _hosted_register(register_page()))
    if method != "POST":
        return _missing()
    fields, _files = _form_values(body, _header(headers, "Content-Type"))
    if not csrf_valid("", fields.get("csrf", "")):
        return _html(403, _hosted_register(register_page(CSRF_EXPIRED)))
    username = fields.get("username", "")
    email = fields.get("email", "")
    try:
        token = store.register(
            username,
            fields.get("password", ""),
            fields.get("confirm", ""),
            email=require_email(email),
        )
    except AccountError as exc:
        return _html(400, _hosted_register(register_page(str(exc), username, email)))
    found = store.user_for_token(token)
    mail: list[tuple[str, str]] = []
    if found is not None:
        verify_token = store.start_email_verification(found[0])
        if verify_token:
            mail = _verify_mail(store.email_for(found[0]), verify_token)
    return _redirect(_nav_handoff(True), set_cookie_header(token, secure=True), mail)


_state_watch_started = False
_state_watch_lock = threading.Lock()


def _start_state_watch() -> None:
    """Start the backup loop once, and only when a state bucket is configured."""
    global _state_watch_started
    if not controlstate.bucket_name():
        return
    with _state_watch_lock:
        if _state_watch_started:
            return
        threading.Thread(
            target=controlstate.watch,
            name="cloudease-state",
            daemon=True,
        ).start()
        _state_watch_started = True


def _health(method: str, store: AccountStore) -> tuple[int, str, list[tuple[str, str]]]:
    if method != "GET":
        return _missing()
    database_ok = store.database_ok()
    age, backup_problem = controlstate.backup_report(store.path)
    problems: list[str] = []
    if not database_ok:
        problems.append("database")
    if backup_problem:
        problems.append(backup_problem)
    payload: dict[str, object] = {
        "status": "degraded" if problems else "ok",
        "database_ok": database_ok,
        "backup_age_seconds": age,
    }
    if problems:
        payload["reason"] = "; ".join(problems)
        return _json(503, payload)
    return _json(200, payload)


def _upload_js(method: str) -> tuple[int, str, list[tuple[str, str]]]:
    if method != "GET":
        return _missing()
    return (
        200,
        _UPLOAD_JS,
        [("Content-Type", "application/javascript; charset=utf-8")],
    )


_FAQ = '<p>Questions? See the <a href="https://cloudease.us/faq/">FAQ</a>.</p>'


def _hosted_login(
    message: str = "", username: str = "", *, mail_note: bool = False
) -> str:
    """Hosted login page. The spam note is only for a response that sent mail."""
    page = login_page(message, username)
    parts = ['<p><a href="/forgot">Forgot password</a></p>']
    if mail_note:
        parts.append(f"<p>{html.escape(LOGIN_MAIL_NOTE, quote=False)}</p>")
    parts.append(_FAQ)
    extra = "\n".join(parts)
    needle = '<p><a href="/register">Register</a></p>'
    if needle in page:
        return page.replace(needle, needle + "\n" + extra, 1)
    return page + extra


def _hosted_register(page: str) -> str:
    """Add the public FAQ link. The local register page does not get it."""
    needle = '<p><a href="/login">Log in</a></p>'
    if needle in page:
        return page.replace(needle, needle + "\n" + _FAQ, 1)
    return page + _FAQ


def _limit_key(value: str) -> str:
    return value.strip().lower()[:64]


def _client_ip(headers: dict[str, str]) -> str:
    return _header(headers, "CF-Connecting-IP").strip()[:64]


def _login_buckets(username: str, headers: dict[str, str]) -> list[tuple[str, str]]:
    buckets: list[tuple[str, str]] = []
    ip = _client_ip(headers)
    if ip:
        buckets.append(("login-ip", ip))
    buckets.append(("login-user", _limit_key(username)))
    return buckets


def _forgot_buckets(email: str, headers: dict[str, str]) -> list[tuple[str, str]]:
    buckets = [("forgot-email", _limit_key(email))]
    ip = _client_ip(headers)
    if ip:
        buckets.append(("forgot-ip", ip))
    return buckets


def _verify_buckets(user_id: int, headers: dict[str, str]) -> list[tuple[str, str]]:
    buckets = [("verify-user", str(user_id))]
    ip = _client_ip(headers)
    if ip:
        buckets.append(("verify-ip", ip))
    return buckets


def _over_limit(store: AccountStore, buckets: list[tuple[str, str]]) -> bool:
    return any(store.attempts_limited(bucket, key) for bucket, key in buckets)


def _login_lock_scope(
    store: AccountStore, buckets: list[tuple[str, str]]
) -> str | None:
    """Name the first full bucket. IP is listed before the username.

    The username bucket uses a higher limit so a few failures cannot lock
    the account from every address.
    """
    for bucket, key in buckets:
        limit = LOGIN_USER_LIMIT if bucket == "login-user" else None
        if store.attempts_limited(bucket, key, limit=limit):
            return "ip" if bucket == "login-ip" else "username"
    return None


def _note_limits(store: AccountStore, buckets: list[tuple[str, str]]) -> None:
    for bucket, key in buckets:
        store.note_attempt(bucket, key)


def _clear_limits(store: AccountStore, buckets: list[tuple[str, str]]) -> None:
    for bucket, key in buckets:
        store.clear_attempts(bucket, key)


def _login(
    method: str,
    body: bytes,
    headers: dict[str, str],
    store: AccountStore,
) -> tuple[int, str, list[tuple[str, str]]]:
    if method == "GET":
        user_id, _username, _token = _session(store, headers)
        if user_id is not None:
            return _redirect("/")
        return _html(200, _hosted_login())
    if method != "POST":
        return _missing()
    fields, _files = _form_values(body, _header(headers, "Content-Type"))
    username = fields.get("username", "")
    if not csrf_valid("", fields.get("csrf", "")):
        return _html(403, _hosted_login(CSRF_EXPIRED))
    buckets = _login_buckets(username, headers)
    scope = _login_lock_scope(store, buckets)
    if scope is not None:
        print(
            f"CloudEase event=login_locked scope={scope}",
            file=sys.stderr,
            flush=True,
        )
        return _html(429, _hosted_login(WAIT_MESSAGE, username))
    try:
        token = store.login(username, fields.get("password", ""))
    except AccountError as exc:
        _note_limits(store, buckets)
        return _html(400, _hosted_login(str(exc), username))
    _clear_limits(store, buckets)
    return _redirect(_nav_handoff(True), set_cookie_header(token, secure=True))


def _logout(
    method: str,
    body: bytes,
    headers: dict[str, str],
    store: AccountStore,
) -> tuple[int, str, list[tuple[str, str]]]:
    if method != "POST":
        return _missing()
    user_id, username, token = _session(store, headers)
    fields, _files = _form_values(body, _header(headers, "Content-Type"))
    if user_id is None:
        if not csrf_valid("", fields.get("csrf", "")):
            return _html(403, _hosted_login(CSRF_EXPIRED))
        return _html(200, _hosted_login("Log in to see your account."))
    if not csrf_valid(token, fields.get("csrf", "")):
        return _dashboard(403, store, user_id, username, token, CSRF_EXPIRED)
    store.logout(token)
    return _redirect(_nav_handoff(False), clear_cookie_header(secure=True))


def _auth_page(title: str, body: str) -> str:
    return _page(
        title,
        f"""
{_SITE_HEADER}
<main class="wrap">
{body}
</main>
{_SITE_FOOTER}
""",
    )


def _forgot_form(message: str = "", email: str = "") -> str:
    note = f"<p>{html.escape(message)}</p>" if message else ""
    value = html.escape(email, quote=True)
    return _auth_page(
        "Forgot password",
        f"""{note}
<h1>Forgot password</h1>
<form method="post" action="/forgot">
{csrf_input()}
<p><label>Email <input type="email" name="email" value="{value}" autocomplete="email"></label></p>
<p><button type="submit">Send reset link</button></p>
</form>
<p><a href="/login">Log in</a></p>
""",
    )


def _reset_mail(address: str, token: str) -> list[tuple[str, str]]:
    link = public_base() + "/reset?token=" + quote(token, safe="")
    text = (
        "Reset your CloudEase password.\n\n"
        f"{link}\n\n"
        "This link works for one hour and can be used once.\n"
        "If you did not ask for this, you can ignore this email.\n"
    )
    payload = json.dumps(
        {"kind": "reset", "to": address, "text": text},
        separators=(",", ":"),
    )
    encoded = base64.b64encode(payload.encode()).decode()
    return [(_MAIL_HEADER, encoded)]


def _verify_mail(address: str, token: str) -> list[tuple[str, str]]:
    link = public_base() + "/verify?token=" + quote(token, safe="")
    text = (
        "Verify your CloudEase email.\n\n"
        f"{link}\n\n"
        "This link works for 24 hours and can be used once.\n"
        "If you did not create a CloudEase account, you can ignore this email.\n"
    )
    payload = json.dumps(
        {"kind": "verify", "to": address, "text": text},
        separators=(",", ":"),
    )
    encoded = base64.b64encode(payload.encode()).decode()
    return [(_MAIL_HEADER, encoded)]


def _forgot(
    method: str,
    body: bytes,
    headers: dict[str, str],
    store: AccountStore,
) -> tuple[int, str, list[tuple[str, str]]]:
    if method == "GET":
        return _html(200, _forgot_form())
    if method != "POST":
        return _missing()
    fields, _files = _form_values(body, _header(headers, "Content-Type"))
    email = fields.get("email", "")
    if not csrf_valid("", fields.get("csrf", "")):
        return _html(403, _forgot_form(CSRF_EXPIRED, email))
    try:
        address = require_email(email)
    except AccountError as exc:
        return _html(400, _forgot_form(str(exc), email))
    buckets = _forgot_buckets(address, headers)
    if _over_limit(store, buckets):
        return _html(429, _forgot_form(WAIT_MESSAGE, address))
    _note_limits(store, buckets)
    try:
        reset_token = store.start_email_reset(address)
    except AccountError as exc:
        return _html(400, _forgot_form(str(exc), address))
    mail: list[tuple[str, str]] = []
    if reset_token:
        mail = _reset_mail(address, reset_token)
    return _html(200, _forgot_form(RESET_SENT, address), mail)


def _query_value(path: str, name: str) -> str:
    found = parse_qs(urlsplit(path).query, keep_blank_values=True).get(name, [])
    if not found:
        return ""
    return found[-1]


def _reset_form(token: str, message: str = "") -> str:
    note = f"<p>{html.escape(message)}</p>" if message else ""
    hidden = html.escape(token, quote=True)
    return _auth_page(
        "Reset password",
        f"""{note}
<h1>Choose a new password</h1>
<form method="post" action="/reset">
{csrf_input()}
<input type="hidden" name="token" value="{hidden}">
<p><label>Password <input type="password" name="password" autocomplete="new-password"></label></p>
<p><label>Repeat password <input type="password" name="confirm" autocomplete="new-password"></label></p>
<p><button type="submit">Save password</button></p>
</form>
""",
    )


def _reset_done() -> str:
    return _auth_page(
        "Password updated",
        """
<h1>Password updated</h1>
<p>You can log in with the new password.</p>
<p><a href="/login">Log in</a></p>
""",
    )


def _reset_bad(message: str = "") -> str:
    note = html.escape(message or RESET_BAD)
    return _auth_page(
        "Reset password",
        f"""
<p>{note}</p>
<p><a href="/forgot">Forgot password</a></p>
""",
    )


def _reset(
    method: str,
    path: str,
    body: bytes,
    headers: dict[str, str],
    store: AccountStore,
) -> tuple[int, str, list[tuple[str, str]]]:
    if method == "GET":
        token = _query_value(path, "token")
        if not token:
            return _html(400, _reset_bad())
        return _html(200, _reset_form(token))
    if method != "POST":
        return _missing()
    fields, _files = _form_values(body, _header(headers, "Content-Type"))
    token = fields.get("token", "")
    if not csrf_valid("", fields.get("csrf", "")):
        return _html(403, _reset_bad(CSRF_EXPIRED))
    try:
        store.reset_password(
            token, fields.get("password", ""), fields.get("confirm", "")
        )
    except AccountError as exc:
        if str(exc) == RESET_BAD:
            return _html(400, _reset_bad())
        return _html(400, _reset_form(token, str(exc)))
    return _html(200, _reset_done())


def _verify_form(token: str, message: str = "") -> str:
    note = f"<p>{html.escape(message)}</p>" if message else ""
    hidden = html.escape(token, quote=True)
    return _auth_page(
        "Verify email",
        f"""{note}
<h1>Verify your email</h1>
<form method="post" action="/verify">
{csrf_input()}
<input type="hidden" name="token" value="{hidden}">
<p><button type="submit">Verify email</button></p>
</form>
""",
    )


def _verify_done() -> str:
    return _auth_page(
        "Email verified",
        """
<h1>Email verified</h1>
<p>You can deploy now.</p>
<p><a href="/">Your sites</a></p>
<p><a href="/login">Log in</a></p>
""",
    )


def _verify_bad(message: str = "") -> str:
    note = html.escape(message or VERIFY_BAD)
    return _auth_page(
        "Verify email",
        f"""
<p>{note}</p>
<p><a href="/login">Log in</a></p>
""",
    )


def _verify(
    method: str,
    path: str,
    body: bytes,
    headers: dict[str, str],
    store: AccountStore,
) -> tuple[int, str, list[tuple[str, str]]]:
    if method == "GET":
        token = _query_value(path, "token")
        if not token:
            return _html(400, _verify_bad())
        return _html(200, _verify_form(token))
    if method != "POST":
        return _missing()
    fields, _files = _form_values(body, _header(headers, "Content-Type"))
    token = fields.get("token", "")
    if not csrf_valid("", fields.get("csrf", "")):
        return _html(403, _verify_bad(CSRF_EXPIRED))
    try:
        store.confirm_email(token)
    except AccountError as exc:
        if str(exc) == VERIFY_BAD:
            return _html(400, _verify_bad())
        return _html(400, _verify_form(token, str(exc)))
    return _html(200, _verify_done())


def _verify_resend(
    method: str,
    body: bytes,
    headers: dict[str, str],
    store: AccountStore,
) -> tuple[int, str, list[tuple[str, str]]]:
    if method != "POST":
        return _missing()
    user_id, username, token = _session(store, headers)
    fields, _files = _form_values(body, _header(headers, "Content-Type"))
    if user_id is None:
        if not csrf_valid("", fields.get("csrf", "")):
            return _html(403, _hosted_login(CSRF_EXPIRED))
        return _html(200, _hosted_login("Log in to see your account."))
    if not csrf_valid(token, fields.get("csrf", "")):
        return _dashboard(403, store, user_id, username, token, CSRF_EXPIRED)
    if store.email_is_verified(user_id):
        return _redirect("/")
    buckets = _verify_buckets(user_id, headers)
    if _over_limit(store, buckets):
        return _dashboard(429, store, user_id, username, token, WAIT_MESSAGE)
    _note_limits(store, buckets)
    verify_token = store.start_email_verification(user_id)
    mail: list[tuple[str, str]] = []
    if verify_token:
        mail = _verify_mail(store.email_for(user_id), verify_token)
    return _dashboard(200, store, user_id, username, token, VERIFY_RESENT, mail)


def _disconnect(
    method: str,
    body: bytes,
    headers: dict[str, str],
    store: AccountStore,
) -> tuple[int, str, list[tuple[str, str]]]:
    if method != "POST":
        return _missing()
    user_id, username, token = _session(store, headers)
    fields, _files = _form_values(body, _header(headers, "Content-Type"))
    if user_id is None:
        if not csrf_valid("", fields.get("csrf", "")):
            return _html(403, _hosted_login(CSRF_EXPIRED))
        return _html(200, _hosted_login("Log in to see your account."))
    if not csrf_valid(token, fields.get("csrf", "")):
        return _dashboard(403, store, user_id, username, token, CSRF_EXPIRED)
    store.disconnect_aws(user_id)
    return _redirect("/")


def _account_deleted_page() -> str:
    return _page(
        "Account deleted",
        """
<main class="wrap">
<h1>Account deleted</h1>
<p>Your login and saved connection are gone.</p>
<p><a href="/register">Create an account</a></p>
</main>
""",
    )


def _remove_account_files(store: AccountStore, user_id: int) -> None:
    """Remove saved site folders for this account. Skip paths outside sites/."""
    base = os.path.realpath(sites_root_for(store))
    for site in store.list_hosted_sites(user_id):
        if not site.folder:
            continue
        target = os.path.realpath(site.folder)
        if not target.startswith(base + os.sep):
            continue
        shutil.rmtree(target, ignore_errors=True)
        parent = os.path.dirname(target)
        if (
            parent.startswith(base + os.sep)
            and os.path.isdir(parent)
            and not os.listdir(parent)
        ):
            os.rmdir(parent)


def _delete_block(store: AccountStore, user_id: int) -> str:
    """Why deletion must wait. Empty when the account can be deleted."""
    if store.list_hosted_sites(user_id):
        return DELETE_SITES
    plan = store.plan_for(user_id)
    _customer, subscription = store.stripe_ids(user_id)
    if plan.status == "active" or (subscription and plan.status != "inactive"):
        return DELETE_PLAN
    with _jobs_lock:
        busy = user_id in _running or user_id in _waiting
    if busy or any(job.user_id == user_id for job in store.unfinished_hosted_jobs()):
        return DELETE_BUSY
    return ""


def _log_email(address: str) -> str:
    text = address.strip()
    if not text or any(character.isspace() for character in text) or "@" not in text:
        return ""
    return text


def _delete_account(
    method: str,
    body: bytes,
    headers: dict[str, str],
    store: AccountStore,
) -> tuple[int, str, list[tuple[str, str]]]:
    """Delete the login after the customer types delete. No Stripe or AWS call."""
    if method != "POST":
        return _missing()
    user_id, username, token = _session(store, headers)
    fields, _files = _form_values(body, _header(headers, "Content-Type"))
    if user_id is None:
        if not csrf_valid("", fields.get("csrf", "")):
            return _html(403, _hosted_login(CSRF_EXPIRED))
        return _html(200, _hosted_login("Log in to see your account."))
    if not csrf_valid(token, fields.get("csrf", "")):
        return _dashboard(403, store, user_id, username, token, CSRF_EXPIRED)
    if fields.get("confirm", "") != "delete":
        return _dashboard(400, store, user_id, username, token, DELETE_CONFIRM)
    reason = _delete_block(store, user_id)
    if reason:
        return _dashboard(400, store, user_id, username, token, reason)
    _remove_account_files(store, user_id)
    try:
        removed = store.delete_account(user_id)
    except AccountError as exc:
        return _dashboard(400, store, user_id, username, token, str(exc))
    store.clear_attempts("login-user", _limit_key(removed))
    print("CloudEase event=account_deleted", file=sys.stderr, flush=True)
    return _html(
        200,
        _account_deleted_page(),
        [("Set-Cookie", clear_cookie_header(secure=True))],
    )


def _plan(
    method: str,
    body: bytes,
    headers: dict[str, str],
    store: AccountStore,
) -> tuple[int, str, list[tuple[str, str]]]:
    if method != "POST":
        return _missing()
    user_id, username, token = _session(store, headers)
    fields, _files = _form_values(body, _header(headers, "Content-Type"))
    if user_id is None:
        if not csrf_valid("", fields.get("csrf", "")):
            return _html(403, _hosted_login(CSRF_EXPIRED))
        return _html(200, _hosted_login("Log in to see your account."))
    if not csrf_valid(token, fields.get("csrf", "")):
        return _dashboard(403, store, user_id, username, token, CSRF_EXPIRED)
    if not plan_override_enabled():
        return _dashboard(403, store, user_id, username, token, PLAN_OVERRIDE_DENIED)
    try:
        store.set_plan(user_id, fields.get("plan", ""))
    except AccountError as exc:
        return _dashboard(400, store, user_id, username, token, str(exc))
    return _redirect("/")


def _checkout(
    method: str,
    body: bytes,
    headers: dict[str, str],
    store: AccountStore,
) -> tuple[int, str, list[tuple[str, str]]]:
    if method != "POST":
        return _missing()
    user_id, username, token = _session(store, headers)
    fields, _files = _form_values(body, _header(headers, "Content-Type"))
    if user_id is None:
        if not csrf_valid("", fields.get("csrf", "")):
            return _html(403, _hosted_login(CSRF_EXPIRED))
        return _html(200, _hosted_login("Log in to see your account."))
    if not csrf_valid(token, fields.get("csrf", "")):
        return _dashboard(403, store, user_id, username, token, CSRF_EXPIRED)
    if store.plan_for(user_id).status == "active":
        return _dashboard(
            400,
            store,
            user_id,
            username,
            token,
            "This account already has an active plan.",
        )
    base = public_base()
    customer_id, _subscription_id = store.stripe_ids(user_id)
    try:
        url = billing.create_checkout(
            user_id,
            f"{base}/billing/return?session_id={{CHECKOUT_SESSION_ID}}",
            f"{base}/billing/cancel",
            email=store.email_for(user_id),
            customer_id=customer_id,
        )
    except billing.BillingError as exc:
        return _dashboard(400, store, user_id, username, token, str(exc))
    return _redirect(url)


def _billing_return(
    method: str,
    path: str,
    headers: dict[str, str],
    store: AccountStore,
) -> tuple[int, str, list[tuple[str, str]]]:
    if method != "GET":
        return _missing()
    user_id, username, token = _session(store, headers)
    if user_id is None:
        return _html(200, _hosted_login("Log in to see your account."))
    query = path.split("?", 1)[1] if "?" in path else ""
    session_id = parse_qs(query, keep_blank_values=True).get("session_id", [""])[-1]
    try:
        session = billing.retrieve_checkout(session_id)
    except billing.BillingError as exc:
        return _dashboard(400, store, user_id, username, token, str(exc))
    change = billing.change_from_checkout(session)
    if (
        change is None
        or change.user_id != str(user_id)
        or not store.user_exists(user_id)
    ):
        return _dashboard(
            400,
            store,
            user_id,
            username,
            token,
            "Checkout did not complete for this account.",
        )
    store.set_stripe_billing(
        user_id,
        customer_id=change.customer_id,
        subscription_id=change.subscription_id,
        plan=change.plan,
    )
    return _redirect("/")


def _billing_cancel(
    method: str,
    headers: dict[str, str],
    store: AccountStore,
) -> tuple[int, str, list[tuple[str, str]]]:
    if method != "GET":
        return _missing()
    user_id, _username, _token = _session(store, headers)
    if user_id is None:
        return _html(200, _hosted_login("Log in to see your account."))
    return _redirect("/")


def _portal(
    method: str,
    headers: dict[str, str],
    store: AccountStore,
) -> tuple[int, str, list[tuple[str, str]]]:
    if method != "GET":
        return _missing()
    user_id, username, token = _session(store, headers)
    if user_id is None:
        return _html(200, _hosted_login("Log in to see your account."))
    customer_id, _subscription_id = store.stripe_ids(user_id)
    if not customer_id:
        return _dashboard(
            400,
            store,
            user_id,
            username,
            token,
            "No Stripe subscription is stored for this account yet.",
        )
    try:
        url = billing.create_portal(customer_id, public_base() + "/")
    except billing.BillingError as exc:
        return _dashboard(400, store, user_id, username, token, str(exc))
    return _redirect(url)


_WEBHOOK_SIGNATURE_ERRORS = frozenset(
    {
        "Missing Stripe-Signature header.",
        "Stripe-Signature header is not valid.",
        "Stripe webhook timestamp is too old.",
        "Stripe webhook signature does not match.",
    }
)


def _webhook(
    method: str,
    body: bytes,
    headers: dict[str, str],
    store: AccountStore,
) -> tuple[int, str, list[tuple[str, str]]]:
    if method != "POST":
        return _missing()
    try:
        event = billing.verify_webhook(body, _header(headers, "Stripe-Signature"))
    except billing.BillingError as exc:
        if str(exc) in _WEBHOOK_SIGNATURE_ERRORS:
            print("CloudEase event=webhook_signature", file=sys.stderr, flush=True)
        return 400, str(exc), [("Content-Type", "text/plain; charset=utf-8")]
    try:
        _apply_stripe_event(store, event)
    except sqlite3.Error:
        return 500, "unavailable", [("Content-Type", "text/plain; charset=utf-8")]
    return 200, "ok", [("Content-Type", "text/plain; charset=utf-8")]


def _connect_status(
    method: str,
    headers: dict[str, str],
    store: AccountStore,
) -> tuple[int, str, list[tuple[str, str]]]:
    """Whether this session has finished Connect AWS. Does not mint a token."""
    if method != "GET":
        return _missing()
    user_id, _username, _token = _session(store, headers)
    if user_id is None:
        return _status_body(401, "waiting")
    state = "connected" if store.connected_account_id(user_id) else "waiting"
    return _status_body(200, state)


def _status_body(status: int, body: str) -> tuple[int, str, list[tuple[str, str]]]:
    return (
        status,
        body,
        [
            ("Content-Type", "text/plain; charset=utf-8"),
            ("Cache-Control", "no-store"),
        ],
    )


def _callback_reject(reason: str) -> tuple[int, str, list[tuple[str, str]]]:
    """Log a short reason. The token, role ARN, and external id stay out of the log."""
    print(f"CloudEase callback rejected: {reason}", file=sys.stderr, flush=True)
    return _plain(400, reason)


def _callback(
    method: str,
    body: bytes,
    store: AccountStore,
) -> tuple[int, str, list[tuple[str, str]]]:
    if method != "POST":
        return _missing()
    try:
        data = json.loads(body.decode("utf-8-sig"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return _callback_reject("invalid-json")
    if not isinstance(data, dict):
        return _callback_reject("invalid-json")
    token = data.get("token")
    role_arn = data.get("roleArn")
    external_id = data.get("externalId")
    if not all(isinstance(item, str) for item in (token, role_arn, external_id)):
        return _callback_reject("missing-fields")
    try:
        result = store.finish_connection(
            token.strip(), role_arn.strip(), external_id.strip()
        )
    except (sqlite3.Error, OSError) as exc:
        print(
            f"CloudEase callback failed: {type(exc).__name__}",
            file=sys.stderr,
            flush=True,
        )
        return _plain(500, "unavailable")
    if result not in {"saved", "replay"}:
        return _callback_reject(result)
    return _plain(200, result)


def _deploy(
    method: str,
    body: bytes,
    headers: dict[str, str],
    store: AccountStore,
) -> tuple[int, str, list[tuple[str, str]]]:
    if method != "POST":
        return _missing()
    user_id, username, token = _session(store, headers)
    try:
        fields, files = _form_values(body, _header(headers, "Content-Type"))
    except ControlError as exc:
        if user_id is None:
            return _html(400, _hosted_login(str(exc)))
        return _dashboard(400, store, user_id, username, token, str(exc))
    if user_id is None:
        if not csrf_valid("", fields.get("csrf", "")):
            return _html(403, _hosted_login(CSRF_EXPIRED))
        return _html(200, _hosted_login("Log in to see your account."))
    if not csrf_valid(token, fields.get("csrf", "")):
        return _dashboard(403, store, user_id, username, token, CSRF_EXPIRED)
    if not store.can_deploy(user_id):
        return _dashboard(400, store, user_id, username, token, INACTIVE_MESSAGE)
    if not store.email_is_verified(user_id):
        return _dashboard(400, store, user_id, username, token, VERIFY_MESSAGE)
    git_raw = fields.get("git", "").strip()
    parsed_git = ""
    if not files and git_raw:
        try:
            parsed_git = parse_git_url(git_raw)
        except ControlError as exc:
            return _dashboard(400, store, user_id, username, token, str(exc))
    if not parsed_git and not files:
        return _dashboard(
            400,
            store,
            user_id,
            username,
            token,
            _EMPTY_UPLOAD,
        )
    try:
        domain = _optional_domain(fields.get("domain", ""))
    except deploy.DeployError as exc:
        return _dashboard(400, store, user_id, username, token, str(exc))
    if store.connection_secrets(user_id) is None:
        return _dashboard(
            400,
            store,
            user_id,
            username,
            token,
            "Connect an AWS account before deploying.",
        )
    if _account_busy(user_id):
        return _dashboard(409, store, user_id, username, token, BUSY)
    try:
        site_id = _prepare_site(
            store, user_id, fields.get("name", ""), parsed_git, files
        )
    except ControlError as exc:
        return _dashboard(400, store, user_id, username, token, str(exc))
    use_waf = _form_waf(fields)
    job_id = _start_job(
        user_id,
        lambda current, site=site_id, chosen=domain, use_waf=use_waf: _run_deploy(
            store, user_id, site, current, False, domain=chosen, waf=use_waf
        ),
        store=store,
        site_id=site_id,
        waf=use_waf,
        domain=domain or "",
    )
    if job_id is None:
        return _dashboard(409, store, user_id, username, token, BUSY)
    return _redirect(f"/jobs/{job_id}")


def _redeploy(
    method: str,
    body: bytes,
    headers: dict[str, str],
    store: AccountStore,
) -> tuple[int, str, list[tuple[str, str]]]:
    if method != "POST":
        return _missing()
    user_id, username, token = _session(store, headers)
    try:
        fields, files = _form_values(body, _header(headers, "Content-Type"))
    except ControlError as exc:
        if user_id is None:
            return _html(400, _hosted_login(str(exc)))
        return _dashboard(400, store, user_id, username, token, str(exc))
    if user_id is None:
        if not csrf_valid("", fields.get("csrf", "")):
            return _html(403, _hosted_login(CSRF_EXPIRED))
        return _html(200, _hosted_login("Log in to see your account."))
    if not csrf_valid(token, fields.get("csrf", "")):
        return _dashboard(403, store, user_id, username, token, CSRF_EXPIRED)
    if not store.can_deploy(user_id):
        return _dashboard(400, store, user_id, username, token, INACTIVE_MESSAGE)
    if not store.email_is_verified(user_id):
        return _dashboard(400, store, user_id, username, token, VERIFY_MESSAGE)
    site = _owned_site(store, user_id, fields)
    if site is None:
        return _dashboard(400, store, user_id, username, token, "Site was not found.")
    try:
        domain = _optional_domain(fields.get("domain", ""))
    except deploy.DeployError as exc:
        return _dashboard(400, store, user_id, username, token, str(exc))
    if store.connection_secrets(user_id) is None:
        return _dashboard(
            400,
            store,
            user_id,
            username,
            token,
            "Connect an AWS account before deploying.",
        )
    if _account_busy(user_id):
        return _dashboard(409, store, user_id, username, token, BUSY)
    refresh = site.source_kind == "git"
    uploaded: list[tuple[str, bytes]] = []
    if site.source_kind == "upload" and files:
        try:
            uploaded = expand_upload(files)
            replace_saved_upload(_site_folder(store, site), uploaded)
        except ControlError as exc:
            return _dashboard(400, store, user_id, username, token, str(exc))
    use_waf = _form_waf(fields)
    job_id = _start_job(
        user_id,
        lambda current, site_id=site.id, pull=refresh, uploaded=uploaded, chosen=domain, use_waf=use_waf: (
            _run_deploy(
                store,
                user_id,
                site_id,
                current,
                pull,
                uploaded,
                domain=chosen,
                waf=use_waf,
            )
        ),
        store=store,
        site_id=site.id,
        waf=use_waf,
        domain=domain or "",
        refresh=refresh,
    )
    if job_id is None:
        return _dashboard(409, store, user_id, username, token, BUSY)
    return _redirect(f"/jobs/{job_id}")


def _destroy(
    method: str,
    body: bytes,
    headers: dict[str, str],
    store: AccountStore,
) -> tuple[int, str, list[tuple[str, str]]]:
    if method != "POST":
        return _missing()
    user_id, username, token = _session(store, headers)
    fields, _files = _form_values(body, _header(headers, "Content-Type"))
    if user_id is None:
        if not csrf_valid("", fields.get("csrf", "")):
            return _html(403, _hosted_login(CSRF_EXPIRED))
        return _html(200, _hosted_login("Log in to see your account."))
    if not csrf_valid(token, fields.get("csrf", "")):
        return _dashboard(403, store, user_id, username, token, CSRF_EXPIRED)
    site = _owned_site(store, user_id, fields)
    if site is None:
        return _dashboard(400, store, user_id, username, token, "Site was not found.")
    typed = fields.get("confirm", "").strip()
    if typed != site.name:
        note = "Type the site name to destroy this site." if typed else ""
        return _html(
            200,
            _confirm_page(
                token,
                site.id,
                site.name,
                _site_state(store, site),
                note,
            ),
        )
    if store.connection_secrets(user_id) is None:
        return _dashboard(
            400,
            store,
            user_id,
            username,
            token,
            "Connect an AWS account before destroying.",
        )
    if _account_busy(user_id):
        return _dashboard(409, store, user_id, username, token, BUSY)
    job_id = _start_job(
        user_id,
        lambda current, site_id=site.id: _run_destroy(store, user_id, site_id, current),
        "destroy",
        store=store,
        site_id=site.id,
    )
    if job_id is None:
        return _dashboard(409, store, user_id, username, token, BUSY)
    return _redirect(f"/jobs/{job_id}")


def _job(
    method: str,
    job_id: str,
    headers: dict[str, str],
    store: AccountStore,
) -> tuple[int, str, list[tuple[str, str]]]:
    if method != "GET":
        return _missing()
    user_id, username, token = _session(store, headers)
    if user_id is None:
        return _html(200, _hosted_login("Log in to see your account."))
    job = _job_for(user_id, job_id, store)
    if job is None:
        return _missing()
    if job.store is None:
        job.store = store
    return _html(200, _job_page(job, username, token), _progress_header(job))


def _prepare_site(
    store: AccountStore,
    user_id: int,
    name: str,
    parsed_git: str,
    files: list[tuple[str, bytes]],
) -> int:
    root = Path(tempfile.mkdtemp(prefix="site-", dir=sites_root_for(store)))
    try:
        if parsed_git:
            folder = root / "repo"
            clone_repo(parsed_git, folder)
            source_kind = "git"
            source = parsed_git
            label = name.strip() or parsed_git.rstrip("/").rsplit("/", 1)[-1]
        else:
            folder = root
            label = write_upload(expand_upload(files), folder)
            if name.strip():
                label = name.strip()
            source_kind = "upload"
            source = label
        return store.add_hosted_site(user_id, label, source_kind, source, str(folder))
    except (ControlError, AccountError, OSError):
        shutil.rmtree(root, ignore_errors=True)
        raise


def _record_progress(job_id: str, line: str) -> None:
    store: AccountStore | None = None
    with _jobs_lock:
        job = _jobs.get(job_id)
        if job is None:
            return
        job.lines.append(line)
        store = job.store
    if store is None:
        return
    try:
        store.append_hosted_job_log(job_id, line)
    except sqlite3.Error as exc:
        print(
            f"CloudEase job save failed: {type(exc).__name__}",
            file=sys.stderr,
            flush=True,
        )


def _show_role(job_id: str, role_arn: str) -> None:
    """Show the role name on the job page. ``report`` also prints, so skip it."""
    name = _role_name(role_arn)
    if not name:
        return
    stamp = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    _record_progress(job_id, f"{stamp} using role {name}")


def _error_job(job_id: str, message: str, *hidden: str, log: str | None = None) -> None:
    text = log if log is not None else f"error: {deploy.redact_text(message, *hidden)}"
    deploy.report(text, lambda line: _record_progress(job_id, line))
    _finish_job(job_id, "error", "", message)


def _run_deploy(
    store: AccountStore,
    user_id: int,
    site_id: int,
    job_id: str,
    refresh: bool,
    uploaded: list[tuple[str, bytes]] | None = None,
    domain: str | None = None,
    waf: bool = True,
) -> None:
    def record(line: str) -> None:
        _record_progress(job_id, line)

    if not store.can_deploy(user_id):
        _error_job(job_id, INACTIVE_MESSAGE)
        return
    if not store.email_is_verified(user_id):
        _error_job(job_id, VERIFY_MESSAGE)
        return
    site = store.get_hosted_site(user_id, site_id)
    secrets = store.connection_secrets(user_id)
    if site is None or secrets is None:
        _error_job(job_id, "Connect an AWS account before deploying.")
        return
    base = os.path.realpath(sites_root_for(store))
    target = os.path.realpath(site.folder)
    if not target.startswith(base + os.sep):
        _error_job(job_id, "Saved site folder is not available.")
        return
    folder = Path(target)
    hidden = (secrets[0], secrets[1])
    try:
        if uploaded and site.source_kind == "upload":
            replace_saved_upload(folder, uploaded)
            deploy.report(f"replaced saved site files ({len(uploaded)})", record)
        deploy.report("starting deploy", record)
        _show_role(job_id, secrets[0])
        if refresh and site.source_kind == "git":
            refresh_source(folder, site.source)
        if not store.can_deploy(user_id):
            _error_job(job_id, INACTIVE_MESSAGE)
            return
        url = _with_operator(
            deploy.deploy,
            folder,
            secrets[0],
            secrets[1],
            waf=waf,
            drop_web_acl=not waf,
            progress=record,
            domain=domain,
        )
    except deploy.DeployError as exc:
        _error_job(job_id, str(exc), log=deploy.public_failure(exc, *hidden))
        return
    except ControlError as exc:
        _error_job(job_id, str(exc), log=deploy.public_failure(exc, *hidden))
        return
    except (BotoCoreError, ClientError, OSError) as exc:
        reason = deploy.public_failure(exc, *hidden)
        _error_job(job_id, reason, log=reason)
        return
    saved = deploy.load_state(folder)
    store.set_hosted_site_url(user_id, site_id, url)
    store.set_hosted_site_certificate(
        user_id,
        site_id,
        saved.get("domain", ""),
        saved.get("certificate_arn", ""),
    )
    deploy.report("done", record)
    _finish_job(job_id, "done", url, "")


def _run_destroy(
    store: AccountStore,
    user_id: int,
    site_id: int,
    job_id: str,
) -> None:
    def record(line: str) -> None:
        _record_progress(job_id, line)

    site = store.get_hosted_site(user_id, site_id)
    secrets = store.connection_secrets(user_id)
    if site is None or secrets is None:
        _error_job(job_id, "Connect an AWS account before destroying.")
        return
    base = os.path.realpath(sites_root_for(store))
    target = os.path.realpath(site.folder)
    if not target.startswith(base + os.sep):
        _error_job(job_id, "Saved site folder is not available.")
        return
    hidden = (secrets[0], secrets[1])
    try:
        deploy.report("starting destroy", record)
        _show_role(job_id, secrets[0])
        _with_operator(
            deploy.destroy,
            Path(target),
            secrets[0],
            secrets[1],
            progress=record,
        )
    except (
        deploy.DeployError,
        ControlError,
        BotoCoreError,
        ClientError,
        OSError,
    ) as exc:
        reason = deploy.public_failure(exc, *hidden)
        _error_job(job_id, reason, log=reason)
        return
    store.delete_hosted_site(user_id, site_id)
    if target.startswith(base + os.sep):
        shutil.rmtree(target, ignore_errors=True)
        parent = os.path.dirname(target)
        if parent.startswith(base + os.sep) and not os.listdir(parent):
            os.rmdir(parent)
    deploy.report("done", record)
    _finish_job(job_id, "done", "", "Destroyed.")


def _account_busy(user_id: int) -> bool:
    with _jobs_lock:
        return user_id in _running and user_id in _waiting


def _container_busy() -> bool:
    with _jobs_lock:
        return bool(_running or _waiting)


def _stay(method: str) -> tuple[int, str, list[tuple[str, str]]]:
    """Busy or idle. No job id, role, or path."""
    if method != "GET":
        return _missing()
    text = "busy" if _container_busy() else "idle"
    return 200, text, [("Content-Type", "text/plain; charset=utf-8")]


def _backup_quietly() -> None:
    """Copy state after a job is saved. A failure does not fail the job."""
    try:
        import controlstate

        controlstate.backup()
    except (OSError, sqlite3.Error, BotoCoreError, ClientError) as exc:
        print(
            f"CloudEase backup failed event=backup_failed error={type(exc).__name__}",
            file=sys.stderr,
            flush=True,
        )


def _site_folder(store: AccountStore, site: HostedSite) -> Path:
    base = os.path.realpath(sites_root_for(store))
    target = os.path.realpath(site.folder)
    if not target.startswith(base + os.sep):
        raise ControlError("Saved site folder is not available.")
    return Path(target)


def _job_from_saved(saved: HostedJob) -> Job:
    job = Job(saved.id, saved.user_id, saved.kind)
    job.status = saved.status
    job.url = saved.url
    job.message = saved.message
    job.lines = [line for line in saved.log.split("\n") if line]
    job.site_id = saved.site_id
    job.waf = saved.waf
    job.domain = saved.domain
    job.refresh = saved.refresh
    return job


def _work_for_saved(store: AccountStore, saved: HostedJob) -> Callable[[str], None]:
    """Rebuild a deploy or destroy from the saved row. Uploads are already on disk."""
    domain = saved.domain or None
    site_id = saved.site_id
    user_id = saved.user_id
    if saved.kind == "destroy":
        return lambda job_id: _run_destroy(store, user_id, site_id, job_id)
    refresh = saved.refresh
    waf = saved.waf
    return lambda job_id: _run_deploy(
        store,
        user_id,
        site_id,
        job_id,
        refresh,
        domain=domain,
        waf=waf,
    )


def _adopt_saved(store: AccountStore, saved: HostedJob, status: str) -> Job:
    job = _job_from_saved(saved)
    job.store = store
    job.status = status
    _jobs[job.id] = job
    return job


def resume_hosted_jobs(store: AccountStore) -> None:
    """Continue queued and running jobs after a restart. Tests do not call this."""
    grouped: dict[int, list[HostedJob]] = {}
    for saved in store.unfinished_hosted_jobs():
        grouped.setdefault(saved.user_id, []).append(saved)
    for user_id, rows in grouped.items():
        _resume_user(store, user_id, rows[:2])


def _resume_user(store: AccountStore, user_id: int, rows: list[HostedJob]) -> None:
    if not rows:
        return
    starter: Callable[[], None] | None = None
    with _jobs_lock:
        if user_id in _running or user_id in _waiting:
            return
        _adopt_saved(store, rows[0], "running")
        _running[user_id] = rows[0].id
        starter = _job_runner(user_id, rows[0].id, _work_for_saved(store, rows[0]))
        if len(rows) > 1:
            _adopt_saved(store, rows[1], "queued")
            _waiting[user_id] = (rows[1].id, _work_for_saved(store, rows[1]))
    try:
        store.update_hosted_job(rows[0].id, status="running")
    except sqlite3.Error as exc:
        print(
            f"CloudEase job save failed: {type(exc).__name__}",
            file=sys.stderr,
            flush=True,
        )
    if starter is not None:
        spawn(starter)


def _pull_queued_job(store: AccountStore, user_id: int) -> Callable[[], None] | None:
    with _jobs_lock:
        skip = set(_jobs)
    saved = store.next_queued_hosted_job(user_id, skip)
    if saved is None:
        return None
    work = _work_for_saved(store, saved)
    with _jobs_lock:
        if user_id in _running or saved.id in _jobs:
            return None
        _adopt_saved(store, saved, "running")
        _running[user_id] = saved.id
    try:
        store.update_hosted_job(saved.id, status="running")
    except sqlite3.Error as exc:
        print(
            f"CloudEase job save failed: {type(exc).__name__}",
            file=sys.stderr,
            flush=True,
        )
    return _job_runner(user_id, saved.id, work)


def _start_job(
    user_id: int,
    work: Callable[[str], None],
    kind: str = "deploy",
    *,
    store: AccountStore | None = None,
    site_id: int = 0,
    waf: bool = True,
    domain: str = "",
    refresh: bool = False,
) -> str | None:
    """Run one change for this account, or keep one waiter. None if both are full."""
    job_id = secrets.token_urlsafe(16)
    starter: Callable[[], None] | None = None
    with _jobs_lock:
        if user_id in _running and user_id in _waiting:
            return None
        job = Job(job_id, user_id, kind)
        job.store = store
        job.site_id = site_id
        job.waf = waf
        job.domain = domain
        job.refresh = refresh
        _jobs[job_id] = job
        if user_id in _running:
            job.status = "queued"
            _waiting[user_id] = (job_id, work)
        else:
            _running[user_id] = job_id
            starter = _job_runner(user_id, job_id, work)
        status = job.status
    if store is not None and site_id:
        try:
            store.save_hosted_job(
                job_id,
                user_id,
                site_id,
                kind,
                status,
                waf=waf,
                domain=domain,
                refresh=refresh,
            )
        except sqlite3.Error as exc:
            print(
                f"CloudEase job save failed: {type(exc).__name__}",
                file=sys.stderr,
                flush=True,
            )
        else:
            _backup_quietly()
    if starter is not None:
        spawn(starter)
    return job_id


def _job_runner(
    user_id: int, job_id: str, work: Callable[[str], None]
) -> Callable[[], None]:
    def run() -> None:
        try:
            work(job_id)
        finally:
            _advance_account(user_id, job_id)

    return run


def _advance_account(user_id: int, job_id: str) -> None:
    starter: Callable[[], None] | None = None
    store: AccountStore | None = None
    promote = ""
    with _jobs_lock:
        if _running.get(user_id) != job_id:
            return
        finished = _jobs.get(job_id)
        if finished is not None:
            store = finished.store
        _running.pop(user_id, None)
        waiting = _waiting.pop(user_id, None)
        if waiting is not None:
            next_id, next_work = waiting
            next_job = _jobs.get(next_id)
            if next_job is not None and next_job.status == "queued":
                next_job.status = "running"
            _running[user_id] = next_id
            starter = _job_runner(user_id, next_id, next_work)
            promote = next_id
    if promote and store is not None:
        try:
            store.update_hosted_job(promote, status="running")
        except sqlite3.Error as exc:
            print(
                f"CloudEase job save failed: {type(exc).__name__}",
                file=sys.stderr,
                flush=True,
            )
    if starter is None and store is not None:
        starter = _pull_queued_job(store, user_id)
    if starter is not None:
        spawn(starter)


def _finish_job(job_id: str, status: str, url: str, message: str) -> None:
    store: AccountStore | None = None
    with _jobs_lock:
        job = _jobs[job_id]
        job.status = status
        job.url = url
        job.message = message
        store = job.store
    if store is None:
        return
    try:
        store.update_hosted_job(job_id, status=status, url=url, message=message)
    except sqlite3.Error as exc:
        print(
            f"CloudEase job save failed: {type(exc).__name__}",
            file=sys.stderr,
            flush=True,
        )
    _backup_quietly()


def _job_for(
    user_id: int, job_id: str, store: AccountStore | None = None
) -> Job | None:
    if _JOB_ID.fullmatch(job_id) is None:
        return None
    with _jobs_lock:
        job = _jobs.get(job_id)
    if job is not None:
        if job.user_id != user_id:
            return None
        return job
    if store is None:
        return None
    saved = store.hosted_job(user_id, job_id)
    if saved is None:
        return None
    return _job_from_saved(saved)


def _require_job(user_id: int, job_id: str) -> Job:
    job = _job_for(user_id, job_id)
    if job is None:
        raise ControlError("Deploy status is not available.")
    return job


def _loose_upload_name(name: str) -> bool:
    """A file picker sends a bare name. A folder member always has a slash."""
    cleaned = name.replace("\\", "/").strip()
    return bool(cleaned) and "/" not in cleaned


def _zip_upload_name(name: str) -> bool:
    leaf = name.replace("\\", "/").strip()
    return _loose_upload_name(name) and leaf.lower().endswith(".zip")


def expand_upload(files: list[tuple[str, bytes]]) -> list[tuple[str, bytes]]:
    """Extract one loose .zip. Leave a folder upload unchanged.

    A .zip stored inside a folder path stays a file. The caller writes the
    result with ``write_upload``, which strips one shared prefix.
    """
    if not files:
        return files
    loose = [item for item in files if _loose_upload_name(item[0])]
    if loose and len(loose) != len(files):
        raise ControlError("Choose a folder or a .zip file, not both.")
    if not loose:
        return files
    zips = [item for item in loose if _zip_upload_name(item[0])]
    if len(zips) > 1:
        raise ControlError("Upload one .zip file.")
    if len(loose) != 1:
        raise ControlError("Choose a folder or a .zip file, not both.")
    if not zips:
        raise ControlError("Upload a folder or a .zip file.")
    return _read_zip(*zips[0])


def _zip_stem(name: str) -> str:
    stem = Path(Path(name.replace("\\", "/").strip()).name).stem
    if not stem or stem in {".", ".."}:
        return "site"
    return stem


def _zip_symlink(info: zipfile.ZipInfo) -> bool:
    return stat.S_ISLNK(info.external_attr >> 16)


def _zip_member_parts(name: str) -> tuple[str, ...] | None:
    if "\x00" in name:
        return None
    parts = tuple(
        part for part in name.replace("\\", "/").split("/") if part not in {"", "."}
    )
    if not parts:
        return None
    return parts


def _read_zip(name: str, payload: bytes) -> list[tuple[str, bytes]]:
    """Unpack a zip into paths under the archive stem."""
    try:
        with zipfile.ZipFile(io.BytesIO(payload)) as archive:
            members = _zip_members(archive)
    except _ZIP_READ_ERRORS as exc:
        raise ControlError("That zip could not be read.") from exc
    if not members:
        raise ControlError("That zip is empty.")
    return _named_zip_members(_zip_stem(name), members)


def _zip_members(archive: zipfile.ZipFile) -> list[tuple[tuple[str, ...], bytes]]:
    members: list[tuple[tuple[str, ...], bytes]] = []
    total = 0
    for info in archive.infolist():
        if info.is_dir() or _zip_symlink(info):
            continue
        remaining = UPLOAD_LIMIT - total
        if info.file_size > remaining:
            raise ControlError("Upload is larger than 20 MB.")
        try:
            with archive.open(info, "r") as handle:
                data = handle.read(remaining + 1)
        except _ZIP_READ_ERRORS as exc:
            raise ControlError("That zip could not be read.") from exc
        if len(data) > remaining:
            raise ControlError("Upload is larger than 20 MB.")
        parts = _zip_member_parts(info.filename)
        if parts is None:
            raise ControlError("Upload path is not allowed.")
        total += len(data)
        members.append((parts, data))
    return members


def _named_zip_members(
    stem: str, members: list[tuple[tuple[str, ...], bytes]]
) -> list[tuple[str, bytes]]:
    """Drop one shared top directory, then prefix the zip name.

    ``write_upload`` removes that prefix, so root files and a single top
    folder both land at the site root. The zip name becomes the site label.
    """
    rows = members
    tops = {parts[0] for parts, _data in rows}
    one_folder = all(len(parts) >= 2 and ".." not in parts for parts, _data in rows)
    if one_folder and len(tops) == 1:
        rows = [(parts[1:], data) for parts, data in rows]
    return [(f"{stem}/{'/'.join(parts)}", data) for parts, data in rows]


def replace_saved_upload(folder: Path, files: list[tuple[str, bytes]]) -> None:
    """Replace an uploaded site and keep the CloudEase state files."""
    preserved: dict[str, bytes] = {}
    for name in _SKIP_UPLOAD:
        path = folder / name
        if path.is_file():
            preserved[name] = path.read_bytes()
    for child in list(folder.iterdir()):
        if child.name in preserved:
            continue
        if child.is_dir() and not child.is_symlink():
            shutil.rmtree(child)
        else:
            child.unlink()
    write_upload(files, folder)
    for name, data in preserved.items():
        (folder / name).write_bytes(data)


def write_upload(files: list[tuple[str, bytes]], root: Path) -> str:
    """Write an uploaded folder under ``root``.

    A shared folder prefix, including an absolute browser path, is removed
    so ``index.html`` lands at the site root. Paths that escape ``root`` are
    rejected. CloudEase state files in the folder are skipped.
    """
    base = os.path.realpath(root)
    os.makedirs(base, exist_ok=True)
    label, kept = _relative_uploads(files)
    total = 0
    for parts, data in kept:
        total += len(data)
        if total > UPLOAD_LIMIT:
            raise ControlError("Upload is larger than 20 MB.")
        dest = os.path.realpath(os.path.join(base, *parts))
        if dest == base or not dest.startswith(base + os.sep):
            raise ControlError("Upload path is not allowed.")
        os.makedirs(os.path.dirname(dest), exist_ok=True)
        Path(dest).write_bytes(data)
    if total == 0:
        raise ControlError(_EMPTY_UPLOAD)
    return label


def _filename_from_header(header: str) -> str:
    """Quoted filename, or ``filename*`` when the quoted name is empty."""
    quoted = _DISPOSITION_FILE.search(header)
    if quoted and quoted.group(1):
        return quoted.group(1)
    star = _FILENAME_STAR.search(header)
    if star is None:
        return ""
    raw = star.group(1).strip().strip('"')
    _charset, sep, encoded = raw.partition("''")
    if sep:
        return unquote(encoded)
    return unquote(raw)


def _upload_segments(name: str) -> tuple[bool, tuple[str, ...]] | None:
    """Relative segments, and whether the browser sent an absolute path."""
    if "\x00" in name:
        return None
    cleaned = name.replace("\\", "/").strip()
    if not cleaned or cleaned.startswith("~"):
        return None
    absolute = cleaned.startswith("/")
    if len(cleaned) >= 2 and cleaned[0].isalpha() and cleaned[1] == ":":
        absolute = True
        cleaned = cleaned[2:]
    parts = [part for part in cleaned.split("/") if part not in {"", "."}]
    if not parts or any(part == ".." for part in parts):
        return None
    return absolute, tuple(parts)


def _relative_uploads(
    files: list[tuple[str, bytes]],
) -> tuple[str, list[tuple[tuple[str, ...], bytes]]]:
    parsed: list[tuple[bool, tuple[str, ...], bytes]] = []
    for name, data in files:
        found = _upload_segments(name)
        if found is None:
            raise ControlError("Upload path is not allowed.")
        absolute, parts = found
        if any(part in _SKIP_UPLOAD for part in parts):
            continue
        parsed.append((absolute, parts, data))
    if not parsed:
        raise ControlError(_EMPTY_UPLOAD)
    label, relative = _strip_upload_prefix(parsed)
    payloads = [data for _absolute, _parts, data in parsed]
    return label, list(zip(relative, payloads, strict=True))


def _strip_upload_prefix(
    parsed: list[tuple[bool, tuple[str, ...], bytes]],
) -> tuple[str, list[tuple[str, ...]]]:
    paths = [parts for _absolute, parts, _data in parsed]
    absolute = all(flag for flag, _parts, _data in parsed)
    if absolute:
        return _strip_shared_directories(paths)
    shared = len({parts[0] for parts in paths}) == 1
    if all(len(parts) >= 2 for parts in paths) and shared:
        return paths[0][0], [parts[1:] for parts in paths]
    return paths[0][0], paths


def _strip_shared_directories(
    paths: list[tuple[str, ...]],
) -> tuple[str, list[tuple[str, ...]]]:
    """Drop the directory prefix shared by every absolute upload."""
    limit = min(len(path) for path in paths) - 1
    shared = 0
    while shared < limit and all(path[shared] == paths[0][shared] for path in paths):
        shared += 1
    label = paths[0][shared - 1] if shared else paths[0][0]
    return label, [path[shared:] for path in paths]


def _enforce_size(root: Path) -> None:
    total = 0
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [name for name in dirnames if name not in {".git", "__pycache__"}]
        for name in filenames:
            path = Path(dirpath) / name
            if path.is_symlink():
                continue
            total += path.stat().st_size
            if total > UPLOAD_LIMIT:
                raise ControlError("That site is larger than 20 MB.")


def _owned_site(store: AccountStore, user_id: int, fields: dict[str, str]):
    raw = fields.get("site_id", "").strip()
    if not raw.isdigit():
        return None
    return store.get_hosted_site(user_id, int(raw))


def _refresh_stripe(store: AccountStore, user_id: int) -> None:
    """Read a stored subscription. A Stripe error leaves the saved plan."""
    customer, subscription_id = store.stripe_ids(user_id)
    if not subscription_id:
        return
    try:
        subscription = billing.retrieve_subscription(subscription_id)
    except billing.BillingError:
        return
    raw = subscription.get("customer") or customer
    if isinstance(raw, dict):
        raw = raw.get("id") or customer
    store.set_stripe_billing(
        user_id,
        customer_id=str(raw or ""),
        subscription_id=subscription_id,
        plan=billing.plan_from_subscription(subscription),
    )


def _user_for_billing_change(store: AccountStore, change: billing.SubscriptionChange):
    if change.user_id.isdigit():
        user_id = int(change.user_id)
        if store.user_exists(user_id):
            return user_id
    if change.customer_id:
        return store.user_for_stripe_customer(change.customer_id)
    return None


def _apply_stripe_event(store: AccountStore, event: dict) -> bool:
    """Apply one event, then store its id. False when that id was already stored."""
    event_id = event.get("id")
    text = "" if event_id is None else str(event_id)
    if store.stripe_event_seen(text):
        return False
    notice = billing.event_notice(event)
    if notice is not None:
        token, kind = notice
        parts = [f"CloudEase event={token} type={kind}"]
        customer = billing.event_customer_id(event)
        owner = store.user_for_stripe_customer(customer) if customer else None
        if owner is not None:
            email = _log_email(store.email_for(owner))
            if email:
                parts.append(f"email={email}")
        amount = billing.event_amount_cents(event)
        if amount is not None:
            parts.append(f"amount_cents={amount}")
        print(" ".join(parts), file=sys.stderr, flush=True)
    change = billing.change_from_event(event)
    if change is not None:
        user_id = _user_for_billing_change(store, change)
        if user_id is not None:
            store.set_stripe_billing(
                user_id,
                customer_id=change.customer_id,
                subscription_id=change.subscription_id,
                plan=change.plan,
            )
    return store.claim_stripe_event(text)


def _session(
    store: AccountStore, headers: dict[str, str]
) -> tuple[int | None, str, str]:
    token = cookie_token(_header(headers, "Cookie"))
    found = store.user_for_token(token)
    if found is None:
        return None, "", token
    return found[0], found[1], token


def _header(headers: dict[str, str], name: str) -> str:
    folded = name.lower()
    for key, value in headers.items():
        if key.lower() == folded:
            return value
    return ""


def _form_values(
    body: bytes, content_type: str
) -> tuple[dict[str, str], list[tuple[str, bytes]]]:
    if content_type.lower().startswith("multipart/form-data"):
        return _multipart(content_type, body)
    parsed = parse_qs(body.decode("utf-8", "replace"), keep_blank_values=True)
    fields = {key: values[-1] if values else "" for key, values in parsed.items()}
    return fields, []


def _multipart(
    content_type: str, body: bytes
) -> tuple[dict[str, str], list[tuple[str, bytes]]]:
    marker = _boundary(content_type)
    if marker is None:
        raise ControlError("Upload was not a valid form.")
    fields: dict[str, str] = {}
    files: list[tuple[str, bytes]] = []
    for chunk in body.split(marker)[1:]:
        if chunk.startswith(b"--"):
            break
        if chunk.startswith(b"\r\n"):
            chunk = chunk[2:]
        if chunk.endswith(b"\r\n"):
            chunk = chunk[:-2]
        header_blob, sep, data = chunk.partition(b"\r\n\r\n")
        if not sep:
            continue
        header = header_blob.decode("utf-8", "replace")
        name_match = _DISPOSITION_NAME.search(header)
        if name_match is None:
            continue
        file_name = _filename_from_header(header)
        if file_name:
            files.append((file_name, data))
        else:
            fields[name_match.group(1)] = data.decode("utf-8", "replace")
    return fields, files


def _boundary(content_type: str) -> bytes | None:
    raw = ""
    for piece in content_type.split(";"):
        key, sep, value = piece.strip().partition("=")
        if sep and key.lower() == "boundary":
            raw = value.strip().strip('"')
    if not raw or "\n" in raw or "\r" in raw or len(raw) > 200:
        return None
    return b"--" + raw.encode()


_HEAD_EXTRA = """<meta name="viewport" content="width=device-width, initial-scale=1">
<style>
:root {
  color-scheme: light;
  --ink: #1c1e21;
  --muted: #5c6570;
  --line: #e2e4e8;
  --paper: #f4f5f7;
  --card: #fff;
  --ok: #0f6b3c;
  --ok-bg: #e7f6ee;
  --run: #1d4ed8;
  --run-bg: #e8f0fe;
  --bad: #9b1c1c;
  --bad-bg: #fdecec;
}
* { box-sizing: border-box; }
body {
  margin: 0;
  padding: 1.5rem 1.25rem 3rem;
  font: 16px/1.5 ui-sans-serif, system-ui, sans-serif;
  color: var(--ink);
  background: var(--paper);
}
header.bar, .wrap {
  max-width: 60rem;
  margin-right: auto;
  margin-left: auto;
}
header.bar {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 0.75rem 1.25rem;
  margin-bottom: 1.5rem;
}
header.bar .brand {
  font-size: 1.25rem;
  font-weight: 600;
  color: var(--ink);
  text-decoration: none;
}
header.bar .who {
  margin: 0;
  margin-right: auto;
  color: var(--muted);
}
header.bar nav.site-nav {
  display: flex;
  flex-wrap: wrap;
  gap: 0.75rem 1rem;
}
header.bar nav.site-nav a {
  color: var(--muted);
  font-weight: 600;
  text-decoration: none;
}
footer.site-footer {
  display: flex;
  flex-wrap: wrap;
  gap: 0.75rem 1.25rem;
  max-width: 60rem;
  margin: 2rem auto 0;
  padding-top: 1rem;
  border-top: 1px solid var(--line);
}
footer.site-footer a {
  color: var(--ink);
  text-decoration: none;
}
footer.site-footer .operator {
  flex-basis: 100%;
  margin: 0.25rem 0 0;
  color: var(--muted);
}
footer.site-footer .operator a { color: var(--muted); }
main.auth {
  max-width: 28rem;
  margin: 0.5rem auto 0;
  font-family: "Segoe UI", system-ui, sans-serif;
}
main.auth section.card {
  padding: 1.5rem 1.25rem;
  border-radius: 0.75rem;
}
main.auth h1 {
  font-size: 2rem;
  line-height: 1.2;
}
header.bar form { margin: 0; }
h1 {
  margin: 0 0 0.75rem;
  font-size: 1.5rem;
  line-height: 1.3;
}
h2 {
  margin: 0 0 0.75rem;
  color: var(--muted);
  font-size: 0.8rem;
  font-weight: 600;
  letter-spacing: 0.04em;
  text-transform: uppercase;
}
section.card {
  margin: 0 0 1rem;
  padding: 1.25rem;
  background: var(--card);
  border: 1px solid var(--line);
  border-radius: 10px;
}
p { margin: 0.45rem 0; }
a { color: var(--run); }
label {
  display: block;
  margin: 0.75rem 0 0.25rem;
  font-weight: 600;
}
input:not([type="hidden"]):not([type="file"]):not([type="checkbox"]) {
  display: block;
  box-sizing: border-box;
  width: 100%;
  max-width: min(32rem, 100%);
  min-width: 0;
  padding: 0.45rem 0.6rem;
  font: inherit;
  border: 1px solid #c8ced6;
  border-radius: 6px;
}
input[type="file"] {
  display: block;
  margin: 0.25rem 0 0.5rem;
}
label.check {
  display: flex;
  align-items: center;
  gap: 0.45rem;
}
label.check input {
  width: auto;
  margin: 0;
}
button, a.primary, a.secondary {
  display: inline-block;
  margin: 0.35rem 0.35rem 0.35rem 0;
  padding: 0.45rem 0.9rem;
  font: inherit;
  font-weight: 600;
  color: var(--ink);
  text-decoration: none;
  background: #fff;
  border: 1px solid #c8ced6;
  border-radius: 6px;
  cursor: pointer;
}
button.primary, a.primary {
  color: #fff;
  background: var(--ink);
  border-color: var(--ink);
}
button.danger {
  color: var(--bad);
  background: #fff;
  border-color: #e4b4b4;
}
button:disabled { opacity: 0.55; cursor: not-allowed; }
.status {
  display: inline-flex;
  align-items: center;
  gap: 0.4rem;
  padding: 0.1rem 0.55rem;
  font-size: 0.85rem;
  font-weight: 600;
  color: #3c424a;
  background: #eef0f3;
  border-radius: 999px;
}
.status.ok { color: var(--ok); background: var(--ok-bg); }
.status.run { color: var(--run); background: var(--run-bg); }
.status.bad { color: var(--bad); background: var(--bad-bg); }
.spinner {
  width: 0.85rem;
  height: 0.85rem;
  border: 2px solid #c5d4f5;
  border-top-color: var(--run);
  border-radius: 50%;
  animation: spin 0.8s linear infinite;
}
@keyframes spin { to { transform: rotate(360deg); } }
@media (prefers-reduced-motion: reduce) {
  .spinner { animation: none; }
}
.sr {
  position: absolute;
  width: 1px;
  height: 1px;
  padding: 0;
  margin: -1px;
  overflow: hidden;
  clip: rect(0, 0, 0, 0);
  white-space: nowrap;
  border: 0;
}
p.alert, p.banner {
  padding: 0.75rem 0.9rem;
  overflow-wrap: anywhere;
  border-radius: 8px;
}
p.alert {
  color: var(--bad);
  background: var(--bad-bg);
  border: 1px solid #f3c7c7;
}
p.banner {
  color: var(--ok);
  background: var(--ok-bg);
  border: 1px solid #c9ead7;
}
ol#setup { margin: 0 0 1.25rem; padding-left: 1.25rem; }
ol#setup li { margin: 0.35rem 0; }
ol#setup li.ok { color: var(--ok); }
ol.progress {
  margin: 0.75rem 0 1rem;
  padding: 0.85rem 1rem 0.85rem 2rem;
  background: var(--card);
  border: 1px solid var(--line);
  border-radius: 10px;
}
ol.progress li { margin: 0.35rem 0; }
ol.steps { margin: 0.75rem 0 1rem; padding-left: 1.25rem; }
ol.steps li { margin: 0.35rem 0; }
p.callout {
  padding: 0.75rem 0.9rem;
  background: var(--card);
  border: 1px solid var(--line);
  border-radius: 8px;
  font-weight: 600;
}
ol#connect-steps { margin: 0 0 1rem; padding-left: 1.25rem; }
ol#connect-steps li { margin: 0.35rem 0; }
.upload-status { margin: 0.5rem 0; font-weight: 600; }
ul#sites { margin: 0; padding: 0; list-style: none; }
ul#sites > li {
  padding: 1rem 0;
  border-top: 1px solid var(--line);
}
ul#sites > li:first-child { padding-top: 0; border-top: 0; }
.site-head {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 0.5rem 0.75rem;
}
.name { font-size: 1.05rem; font-weight: 600; }
.cost, .hint { color: var(--muted); font-size: 0.85rem; }
.actions {
  display: flex;
  flex-wrap: wrap;
  gap: 0.75rem 1.25rem;
  align-items: flex-end;
  margin-top: 0.75rem;
}
.actions form { flex: 1 1 16rem; min-width: 0; margin: 0; }
p, a, pre, label { overflow-wrap: anywhere; }
pre {
  overflow: auto;
  max-width: 100%;
  padding: 0.75rem;
  font: 0.85rem/1.45 ui-monospace, monospace;
  white-space: pre-wrap;
  background: #f7f8fa;
  border: 1px solid var(--line);
  border-radius: 8px;
}
:focus-visible {
  outline: 2px solid var(--run);
  outline-offset: 2px;
}
body > form button[type="submit"] {
  color: #fff;
  background: var(--ink);
  border-color: var(--ink);
}
@media (max-width: 640px) {
  body { padding: 1rem 0.75rem 2rem; }
  header.bar, .wrap, section.card { max-width: 100%; }
  header.bar .who {
    flex: 1 0 100%;
    order: 1;
    margin-right: 0;
  }
  header.bar form { margin-left: auto; }
}
</style>
"""

_SITE_NAV = """<nav class="site-nav" aria-label="CloudEase">
<a href="https://cloudease.us/">Home</a>
<a href="https://cloudease.us/pricing/">Pricing</a>
<a href="https://cloudease.us/contacts/">Contact</a>
</nav>"""

_SITE_HEADER = f"""<header class="bar">
<a class="brand" href="https://cloudease.us/">CloudEase</a>
{_SITE_NAV}
</header>"""

_SITE_FOOTER = """<footer class="site-footer">
<a href="https://cloudease.us/privacy/">Privacy</a>
<a href="https://cloudease.us/terms/">Terms</a>
<a href="https://cloudease.us/faq/">FAQ</a>
<a href="https://cloudease.us/contacts/">Contact</a>
<p class="operator">Operated by Richard Casey. <a href="mailto:richardcaseyhpc@protonmail.com">richardcaseyhpc@protonmail.com</a></p>
</footer>"""

_LOCAL_BRAND = '<p><a href="/">CloudEase</a></p>'


def _deploy_ready(store: AccountStore, user_id: int) -> bool:
    """True when this account may use the deploy form."""
    return (
        store.email_is_verified(user_id)
        and store.connection_secrets(user_id) is not None
    )


def _deploy_block_reason(store: AccountStore, user_id: int) -> str:
    """Why the deploy form is disabled. Empty when it is ready."""
    email_ok = store.email_is_verified(user_id)
    aws_ok = store.connection_secrets(user_id) is not None
    if email_ok and aws_ok:
        return ""
    if not email_ok and not aws_ok:
        return SETUP_BEFORE_DEPLOY
    if not email_ok:
        return VERIFY_MESSAGE
    return CONNECT_BEFORE_DEPLOY


def _setup_item(item_id: str, label: str, done: bool) -> str:
    mark = ' class="ok"' if done else ""
    return f'<li id="{item_id}"{mark}>{label}</li>'


def _setup_checklist(store: AccountStore, user_id: int) -> str:
    """First-run steps. Hidden once email, AWS, and a site are all done."""
    email_ok = store.email_is_verified(user_id)
    aws_ok = store.connection_secrets(user_id) is not None
    deployed = bool(store.list_hosted_sites(user_id))
    if email_ok and aws_ok and deployed:
        return ""
    return (
        '<ol id="setup">'
        + _setup_item("setup-email", "Verify email", email_ok)
        + _setup_item("setup-aws", "Connect AWS", aws_ok)
        + _setup_item("setup-deploy", "Deploy", deployed)
        + "</ol>"
    )


def _verify_notice(store: AccountStore, user_id: int, token: str) -> str:
    if store.email_is_verified(user_id):
        return ""
    return f"""
<p id="verify-email">Verify your email before you deploy. Check spam or request the link again.</p>
<form method="post" action="/verify/resend">
{csrf_input(token)}
<p><button type="submit">Send the verification email again</button></p>
</form>
"""


def _account_header(username: str, token: str) -> str:
    """Dashboard bar with the signed-in name and Log out."""
    return f"""<header class="bar">
<a class="brand" href="https://cloudease.us/">CloudEase</a>
{_SITE_NAV}
<p class="who">Logged in as {html.escape(username)}.</p>
<form method="post" action="/logout">
{csrf_input(token)}
<button class="secondary" type="submit">Log out</button>
</form>
</header>"""


def _dashboard(
    status: int,
    store: AccountStore,
    user_id: int,
    username: str,
    token: str,
    message: str,
    extra: list[tuple[str, str]] | None = None,
) -> tuple[int, str, list[tuple[str, str]]]:
    return _html(
        status, _dashboard_page(store, user_id, username, token, message), extra
    )


def _dashboard_page(
    store: AccountStore,
    user_id: int,
    username: str,
    token: str,
    message: str,
) -> str:
    note = (
        f'<p class="alert" id="message">{html.escape(message)}</p>' if message else ""
    )
    return _page(
        "CloudEase",
        f"""
{_account_header(username, token)}
<main class="wrap">
<h1>Dashboard</h1>
{note}
{_verify_notice(store, user_id, token)}
<section class="card">
<h2>Account</h2>
{_billing_html(store, user_id, token)}
{_connect_html(store, user_id, token)}
</section>
{_setup_checklist(store, user_id)}
<section class="card">
<h2>New site</h2>
{_deploy_form(token, _deploy_ready(store, user_id), _deploy_block_reason(store, user_id))}
</section>
<section class="card">
<h2>Sites</h2>
{_sites_html(store, user_id, token)}
</section>
{_delete_account_card(token)}
</main>
{_SITE_FOOTER}
""",
    )


def _test_mode_badge() -> str:
    """Visible while Stripe is not in live mode. The plan line stays separate."""
    if billing.live_mode():
        return ""
    return '<span class="status" id="stripe-mode">Test mode</span> '


_RENEWAL = (
    "$7/month, renews monthly until you cancel. Cancel anytime in Manage billing."
)
_AFTER_CANCEL = (
    "Your sites still run and AWS still bills you. Destroy sites to stop AWS charges."
)


def _delete_account_card(token: str) -> str:
    return f"""<section class="card" id="delete-account">
<h2>Delete account</h2>
<p>This removes your login, the saved AWS connection, and any saved upload copy.
It does not destroy AWS resources.
Destroy each site and cancel the subscription first.</p>
<form method="post" action="/account/delete">
{csrf_input(token)}
<p><label>Type delete to confirm
<input name="confirm" autocomplete="off"></label></p>
<p><button type="submit">Delete account</button></p>
</form>
</section>
"""


def _billing_html(store: AccountStore, user_id: int, token: str) -> str:
    plan = store.plan_for(user_id)
    parts = [f'<p id="plan">{html.escape(plan_label(plan))}</p>']
    if plan_override_enabled():
        for choice in ("trial", "active", "inactive"):
            parts.append(
                f"""<form method="post" action="/plan">
{csrf_input(token)}
<input type="hidden" name="plan" value="{choice}">
<p><button type="submit">{choice.title()}</button></p>
</form>"""
            )
        return "".join(parts)
    badge = _test_mode_badge()
    if plan.status == "active":
        if plan.stripe_customer_id:
            parts.append(
                f'<p>{badge}<a class="primary" href="/billing/portal">'
                "Manage billing</a></p>"
            )
        else:
            parts.append(
                f'<p>{badge}<button class="primary" disabled>Manage billing</button></p>'
                "<p>The billing portal is not configured yet.</p>"
            )
    else:
        parts.append(
            f"""<form method="post" action="/billing/checkout">
{csrf_input(token)}
<p>{badge}<button class="primary" type="submit">Subscribe</button></p>
</form>"""
        )
        if plan.stripe_customer_id:
            parts.append('<p><a href="/billing/portal">Manage billing</a></p>')
    parts.append(f'<p id="renewal">{html.escape(_RENEWAL)}</p>')
    if plan.status == "inactive" and plan.stripe_customer_id:
        parts.append(f'<p id="after-cancel">{html.escape(_AFTER_CANCEL)}</p>')
    return "".join(parts)


def _optional_domain(raw: str) -> str | None:
    text = raw.strip()
    if not text:
        return None
    return deploy.normalize_domain(text)


def _role_name(role_arn: str) -> str:
    """Last path segment of a role ARN, when it is a normal IAM name."""
    name = role_arn.rsplit("/", 1)[-1]
    if re.fullmatch(r"[\w+=,.@-]+", name):
        return name
    return ""


_CONNECT_STEP_ITEMS = (
    "<li>Sign in to AWS (or create an account)</li>"
    "<li>Click Connect AWS and tick the IAM acknowledgment box</li>"
    "<li>Wait about 2 minutes, then the page will refresh automatically</li>"
)
_AWS_SIGNUP = (
    '<p><a id="aws-account" href="https://aws.amazon.com/free/" '
    'target="_blank" rel="noopener">Need an AWS account?</a></p>'
)


def _connect_guidance(watch: bool) -> str:
    """Numbered connect steps. Only a live launch link is polled."""
    mark = ' data-watch="1"' if watch else ""
    return f'<ol id="connect-steps"{mark}>{_CONNECT_STEP_ITEMS}</ol>{_AWS_SIGNUP}'


def _connect_html(store: AccountStore, user_id: int, token: str) -> str:
    account_id = store.connected_account_id(user_id)
    if account_id:
        secrets = store.connection_secrets(user_id)
        role_name = _role_name(secrets[0]) if secrets else ""
        role_line = (
            f'<p id="role">Role {html.escape(role_name)}.</p>' if role_name else ""
        )
        return f"""<p class="status ok">Connected</p>
<p id="account">AWS account {account_id} is connected.</p>
{role_line}
<form method="post" action="/disconnect">
{csrf_input(token)}
<p>
<button class="secondary" id="disconnect" type="submit">Disconnect AWS</button>
</p>
</form>
<p id="disconnect-note">Disconnecting forgets the saved role.
Sites and AWS resources stay.
Connect AWS again to launch a new stack.</p>
"""
    published = deployer_role() is not None
    launch = None
    if published and connect_template_url() is not None:
        launch = connect_launch_url(store.start_connection(user_id))
    if launch:
        href = html.escape(launch, quote=True)
        template = _template_from_launch(launch)
        template_href = html.escape(template, quote=True)
        link = (
            f'<a href="{template_href}">CloudFormation template</a>'
            if template
            else "CloudFormation template"
        )
        return (
            '<p class="status">Not connected</p>'
            f"{_connect_guidance(True)}"
            f'<p><a class="primary" id="connect" href="{href}" '
            'target="_blank" rel="noopener">Connect AWS</a></p>'
            '<p id="connect-creates">What this creates: a deploy role '
            "that can update or delete only CloudFront distributions "
            "and certificates tagged cloudease, "
            "plus a one-time Lambda and its role. "
            "Delete the stack to revoke access. "
            f"See the {link}.</p>"
            "<p>You do not copy a role ARN or an external id.</p>"
        )
    note = TEMPLATE_NOTE if published else OPERATOR_NOTE
    return (
        '<p class="status">Not connected</p>'
        f"{_connect_guidance(False)}"
        '<p><button id="connect" disabled>Connect AWS</button></p>'
        f'<p id="connect-note">{html.escape(note)}</p>'
    )


_UPLOAD_JS = """\
function uploadStatus(form, text) {
  var status = form.querySelector(".upload-status");
  if (!status) return;
  status.hidden = !text;
  status.textContent = text;
}
function uploadBusy(form, busy) {
  if (busy) form.setAttribute("data-busy", "1");
  else form.removeAttribute("data-busy");
  var buttons = form.querySelectorAll('button[type="submit"]');
  for (var b = 0; b < buttons.length; b++) buttons[b].disabled = busy;
}
function uploadFailed(form) {
  uploadBusy(form, false);
  uploadStatus(form, "The upload did not finish. Check your connection and try again.");
}
var uploadForms = document.querySelectorAll("form");
for (var f = 0; f < uploadForms.length; f++) {
  if (!uploadForms[f].querySelector('input[type="file"]')) continue;
  uploadForms[f].addEventListener("submit", function (event) {
    var form = event.currentTarget;
    if (form.getAttribute("data-busy") === "1") {
      event.preventDefault();
      return;
    }
    var inputs = form.querySelectorAll('input[type="file"]');
    var hasFiles = false;
    for (var n = 0; n < inputs.length; n++) {
      if (inputs[n].files && inputs[n].files.length) hasFiles = true;
    }
    uploadBusy(form, true);
    if (!hasFiles) {
      uploadStatus(form, "Deploying…");
      return;
    }
    event.preventDefault();
    uploadStatus(form, "Uploading…");
    var data = new FormData();
    for (var i = 0; i < form.elements.length; i++) {
      var field = form.elements[i];
      if (!field.name || field.type === "file" || field.type === "submit") continue;
      if (field.type === "checkbox" && !field.checked) continue;
      data.append(field.name, field.value);
    }
    for (var k = 0; k < inputs.length; k++) {
      var input = inputs[k];
      if (!input.files) continue;
      for (var j = 0; j < input.files.length; j++) {
        var file = input.files[j];
        data.append(input.name, file, file.webkitRelativePath || file.name);
      }
    }
    fetch(form.action, {
      method: "POST",
      body: data,
      credentials: "same-origin",
      redirect: "follow"
    }).then(function (response) {
      if (response.redirected) {
        window.location = response.url;
        return;
      }
      response.text().then(function (html) {
        document.open();
        document.write(html);
        document.close();
      }).catch(function () { uploadFailed(form); });
    }).catch(function () { uploadFailed(form); });
  });
}
document.addEventListener("DOMContentLoaded", function () {
  var boxes = document.querySelectorAll('input[type="checkbox"][name="waf"]');
  function showEstimate(box) {
    var form = box.form;
    if (!form) return;
    var line = form.querySelector(".estimate");
    if (!line) return;
    line.textContent = box.checked ? line.getAttribute("data-on") : line.getAttribute("data-off");
  }
  for (var i = 0; i < boxes.length; i++) {
    boxes[i].addEventListener("change", function (event) {
      showEstimate(event.currentTarget);
    });
  }
});
function watchConnection() {
  var steps = document.getElementById("connect-steps");
  if (!steps || steps.getAttribute("data-watch") !== "1") return;
  var timer = setInterval(function () {
    fetch("/connect/status", { credentials: "same-origin", cache: "no-store" })
      .then(function (response) { return response.text(); })
      .then(function (body) {
        if (body.indexOf("connected") === 0) {
          clearInterval(timer);
          window.location.reload();
        }
      })
      .catch(function () {});
  }, 15000);
}
watchConnection();
"""


def _form_waf(fields: dict[str, str]) -> bool:
    """True only when the deploy form checkbox posts waf=yes."""
    return fields.get("waf", "") == "yes"


def _estimate_html(checked: bool) -> str:
    off = deploy.monthly_cost_brief(False)
    on = deploy.monthly_cost_brief(True)
    shown = on if checked else off
    return (
        f'<p class="hint estimate" data-off="{html.escape(off, quote=True)}" '
        f'data-on="{html.escape(on, quote=True)}">{html.escape(shown)}</p>'
    )


def _waf_field(checked: bool) -> str:
    mark = " checked" if checked else ""
    return (
        '<p><label class="check">'
        f'<input type="checkbox" name="waf" value="yes"{mark}>'
        " Basic firewall (WAF)</label></p>"
        f"{_estimate_html(checked)}"
    )


def _domain_field(value: str | None = None) -> str:
    extra = ""
    if value is not None:
        extra = f' value="{html.escape(value, quote=True)}"'
    return (
        f'<p><label>Domain <input name="domain"{extra} autocomplete="off"></label></p>'
        '<p class="hint">Optional, e.g. www.example.com. '
        "The DNS record appears on the deploy page as soon as it is ready. "
        "Add it while the deploy runs.</p>"
    )


def _deploy_form(token: str, ready: bool, reason: str) -> str:
    off = "" if ready else " disabled"
    blocked = f'<p id="deploy-blocked">{html.escape(reason)}</p>' if reason else ""
    return f"""<form id="deploy" method="post" action="/deploy" enctype="multipart/form-data">
{csrf_input(token)}
<p><label>Site name <input name="name" autocomplete="off"></label></p>
<p><label>Folder <input type="file" name="files" webkitdirectory multiple{off}></label></p>
<p><label>Zip <input type="file" name="files" accept=".zip,application/zip"{off}></label></p>
<p class="hint" id="zip-note">{_ZIP_NOTE}</p>
<p id="upload-note">Upload a folder of static files, such as index.html,
CSS, JavaScript, and images, or a .zip of that folder.
Use a folder or a Git URL, not both.</p>
<p><label>Git URL <input name="git" placeholder="https://github.com/org/repo" autocomplete="off"{off}></label></p>
{_domain_field()}
{_waf_field(False)}
{blocked}
<p class="upload-status" hidden></p>
<p><button class="primary" type="submit"{off}>Deploy</button></p>
</form>
<script src="/upload.js"></script>
"""


def _site_state(store: AccountStore, site: HostedSite) -> dict[str, str]:
    """Saved deploy state when the site folder is under the sites root."""
    base = os.path.realpath(sites_root_for(store))
    target = os.path.realpath(site.folder)
    if not target.startswith(base + os.sep):
        return {}
    return deploy.load_state(Path(target))


def _dns_now_box(records: list[tuple[str, str, str]], suffix: str = "") -> str:
    """Copy-paste validation records. The job page has no suffix."""
    if not records:
        return ""
    now_id = "dns-now" if not suffix else f"dns-now-{suffix}"
    record_id = "dns-record" if not suffix else f"dns-record-{suffix}"
    lines = "\n".join(f"{name} {kind} {value}" for name, kind, value in records)
    return (
        f'<p id="{now_id}">{html.escape(deploy.DNS_NOW)}</p>'
        f'<pre id="{record_id}">{html.escape(lines)}</pre>'
    )


def _site_dns(store: AccountStore, site: HostedSite) -> str:
    """Validation and site DNS records for a saved custom domain."""
    if not site.domain:
        return ""
    state = _site_state(store, site)
    name = state.get("validation_name", "")
    value = state.get("validation_value", "")
    host = ""
    if site.url.startswith("https://") and " " not in site.url:
        host = site.url.removeprefix("https://")
    checklist = deploy.dns_checklist(site.domain, host, name, value)
    return f'<pre id="dns-{site.id}">{html.escape(checklist)}</pre>'


def _site_pending_dns(store: AccountStore, user_id: int, site: HostedSite) -> str:
    """Validation records while the latest domain job has not finished."""
    job = store.latest_hosted_job(user_id, site.id)
    if job is None or job.status == "done" or job.kind == "destroy":
        return ""
    lines = [line for line in job.log.split("\n") if line]
    records = deploy.validation_records_for(
        lines,
        _site_state(store, site),
        domain_job=bool(job.domain),
    )
    return _dns_now_box(records, str(site.id))


def _site_deployed(site: HostedSite) -> bool:
    return site.url.startswith("https://") and " " not in site.url


def _site_error(store: AccountStore, user_id: int, site: HostedSite) -> str:
    """Latest failed job for this site. A newer success clears it."""
    job = store.latest_hosted_job(user_id, site.id)
    if job is None or job.status != "error" or not job.message.strip():
        return ""
    return f'<p class="alert" id="site-error-{site.id}">{html.escape(job.message)}</p>'


def _site_progress(site: HostedSite, job: HostedJob) -> str:
    """Running or queued deploy, with a link back to the job page."""
    label = "Deploying…" if job.status == "running" else "Waiting…"
    href = html.escape(f"/jobs/{job.id}", quote=True)
    return (
        f'<span id="site-status-{site.id}" class="status run">{label}</span>'
        f'<a id="job-link-{site.id}" href="{href}">View progress</a>'
    )


def _site_status(store: AccountStore, user_id: int, site: HostedSite) -> str:
    """Visible deploy state for a site row. A saved job survives a new session."""
    job = store.latest_hosted_job(user_id, site.id)
    if job is not None and job.kind == "deploy" and job.status in {"running", "queued"}:
        return _site_progress(site, job)
    if _site_deployed(site):
        return f'<span id="site-status-{site.id}" class="status ok">Deployed</span>'
    return f'<span id="site-status-{site.id}" class="status">Not deployed</span>'


def _site_cost(store: AccountStore, site: HostedSite) -> str:
    """Short monthly estimate for a site that already has a URL."""
    if not _site_deployed(site):
        return ""
    state = _site_state(store, site)
    waf = bool(state.get("web_acl_arn") or state.get("web_acl_id"))
    text = html.escape(deploy.monthly_cost_brief(waf))
    return f'<span class="cost" id="cost-{site.id}">{text}</span>'


def _site_records(store: AccountStore, user_id: int, site: HostedSite) -> str:
    """Pending validation box, or the checklist once that job has finished."""
    pending = _site_pending_dns(store, user_id, site)
    if pending:
        return pending
    return _site_dns(store, site)


def _sites_html(store: AccountStore, user_id: int, token: str) -> str:
    rows = store.list_hosted_sites(user_id)
    if not rows:
        return '<p class="empty">No sites yet.</p><ul id="sites"></ul>'
    items: list[str] = []
    showed_cost = False
    for site in rows:
        link = ""
        if site.url.startswith("https://") and " " not in site.url:
            safe = html.escape(site.url, quote=True)
            link = f'<a href="{safe}">{safe}</a>'
        elif site.url:
            link = html.escape(site.url)
        else:
            link = "Not deployed yet"
        folder_field = ""
        form_enctype = ""
        state = _site_state(store, site)
        waf_on = bool(state.get("web_acl_arn") or state.get("web_acl_id"))
        domain_field = _domain_field(site.domain)
        waf_field = _waf_field(waf_on)
        ready = _deploy_ready(store, user_id)
        off = "" if ready else " disabled"
        if site.source_kind == "upload":
            form_enctype = ' enctype="multipart/form-data"'
            folder_field = (
                "<p><label>Updated folder "
                f'<input type="file" name="files" webkitdirectory multiple{off}>'
                "</label></p>"
                "<p><label>Zip "
                f'<input type="file" name="files" accept=".zip,application/zip"{off}>'
                "</label></p>"
                f'<p class="hint" id="zip-note-{site.id}">{_ZIP_NOTE}</p>'
            )
        cost = _site_cost(store, site)
        if cost:
            showed_cost = True
        items.append(
            f"""<li id="site-{site.id}">
<div class="site-head">
<span class="name">{html.escape(site.name)}</span>
{_site_status(store, user_id, site)}
{cost}
</div>
<p class="url">{link}</p>
{_site_error(store, user_id, site)}
{_site_records(store, user_id, site)}
<div class="actions">
<form method="post" action="/redeploy"{form_enctype}>
{csrf_input(token)}
<input type="hidden" name="site_id" value="{site.id}">
{folder_field}
{domain_field}
{waf_field}
<p class="upload-status" hidden></p>
<p><button class="primary" type="submit"{off}>Redeploy</button></p>
</form>
<form method="post" action="/destroy">
{csrf_input(token)}
<input type="hidden" name="site_id" value="{site.id}">
<p><button class="danger" type="submit">Destroy</button></p>
</form>
</div>
</li>"""
        )
    note = ""
    if showed_cost:
        note = (
            '<p class="hint">Rough monthly estimate for a small site. Not a bill.</p>'
        )
    return note + '<ul id="sites">' + "".join(items) + "</ul>"


def _removal_items(state: dict[str, str]) -> str:
    """Lines for resources this destroy will delete."""
    items = ["The CloudFront distribution", "The S3 bucket"]
    if state.get("web_acl_name") and state.get("web_acl_id"):
        items.append("The WAF")
    if state.get("certificate_arn") and state.get("certificate_requested") == "true":
        items.append("The certificate")
    items.append("The saved upload copy")
    return "\n".join(f"<li>{item}</li>" for item in items)


def _confirm_page(
    token: str,
    site_id: int,
    name: str,
    state: dict[str, str],
    message: str = "",
) -> str:
    safe = html.escape(name)
    note = f'<p class="alert">{html.escape(message)}</p>' if message else ""
    return _page(
        "Destroy",
        f"""
<main class="wrap">
<h1>Destroy {safe}?</h1>
<p>This removes:</p>
<ul>
{_removal_items(state)}
</ul>
<p>This cannot be undone.</p>
{note}
<form method="post" action="/destroy">
{csrf_input(token)}
<input type="hidden" name="site_id" value="{site_id}">
<p><label>Type {safe} to confirm
<input name="confirm" autocomplete="off" autocapitalize="off" spellcheck="false">
</label></p>
<p><button class="danger" type="submit">Destroy this site</button></p>
</form>
<p><a href="/">Back</a></p>
</main>
""",
    )


def _progress_header(job: Job) -> list[tuple[str, str]]:
    with _jobs_lock:
        lines = list(job.lines)
        job_id = job.id
    if not lines:
        return []
    payload = (job_id + "\n" + "\n".join(lines)).encode()
    token = base64.b64encode(payload).decode()
    return [("X-CloudEase-Progress", token)]


def _template_from_launch(launch: str) -> str:
    """Template URL embedded in a quick-create link. Do not log it."""
    fragment = urlsplit(launch).fragment
    _path, _sep, query = fragment.partition("?")
    found = parse_qs(query).get("templateURL", [])
    if not found:
        return ""
    return found[-1]


def _job_status_view(job: Job) -> tuple[str, str]:
    """Visible label and badge class for a job."""
    if job.status == "queued":
        return "Waiting…", "run"
    if job.status == "running":
        if job.kind == "destroy":
            return "Destroying…", "run"
        return "Deploying", "run"
    if job.status == "error":
        return "Error", "bad"
    if job.message == "Destroyed.":
        return "Destroyed", "ok"
    if job.url:
        return "Deployed", "ok"
    return "Done", "ok"


def _job_validation_records(job: Job) -> list[tuple[str, str, str]]:
    """Records saved for this site, or still only present in the job log."""
    state: dict[str, str] = {}
    store = job.store
    if store is not None and job.site_id:
        site = store.get_hosted_site(job.user_id, job.site_id)
        if site is not None:
            state = _site_state(store, site)
    with _jobs_lock:
        lines = list(job.lines)
    return deploy.validation_records_for(lines, state, domain_job=bool(job.domain))


_PROGRESS_STAMP = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z ")


def _readable_progress(lines: list[str]) -> str:
    """Status lines with the leading UTC stamp removed."""
    if not lines:
        return ""
    items = "\n".join(
        f"<li>{html.escape(_PROGRESS_STAMP.sub('', line, count=1))}</li>"
        for line in lines
    )
    return f'<h2>Progress</h2>\n<ol class="progress" id="progress">\n{items}\n</ol>'


def _job_page(job: Job, username: str = "", token: str = "") -> str:
    label, kind = _job_status_view(job)
    refresh = ""
    waiting = ""
    spinner = ""
    if job.status in {"running", "queued"}:
        refresh = '<meta http-equiv="refresh" content="3">'
        waiting = "<p>This page refreshes every few seconds.</p>"
        if job.status == "running":
            spinner = '<span class="spinner" aria-hidden="true"></span>'
    url = ""
    if job.url:
        safe = html.escape(job.url, quote=True)
        url = f'<p id="url"><a href="{safe}">{safe}</a></p>'
    message = ""
    if job.message:
        tone = "alert" if job.status == "error" else "banner"
        message = f'<p class="{tone}" id="message">{html.escape(job.message)}</p>'
    pending = ""
    if job.status != "done":
        pending = _dns_now_box(_job_validation_records(job))
    with _jobs_lock:
        lines = list(job.lines)
    header = _account_header(username, token) if username and token else _SITE_HEADER
    return _page(
        label,
        f"""
{header}
<main class="wrap">
<p class="status {kind}">{spinner}{html.escape(label)}</p>
<p class="sr" id="job">{html.escape(job.status)}</p>
{url}
{message}
{waiting}
{pending}
{_readable_progress(lines)}
<p><a href="/">Sites</a></p>
</main>
{_SITE_FOOTER}
""",
        refresh,
    )


def _landing() -> str:
    return _page(
        "CloudEase",
        f"""
{_SITE_HEADER}
<main class="wrap">
<h1>Deploy your static site in one click.</h1>
<p>CloudEase deploys your static site into your own AWS (Amazon Web Services) account. The files go in a private S3 bucket. Visitors use an HTTPS CloudFront address.</p>
<p><a class="primary" href="/register">Start free trial</a></p>
<p id="home-price">7-day free trial, no card needed. Then $7 a month. AWS bills your account separately.</p>
<p class="callout" id="own-account">CloudEase creates the bucket, the CloudFront address, and the related resources in the AWS account you connect.</p>
<h2>How it works</h2>
<ol class="steps">
<li><strong>Connect AWS.</strong> Link the account that will hold the site.</li>
<li><strong>Add the files.</strong> Upload a folder, a .zip, or a public Git URL.</li>
<li><strong>Open the site.</strong> You get a live HTTPS address.</li>
</ol>
<p>
<a class="primary" href="/login">Log in</a>
<a class="secondary" href="/register">Register</a>
</p>
</main>
""",
    )


def _page(title: str, body: str, head: str = "") -> str:
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
{_HEAD_EXTRA}
{head}
<title>{html.escape(title)}</title>
</head>
<body>
{body}
</body>
</html>
"""


def _with_style(body: str) -> str:
    """Add the hosted stylesheet to a page built outside this module."""
    if 'name="viewport"' in body or "</head>" not in body:
        return body
    styled = body.replace("</head>", _HEAD_EXTRA + "</head>", 1)
    if _LOCAL_BRAND in styled:
        styled = styled.replace(_LOCAL_BRAND, _SITE_HEADER, 1)
        styled = styled.replace("</body>", _SITE_FOOTER + "\n</body>", 1)
    return styled


def _html(
    status: int, body: str, headers: list[tuple[str, str]] | None = None
) -> tuple[int, str, list[tuple[str, str]]]:
    extra = list(headers or [])
    extra.append(("Content-Type", "text/html; charset=utf-8"))
    return status, _with_style(body), extra


def _plain(status: int, body: str) -> tuple[int, str, list[tuple[str, str]]]:
    return status, body, [("Content-Type", "text/plain; charset=utf-8")]


def _redirect(
    location: str,
    cookie: str | None = None,
    extra: list[tuple[str, str]] | None = None,
):
    headers = [("Location", location)]
    if cookie is not None:
        headers.append(("Set-Cookie", cookie))
    if extra:
        headers.extend(extra)
    return 303, "", headers


_BOT_TOKEN_MIN = 16
_BOT_JSON_LIMIT = 100_000
_BOT_DROPPED = ("token", "authorization", "access_token")


def _bot_config_error() -> str | None:
    """Name the missing bot setting. A configured pair returns None."""
    token = os.environ.get("CLOUDEASE_BOT_TOKEN", "").strip()
    user = os.environ.get("CLOUDEASE_BOT_USER", "").strip()
    token_ok = len(token) >= _BOT_TOKEN_MIN
    user_ok = bool(user)
    if token_ok and user_ok:
        return None
    if not token_ok and not user_ok:
        return "Set CLOUDEASE_BOT_TOKEN and CLOUDEASE_BOT_USER."
    if not token_ok:
        return "Set CLOUDEASE_BOT_TOKEN to at least 16 characters."
    return "Set CLOUDEASE_BOT_USER."


def _bot_token_matches(header: str) -> bool:
    """True when the bearer token matches. A different length does not raise."""
    expected = os.environ.get("CLOUDEASE_BOT_TOKEN", "").strip()
    prefix = "Bearer "
    if len(expected) < _BOT_TOKEN_MIN or not header.startswith(prefix):
        return False
    given = header[len(prefix) :].strip()
    if len(given) != len(expected):
        return False
    return secrets.compare_digest(given, expected)


def _bot(
    method: str,
    route: str,
    body: bytes,
    headers: dict[str, str],
    store: AccountStore,
) -> tuple[int, str, list[tuple[str, str]]]:
    problem = _bot_config_error()
    if problem is not None:
        return _bot_error(503, problem)
    if not _bot_token_matches(_header(headers, "Authorization")):
        return _bot_error(401, "Unauthorized.")
    try:
        user_id = store.ensure_user(os.environ.get("CLOUDEASE_BOT_USER", ""))
    except AccountError as exc:
        return _bot_error(503, str(exc))
    if method == "GET" and route == "/bot/sites":
        return _bot_sites(store, user_id)
    if method == "GET" and route.startswith("/bot/sites/"):
        return _bot_one_site(store, user_id, route[len("/bot/sites/") :])
    if method == "GET" and route.startswith("/bot/jobs/"):
        return _bot_job_status(store, user_id, route[len("/bot/jobs/") :])
    if method == "POST" and route == "/bot/deploy":
        return _bot_deploy(body, store, user_id)
    if method == "POST" and route == "/bot/redeploy":
        return _bot_redeploy(body, store, user_id)
    if method == "POST" and route == "/bot/destroy":
        return _bot_destroy(body, store, user_id)
    return _bot_error(404, "Not found.")


def _bot_sites(
    store: AccountStore, user_id: int
) -> tuple[int, str, list[tuple[str, str]]]:
    rows = store.list_hosted_sites(user_id)
    return _json(200, {"sites": [_bot_site_payload(store, site) for site in rows]})


def _bot_one_site(
    store: AccountStore, user_id: int, raw: str
) -> tuple[int, str, list[tuple[str, str]]]:
    if not raw.isdigit():
        return _bot_error(404, "Site was not found.")
    site = store.get_hosted_site(user_id, int(raw))
    if site is None:
        return _bot_error(404, "Site was not found.")
    return _json(200, _bot_site_payload(store, site))


def _bot_site_payload(store: AccountStore, site: HostedSite) -> dict[str, object]:
    """Saved site fields a bot can read. No certificate ARN and no folder path."""
    deployed = _site_deployed(site)
    estimate = ""
    if deployed:
        state = _site_state(store, site)
        waf = bool(state.get("web_acl_arn") or state.get("web_acl_id"))
        estimate = deploy.monthly_cost_brief(waf=waf)
    return {
        "id": site.id,
        "name": site.name,
        "url": site.url,
        "domain": site.domain,
        "deployed": deployed,
        "estimate": estimate,
    }


def _bot_job_status(
    store: AccountStore, user_id: int, job_id: str
) -> tuple[int, str, list[tuple[str, str]]]:
    job = _job_for(user_id, job_id, store)
    if job is None:
        return _bot_error(404, "Job was not found.")
    with _jobs_lock:
        payload = {
            "job_id": job.id,
            "status": job.status,
            "url": job.url,
            "message": job.message,
            "lines": list(job.lines),
        }
    return _json(200, payload)


def _bot_deploy(
    body: bytes, store: AccountStore, user_id: int
) -> tuple[int, str, list[tuple[str, str]]]:
    try:
        data = _bot_body(body)
        parsed = parse_git_url(_bot_text(data, "git"))
        domain = _optional_domain(_bot_text(data, "domain"))
        name = _bot_text(data, "name")
    except ControlError as exc:
        return _bot_error(400, str(exc))
    except deploy.DeployError as exc:
        return _bot_error(400, str(exc))
    if not store.can_deploy(user_id):
        return _bot_error(400, INACTIVE_MESSAGE)
    if not store.email_is_verified(user_id):
        return _bot_error(400, VERIFY_MESSAGE)
    if store.connection_secrets(user_id) is None:
        return _bot_error(400, "Connect an AWS account before deploying.")
    if _account_busy(user_id):
        return _bot_error(409, BUSY)
    try:
        site_id = _prepare_site(store, user_id, name, parsed, [])
    except ControlError as exc:
        return _bot_error(400, str(exc))
    job_id = _start_job(
        user_id,
        lambda current, site=site_id, chosen=domain: _run_deploy(
            store, user_id, site, current, False, domain=chosen
        ),
        store=store,
        site_id=site_id,
        domain=domain or "",
    )
    if job_id is None:
        return _bot_error(409, BUSY)
    return _bot_accepted(user_id, job_id)


def _bot_redeploy(
    body: bytes, store: AccountStore, user_id: int
) -> tuple[int, str, list[tuple[str, str]]]:
    try:
        data = _bot_body(body)
        site_key = _bot_site_id(data)
        domain = _optional_domain(_bot_text(data, "domain"))
    except ControlError as exc:
        return _bot_error(400, str(exc))
    except deploy.DeployError as exc:
        return _bot_error(400, str(exc))
    site = store.get_hosted_site(user_id, int(site_key)) if site_key else None
    if site is None:
        return _bot_error(404, "Site was not found.")
    if not store.can_deploy(user_id):
        return _bot_error(400, INACTIVE_MESSAGE)
    if not store.email_is_verified(user_id):
        return _bot_error(400, VERIFY_MESSAGE)
    if store.connection_secrets(user_id) is None:
        return _bot_error(400, "Connect an AWS account before deploying.")
    if _account_busy(user_id):
        return _bot_error(409, BUSY)
    refresh = site.source_kind == "git"
    job_id = _start_job(
        user_id,
        lambda current, site_id=site.id, pull=refresh, chosen=domain: _run_deploy(
            store, user_id, site_id, current, pull, domain=chosen
        ),
        store=store,
        site_id=site.id,
        domain=domain or "",
        refresh=refresh,
    )
    if job_id is None:
        return _bot_error(409, BUSY)
    return _bot_accepted(user_id, job_id)


def _bot_destroy(
    body: bytes, store: AccountStore, user_id: int
) -> tuple[int, str, list[tuple[str, str]]]:
    try:
        data = _bot_body(body)
        confirm = _bot_text(data, "confirm")
    except ControlError as exc:
        return _bot_error(400, str(exc))
    if confirm != "destroy":
        return _bot_error(400, "Send confirm destroy to delete the site.")
    try:
        site_key = _bot_site_id(data)
    except ControlError as exc:
        return _bot_error(400, str(exc))
    site = store.get_hosted_site(user_id, int(site_key)) if site_key else None
    if site is None:
        return _bot_error(404, "Site was not found.")
    if store.connection_secrets(user_id) is None:
        return _bot_error(400, "Connect an AWS account before destroying.")
    if _account_busy(user_id):
        return _bot_error(409, BUSY)
    job_id = _start_job(
        user_id,
        lambda current, site_id=site.id: _run_destroy(store, user_id, site_id, current),
        "destroy",
        store=store,
        site_id=site.id,
    )
    if job_id is None:
        return _bot_error(409, BUSY)
    return _bot_accepted(user_id, job_id)


def _bot_accepted(user_id: int, job_id: str) -> tuple[int, str, list[tuple[str, str]]]:
    job = _job_for(user_id, job_id)
    status = "running"
    if job is not None:
        with _jobs_lock:
            status = job.status
    return _json(202, {"job_id": job_id, "status": status})


def _bot_body(body: bytes) -> dict[str, object]:
    if len(body) > _BOT_JSON_LIMIT:
        raise ControlError("Send a JSON object.")
    try:
        parsed = json.loads(body.decode("utf-8"))
    except (UnicodeError, json.JSONDecodeError):
        raise ControlError("Send a JSON object.")
    if not isinstance(parsed, dict):
        raise ControlError("Send a JSON object.")
    for key in _BOT_DROPPED:
        parsed.pop(key, None)
    return parsed


def _bot_text(data: dict[str, object], key: str) -> str:
    if key not in data or data[key] is None:
        return ""
    value = data[key]
    if isinstance(value, str):
        return value
    raise ControlError("Send a JSON object.")


def _bot_site_id(data: dict[str, object]) -> str:
    if "site_id" not in data or data["site_id"] is None:
        return ""
    value = data["site_id"]
    if isinstance(value, (bool, float)):
        raise ControlError("Send a JSON object.")
    if isinstance(value, int):
        if value < 0:
            return ""
        return str(value)
    if isinstance(value, str):
        text = value.strip()
        if text.isdigit():
            return text
        return ""
    raise ControlError("Send a JSON object.")


def _json(
    status: int, payload: dict[str, object]
) -> tuple[int, str, list[tuple[str, str]]]:
    body = json.dumps(payload, separators=(",", ":"))
    return status, body, [("Content-Type", "application/json; charset=utf-8")]


def _bot_error(status: int, message: str) -> tuple[int, str, list[tuple[str, str]]]:
    return _json(status, {"error": message})


def _missing() -> tuple[int, str, list[tuple[str, str]]]:
    return _html(
        404,
        _page(
            "Not found",
            '<main class="wrap">'
            "<p>Not found.</p>"
            '<p><a href="/">CloudEase</a></p>'
            "</main>",
        ),
    )


if __name__ == "__main__":
    main()
