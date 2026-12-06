"""Local usernames, saved roles, and deploy history for the CloudEase form."""

from __future__ import annotations

import hashlib
import hmac
import html
import os
import re
import secrets
import sqlite3
import time
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path

COOKIE_NAME = "cloudease"
MIN_PASSWORD = 8
TRIAL_DAYS = 7
PLAN_PRICE = "$7/month"
SESSION_HOURS = 24
SESSION_HOURS_MAX = 168
CSRF_FIELD = "csrf"
CSRF_EXPIRED = "The form expired. Reload the page and try again."
PLAN_OVERRIDE_DENIED = (
    "Plan changes are only available when the local plan override is turned on."
)
INACTIVE_MESSAGE = (
    "This account is inactive. Deploy and redeploy need a trial or active plan."
)
_PLANS = frozenset({"trial", "active", "inactive"})
_USERNAME = re.compile(r"[A-Za-z0-9._@+-]{1,64}")
_LOGIN_FAILED = "Unknown username or password."
_REGISTER_FAILED = "Could not register that username."


class AccountError(Exception):
    """A registration, login, or saved-role request that should be shown."""


@dataclass(frozen=True)
class Plan:
    status: str
    trial_ends: str
    expired: bool
    stripe_customer_id: str = ""


@dataclass(frozen=True)
class SavedRole:
    id: int
    name: str
    role_arn: str
    external_id: str


@dataclass(frozen=True)
class DeployRecord:
    id: int
    site_name: str
    folder: str
    url: str
    deployed_at: str
    waf: bool
    role_arn: str
    external_id: str


def session_hours() -> int:
    raw = os.environ.get("CLOUDEASE_SESSION_HOURS", "").strip()
    if not raw:
        return SESSION_HOURS
    try:
        hours = int(raw)
    except ValueError:
        return SESSION_HOURS
    if hours < 1 or hours > SESSION_HOURS_MAX:
        return SESSION_HOURS
    return hours


def session_max_age() -> int:
    return session_hours() * 3600


def plan_override_enabled() -> bool:
    value = os.environ.get("CLOUDEASE_PLAN_OVERRIDE", "").strip().lower()
    return value in {"1", "true"}


def _restrict(path: Path, mode: int) -> None:
    try:
        os.chmod(path, mode)
    except OSError:
        return


def default_db_path() -> Path:
    root = Path.home() / ".cloudease"
    root.mkdir(parents=True, exist_ok=True)
    _restrict(root, 0o700)
    return root / "accounts.sqlite"


def cookie_token(header: str | None) -> str:
    if not header:
        return ""
    for part in header.split(";"):
        name, sep, value = part.strip().partition("=")
        if sep and name == COOKIE_NAME:
            return value
    return ""


def set_cookie_header(token: str) -> str:
    age = session_max_age()
    return f"{COOKIE_NAME}={token}; HttpOnly; Path=/; SameSite=Lax; Max-Age={age}"


def clear_cookie_header() -> str:
    return f"{COOKIE_NAME}=; HttpOnly; Path=/; SameSite=Lax; Max-Age=0"


def _hash_password(password: str, salt: bytes) -> str:
    digest = hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1)
    return digest.hex()


def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


_CSRF_SECRET = secrets.token_bytes(32)


def _csrf_scope(session_token: str) -> str:
    if not session_token:
        return "anon"
    return _token_hash(session_token)


def issue_csrf(session_token: str = "", now: float | None = None) -> str:
    """Return a reusable form token bound to this session, or to anon."""
    scope = _csrf_scope(session_token)
    current = time.time() if now is None else now
    expires = int(current) + session_max_age()
    payload = f"{scope}.{expires}"
    signature = hmac.new(_CSRF_SECRET, payload.encode(), hashlib.sha256).hexdigest()
    return f"{payload}.{signature}"


def csrf_valid(session_token: str, supplied: str, now: float | None = None) -> bool:
    scope, first, rest = supplied.partition(".")
    expires_raw, second, signature = rest.partition(".")
    if not first or not second or not scope or not expires_raw or not signature:
        return False
    expected_scope = _csrf_scope(session_token)
    if len(scope) != len(expected_scope) or not hmac.compare_digest(
        scope, expected_scope
    ):
        return False
    payload = f"{scope}.{expires_raw}"
    expected = hmac.new(_CSRF_SECRET, payload.encode(), hashlib.sha256).hexdigest()
    if len(signature) != len(expected) or not hmac.compare_digest(signature, expected):
        return False
    try:
        expires = int(expires_raw)
    except ValueError:
        return False
    current = int(time.time() if now is None else now)
    return current < expires


def csrf_input(session_token: str = "") -> str:
    token = html.escape(issue_csrf(session_token), quote=True)
    return f'<input type="hidden" name="{CSRF_FIELD}" value="{token}">'


def _normalize_username(value: str) -> str:
    name = value.strip().lower()
    if _USERNAME.fullmatch(name) is None:
        raise AccountError("Username must be 1 to 64 letters, numbers, or . _ @ + -.")
    return name


def _password_matches(password: str, salt_hex: str, expected: str) -> bool:
    try:
        digest = _hash_password(password, bytes.fromhex(salt_hex))
    except ValueError:
        return False
    if len(digest) != len(expected):
        return False
    return hmac.compare_digest(digest, expected)


class AccountStore:
    def __init__(self, path: Path) -> None:
        self.path = path
        self.path.parent.mkdir(parents=True, exist_ok=True)
        _restrict(self.path.parent, 0o700)
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS users (
                    id INTEGER PRIMARY KEY,
                    username TEXT NOT NULL UNIQUE,
                    salt TEXT NOT NULL,
                    password_hash TEXT NOT NULL,
                    plan TEXT NOT NULL DEFAULT 'trial',
                    trial_ends TEXT NOT NULL DEFAULT '',
                    stripe_customer_id TEXT NOT NULL DEFAULT '',
                    stripe_subscription_id TEXT NOT NULL DEFAULT ''
                );
                CREATE TABLE IF NOT EXISTS sessions (
                    token_hash TEXT PRIMARY KEY,
                    user_id INTEGER NOT NULL,
                    expires_at TEXT NOT NULL DEFAULT ''
                );
                CREATE TABLE IF NOT EXISTS roles (
                    id INTEGER PRIMARY KEY,
                    user_id INTEGER NOT NULL,
                    name TEXT NOT NULL,
                    role_arn TEXT NOT NULL,
                    external_id TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS deploys (
                    id INTEGER PRIMARY KEY,
                    user_id INTEGER NOT NULL,
                    site_name TEXT NOT NULL,
                    folder TEXT NOT NULL DEFAULT '',
                    url TEXT NOT NULL,
                    deployed_at TEXT NOT NULL,
                    waf INTEGER NOT NULL DEFAULT 1,
                    role_arn TEXT NOT NULL DEFAULT '',
                    external_id TEXT NOT NULL DEFAULT ''
                );
                """
            )
            self._migrate(conn)
        _restrict(self.path, 0o600)

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self.path, timeout=5)
        conn.row_factory = sqlite3.Row
        try:
            yield conn
            conn.commit()
        finally:
            conn.close()

    def register(self, username: str, password: str, confirm: str) -> str:
        name = _normalize_username(username)
        if password != confirm:
            raise AccountError("Those passwords do not match.")
        if len(password) < MIN_PASSWORD:
            raise AccountError("Password must be at least 8 characters.")
        salt = secrets.token_bytes(16)
        digest = _hash_password(password, salt)
        try:
            with self._connect() as conn:
                conn.execute(
                    """
                    INSERT INTO users (
                        username, salt, password_hash, plan, trial_ends
                    )
                    VALUES (?, ?, ?, 'trial', ?)
                    """,
                    (name, salt.hex(), digest, _trial_end()),
                )
        except sqlite3.IntegrityError as exc:
            raise AccountError(_REGISTER_FAILED) from exc
        return self.login(name, password)

    def login(self, username: str, password: str) -> str:
        try:
            name = _normalize_username(username)
        except AccountError:
            raise AccountError(_LOGIN_FAILED) from None
        with self._connect() as conn:
            row = conn.execute(
                "SELECT id, salt, password_hash FROM users WHERE username = ?",
                (name,),
            ).fetchone()
        if row is None or not _password_matches(
            password, str(row["salt"]), str(row["password_hash"])
        ):
            raise AccountError(_LOGIN_FAILED)
        token = secrets.token_urlsafe(32)
        expires = _session_expiry()
        with self._connect() as conn:
            _delete_expired(conn)
            conn.execute(
                """
                INSERT INTO sessions (token_hash, user_id, expires_at)
                VALUES (?, ?, ?)
                """,
                (_token_hash(token), int(row["id"]), expires),
            )
        return token

    def logout(self, token: str) -> None:
        if not token:
            return
        with self._connect() as conn:
            conn.execute(
                "DELETE FROM sessions WHERE token_hash = ?",
                (_token_hash(token),),
            )

    def user_for_token(self, token: str) -> tuple[int, str] | None:
        if not token:
            return None
        digest = _token_hash(token)
        with self._connect() as conn:
            _delete_expired(conn)
            row = conn.execute(
                """
                SELECT users.id AS id, users.username AS username
                FROM sessions
                JOIN users ON users.id = sessions.user_id
                WHERE sessions.token_hash = ?
                """,
                (digest,),
            ).fetchone()
        if row is None:
            return None
        return int(row["id"]), str(row["username"])

    def plan_for(self, user_id: int) -> Plan:
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT plan, trial_ends, stripe_customer_id
                FROM users WHERE id = ?
                """,
                (user_id,),
            ).fetchone()
        if row is None:
            return Plan("inactive", "", False, "")
        stored = str(row["plan"])
        ends = str(row["trial_ends"])
        customer = str(row["stripe_customer_id"] or "")
        if stored == "trial" and ends and ends <= _format_time(datetime.now(UTC)):
            return Plan("inactive", ends, True, customer)
        if stored not in _PLANS:
            return Plan("inactive", ends, False, customer)
        return Plan(stored, ends, False, customer)

    def can_deploy(self, user_id: int) -> bool:
        return self.plan_for(user_id).status in {"trial", "active"}

    def set_plan(self, user_id: int, plan: str) -> None:
        choice = plan.strip()
        if choice not in _PLANS:
            raise AccountError("Plan must be trial, active, or inactive.")
        ends = _trial_end() if choice == "trial" else ""
        with self._connect() as conn:
            conn.execute(
                "UPDATE users SET plan = ?, trial_ends = ? WHERE id = ?",
                (choice, ends, user_id),
            )

    def stripe_ids(self, user_id: int) -> tuple[str, str]:
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT stripe_customer_id, stripe_subscription_id
                FROM users WHERE id = ?
                """,
                (user_id,),
            ).fetchone()
        if row is None:
            return "", ""
        return (
            str(row["stripe_customer_id"] or ""),
            str(row["stripe_subscription_id"] or ""),
        )

    def user_exists(self, user_id: int) -> bool:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT id FROM users WHERE id = ?",
                (user_id,),
            ).fetchone()
        return row is not None

    def user_for_stripe_customer(self, customer_id: str) -> int | None:
        if not customer_id:
            return None
        with self._connect() as conn:
            row = conn.execute(
                "SELECT id FROM users WHERE stripe_customer_id = ?",
                (customer_id,),
            ).fetchone()
        if row is None:
            return None
        return int(row["id"])

    def set_stripe_billing(
        self,
        user_id: int,
        *,
        customer_id: str,
        subscription_id: str,
        plan: str,
    ) -> None:
        if plan not in {"active", "inactive"}:
            raise AccountError("Plan must be trial, active, or inactive.")
        current_customer, current_subscription = self.stripe_ids(user_id)
        with self._connect() as conn:
            conn.execute(
                """
                UPDATE users
                SET plan = ?, trial_ends = ?, stripe_customer_id = ?,
                    stripe_subscription_id = ?
                WHERE id = ?
                """,
                (
                    plan,
                    "",
                    customer_id or current_customer,
                    subscription_id or current_subscription,
                    user_id,
                ),
            )

    def add_role(self, user_id: int, name: str, role_arn: str, external_id: str) -> int:
        label = name.strip()
        if not label or len(label) > 64:
            raise AccountError("Role name must be 1 to 64 characters.")
        if len(external_id) > 1224:
            raise AccountError("External ID is too long.")
        with self._connect() as conn:
            cursor = conn.execute(
                """
                INSERT INTO roles (user_id, name, role_arn, external_id)
                VALUES (?, ?, ?, ?)
                """,
                (user_id, label, role_arn, external_id),
            )
            role_id = cursor.lastrowid
        if role_id is None:
            raise AccountError("Could not save that role.")
        return int(role_id)

    def list_roles(self, user_id: int) -> list[SavedRole]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT id, name, role_arn, external_id
                FROM roles
                WHERE user_id = ?
                ORDER BY id
                """,
                (user_id,),
            ).fetchall()
        return [
            SavedRole(
                int(row["id"]),
                str(row["name"]),
                str(row["role_arn"]),
                str(row["external_id"]),
            )
            for row in rows
        ]

    def get_role(self, user_id: int, role_id: int) -> SavedRole | None:
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT id, name, role_arn, external_id
                FROM roles
                WHERE user_id = ? AND id = ?
                """,
                (user_id, role_id),
            ).fetchone()
        if row is None:
            return None
        return SavedRole(
            int(row["id"]),
            str(row["name"]),
            str(row["role_arn"]),
            str(row["external_id"]),
        )

    def _migrate(self, conn: sqlite3.Connection) -> None:
        columns = {str(row[1]) for row in conn.execute("PRAGMA table_info(deploys)")}
        additions = (
            ("folder", "TEXT NOT NULL DEFAULT ''"),
            ("waf", "INTEGER NOT NULL DEFAULT 1"),
            ("role_arn", "TEXT NOT NULL DEFAULT ''"),
            ("external_id", "TEXT NOT NULL DEFAULT ''"),
        )
        for name, declaration in additions:
            if name not in columns:
                conn.execute(f"ALTER TABLE deploys ADD COLUMN {name} {declaration}")
        user_columns = {str(row[1]) for row in conn.execute("PRAGMA table_info(users)")}
        user_additions = (
            ("plan", "TEXT NOT NULL DEFAULT 'trial'"),
            ("trial_ends", "TEXT NOT NULL DEFAULT ''"),
            ("stripe_customer_id", "TEXT NOT NULL DEFAULT ''"),
            ("stripe_subscription_id", "TEXT NOT NULL DEFAULT ''"),
        )
        for name, declaration in user_additions:
            if name not in user_columns:
                conn.execute(f"ALTER TABLE users ADD COLUMN {name} {declaration}")
        session_columns = {
            str(row[1]) for row in conn.execute("PRAGMA table_info(sessions)")
        }
        if "expires_at" not in session_columns:
            conn.execute(
                "ALTER TABLE sessions ADD COLUMN expires_at TEXT NOT NULL DEFAULT ''"
            )
        conn.execute(
            """
            UPDATE users
            SET trial_ends = ?
            WHERE plan = 'trial' AND trial_ends = ''
            """,
            (_trial_end(),),
        )

    def record_deploy(
        self,
        user_id: int,
        site_name: str,
        folder: str,
        url: str,
        *,
        waf: bool = True,
        role_arn: str = "",
        external_id: str = "",
    ) -> None:
        when = datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S UTC")
        with self._connect() as conn:
            existing = None
            if folder:
                existing = conn.execute(
                    """
                    SELECT id FROM deploys
                    WHERE user_id = ? AND folder = ?
                    """,
                    (user_id, folder),
                ).fetchone()
            if existing is None:
                conn.execute(
                    """
                    INSERT INTO deploys (
                        user_id, site_name, folder, url, deployed_at,
                        waf, role_arn, external_id
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        user_id,
                        site_name,
                        folder,
                        url,
                        when,
                        int(waf),
                        role_arn,
                        external_id,
                    ),
                )
                return
            conn.execute(
                """
                UPDATE deploys
                SET site_name = ?, url = ?, deployed_at = ?, waf = ?,
                    role_arn = ?, external_id = ?
                WHERE id = ? AND user_id = ?
                """,
                (
                    site_name,
                    url,
                    when,
                    int(waf),
                    role_arn,
                    external_id,
                    int(existing["id"]),
                    user_id,
                ),
            )

    def get_deploy(self, user_id: int, deploy_id: int) -> DeployRecord | None:
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT id, site_name, folder, url, deployed_at,
                       waf, role_arn, external_id
                FROM deploys
                WHERE user_id = ? AND id = ?
                """,
                (user_id, deploy_id),
            ).fetchone()
        if row is None:
            return None
        return _deploy_record(row)

    def delete_deploy(self, user_id: int, deploy_id: int) -> None:
        with self._connect() as conn:
            conn.execute(
                "DELETE FROM deploys WHERE user_id = ? AND id = ?",
                (user_id, deploy_id),
            )

    def list_deploys(self, user_id: int) -> list[DeployRecord]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT id, site_name, folder, url, deployed_at,
                       waf, role_arn, external_id
                FROM deploys
                WHERE user_id = ?
                ORDER BY id DESC
                """,
                (user_id,),
            ).fetchall()
        seen: set[str] = set()
        records: list[DeployRecord] = []
        for row in rows:
            folder = str(row["folder"])
            key = folder if folder else f"id:{row['id']}"
            if key in seen:
                continue
            seen.add(key)
            records.append(_deploy_record(row))
            if len(records) == 20:
                break
        return records


def _page(title: str, body: str) -> str:
    return f"""<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>{html.escape(title)}</title></head>
<body>
<p><a href="/">CloudEase</a></p>
{body}
</body>
</html>
"""


def login_page(message: str = "", username: str = "") -> str:
    note = f"<p>{html.escape(message)}</p>" if message else ""
    value = html.escape(username, quote=True)
    return _page(
        "Log in",
        f"""{note}
<form method="post" action="/login" autocomplete="off">
{csrf_input()}
<p><label>Username <input name="username" value="{value}" autocomplete="off"></label></p>
<p><label>Password <input type="password" name="password" autocomplete="off"></label></p>
<p><button type="submit">Log in</button></p>
</form>
<p><a href="/register">Register</a></p>
""",
    )


def register_page(message: str = "", username: str = "") -> str:
    note = f"<p>{html.escape(message)}</p>" if message else ""
    value = html.escape(username, quote=True)
    return _page(
        "Register",
        f"""{note}
<form method="post" action="/register" autocomplete="off">
{csrf_input()}
<p><label>Username <input name="username" value="{value}" autocomplete="off"></label></p>
<p><label>Password <input type="password" name="password" autocomplete="off"></label></p>
<p><label>Repeat password <input type="password" name="confirm" autocomplete="off"></label></p>
<p><button type="submit">Register</button></p>
</form>
<p><a href="/login">Log in</a></p>
""",
    )


def _format_time(when: datetime) -> str:
    return when.strftime("%Y-%m-%d %H:%M:%S UTC")


def _session_expiry(when: datetime | None = None) -> str:
    start = when or datetime.now(UTC)
    return _format_time(start + timedelta(hours=session_hours()))


def _delete_expired(conn: sqlite3.Connection, now: str | None = None) -> None:
    stamp = now or _format_time(datetime.now(UTC))
    conn.execute(
        "DELETE FROM sessions WHERE expires_at = '' OR expires_at <= ?",
        (stamp,),
    )


def _trial_end() -> str:
    return _format_time(datetime.now(UTC) + timedelta(days=TRIAL_DAYS))


def plan_label(plan: Plan) -> str:
    price = f"({PLAN_PRICE}, Stripe test mode)"
    if plan.status == "trial":
        return f"Plan: trial until {plan.trial_ends} {price}."
    if plan.expired:
        return f"Plan: inactive (trial ended {plan.trial_ends}) {price}."
    return f"Plan: {plan.status} {price}."


def _deploy_record(row: sqlite3.Row) -> DeployRecord:
    return DeployRecord(
        int(row["id"]),
        str(row["site_name"]),
        str(row["folder"]),
        str(row["url"]),
        str(row["deployed_at"]),
        bool(row["waf"]),
        str(row["role_arn"]),
        str(row["external_id"]),
    )


def _url_html(url: str) -> str:
    safe = html.escape(url, quote=True)
    if url.startswith("https://") and " " not in url:
        return f'<a href="{safe}">{safe}</a>'
    return safe


def account_page(
    username: str,
    roles: list[SavedRole],
    deploys: list[DeployRecord],
    message: str = "",
    *,
    role_name: str = "",
    role_arn: str = "",
    external_id: str = "",
    plan: Plan | None = None,
    session_token: str = "",
    allow_active: bool | None = None,
) -> str:
    note = f"<p>{html.escape(message)}</p>" if message else ""
    allow_deploy = plan is None or plan.status != "inactive"
    if allow_active is None:
        allow_active = plan_override_enabled()
    csrf = csrf_input(session_token)
    plan_html = ""
    if plan is not None:
        label = f'<h2>Plan</h2><p id="plan">{html.escape(plan_label(plan))}</p>'
        if allow_active:
            plan_html = (
                f"{label}"
                "<p>Plan override is on. Active does not charge a card.</p>"
                f'<form method="post" action="/plan">{csrf}'
                '<p><button type="submit" name="plan" value="trial">Trial</button> '
                '<button type="submit" name="plan" value="active">Active</button> '
                '<button type="submit" name="plan" value="inactive">'
                "Inactive</button></p>"
                "</form>"
            )
        else:
            links = ""
            if plan.stripe_customer_id:
                links += '<p><a href="/billing/portal">Manage billing</a></p>'
            if plan.status != "active":
                links += (
                    f'<form method="post" action="/billing/checkout">{csrf}'
                    '<p><button type="submit">Subscribe</button></p>'
                    "</form>"
                )
            plan_html = f"{label}{links}"
    role_rows = ""
    if roles:
        items = []
        for role in roles:
            items.append(
                f"<li>{html.escape(role.name)} {html.escape(role.role_arn)}</li>"
            )
        role_rows = '<ul id="roles">' + "".join(items) + "</ul>"
    else:
        role_rows = "<p>No saved roles yet.</p>"
    deploy_rows = ""
    if deploys:
        items = []
        for record in deploys:
            waf_label = "WAF on" if record.waf else "WAF off"
            button = ""
            if record.folder:
                disabled = "" if allow_deploy else " disabled"
                button = (
                    f'<form method="post" action="/redeploy">{csrf}'
                    f'<input type="hidden" name="deploy_id" value="{record.id}">'
                    f'<button type="submit"{disabled}>Redeploy</button></form>'
                    f'<form method="post" action="/destroy">{csrf}'
                    f'<input type="hidden" name="deploy_id" value="{record.id}">'
                    '<button type="submit">Destroy</button></form>'
                )
            items.append(
                "<li>"
                f'<span class="site">{html.escape(record.site_name)}</span> '
                f'<span class="folder">{html.escape(record.folder)}</span> '
                f"{_url_html(record.url)} "
                f"<time>{html.escape(record.deployed_at)}</time> "
                f'<span class="waf">{waf_label}</span>'
                f"{button}"
                "</li>"
            )
        deploy_rows = '<ul id="deploys">' + "".join(items) + "</ul>"
    else:
        deploy_rows = "<p>No sites yet.</p>"
    return _page(
        "Account",
        f"""<p>Logged in as {html.escape(username)}.</p>
{note}
{plan_html}
<h2>Saved roles</h2>
{role_rows}
<form method="post" action="/account" autocomplete="off">
{csrf}
<p><label>Name <input name="name" value="{html.escape(role_name, quote=True)}" autocomplete="off"></label></p>
<p><label>Role ARN <input name="role_arn" value="{html.escape(role_arn, quote=True)}" autocomplete="off"></label></p>
<p><label>External ID <input name="external_id" value="{html.escape(external_id, quote=True)}" autocomplete="off"></label></p>
<p><button type="submit">Save role</button></p>
</form>
<h2>Sites</h2>
{deploy_rows}
<form method="post" action="/logout">{csrf}<button type="submit">Log out</button></form>
""",
    )
