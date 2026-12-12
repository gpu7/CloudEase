"""Local usernames, saved roles, and deploy history for the CloudEase form.

Hosted connections and sites live in the same file. The local form does not
read those rows.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import html
import os
import re
import secrets
import sqlite3
import sys
import time
from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar, Token
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path

COOKIE_NAME = "cloudease"
MIN_PASSWORD = 8
PASSWORD_RULE = f"Password must be at least {MIN_PASSWORD} characters."
TRIAL_DAYS = 7
GRACE_DAYS = 7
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
USERNAME_RULE = "Username must be 1 to 64 letters, numbers, or . _ @ + -."
_LOGIN_FAILED = "Unknown username or password."
_USERNAME_TAKEN = "That username is already registered."
_EMAIL_TAKEN = "That email is already on an account."
_USERNAME_AND_EMAIL_TAKEN = (
    "That username is already registered. That email is already on an account. "
    "Log in to request the verification email again."
)
_RESET_UNVERIFIED = "Verify your email before you reset the password."
_REGISTER_FAILED = "Could not register that account."
_EMAIL_FAILED = "Enter an email address."
_CONSTRAINT_COLUMN = re.compile(r"\busers\.([a-z_]+)\b")
_RESET_FAILED = "That reset link is invalid or expired."
_VERIFY_FAILED = "That verification link is invalid or expired."
ATTEMPT_LIMIT = 5
# Login by username is a backstop. Five failures must not lock the person
# out from every address. The IP bucket still uses ATTEMPT_LIMIT.
LOGIN_USER_LIMIT = 50
ATTEMPT_WINDOW = 10 * 60
_ENC_PREFIX = "enc1:"
_JOB_LOG_LIMIT = 200
_csrf_context: ContextVar[bytes | None] = ContextVar("cloudease_csrf", default=None)


class AccountError(Exception):
    """A registration, login, or saved-role request that should be shown."""


def _normalize_email(email: str) -> str:
    """Blank is allowed. Any other value needs one @ and no spaces."""
    text = email.strip()
    if not text:
        return ""
    if any(character.isspace() for character in text) or text.count("@") != 1:
        raise AccountError(_EMAIL_FAILED)
    local, domain = text.split("@", 1)
    if not local or not domain:
        raise AccountError(_EMAIL_FAILED)
    return text


def require_email(email: str) -> str:
    """Address required by the register form."""
    text = _normalize_email(email)
    if not text:
        raise AccountError(_EMAIL_FAILED)
    return text


@dataclass(frozen=True)
class Plan:
    status: str
    trial_ends: str
    expired: bool
    stripe_customer_id: str = ""
    grace_until: str = ""


@dataclass(frozen=True)
class HostedJob:
    id: str
    user_id: int
    site_id: int
    kind: str
    status: str
    waf: bool
    domain: str
    refresh: bool
    url: str
    message: str
    log: str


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


@dataclass(frozen=True)
class HostedSite:
    id: int
    name: str
    source_kind: str
    source: str
    folder: str
    url: str
    created_at: str
    domain: str = ""
    certificate_arn: str = ""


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


def set_cookie_header(token: str, *, secure: bool = False) -> str:
    age = session_max_age()
    locked = "; Secure" if secure else ""
    return (
        f"{COOKIE_NAME}={token}; HttpOnly; Path=/; SameSite=Lax; Max-Age={age}{locked}"
    )


def clear_cookie_header(*, secure: bool = False) -> str:
    locked = "; Secure" if secure else ""
    return f"{COOKIE_NAME}=; HttpOnly; Path=/; SameSite=Lax; Max-Age=0{locked}"


def _hash_password(password: str, salt: bytes) -> str:
    digest = hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1)
    return digest.hex()


def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def _stripe_event_text(event_id: str) -> str:
    return event_id.strip()[:255]


_CSRF_SECRET = secrets.token_bytes(32)


def use_csrf(secret: bytes) -> Token[bytes | None]:
    """Use this store's form key for the tokens issued during a request."""
    return _csrf_context.set(secret)


def reset_csrf(token: Token[bytes | None]) -> None:
    _csrf_context.reset(token)


def _csrf_key() -> bytes:
    current = _csrf_context.get()
    if current is not None:
        return current
    return _CSRF_SECRET


def _data_key() -> bytes | None:
    """32-byte AES key from CLOUDEASE_DATA_KEY, or None when unset."""
    raw = os.environ.get("CLOUDEASE_DATA_KEY", "").strip()
    if not raw:
        return None
    try:
        key = base64.b64decode(raw, validate=True)
    except ValueError:
        return None
    if len(key) != 32:
        return None
    return key


def seal_secret(value: str) -> str:
    """Encrypt a connection secret when the data key is set."""
    if value == "" or value.startswith(_ENC_PREFIX):
        return value
    key = _data_key()
    if key is None:
        return value
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    nonce = secrets.token_bytes(12)
    cipher = AESGCM(key).encrypt(nonce, value.encode(), None)
    return _ENC_PREFIX + base64.b64encode(nonce + cipher).decode()


def open_secret(value: str) -> str | None:
    """Return plaintext. None means the ciphertext cannot be read."""
    if not value.startswith(_ENC_PREFIX):
        return value
    key = _data_key()
    if key is None:
        return None
    try:
        raw = base64.b64decode(value[len(_ENC_PREFIX) :], validate=True)
    except ValueError:
        return None
    if len(raw) < 13:
        return None
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    try:
        plain = AESGCM(key).decrypt(raw[:12], raw[12:], None)
    except InvalidTag:
        return None
    return plain.decode()


def _ensure_csrf_secret(conn: sqlite3.Connection) -> bytes:
    row = conn.execute("SELECT value FROM app_secret WHERE name = 'csrf'").fetchone()
    if row is not None:
        try:
            secret = bytes.fromhex(str(row["value"]))
        except ValueError:
            secret = b""
        if len(secret) == 32:
            return secret
    secret = secrets.token_bytes(32)
    conn.execute(
        """
        INSERT INTO app_secret (name, value) VALUES ('csrf', ?)
        ON CONFLICT(name) DO UPDATE SET value = excluded.value
        """,
        (secret.hex(),),
    )
    return secret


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
    signature = hmac.new(_csrf_key(), payload.encode(), hashlib.sha256).hexdigest()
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
    expected = hmac.new(_csrf_key(), payload.encode(), hashlib.sha256).hexdigest()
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
        raise AccountError(USERNAME_RULE)
    return name


def _username_stored(conn: sqlite3.Connection, name: str) -> bool:
    row = conn.execute(
        "SELECT 1 FROM users WHERE username = ?",
        (name,),
    ).fetchone()
    return row is not None


def _email_stored(conn: sqlite3.Connection, address: str) -> bool:
    """True when a non-blank address is already stored. Blank is not taken."""
    if not address:
        return False
    row = conn.execute(
        """
        SELECT 1 FROM users
        WHERE email != '' AND lower(email) = lower(?)
        """,
        (address,),
    ).fetchone()
    return row is not None


def _constraint_column(message: str) -> str:
    """Return the users column named by sqlite, or a blank string."""
    match = _CONSTRAINT_COLUMN.search(message)
    if match is None:
        return ""
    return match.group(1)


def _log_register_failed(
    reason: str, *, email_taken: bool = False, column: str = ""
) -> None:
    """Log a collision reason. The line has no username, email, or password."""
    parts = [f"CloudEase event=register_failed reason={reason}"]
    if email_taken:
        parts.append("email_taken=1")
    if column:
        parts.append(f"column=users.{column}")
    print(" ".join(parts), file=sys.stderr, flush=True)


def _username_collision(conn: sqlite3.Connection, address: str) -> AccountError:
    email_taken = _email_stored(conn, address)
    _log_register_failed("username_taken", email_taken=email_taken)
    if email_taken:
        return AccountError(_USERNAME_AND_EMAIL_TAKEN)
    return AccountError(_USERNAME_TAKEN)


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
                    stripe_subscription_id TEXT NOT NULL DEFAULT '',
                    email TEXT NOT NULL DEFAULT '',
                    billing_grace_until TEXT NOT NULL DEFAULT '',
                    email_verified INTEGER NOT NULL DEFAULT 0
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
                CREATE TABLE IF NOT EXISTS connections (
                    id INTEGER PRIMARY KEY,
                    user_id INTEGER NOT NULL,
                    token_hash TEXT NOT NULL,
                    role_arn TEXT NOT NULL DEFAULT '',
                    external_id TEXT NOT NULL DEFAULT '',
                    expires_at TEXT NOT NULL,
                    used INTEGER NOT NULL DEFAULT 0
                );
                CREATE TABLE IF NOT EXISTS hosted_sites (
                    id INTEGER PRIMARY KEY,
                    user_id INTEGER NOT NULL,
                    name TEXT NOT NULL,
                    source_kind TEXT NOT NULL,
                    source TEXT NOT NULL,
                    folder TEXT NOT NULL,
                    url TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL,
                    domain TEXT NOT NULL DEFAULT '',
                    certificate_arn TEXT NOT NULL DEFAULT ''
                );
                CREATE TABLE IF NOT EXISTS app_secret (
                    name TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS password_resets (
                    id INTEGER PRIMARY KEY,
                    user_id INTEGER NOT NULL,
                    token_hash TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    used INTEGER NOT NULL DEFAULT 0
                );
                CREATE TABLE IF NOT EXISTS email_verifications (
                    id INTEGER PRIMARY KEY,
                    user_id INTEGER NOT NULL,
                    token_hash TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    used INTEGER NOT NULL DEFAULT 0
                );
                CREATE TABLE IF NOT EXISTS auth_attempts (
                    id INTEGER PRIMARY KEY,
                    bucket TEXT NOT NULL,
                    attempt_key TEXT NOT NULL,
                    attempted_at REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS stripe_events (
                    event_id TEXT PRIMARY KEY,
                    received_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS hosted_jobs (
                    id TEXT PRIMARY KEY,
                    user_id INTEGER NOT NULL,
                    site_id INTEGER NOT NULL,
                    kind TEXT NOT NULL,
                    status TEXT NOT NULL,
                    waf INTEGER NOT NULL DEFAULT 1,
                    domain TEXT NOT NULL DEFAULT '',
                    refresh INTEGER NOT NULL DEFAULT 0,
                    url TEXT NOT NULL DEFAULT '',
                    message TEXT NOT NULL DEFAULT '',
                    log TEXT NOT NULL DEFAULT ''
                );
                """
            )
            self._migrate(conn)
            self.csrf_secret = _ensure_csrf_secret(conn)
            self.connections_sealed = self._seal_saved_connections(conn)
        global _CSRF_SECRET
        _CSRF_SECRET = self.csrf_secret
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

    def database_ok(self) -> bool:
        """True when a read of users succeeds. An empty table is fine."""
        try:
            with self._connect() as conn:
                conn.execute("SELECT 1 FROM users LIMIT 1")
        except sqlite3.Error:
            return False
        return True

    def register(
        self, username: str, password: str, confirm: str, email: str = ""
    ) -> str:
        name = _normalize_username(username)
        address = _normalize_email(email)
        if password != confirm:
            raise AccountError("Those passwords do not match.")
        if len(password) < MIN_PASSWORD:
            raise AccountError(PASSWORD_RULE)
        salt = secrets.token_bytes(16)
        digest = _hash_password(password, salt)
        try:
            with self._connect() as conn:
                if _username_stored(conn, name):
                    raise _username_collision(conn, address)
                if _email_stored(conn, address):
                    _log_register_failed("email_taken", email_taken=True)
                    raise AccountError(_EMAIL_TAKEN)
                conn.execute(
                    """
                    INSERT INTO users (
                        username, salt, password_hash, plan, trial_ends, email,
                        email_verified
                    )
                    VALUES (?, ?, ?, 'trial', ?, ?, 0)
                    """,
                    (name, salt.hex(), digest, _trial_end(), address),
                )
        except sqlite3.IntegrityError as exc:
            column = _constraint_column(str(exc))
            if column == "username":
                with self._connect() as conn:
                    raise _username_collision(conn, address) from exc
            if column:
                _log_register_failed("constraint", column=column)
            else:
                _log_register_failed("constraint")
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
                SELECT plan, trial_ends, stripe_customer_id, billing_grace_until
                FROM users WHERE id = ?
                """,
                (user_id,),
            ).fetchone()
        if row is None:
            return Plan("inactive", "", False, "")
        stored = str(row["plan"])
        ends = str(row["trial_ends"])
        customer = str(row["stripe_customer_id"] or "")
        grace = str(row["billing_grace_until"] or "")
        now = _format_time(datetime.now(UTC))
        trial_open = stored == "trial" and bool(ends) and ends > now
        if grace and grace > now:
            if trial_open:
                return Plan("trial", ends, False, customer, grace)
            return Plan("active", "", False, customer, grace)
        if grace and grace <= now and not trial_open:
            expired = stored == "trial" and bool(ends) and ends <= now
            return Plan("inactive", ends, expired, customer, grace)
        if stored == "trial" and ends and ends <= now:
            return Plan("inactive", ends, True, customer)
        if stored not in _PLANS:
            return Plan("inactive", ends, False, customer)
        return Plan(stored, ends, False, customer)

    def can_deploy(self, user_id: int) -> bool:
        return self.plan_for(user_id).status in {"trial", "active"}

    def email_is_verified(self, user_id: int) -> bool:
        """An account with no email has nothing to confirm."""
        with self._connect() as conn:
            row = conn.execute(
                "SELECT email, email_verified FROM users WHERE id = ?",
                (user_id,),
            ).fetchone()
        if row is None:
            return False
        if not str(row["email"] or "").strip():
            return True
        return int(row["email_verified"] or 0) == 1

    def set_plan(self, user_id: int, plan: str) -> None:
        choice = plan.strip()
        if choice not in _PLANS:
            raise AccountError("Plan must be trial, active, or inactive.")
        ends = _trial_end() if choice == "trial" else ""
        with self._connect() as conn:
            conn.execute(
                """
                UPDATE users
                SET plan = ?, trial_ends = ?, billing_grace_until = ?
                WHERE id = ?
                """,
                (choice, ends, "", user_id),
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

    def find_user_id(self, username: str) -> int | None:
        """Return the user id for a username. A bad name is missing, not an error."""
        try:
            name = _normalize_username(username)
        except AccountError:
            return None
        with self._connect() as conn:
            row = conn.execute(
                "SELECT id FROM users WHERE username = ?",
                (name,),
            ).fetchone()
        if row is None:
            return None
        return int(row["id"])

    def ensure_user(self, username: str) -> int:
        """Return the user id, creating a trial account when the name is new.

        The generated password is discarded, so a created account cannot log in.
        """
        name = _normalize_username(username)
        found = self.find_user_id(name)
        if found is not None:
            return found
        salt = secrets.token_bytes(16)
        digest = _hash_password(secrets.token_urlsafe(32), salt)
        try:
            with self._connect() as conn:
                cursor = conn.execute(
                    """
                    INSERT INTO users (
                        username, salt, password_hash, plan, trial_ends
                    )
                    VALUES (?, ?, ?, 'trial', ?)
                    """,
                    (name, salt.hex(), digest, _trial_end()),
                )
                row_id = cursor.lastrowid
        except sqlite3.IntegrityError:
            found = self.find_user_id(name)
            if found is None:
                raise AccountError("Could not save that account.")
            return found
        if row_id is None:
            raise AccountError("Could not save that account.")
        return int(row_id)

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
        if plan not in {"active", "inactive", "grace"}:
            raise AccountError("Plan must be trial, active, or inactive.")
        now = datetime.now(UTC)
        now_text = _format_time(now)
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT plan, trial_ends, billing_grace_until,
                       stripe_customer_id, stripe_subscription_id
                FROM users WHERE id = ?
                """,
                (user_id,),
            ).fetchone()
            if row is None:
                return
            stored = str(row["plan"])
            ends = str(row["trial_ends"] or "")
            grace = str(row["billing_grace_until"] or "")
            current_customer = str(row["stripe_customer_id"] or "")
            current_subscription = str(row["stripe_subscription_id"] or "")
            if plan == "active":
                new_plan, new_ends, new_grace = "active", "", ""
            elif plan == "inactive":
                new_plan, new_ends, new_grace = "inactive", "", ""
            else:
                # The clock starts once. A later failure does not move it.
                new_grace = grace or _format_time(now + timedelta(days=GRACE_DAYS))
                if stored == "trial" and ends > now_text:
                    new_plan, new_ends = "trial", ends
                else:
                    new_plan, new_ends = "active", ""
            conn.execute(
                """
                UPDATE users
                SET plan = ?, trial_ends = ?, billing_grace_until = ?,
                    stripe_customer_id = ?, stripe_subscription_id = ?
                WHERE id = ?
                """,
                (
                    new_plan,
                    new_ends,
                    new_grace,
                    customer_id or current_customer,
                    subscription_id or current_subscription,
                    user_id,
                ),
            )

    def email_for(self, user_id: int) -> str:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT email FROM users WHERE id = ?",
                (user_id,),
            ).fetchone()
        if row is None:
            return ""
        return str(row["email"] or "")

    def stripe_event_seen(self, event_id: str) -> bool:
        """True when this Stripe event id is already stored."""
        text = _stripe_event_text(event_id)
        if not text:
            return False
        with self._connect() as conn:
            row = conn.execute(
                "SELECT 1 FROM stripe_events WHERE event_id = ?",
                (text,),
            ).fetchone()
        return row is not None

    def claim_stripe_event(self, event_id: str) -> bool:
        """Store one Stripe event id after it was applied. An empty id is not stored.

        False means this id was already stored.
        """
        text = _stripe_event_text(event_id)
        if not text:
            return True
        try:
            with self._connect() as conn:
                conn.execute(
                    """
                    INSERT INTO stripe_events (event_id, received_at)
                    VALUES (?, ?)
                    """,
                    (text, _format_time(datetime.now(UTC))),
                )
        except sqlite3.IntegrityError:
            return False
        return True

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

    def start_connection(self, user_id: int) -> str:
        """Return a one-hour token the connect stack can post back once."""
        token = secrets.token_urlsafe(32)
        expires = _format_time(datetime.now(UTC) + timedelta(hours=1))
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO connections (
                    user_id, token_hash, role_arn, external_id, expires_at, used
                )
                VALUES (?, ?, '', '', ?, 0)
                """,
                (user_id, _token_hash(token), expires),
            )
        return token

    def finish_connection(self, token: str, role_arn: str, external_id: str) -> str:
        """Store a role for an unused token.

        Returns saved, replay, unknown-token, expired, invalid-role,
        or invalid-external-id. A bad role or external id does not use the token.
        """
        digest = _token_hash(token) if token else ""
        with self._connect() as conn:
            row = None
            if digest:
                row = conn.execute(
                    """
                    SELECT id, token_hash, expires_at, used
                    FROM connections
                    WHERE token_hash = ?
                    """,
                    (digest,),
                ).fetchone()
            if (
                row is None
                or not digest
                or not hmac.compare_digest(digest, str(row["token_hash"]))
            ):
                hmac.compare_digest(digest or ("0" * 64), "0" * 64)
                return "unknown-token"
            if int(row["used"]):
                return "replay"
            if str(row["expires_at"]) <= _format_time(datetime.now(UTC)):
                return "expired"
            role = _accepted_role(role_arn)
            if role is None:
                return "invalid-role"
            external = _accepted_external_id(external_id)
            if external is None:
                return "invalid-external-id"
            updated = conn.execute(
                """
                UPDATE connections
                SET role_arn = ?, external_id = ?, used = 1
                WHERE id = ? AND used = 0
                """,
                (seal_secret(role), seal_secret(external), int(row["id"])),
            )
            if updated.rowcount != 1:
                return "replay"
        return "saved"

    def connection_secrets(self, user_id: int) -> tuple[str, str] | None:
        """Role ARN and external id for the latest finished connection."""
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT role_arn, external_id
                FROM connections
                WHERE user_id = ? AND used = 1 AND role_arn != ''
                ORDER BY id DESC
                LIMIT 1
                """,
                (user_id,),
            ).fetchone()
        if row is None:
            return None
        role = open_secret(str(row["role_arn"]))
        external = open_secret(str(row["external_id"]))
        if not role or external is None:
            return None
        return role, external

    def _seal_saved_connections(self, conn: sqlite3.Connection) -> int:
        """Rewrite plaintext customer role rows when the data key is set."""
        if _data_key() is None:
            return 0
        rows = conn.execute(
            "SELECT id, role_arn, external_id FROM connections"
        ).fetchall()
        updated = 0
        for row in rows:
            role = str(row["role_arn"])
            external = str(row["external_id"])
            sealed_role = seal_secret(role)
            sealed_external = seal_secret(external)
            if sealed_role == role and sealed_external == external:
                continue
            conn.execute(
                """
                UPDATE connections
                SET role_arn = ?, external_id = ?
                WHERE id = ?
                """,
                (sealed_role, sealed_external, int(row["id"])),
            )
            updated += 1
        return updated

    def attempts_limited(
        self,
        bucket: str,
        key: str,
        now: float | None = None,
        *,
        limit: int | None = None,
    ) -> bool:
        current = time.time() if now is None else now
        cap = ATTEMPT_LIMIT if limit is None else limit
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT COUNT(*) AS n FROM auth_attempts
                WHERE bucket = ? AND attempt_key = ? AND attempted_at >= ?
                """,
                (bucket, key, current - ATTEMPT_WINDOW),
            ).fetchone()
        return int(row["n"]) >= cap

    def note_attempt(self, bucket: str, key: str, now: float | None = None) -> None:
        current = time.time() if now is None else now
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO auth_attempts (bucket, attempt_key, attempted_at)
                VALUES (?, ?, ?)
                """,
                (bucket, key, current),
            )
            conn.execute(
                "DELETE FROM auth_attempts WHERE attempted_at < ?",
                (current - ATTEMPT_WINDOW,),
            )

    def clear_attempts(self, bucket: str, key: str) -> None:
        with self._connect() as conn:
            conn.execute(
                "DELETE FROM auth_attempts WHERE bucket = ? AND attempt_key = ?",
                (bucket, key),
            )

    def start_email_reset(self, email: str) -> str | None:
        """Return a one-hour token when a verified account uses this email.

        An address that belongs only to an unverified account raises
        AccountError. An unknown address returns None.
        """
        try:
            address = _normalize_email(email)
        except AccountError:
            return None
        if not address:
            return None
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT id FROM users
                WHERE lower(email) = lower(?) AND email != ''
                  AND email_verified = 1
                ORDER BY id DESC
                LIMIT 1
                """,
                (address,),
            ).fetchone()
            if row is None:
                pending = conn.execute(
                    """
                    SELECT 1 FROM users
                    WHERE lower(email) = lower(?) AND email != ''
                      AND email_verified != 1
                    LIMIT 1
                    """,
                    (address,),
                ).fetchone()
                if pending is not None:
                    raise AccountError(_RESET_UNVERIFIED)
                return None
            token = secrets.token_urlsafe(32)
            expires = _format_time(datetime.now(UTC) + timedelta(hours=1))
            conn.execute(
                """
                INSERT INTO password_resets (user_id, token_hash, expires_at, used)
                VALUES (?, ?, ?, 0)
                """,
                (int(row["id"]), _token_hash(token), expires),
            )
        return token

    def reset_password(self, token: str, password: str, confirm: str) -> None:
        """Set a new password and drop that user's sessions."""
        if password != confirm:
            raise AccountError("Those passwords do not match.")
        if len(password) < MIN_PASSWORD:
            raise AccountError(PASSWORD_RULE)
        digest = _token_hash(token) if token else ""
        with self._connect() as conn:
            row = None
            if digest:
                row = conn.execute(
                    """
                    SELECT id, user_id, token_hash, expires_at, used
                    FROM password_resets
                    WHERE token_hash = ?
                    """,
                    (digest,),
                ).fetchone()
            if (
                row is None
                or not digest
                or not hmac.compare_digest(digest, str(row["token_hash"]))
                or int(row["used"])
                or str(row["expires_at"]) <= _format_time(datetime.now(UTC))
            ):
                raise AccountError(_RESET_FAILED)
            user_id = int(row["user_id"])
            account = conn.execute(
                "SELECT email, email_verified FROM users WHERE id = ?",
                (user_id,),
            ).fetchone()
            if account is None or (
                str(account["email"] or "").strip()
                and int(account["email_verified"] or 0) != 1
            ):
                raise AccountError(_RESET_FAILED)
            salt = secrets.token_bytes(16)
            conn.execute(
                """
                UPDATE users SET salt = ?, password_hash = ? WHERE id = ?
                """,
                (salt.hex(), _hash_password(password, salt), user_id),
            )
            conn.execute(
                "UPDATE password_resets SET used = 1 WHERE id = ?",
                (int(row["id"]),),
            )
            conn.execute(
                "DELETE FROM password_resets WHERE user_id = ? AND id != ?",
                (user_id, int(row["id"])),
            )
            conn.execute("DELETE FROM sessions WHERE user_id = ?", (user_id,))

    def start_email_verification(self, user_id: int) -> str | None:
        """Return a 24-hour token when this account still needs verification."""
        with self._connect() as conn:
            row = conn.execute(
                "SELECT email, email_verified FROM users WHERE id = ?",
                (user_id,),
            ).fetchone()
            if row is None:
                return None
            if not str(row["email"] or "").strip():
                return None
            if int(row["email_verified"] or 0) == 1:
                return None
            conn.execute(
                """
                DELETE FROM email_verifications
                WHERE user_id = ? AND used = 0
                """,
                (user_id,),
            )
            token = secrets.token_urlsafe(32)
            expires = _format_time(datetime.now(UTC) + timedelta(hours=24))
            conn.execute(
                """
                INSERT INTO email_verifications (
                    user_id, token_hash, expires_at, used
                )
                VALUES (?, ?, ?, 0)
                """,
                (user_id, _token_hash(token), expires),
            )
        return token

    def confirm_email(self, token: str) -> None:
        """Mark the account verified. The link does not start a session."""
        digest = _token_hash(token) if token else ""
        with self._connect() as conn:
            row = None
            if digest:
                row = conn.execute(
                    """
                    SELECT id, user_id, token_hash, expires_at, used
                    FROM email_verifications
                    WHERE token_hash = ?
                    """,
                    (digest,),
                ).fetchone()
            if (
                row is None
                or not digest
                or not hmac.compare_digest(digest, str(row["token_hash"]))
                or int(row["used"])
                or str(row["expires_at"]) <= _format_time(datetime.now(UTC))
            ):
                raise AccountError(_VERIFY_FAILED)
            user_id = int(row["user_id"])
            conn.execute(
                "UPDATE users SET email_verified = 1 WHERE id = ?",
                (user_id,),
            )
            conn.execute(
                "UPDATE email_verifications SET used = 1 WHERE id = ?",
                (int(row["id"]),),
            )
            conn.execute(
                """
                DELETE FROM email_verifications
                WHERE user_id = ? AND id != ?
                """,
                (user_id, int(row["id"])),
            )

    def disconnect_aws(self, user_id: int) -> None:
        """Forget saved connect roles for this user. Sites stay."""
        with self._connect() as conn:
            conn.execute(
                """
                UPDATE connections
                SET role_arn = '', external_id = '', used = 1
                WHERE user_id = ?
                """,
                (user_id,),
            )

    def connected_account_id(self, user_id: int) -> str:
        found = self.connection_secrets(user_id)
        if found is None:
            return ""
        return account_id_from_role(found[0])

    def add_hosted_site(
        self,
        user_id: int,
        name: str,
        source_kind: str,
        source: str,
        folder: str,
    ) -> int:
        label = name.strip() or "site"
        if len(label) > 64:
            label = label[:64]
        if source_kind not in {"upload", "git"}:
            raise AccountError("Source must be an upload or a Git URL.")
        when = _format_time(datetime.now(UTC))
        with self._connect() as conn:
            cursor = conn.execute(
                """
                INSERT INTO hosted_sites (
                    user_id, name, source_kind, source, folder, url, created_at
                )
                VALUES (?, ?, ?, ?, ?, '', ?)
                """,
                (user_id, label, source_kind, source, folder, when),
            )
            site_id = cursor.lastrowid
        if site_id is None:
            raise AccountError("Could not save that site.")
        return int(site_id)

    def list_hosted_sites(self, user_id: int) -> list[HostedSite]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT id, name, source_kind, source, folder, url, created_at,
                       domain, certificate_arn
                FROM hosted_sites
                WHERE user_id = ?
                ORDER BY id DESC
                """,
                (user_id,),
            ).fetchall()
        return [_hosted_site(row) for row in rows]

    def get_hosted_site(self, user_id: int, site_id: int) -> HostedSite | None:
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT id, name, source_kind, source, folder, url, created_at,
                       domain, certificate_arn
                FROM hosted_sites
                WHERE user_id = ? AND id = ?
                """,
                (user_id, site_id),
            ).fetchone()
        if row is None:
            return None
        return _hosted_site(row)

    def save_hosted_job(
        self,
        job_id: str,
        user_id: int,
        site_id: int,
        kind: str,
        status: str,
        *,
        waf: bool = True,
        domain: str = "",
        refresh: bool = False,
    ) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO hosted_jobs (
                    id, user_id, site_id, kind, status, waf, domain, refresh,
                    url, message, log
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, '', '', '')
                """,
                (
                    job_id,
                    user_id,
                    site_id,
                    kind,
                    status,
                    1 if waf else 0,
                    domain,
                    1 if refresh else 0,
                ),
            )

    def update_hosted_job(
        self,
        job_id: str,
        *,
        status: str,
        url: str | None = None,
        message: str | None = None,
    ) -> None:
        with self._connect() as conn:
            if url is None and message is None:
                conn.execute(
                    "UPDATE hosted_jobs SET status = ? WHERE id = ?",
                    (status, job_id),
                )
                return
            conn.execute(
                """
                UPDATE hosted_jobs
                SET status = ?, url = ?, message = ?
                WHERE id = ?
                """,
                (status, url or "", message or "", job_id),
            )

    def append_hosted_job_log(self, job_id: str, line: str) -> None:
        text = line.replace("\n", " ").strip()
        if not text:
            return
        with self._connect() as conn:
            row = conn.execute(
                "SELECT log FROM hosted_jobs WHERE id = ?",
                (job_id,),
            ).fetchone()
            if row is None:
                return
            lines = [item for item in str(row["log"] or "").split("\n") if item]
            lines.append(text)
            if len(lines) > _JOB_LOG_LIMIT:
                lines = lines[-_JOB_LOG_LIMIT:]
            conn.execute(
                "UPDATE hosted_jobs SET log = ? WHERE id = ?",
                ("\n".join(lines), job_id),
            )

    def hosted_job(self, user_id: int, job_id: str) -> HostedJob | None:
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT id, user_id, site_id, kind, status, waf, domain, refresh,
                       url, message, log
                FROM hosted_jobs
                WHERE user_id = ? AND id = ?
                """,
                (user_id, job_id),
            ).fetchone()
        if row is None:
            return None
        return _hosted_job(row)

    def latest_hosted_job(self, user_id: int, site_id: int) -> HostedJob | None:
        """Newest job for one site. A later success hides an older error."""
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT id, user_id, site_id, kind, status, waf, domain, refresh,
                       url, message, log
                FROM hosted_jobs
                WHERE user_id = ? AND site_id = ?
                ORDER BY rowid DESC
                LIMIT 1
                """,
                (user_id, site_id),
            ).fetchone()
        if row is None:
            return None
        return _hosted_job(row)

    def unfinished_hosted_jobs(self) -> list[HostedJob]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT id, user_id, site_id, kind, status, waf, domain, refresh,
                       url, message, log
                FROM hosted_jobs
                WHERE status IN ('queued', 'running')
                ORDER BY CASE status WHEN 'running' THEN 0 ELSE 1 END, rowid
                """
            ).fetchall()
        return [_hosted_job(row) for row in rows]

    def next_queued_hosted_job(self, user_id: int, skip: set[str]) -> HostedJob | None:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT id, user_id, site_id, kind, status, waf, domain, refresh,
                       url, message, log
                FROM hosted_jobs
                WHERE user_id = ? AND status = 'queued'
                ORDER BY rowid
                """,
                (user_id,),
            ).fetchall()
        for row in rows:
            job = _hosted_job(row)
            if job.id not in skip:
                return job
        return None

    def set_hosted_site_url(self, user_id: int, site_id: int, url: str) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                UPDATE hosted_sites
                SET url = ?
                WHERE user_id = ? AND id = ?
                """,
                (url, user_id, site_id),
            )

    def set_hosted_site_certificate(
        self, user_id: int, site_id: int, domain: str, certificate_arn: str
    ) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                UPDATE hosted_sites
                SET domain = ?, certificate_arn = ?
                WHERE user_id = ? AND id = ?
                """,
                (domain, certificate_arn, user_id, site_id),
            )

    def delete_hosted_site(self, user_id: int, site_id: int) -> None:
        with self._connect() as conn:
            conn.execute(
                "DELETE FROM hosted_sites WHERE user_id = ? AND id = ?",
                (user_id, site_id),
            )

    def delete_account(self, user_id: int) -> str:
        """Remove the user and the rows that belong to that user.

        Stripe event ids and the CSRF secret stay. The caller clears the
        login-user attempt bucket.
        """
        with self._connect() as conn:
            row = conn.execute(
                "SELECT username FROM users WHERE id = ?",
                (user_id,),
            ).fetchone()
            if row is None:
                raise AccountError("That account was not found.")
            username = str(row["username"])
            for statement in (
                "DELETE FROM sessions WHERE user_id = ?",
                "DELETE FROM password_resets WHERE user_id = ?",
                "DELETE FROM email_verifications WHERE user_id = ?",
                "DELETE FROM connections WHERE user_id = ?",
                "DELETE FROM roles WHERE user_id = ?",
                "DELETE FROM deploys WHERE user_id = ?",
                "DELETE FROM hosted_sites WHERE user_id = ?",
                "DELETE FROM hosted_jobs WHERE user_id = ?",
            ):
                conn.execute(statement, (user_id,))
            conn.execute("DELETE FROM users WHERE id = ?", (user_id,))
        return username

    def _migrate(self, conn: sqlite3.Connection) -> None:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS connections (
                id INTEGER PRIMARY KEY,
                user_id INTEGER NOT NULL,
                token_hash TEXT NOT NULL,
                role_arn TEXT NOT NULL DEFAULT '',
                external_id TEXT NOT NULL DEFAULT '',
                expires_at TEXT NOT NULL,
                used INTEGER NOT NULL DEFAULT 0
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS hosted_sites (
                id INTEGER PRIMARY KEY,
                user_id INTEGER NOT NULL,
                name TEXT NOT NULL,
                source_kind TEXT NOT NULL,
                source TEXT NOT NULL,
                folder TEXT NOT NULL,
                url TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL,
                domain TEXT NOT NULL DEFAULT '',
                certificate_arn TEXT NOT NULL DEFAULT ''
            )
            """
        )
        hosted_columns = {
            str(row[1]) for row in conn.execute("PRAGMA table_info(hosted_sites)")
        }
        hosted_additions = (
            ("domain", "TEXT NOT NULL DEFAULT ''"),
            ("certificate_arn", "TEXT NOT NULL DEFAULT ''"),
        )
        for name, declaration in hosted_additions:
            if name not in hosted_columns:
                conn.execute(
                    f"ALTER TABLE hosted_sites ADD COLUMN {name} {declaration}"
                )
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
        added_verified = "email_verified" not in user_columns
        user_additions = (
            ("plan", "TEXT NOT NULL DEFAULT 'trial'"),
            ("trial_ends", "TEXT NOT NULL DEFAULT ''"),
            ("stripe_customer_id", "TEXT NOT NULL DEFAULT ''"),
            ("stripe_subscription_id", "TEXT NOT NULL DEFAULT ''"),
            ("email", "TEXT NOT NULL DEFAULT ''"),
            ("billing_grace_until", "TEXT NOT NULL DEFAULT ''"),
            ("email_verified", "INTEGER NOT NULL DEFAULT 0"),
        )
        for name, declaration in user_additions:
            if name not in user_columns:
                conn.execute(f"ALTER TABLE users ADD COLUMN {name} {declaration}")
        if added_verified:
            conn.execute("UPDATE users SET email_verified = 1")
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
        "Sign in to CloudEase",
        f"""{note}
<main class="auth">
<section class="card">
<h1>Sign in to CloudEase</h1>
<form method="post" action="/login">
{csrf_input()}
<p><label>Username <input name="username" value="{value}" autocomplete="username"></label></p>
<p><label>Password <input type="password" name="password" autocomplete="current-password"></label></p>
<p><button type="submit">Log in</button></p>
</form>
<p><a href="/register">Register</a></p>
</section>
</main>
""",
    )


def register_page(message: str = "", username: str = "", email: str = "") -> str:
    note = (
        f'<p class="alert" id="message" role="alert">{html.escape(message)}</p>'
        if message
        else ""
    )
    value = html.escape(username, quote=True)
    address = html.escape(email, quote=True)
    username_rule = html.escape(USERNAME_RULE)
    password_rule = html.escape(PASSWORD_RULE)
    return _page(
        "Create your CloudEase account",
        f"""<main class="auth">
<section class="card">
{note}<h1>Create your CloudEase account</h1>
<p>A new account starts a {TRIAL_DAYS}-day trial. Subscribe before it ends to keep deploying.</p>
<form method="post" action="/register">
{csrf_input()}
<p class="hint" id="username-rule">{username_rule}</p>
<p><label>Username <input name="username" value="{value}" autocomplete="username"></label></p>
<p><label>Email <input type="email" name="email" value="{address}" autocomplete="email"></label></p>
<p class="hint" id="password-rule">{password_rule}</p>
<p><label>Password <input type="password" name="password" autocomplete="new-password"></label></p>
<p><label>Repeat password <input type="password" name="confirm" autocomplete="new-password"></label></p>
<p>By registering you agree to the <a href="https://cloudease.us/terms/">Terms</a> and <a href="https://cloudease.us/privacy/">Privacy</a>.</p>
<p><button type="submit">Register</button></p>
</form>
<p><a href="/login">Log in</a></p>
</section>
</main>
""",
    )


def _format_time(when: datetime) -> str:
    return when.strftime("%Y-%m-%d %H:%M:%S UTC")


def _accepted_role(value: str) -> str | None:
    import deploy

    try:
        return deploy.normalize_role_arn(value)
    except deploy.DeployError:
        return None


def _accepted_external_id(value: str) -> str | None:
    if not value.strip() or len(value) > 1224:
        return None
    if "\n" in value or "\r" in value:
        return None
    return value


def account_id_from_role(role_arn: str) -> str:
    match = re.fullmatch(r"arn:aws:iam::(\d{12}):role/\S+", role_arn)
    if match is None:
        return ""
    return match.group(1)


def _hosted_job(row: sqlite3.Row) -> HostedJob:
    return HostedJob(
        str(row["id"]),
        int(row["user_id"]),
        int(row["site_id"]),
        str(row["kind"]),
        str(row["status"]),
        bool(row["waf"]),
        str(row["domain"] or ""),
        bool(row["refresh"]),
        str(row["url"] or ""),
        str(row["message"] or ""),
        str(row["log"] or ""),
    )


def _hosted_site(row: sqlite3.Row) -> HostedSite:
    return HostedSite(
        int(row["id"]),
        str(row["name"]),
        str(row["source_kind"]),
        str(row["source"]),
        str(row["folder"]),
        str(row["url"]),
        str(row["created_at"]),
        str(row["domain"]),
        str(row["certificate_arn"]),
    )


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


def _trial_days_left(trial_ends: str) -> int | None:
    """Whole days until the stored trial end, or None when it cannot be read."""
    try:
        end = datetime.strptime(trial_ends, "%Y-%m-%d %H:%M:%S UTC").replace(tzinfo=UTC)
    except ValueError:
        return None
    remaining = end - datetime.now(UTC)
    if remaining.total_seconds() <= 0:
        return -1
    if remaining.days < 1:
        return 0
    return remaining.days


def plan_label(plan: Plan) -> str:
    if plan.grace_until:
        days = _trial_days_left(plan.grace_until)
        if days is not None and days >= 0:
            if days == 0:
                span = "less than 1 day"
            elif days == 1:
                span = "1 day"
            else:
                span = f"{days} days"
            return (
                "Your last payment did not go through. "
                f"You can still deploy for {span}."
            )
        if days is not None and plan.status == "inactive":
            return "Your payment is still unpaid. Deploys are paused."
    if plan.status == "active":
        return f"Active. {PLAN_PRICE}."
    if plan.expired:
        return "Your trial ended. Subscribe to keep deploying."
    if plan.status == "trial":
        days = _trial_days_left(plan.trial_ends)
        if days is None:
            return "Your trial is on. Subscribe to keep deploying."
        if days < 0:
            return "Your trial ended. Subscribe to keep deploying."
        if days == 0:
            return "Your trial: less than 1 day left. Subscribe to keep deploying."
        if days == 1:
            return "Your trial: 1 day left. Subscribe to keep deploying."
        return f"Your trial: {days} days left. Subscribe to keep deploying."
    return "Inactive."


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
