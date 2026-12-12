"""Deploy a static folder to a private S3 bucket and CloudFront."""

from __future__ import annotations

import contextvars
import errno
import fcntl
import hashlib
import html
import importlib.metadata
import json
import mimetypes
import os
import re
import secrets
import sqlite3
import sys
import threading
import time
import tomllib
from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, redirect_stderr, redirect_stdout
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from io import StringIO
from pathlib import Path
from urllib.parse import parse_qs

import boto3
from botocore.config import Config
from botocore.exceptions import (
    BotoCoreError,
    ClientError,
    ConnectionClosedError,
    ConnectTimeoutError,
    EndpointConnectionError,
    NoCredentialsError,
    ReadTimeoutError,
)

import billing
from accounts import (
    CSRF_EXPIRED,
    CSRF_FIELD,
    INACTIVE_MESSAGE,
    PLAN_OVERRIDE_DENIED,
    AccountError,
    AccountStore,
    DeployRecord,
    SavedRole,
    account_page,
    clear_cookie_header,
    cookie_token,
    csrf_input,
    csrf_valid,
    default_db_path,
    login_page,
    plan_override_enabled,
    register_page,
    require_email,
    reset_csrf,
    set_cookie_header,
    use_csrf,
)

STATE_NAME = ".cloudease.json"
_START_OVER = "Destroy and redeploy."
_DIFFERENT_DOMAIN = "Destroy and redeploy to use a different domain."
_RETRY_DNS = "Add the DNS record, then Redeploy."
DNS_NOW = "Add this DNS record now."
_DNS_TYPES = frozenset({"A", "AAAA", "CAA", "CNAME", "MX", "NS", "TXT"})
_STAMPED_LINE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z (?P<text>.*)$")
_RECORD_LINE = re.compile(r"^(?P<name>\S+) (?P<kind>[A-Z0-9]+) (?P<value>\S+)$")
CACHE_POLICY_CACHING_OPTIMIZED = "658327ea-f89d-4fab-a63d-7e88639e58f6"
MANAGED_RULE_GROUP = "AWSManagedRulesCommonRuleSet"
TAG_KEY = "cloudease"
TAG_VALUE = "true"
# Price Class 100 list prices. The first 1 TB and 10 million requests each
# month are free. S3 to CloudFront transfer is free and is not included.
ASSUMED_TRANSFER_GB = 10
ASSUMED_REQUESTS = 1_000_000
ASSUMED_STORAGE_GB = 1
FREE_TRANSFER_GB = 1024
FREE_REQUESTS = 10_000_000
TRANSFER_USD_PER_GB = 0.085
HTTPS_USD_PER_10K = 0.012
STORAGE_USD_PER_GB = 0.023
WAF_ACL_USD = 5
WAF_RULE_GROUP_USD = 1
WAF_USD_PER_MILLION = 0.60
POLL_SECONDS = 15
DEPLOY_TIMEOUT_SECONDS = 30 * 60
UI_HOST = "127.0.0.1"
UI_PORT = 8765
UI_MAX_BODY = 1_000_000
_DEPLOY_BUSY = (
    "A deploy is already running in this process. "
    "Refreshing the page does not cancel it."
)
_deploy_lock = threading.Lock()
SKIP_DIR_NAMES = {".git", "__pycache__"}
LOCK_NAME = ".cloudease.lock"
SKIP_FILE_NAMES = {STATE_NAME, LOCK_NAME, ".DS_Store"}
UPLOAD_WORKERS = 8
AWS_RETRY_ATTEMPTS = 5
AWS_CLIENT_CONFIG = Config(
    retries={"max_attempts": AWS_RETRY_ATTEMPTS, "mode": "standard"}
)
CONNECT_ATTEMPTS = 4
CONNECT_BACKOFF_SECONDS = (1, 2, 4)
CONNECT_ERRORS = (
    EndpointConnectionError,
    ConnectTimeoutError,
    ReadTimeoutError,
    ConnectionClosedError,
)
CONNECT_CLIENT_CONFIG = Config(
    retries={"max_attempts": 1, "mode": "standard"},
    connect_timeout=5,
    read_timeout=10,
)
HTML_CACHE_CONTROL = "no-cache"
HASHED_CACHE_CONTROL = "public, max-age=31536000, immutable"
ASSET_CACHE_CONTROL = "public, max-age=86400"
_HOSTNAME = re.compile(
    r"^(?=.{1,253}$)"
    r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
    r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$"
)
_ROLE_ARN = re.compile(r"arn:aws:iam::\d{12}:role/\S+")
_HASHED_NAME = re.compile(r"(?:^|[.\-])[0-9a-f]{8,}(?:[.\-]|$)", re.IGNORECASE)
ROLE_SESSION_NAME = "cloudease-deploy"
_CERTIFICATE_FAILURES = frozenset({"FAILED", "VALIDATION_TIMED_OUT", "REVOKED"})
EXTRA_CONTENT_TYPES = {
    ".css": "text/css",
    ".js": "text/javascript",
    ".svg": "image/svg+xml",
    ".woff2": "font/woff2",
    ".webp": "image/webp",
    ".json": "application/json",
    ".html": "text/html",
    ".htm": "text/html",
}


class DeployError(Exception):
    """A deploy stopped before the site URL was ready."""


def content_type(path: Path) -> str:
    extra = EXTRA_CONTENT_TYPES.get(path.suffix.lower())
    if extra:
        return extra
    guessed, _encoding = mimetypes.guess_type(path.name)
    return guessed or "application/octet-stream"


def cache_control(path: Path) -> str:
    """HTML stays revalidated. Hashed names can be cached for a year."""
    if path.suffix.lower() in {".html", ".htm"}:
        return HTML_CACHE_CONTROL
    if _HASHED_NAME.search(path.name):
        return HASHED_CACHE_CONTROL
    return ASSET_CACHE_CONTROL


def aws_client(session, service: str, region: str, config=None):
    """Open a service client that retries transient AWS errors."""
    return session.client(
        service, region_name=region, config=config or AWS_CLIENT_CONFIG
    )


@contextmanager
def _folder_lock(root: Path) -> Iterator[None]:
    """Hold this folder until deploy or destroy finishes. Do not delete the file."""
    fd = os.open(root / LOCK_NAME, os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError as exc:
        os.close(fd)
        if exc.errno in {errno.EAGAIN, errno.EWOULDBLOCK, errno.EACCES}:
            raise DeployError(f"A deploy is already running for {root}.") from exc
        raise
    try:
        yield
    finally:
        fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)


def iter_files(root: Path) -> list[tuple[Path, str]]:
    files: list[tuple[Path, str]] = []
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        relative = path.relative_to(root)
        if any(part in SKIP_DIR_NAMES for part in relative.parts[:-1]):
            continue
        if path.name in SKIP_FILE_NAMES:
            continue
        files.append((path, relative.as_posix()))
    return files


def load_state(root: Path) -> dict[str, str]:
    state_path = root / STATE_NAME
    if not state_path.is_file():
        return {}
    try:
        data = json.loads(state_path.read_text())
    except json.JSONDecodeError as exc:
        raise DeployError(f"{state_path} is not valid JSON.") from exc
    if not isinstance(data, dict):
        raise DeployError(f"{state_path} is not a JSON object.")
    return {str(key): str(value) for key, value in data.items()}


def save_state(root: Path, state: dict[str, str]) -> None:
    (root / STATE_NAME).write_text(json.dumps(state, indent=2) + "\n")


def session_region(session: boto3.Session, state: dict[str, str]) -> str:
    saved = state.get("region")
    if saved:
        return saved
    return session.region_name or "us-east-1"


def normalize_role_arn(value: str) -> str:
    role = value.strip()
    if _ROLE_ARN.fullmatch(role) is None:
        raise DeployError(
            "Role ARN must look like arn:aws:iam::123456789012:role/CloudEaseDeploy."
        )
    return role


HOSTED_DEPLOYER_ROLE_NAME = "CloudEaseDeployer"
HOSTED_DEPLOYER_ROLE_ARN_ENV = "CLOUDEASE_DEPLOYER_ROLE_ARN"


def hosted_deployer_role_arn() -> str | None:
    """Future hosted caller. Local deploy, destroy, and status do not call this."""
    value = os.environ.get(HOSTED_DEPLOYER_ROLE_ARN_ENV, "").strip()
    if not value:
        return None
    return normalize_role_arn(value)


_ARN_TEXT = re.compile(r"arn:aws:[A-Za-z0-9:/+=,.@_-]+")
_SECRET_TEXT = re.compile(r"(?:AKIA|ASIA)[0-9A-Z]{16}|sk_(?:live|test)_[A-Za-z0-9]+")


def report(message: str, progress: Callable[[str], None] | None = None) -> None:
    """Print one UTC progress line. ``progress`` receives that same line."""
    stamp = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    line = f"{stamp} {' '.join(message.split())}"
    print(line, file=sys.stderr, flush=True)
    if progress is not None:
        progress(line)


def redact_text(message: str, *hidden: str) -> str:
    """Remove ARNs, access keys, and caller-supplied secrets."""
    text = _SECRET_TEXT.sub("[redacted]", _ARN_TEXT.sub("[redacted]", message))
    for value in (*hidden, *_HIDDEN_TEXT.get()):
        if value:
            text = text.replace(value, "[redacted]")
    text = " ".join(text.split())
    if len(text) > 200:
        return text[:200]
    return text


def public_failure(exc: BaseException, *hidden: str) -> str:
    """One error step that is safe to print."""
    detail = redact_text(str(exc), *hidden)
    if detail:
        return f"error: {type(exc).__name__}: {detail}"
    return f"error: {type(exc).__name__}"


def failure_text(exc: BaseException) -> str:
    """Exception type, a short redacted message, and a nested cause."""
    text = public_failure(exc)
    cause = exc.__cause__
    if isinstance(exc, BotoCoreError):
        nested = exc.kwargs.get("error")
        if isinstance(nested, BaseException):
            cause = nested
    if not isinstance(cause, BaseException) or cause is exc:
        return text
    detail = redact_text(str(cause))
    if detail:
        return f"{text} ({type(cause).__name__}: {detail})"
    return f"{text} ({type(cause).__name__})"


def call_with_backoff[T](
    operation: str,
    fn: Callable[[], T],
    progress: Callable[[str], None] | None = None,
    sleep: Callable[[float], None] | None = None,
) -> T:
    """Retry a connection failure. Leave access-denied and other errors alone."""
    pause = time.sleep if sleep is None else sleep
    for attempt in range(CONNECT_ATTEMPTS):
        try:
            return fn()
        except CONNECT_ERRORS as exc:
            report(f"{failure_text(exc)} during {operation}", progress)
            if attempt == CONNECT_ATTEMPTS - 1:
                raise
            pause(CONNECT_BACKOFF_SECONDS[attempt])
    raise RuntimeError(operation)


_HIDDEN_TEXT: contextvars.ContextVar[tuple[str, ...]] = contextvars.ContextVar(
    "cloudease_hidden_log_text",
    default=(),
)


def _aws_summary(operation: str, exc: BaseException, code: str) -> str:
    if isinstance(exc, ClientError):
        raw = str(exc.response.get("Error", {}).get("Message", ""))
    else:
        raw = str(exc)
    detail = redact_text(raw)
    summary = f"{operation} failed: {code}"
    if detail and detail != code:
        summary = f"{summary}: {detail}"
    return summary


def _aws_deploy_error(
    operation: str,
    exc: BaseException,
    progress: Callable[[str], None] | None,
    code: str,
) -> DeployError:
    summary = _aws_summary(operation, exc, code)
    report(f"error: {type(exc).__name__}: {summary}", progress)
    return DeployError(summary)


def aws_call[T](
    operation: str,
    fn: Callable[[], T],
    progress: Callable[[str], None] | None = None,
    *,
    absent: frozenset[str] = frozenset(),
    log_finished: bool = True,
) -> T:
    """Log one AWS call, then return its result or raise ``DeployError``."""
    report(f"calling {operation}", progress)
    try:
        result = fn()
    except ClientError as exc:
        code = _error_code(exc) or "error"
        if code in absent:
            report(f"error: ClientError: {operation} failed: {code}", progress)
            raise
        raise _aws_deploy_error(operation, exc, progress, code) from exc
    except BotoCoreError as exc:
        raise _aws_deploy_error(operation, exc, progress, type(exc).__name__) from exc
    if log_finished:
        report(f"finished {operation}", progress)
    return result


def assume_role(session, role_arn: str, external_id: str | None, region: str):
    params: dict[str, str] = {
        "RoleArn": role_arn,
        "RoleSessionName": ROLE_SESSION_NAME,
    }
    if external_id:
        params["ExternalId"] = external_id

    def request():
        return aws_client(
            session, "sts", region, config=CONNECT_CLIENT_CONFIG
        ).assume_role(**params)

    assumed = call_with_backoff("AssumeRole", request)
    credentials = assumed["Credentials"]
    return boto3.Session(
        aws_access_key_id=credentials["AccessKeyId"],
        aws_secret_access_key=credentials["SecretAccessKey"],
        aws_session_token=credentials["SessionToken"],
        region_name=region,
    )


def _error_code(exc: ClientError) -> str:
    return str(exc.response.get("Error", {}).get("Code", ""))


def _status_code(exc: ClientError) -> int | None:
    status = exc.response.get("ResponseMetadata", {}).get("HTTPStatusCode")
    return int(status) if status is not None else None


def _missing_bucket(exc: ClientError) -> bool:
    code = _error_code(exc)
    return code in {"404", "NoSuchBucket", "NotFound"} or _status_code(exc) == 404


def bucket_exists(s3, bucket: str) -> bool:
    try:
        s3.head_bucket(Bucket=bucket)
    except ClientError as exc:
        if _missing_bucket(exc):
            return False
        if _error_code(exc) in {"403", "AccessDenied"} or _status_code(exc) == 403:
            raise DeployError(
                f"Cannot access S3 bucket {bucket}. " + _START_OVER
            ) from exc
        raise
    return True


def ensure_bucket(s3, bucket: str | None, region: str) -> str:
    if bucket:
        if bucket_exists(s3, bucket):
            return bucket
        raise DeployError(f"Saved bucket {bucket} was not found. " + _START_OVER)
    for _attempt in range(5):
        name = f"cloudease-{secrets.token_hex(4)}"
        try:
            kwargs: dict = {"Bucket": name}
            # us-east-1 rejects LocationConstraint; every other region requires it.
            if region != "us-east-1":
                kwargs["CreateBucketConfiguration"] = {"LocationConstraint": region}
            s3.create_bucket(**kwargs)
        except ClientError as exc:
            if _error_code(exc) in {"BucketAlreadyExists", "BucketAlreadyOwnedByYou"}:
                continue
            raise
        s3.put_public_access_block(
            Bucket=name,
            PublicAccessBlockConfiguration={
                "BlockPublicAcls": True,
                "IgnorePublicAcls": True,
                "BlockPublicPolicy": True,
                "RestrictPublicBuckets": True,
            },
        )
        s3.put_bucket_tagging(
            Bucket=name,
            Tagging={"TagSet": [{"Key": TAG_KEY, "Value": TAG_VALUE}]},
        )
        return name
    raise DeployError("Could not allocate a unique S3 bucket name.")


def _object_stamp(s3, bucket: str, key: str) -> tuple[str, str] | None:
    try:
        found = s3.head_object(Bucket=bucket, Key=key)
    except ClientError as exc:
        missing = _error_code(exc) in {"404", "NoSuchKey", "NotFound"}
        if missing or _status_code(exc) == 404:
            return None
        raise
    etag = str(found.get("ETag", "")).strip('"')
    modified = found.get("LastModified")
    if isinstance(modified, datetime):
        if modified.tzinfo is None:
            modified = modified.replace(tzinfo=UTC)
        stamp = modified.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    else:
        stamp = str(modified or "")
    return etag, stamp


def _upload_one(
    s3,
    bucket: str,
    path: Path,
    key: str,
    progress: Callable[[str], None] | None = None,
) -> None:
    report(f"reading {path}", progress)
    report(f"writing s3://{bucket}/{key}", progress)
    before = _object_stamp(s3, bucket, key)
    s3.upload_file(
        str(path),
        bucket,
        key,
        ExtraArgs={
            "ContentType": content_type(path),
            "CacheControl": cache_control(path),
        },
    )
    after = _object_stamp(s3, bucket, key)
    if after is None:
        raise DeployError(f"Uploaded {key} was not found in {bucket}.")
    changed = "changed" if before is None or before[0] != after[0] else "unchanged"
    report(
        f"wrote s3://{bucket}/{key} etag {after[0]} modified {after[1]} {changed}",
        progress,
    )
    print(f"uploaded {key}", file=sys.stderr)


def upload_files(
    s3,
    bucket: str,
    files: list[tuple[Path, str]],
    progress: Callable[[str], None] | None = None,
) -> None:
    if not files:
        return
    workers = min(UPLOAD_WORKERS, len(files))
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = [
            pool.submit(_upload_one, s3, bucket, path, key, progress)
            for path, key in files
        ]
        for future in futures:
            future.result()


def prune_stale_objects(s3, bucket: str, keep: set[str]) -> None:
    """Delete bucket objects that were not in this deploy."""
    token: str | None = None
    stale: list[str] = []
    while True:
        kwargs: dict[str, str] = {"Bucket": bucket}
        if token:
            kwargs["ContinuationToken"] = token
        page = s3.list_objects_v2(**kwargs)
        for item in page.get("Contents") or []:
            key = str(item["Key"])
            if key not in keep:
                stale.append(key)
        if not page.get("IsTruncated"):
            break
        token = page.get("NextContinuationToken")
        if not token:
            break
    for start in range(0, len(stale), 1000):
        batch = [{"Key": key} for key in stale[start : start + 1000]]
        result = s3.delete_objects(Bucket=bucket, Delete={"Objects": batch})
        _raise_on_delete_errors(bucket, result, stale=True)
        for item in batch:
            print(f"deleted {item['Key']}", file=sys.stderr)


def ensure_oac(
    cloudfront,
    oac_id: str | None,
    progress: Callable[[str], None] | None = None,
) -> str:
    if oac_id:
        try:
            aws_call(
                "GetOriginAccessControl",
                lambda: cloudfront.get_origin_access_control(Id=oac_id),
                progress,
                absent=frozenset({"NoSuchOriginAccessControl", "404"}),
            )
        except ClientError as exc:
            raise DeployError(
                "Saved origin access control was not found. " + _START_OVER
            ) from exc
        return oac_id
    created = aws_call(
        "CreateOriginAccessControl",
        lambda: cloudfront.create_origin_access_control(
            OriginAccessControlConfig={
                "Name": f"cloudease-{secrets.token_hex(4)}",
                "Description": "CloudEase S3 origin",
                "SigningProtocol": "sigv4",
                "SigningBehavior": "always",
                "OriginAccessControlOriginType": "s3",
            }
        ),
        progress,
    )
    return created["OriginAccessControl"]["Id"]


def origin_domain(bucket: str, region: str) -> str:
    return f"{bucket}.s3.{region}.amazonaws.com"


def normalize_domain(value: str) -> str:
    domain = value.strip().lower().rstrip(".")
    if not _HOSTNAME.fullmatch(domain):
        raise DeployError(
            f"Domain must be a hostname such as example.com. Got {value!r}."
        )
    return domain


def _saved_certificate(acm, certificate_arn: str) -> dict:
    try:
        described = acm.describe_certificate(CertificateArn=certificate_arn)
    except ClientError as exc:
        if _error_code(exc) in {"ResourceNotFoundException", "404"}:
            raise DeployError(
                "Saved certificate was not found. " + _START_OVER
            ) from exc
        raise
    return described["Certificate"]


def _find_certificate(acm, domain: str) -> str | None:
    issued: str | None = None
    pending: str | None = None
    token: str | None = None
    while True:
        kwargs: dict[str, object] = {
            "CertificateStatuses": ["ISSUED", "PENDING_VALIDATION"],
        }
        if token:
            kwargs["NextToken"] = token
        page = acm.list_certificates(**kwargs)
        for summary in page.get("CertificateSummaryList", []):
            if summary.get("DomainName") != domain:
                continue
            arn = summary.get("CertificateArn")
            if not isinstance(arn, str):
                continue
            status = summary.get("Status")
            if status == "ISSUED" and issued is None:
                issued = arn
            elif status == "PENDING_VALIDATION" and pending is None:
                pending = arn
        token = page.get("NextToken")
        if not token:
            return issued or pending


def ensure_certificate(
    acm,
    state: dict[str, str],
    domain: str,
    progress: Callable[[str], None] | None = None,
) -> str:
    saved_domain = state.get("domain")
    if saved_domain and saved_domain != domain:
        raise DeployError(
            f"This site is already deployed for {saved_domain}. " + _DIFFERENT_DOMAIN
        )
    certificate_arn = state.get("certificate_arn")
    if certificate_arn:
        certificate = _saved_certificate(acm, certificate_arn)
        cert_domain = certificate.get("DomainName")
        if cert_domain != domain:
            raise DeployError(
                f"Saved certificate is for {cert_domain}, not {domain}. " + _START_OVER
            )
        report("reusing certificate", progress)
        return certificate_arn
    found = _find_certificate(acm, domain)
    if found:
        state.pop("certificate_requested", None)
        report("reusing certificate", progress)
        return found
    report("requesting certificate", progress)
    created = acm.request_certificate(
        DomainName=domain,
        ValidationMethod="DNS",
        IdempotencyToken=hashlib.sha256(domain.encode()).hexdigest()[:32],
        Tags=[{"Key": TAG_KEY, "Value": TAG_VALUE}],
    )
    state["certificate_requested"] = "true"
    return str(created["CertificateArn"])


def _validation_records(certificate: dict) -> list[tuple[str, str, str]]:
    """Every ACM resource record. DNS validation is usually one CNAME."""
    records: list[tuple[str, str, str]] = []
    for option in certificate.get("DomainValidationOptions", []):
        record = option.get("ResourceRecord") or {}
        name = record.get("Name")
        value = record.get("Value")
        kind = str(record.get("Type") or "")
        if name and value and kind in _DNS_TYPES:
            records.append((str(name), kind, str(value)))
    return records


def _store_validation(
    state: dict[str, str], records: list[tuple[str, str, str]]
) -> bool:
    """Remember the first CNAME. The checklist still prints that pair."""
    for name, kind, value in records:
        if kind == "CNAME":
            state["validation_name"] = name
            state["validation_value"] = value
            return True
    return False


def _print_validation_records(
    records: list[tuple[str, str, str]],
    progress: Callable[[str], None] | None = None,
) -> None:
    report(DNS_NOW, progress)
    for name, kind, value in records:
        report(f"{name} {kind} {value}", progress)


def parse_validation_records(lines: list[str]) -> list[tuple[str, str, str]]:
    """Copy-paste records already written to a progress log."""
    found: list[tuple[str, str, str]] = []
    seen: set[tuple[str, str, str]] = set()
    for line in lines:
        text = line.strip()
        stamped = _STAMPED_LINE.fullmatch(text)
        if stamped:
            text = stamped.group("text")
        match = _RECORD_LINE.fullmatch(text)
        if match is None or match.group("kind") not in _DNS_TYPES:
            continue
        item = (match.group("name"), match.group("kind"), match.group("value"))
        if item in seen:
            continue
        seen.add(item)
        found.append(item)
    return found


def validation_records_for(
    lines: list[str],
    state: dict[str, str] | None = None,
    *,
    domain_job: bool = False,
) -> list[tuple[str, str, str]]:
    """Records from this job's log, or the saved CNAME while a domain job runs."""
    parsed = parse_validation_records(lines)
    if parsed:
        return parsed
    if not domain_job or not state:
        return []
    name = state.get("validation_name", "")
    value = state.get("validation_value", "")
    if name and value:
        return [(name, "CNAME", value)]
    return []


def wait_for_certificate(
    acm,
    certificate_arn: str,
    domain: str,
    sleep=time.sleep,
    now=time.monotonic,
    progress: Callable[[str], None] | None = None,
    on_records: Callable[[list[tuple[str, str, str]]], None] | None = None,
) -> list[tuple[str, str, str]]:
    deadline = now() + DEPLOY_TIMEOUT_SECONDS
    printed = False
    report("waiting for certificate", progress)
    while True:
        certificate = _saved_certificate(acm, certificate_arn)
        records = _validation_records(certificate)
        if records and not printed:
            _print_validation_records(records, progress)
            if on_records is not None:
                on_records(records)
            printed = True
        status = str(certificate.get("Status", ""))
        report(f"certificate {domain} status {status}", progress)
        if status == "ISSUED":
            return records
        if status in _CERTIFICATE_FAILURES:
            raise DeployError(f"Certificate for {domain} is {status}. " + _START_OVER)
        if now() >= deadline:
            raise DeployError(
                f"Timed out waiting for the certificate for {domain} to be issued. "
                + _RETRY_DNS
            )
        sleep(POLL_SECONDS)


def _waf_visibility(metric_name: str) -> dict[str, object]:
    return {
        "SampledRequestsEnabled": True,
        "CloudWatchMetricsEnabled": True,
        "MetricName": metric_name,
    }


def ensure_web_acl(
    waf,
    state: dict[str, str],
    progress: Callable[[str], None] | None = None,
) -> dict[str, str]:
    name = state.get("web_acl_name")
    acl_id = state.get("web_acl_id")
    if name and acl_id:
        try:
            current = aws_call(
                "GetWebACL",
                lambda: waf.get_web_acl(Name=name, Scope="CLOUDFRONT", Id=acl_id),
                progress,
                absent=frozenset({"WAFNonexistentItemException", "404"}),
            )
        except ClientError as exc:
            raise DeployError("Saved web ACL was not found. " + _START_OVER) from exc
        acl = current["WebACL"]
        return {
            "web_acl_name": acl["Name"],
            "web_acl_id": acl["Id"],
            "web_acl_arn": acl["ARN"],
        }

    created_name = f"cloudease-{secrets.token_hex(4)}"
    created = aws_call(
        "CreateWebACL",
        lambda: waf.create_web_acl(
            Name=created_name,
            Scope="CLOUDFRONT",
            DefaultAction={"Allow": {}},
            Description="CloudEase CloudFront web ACL",
            Rules=[
                {
                    "Name": MANAGED_RULE_GROUP,
                    "Priority": 0,
                    "Statement": {
                        "ManagedRuleGroupStatement": {
                            "VendorName": "AWS",
                            "Name": MANAGED_RULE_GROUP,
                        }
                    },
                    "OverrideAction": {"None": {}},
                    "VisibilityConfig": _waf_visibility("cloudeaseCommonRules"),
                }
            ],
            VisibilityConfig=_waf_visibility("cloudeaseWebAcl"),
            Tags=[{"Key": TAG_KEY, "Value": TAG_VALUE}],
        ),
        progress,
    )
    summary = created["Summary"]
    return {
        "web_acl_name": summary["Name"],
        "web_acl_id": summary["Id"],
        "web_acl_arn": summary["ARN"],
    }


def _acm_viewer_certificate(certificate_arn: str) -> dict[str, str]:
    # CloudFrontDefaultCertificate cannot be combined with an ACM certificate.
    return {
        "ACMCertificateArn": certificate_arn,
        "SSLSupportMethod": "sni-only",
        "MinimumProtocolVersion": "TLSv1.2_2021",
    }


def _alias_names(config: dict) -> list[str]:
    aliases = config.get("Aliases") or {}
    return [str(name) for name in aliases.get("Items") or []]


def _uses_certificate(config: dict, alias_domain: str, certificate_arn: str) -> bool:
    viewer = config.get("ViewerCertificate") or {}
    return (
        _alias_names(config) == [alias_domain]
        and viewer.get("ACMCertificateArn") == certificate_arn
        and viewer.get("SSLSupportMethod") == "sni-only"
        and viewer.get("MinimumProtocolVersion") == "TLSv1.2_2021"
        and not viewer.get("CloudFrontDefaultCertificate")
    )


def _spa_error_responses() -> dict[str, object]:
    """Send missing-object 403s and 404s to index.html for client-side routes."""
    items: list[dict[str, object]] = [
        {
            "ErrorCode": code,
            "ResponsePagePath": "/index.html",
            "ResponseCode": "200",
            "ErrorCachingMinTTL": 0,
        }
        for code in (403, 404)
    ]
    return {"Quantity": len(items), "Items": items}


def _has_spa_errors(config: dict) -> bool:
    wanted = {
        (403, "/index.html", "200", 0),
        (404, "/index.html", "200", 0),
    }
    found: set[tuple[object, object, object, object]] = set()
    custom = config.get("CustomErrorResponses") or {}
    for item in custom.get("Items") or []:
        response_code = item.get("ResponseCode")
        if response_code is not None:
            response_code = str(response_code)
        found.add(
            (
                item.get("ErrorCode"),
                item.get("ResponsePagePath"),
                response_code,
                item.get("ErrorCachingMinTTL"),
            )
        )
    return wanted <= found


def ensure_distribution(
    cloudfront,
    distribution_id: str | None,
    bucket: str,
    region: str,
    oac_id: str,
    web_acl_arn: str | None = None,
    alias_domain: str | None = None,
    certificate_arn: str | None = None,
    progress: Callable[[str], None] | None = None,
) -> tuple[str, str, bool]:
    """Return distribution id, domain name, and whether an existing one was reused."""
    if distribution_id:
        try:
            current = aws_call(
                "GetDistribution",
                lambda: cloudfront.get_distribution(Id=distribution_id),
                progress,
                absent=frozenset({"NoSuchDistribution", "404"}),
            )
        except ClientError as exc:
            raise DeployError(
                "Saved CloudFront distribution was not found. " + _START_OVER
            ) from exc
        distribution = current["Distribution"]
        return distribution["Id"], distribution["DomainName"], True

    origin_id = "s3-origin"
    config: dict[str, object] = {
        "CallerReference": f"cloudease-{secrets.token_hex(8)}",
        "Comment": "CloudEase static site",
        "Enabled": True,
        "DefaultRootObject": "index.html",
        "PriceClass": "PriceClass_100",
        "Origins": {
            "Quantity": 1,
            "Items": [
                {
                    "Id": origin_id,
                    "DomainName": origin_domain(bucket, region),
                    "OriginAccessControlId": oac_id,
                    "S3OriginConfig": {"OriginAccessIdentity": ""},
                }
            ],
        },
        "DefaultCacheBehavior": {
            "TargetOriginId": origin_id,
            "ViewerProtocolPolicy": "redirect-to-https",
            "AllowedMethods": {
                "Quantity": 2,
                "Items": ["GET", "HEAD"],
                "CachedMethods": {"Quantity": 2, "Items": ["GET", "HEAD"]},
            },
            "Compress": True,
            "CachePolicyId": CACHE_POLICY_CACHING_OPTIMIZED,
        },
    }
    if alias_domain and certificate_arn:
        config["Aliases"] = {"Quantity": 1, "Items": [alias_domain]}
        config["ViewerCertificate"] = _acm_viewer_certificate(certificate_arn)
    else:
        config["ViewerCertificate"] = {"CloudFrontDefaultCertificate": True}
    config["CustomErrorResponses"] = _spa_error_responses()
    if web_acl_arn:
        config["WebACLId"] = web_acl_arn
    created = aws_call(
        "CreateDistribution",
        lambda: cloudfront.create_distribution(DistributionConfig=config),
        progress,
    )
    distribution = created["Distribution"]
    return distribution["Id"], distribution["DomainName"], False


def tag_distribution(
    cloudfront,
    account_id: str,
    distribution_id: str,
    progress: Callable[[str], None] | None = None,
) -> None:
    """Tag a distribution that was just created. CreateDistribution cannot take tags."""
    resource = f"arn:aws:cloudfront::{account_id}:distribution/{distribution_id}"
    aws_call(
        "TagResource",
        lambda: cloudfront.tag_resource(
            Resource=resource,
            Tags={"Items": [{"Key": TAG_KEY, "Value": TAG_VALUE}]},
        ),
        progress,
    )


def sync_distribution(
    cloudfront,
    distribution_id: str,
    web_acl_arn: str | None = None,
    alias_domain: str | None = None,
    certificate_arn: str | None = None,
    detach_waf: bool = False,
    progress: Callable[[str], None] | None = None,
) -> None:
    """Apply SPA errors, a web ACL change, and an alternate domain in one update."""
    current = aws_call(
        "GetDistributionConfig",
        lambda: cloudfront.get_distribution_config(Id=distribution_id),
        progress,
    )
    config = current["DistributionConfig"]
    changed = False
    if not _has_spa_errors(config):
        config["CustomErrorResponses"] = _spa_error_responses()
        changed = True
    if detach_waf:
        if config.get("WebACLId"):
            config["WebACLId"] = ""
            changed = True
    elif web_acl_arn and config.get("WebACLId") != web_acl_arn:
        config["WebACLId"] = web_acl_arn
        changed = True
    if (
        alias_domain
        and certificate_arn
        and not _uses_certificate(config, alias_domain, certificate_arn)
    ):
        config["Aliases"] = {"Quantity": 1, "Items": [alias_domain]}
        config["ViewerCertificate"] = _acm_viewer_certificate(certificate_arn)
        changed = True
    if not changed:
        return
    aws_call(
        "UpdateDistribution",
        lambda: cloudfront.update_distribution(
            DistributionConfig=config,
            Id=distribution_id,
            IfMatch=current["ETag"],
        ),
        progress,
    )


def put_bucket_policy(
    s3,
    bucket: str,
    account_id: str,
    distribution_id: str,
    progress: Callable[[str], None] | None = None,
) -> None:
    source_arn = f"arn:aws:cloudfront::{account_id}:distribution/{distribution_id}"
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "AllowCloudFrontServicePrincipal",
                "Effect": "Allow",
                "Principal": {"Service": "cloudfront.amazonaws.com"},
                "Action": "s3:GetObject",
                "Resource": f"arn:aws:s3:::{bucket}/*",
                "Condition": {"StringEquals": {"AWS:SourceArn": source_arn}},
            }
        ],
    }
    aws_call(
        "PutBucketPolicy",
        lambda: s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps(policy)),
        progress,
    )


def wait_until_deployed(
    cloudfront,
    distribution_id: str,
    sleep=time.sleep,
    now=time.monotonic,
    progress: Callable[[str], None] | None = None,
    *,
    waiting: str = "waiting for distribution status",
) -> None:
    deadline = now() + DEPLOY_TIMEOUT_SECONDS
    report(waiting, progress)
    while True:
        current = aws_call(
            "GetDistribution",
            lambda: cloudfront.get_distribution(Id=distribution_id),
            progress,
            log_finished=False,
        )
        status = current["Distribution"]["Status"]
        report(f"distribution {distribution_id} status {status}", progress)
        report("finished GetDistribution", progress)
        if status == "Deployed":
            return
        if now() >= deadline:
            raise DeployError(
                f"Timed out waiting for distribution {distribution_id} to deploy."
            )
        sleep(POLL_SECONDS)


def invalidate_and_wait(
    cloudfront,
    distribution_id: str,
    sleep=time.sleep,
    now=time.monotonic,
    progress: Callable[[str], None] | None = None,
) -> None:
    report("creating invalidation /*", progress)
    created = aws_call(
        "CreateInvalidation",
        lambda: cloudfront.create_invalidation(
            DistributionId=distribution_id,
            InvalidationBatch={
                "Paths": {"Quantity": 1, "Items": ["/*"]},
                "CallerReference": f"cloudease-{secrets.token_hex(8)}",
            },
        ),
        progress,
    )
    invalidation_id = created["Invalidation"]["Id"]
    report(f"invalidation {invalidation_id} created for /*", progress)
    deadline = now() + DEPLOY_TIMEOUT_SECONDS
    report("waiting for invalidation", progress)
    while True:
        current = aws_call(
            "GetInvalidation",
            lambda: cloudfront.get_invalidation(
                DistributionId=distribution_id,
                Id=invalidation_id,
            ),
            progress,
            log_finished=False,
        )
        status = current["Invalidation"]["Status"]
        report(f"invalidation {invalidation_id} status {status}", progress)
        report("finished GetInvalidation", progress)
        if status == "Completed":
            return
        if now() >= deadline:
            raise DeployError(
                f"Timed out waiting for invalidation {invalidation_id} to complete."
            )
        sleep(POLL_SECONDS)


def _canonical_folder(raw: str | Path) -> str:
    """Resolve a site folder. Reject a null byte and the filesystem root."""
    text = os.fspath(raw)
    if "\x00" in text:
        raise DeployError(
            "Folder path is not valid because it contains a null character. "
            f"Entered: {text}"
        )
    fullpath = os.path.realpath(os.path.expanduser(text))
    parent = os.path.dirname(fullpath)
    # The resolved path has to sit under its parent. "/" is not a site folder.
    prefix = os.sep if parent == os.sep else parent + os.sep
    invalid = f"Folder path is not valid.\nEntered: {text}\nResolved to: {fullpath}"
    if not fullpath.startswith(prefix):
        raise DeployError(invalid)
    if fullpath == parent:
        raise DeployError(invalid)
    return fullpath


def _home_folder(raw: str) -> tuple[str | None, str]:
    """Return a folder under the home directory, or (None, message)."""
    try:
        fullpath = _canonical_folder(raw)
        home = os.path.realpath(Path.home())
    except DeployError as exc:
        return None, str(exc)
    except (OSError, RuntimeError, ValueError) as exc:
        return None, f"Could not resolve '{raw}': {exc}"
    prefix = home + os.sep
    if fullpath.startswith(prefix):
        if os.path.isdir(fullpath):
            return fullpath, ""
        if os.path.isfile(fullpath):
            message = f"Not a directory: {fullpath} is a file.\nEntered: {raw}"
        elif not os.path.exists(fullpath):
            message = f"No such folder: {fullpath}\nEntered: {raw}"
        else:
            message = f"Not a directory: {fullpath}\nEntered: {raw}"
        return None, message
    return None, (
        "Folder must be inside your home directory.\n"
        f"Entered: {raw}\n"
        f"Resolved to: {fullpath}\n"
        f"Home directory: {home}"
    )


def deploy(
    folder: Path,
    session: boto3.Session | None = None,
    sleep=time.sleep,
    now=time.monotonic,
    waf: bool = True,
    domain: str | None = None,
    role_arn: str | None = None,
    external_id: str | None = None,
    progress: Callable[[str], None] | None = None,
    *,
    drop_web_acl: bool = False,
) -> str:
    token = _HIDDEN_TEXT.set(tuple(value for value in (role_arn, external_id) if value))
    try:
        root = Path(_canonical_folder(folder))
        if not root.is_dir():
            raise DeployError(f"Not a directory: {folder}")
        with _folder_lock(root):
            return _deploy_locked(
                root,
                session=session,
                sleep=sleep,
                now=now,
                waf=waf,
                domain=domain,
                role_arn=role_arn,
                external_id=external_id,
                progress=progress,
                drop_web_acl=drop_web_acl,
            )
    finally:
        _HIDDEN_TEXT.reset(token)


def _deploy_locked(
    root: Path,
    session: boto3.Session | None,
    sleep,
    now,
    waf: bool,
    domain: str | None,
    role_arn: str | None,
    external_id: str | None,
    progress: Callable[[str], None] | None,
    drop_web_acl: bool = False,
) -> str:
    files = iter_files(root)
    if not files:
        raise DeployError(f"No files to upload in {root}")

    state = load_state(root)
    if domain is not None:
        domain = normalize_domain(domain)
        saved_domain = state.get("domain")
        if saved_domain and saved_domain != domain:
            raise DeployError(
                f"This site is already deployed for {saved_domain}. "
                + _DIFFERENT_DOMAIN
            )
    session = session or boto3.Session()
    region = session_region(session, state)
    if role_arn:
        report("assuming role", progress)
        session = assume_role(session, role_arn, external_id, region)
    s3 = aws_client(session, "s3", region)
    cloudfront = aws_client(session, "cloudfront", "us-east-1")
    sts = aws_client(session, "sts", region)

    saved_bucket = state.get("bucket")
    if saved_bucket:
        report("updating S3 bucket", progress)
    else:
        report("creating S3 bucket", progress)
    bucket = ensure_bucket(s3, saved_bucket, region)
    state["bucket"] = bucket
    state["region"] = region
    save_state(root, state)

    report(f"uploading files ({len(files)})", progress)
    upload_files(s3, bucket, files, progress)
    if saved_bucket:
        prune_stale_objects(s3, bucket, {key for _path, key in files})

    oac_id = ensure_oac(cloudfront, state.get("oac_id"), progress)
    state["oac_id"] = oac_id
    save_state(root, state)

    certificate_arn = None
    if domain:
        # CloudFront alternate domains require the certificate to live in us-east-1.
        acm = aws_client(session, "acm", "us-east-1")
        certificate_arn = ensure_certificate(acm, state, domain, progress)
        state["domain"] = domain
        state["certificate_arn"] = certificate_arn
        save_state(root, state)

        def remember(found: list[tuple[str, str, str]]) -> None:
            if _store_validation(state, found):
                save_state(root, state)

        records = wait_for_certificate(
            acm,
            certificate_arn,
            domain,
            sleep=sleep,
            now=now,
            progress=progress,
            on_records=remember,
        )
        if _store_validation(state, records):
            save_state(root, state)

    web_acl_arn = None
    if waf:
        report("preparing web ACL", progress)
        waf_client = aws_client(session, "wafv2", "us-east-1")
        state.update(ensure_web_acl(waf_client, state, progress))
        save_state(root, state)
        web_acl_arn = state["web_acl_arn"]

    if domain and certificate_arn:
        report("attaching domain", progress)
    if state.get("distribution_id"):
        report("updating CloudFront distribution", progress)
    else:
        report("creating CloudFront distribution", progress)
    distribution_id, cf_domain, reused = ensure_distribution(
        cloudfront,
        state.get("distribution_id"),
        bucket,
        region,
        oac_id,
        web_acl_arn,
        domain,
        certificate_arn,
        progress,
    )
    state["distribution_id"] = distribution_id
    save_state(root, state)

    account_id = sts.get_caller_identity()["Account"]
    if not reused:
        tag_distribution(cloudfront, account_id, distribution_id, progress)
    put_bucket_policy(s3, bucket, account_id, distribution_id, progress)
    if reused:
        sync_distribution(
            cloudfront,
            distribution_id,
            web_acl_arn if waf else None,
            domain,
            certificate_arn,
            detach_waf=not waf,
            progress=progress,
        )
    wait_until_deployed(cloudfront, distribution_id, sleep=sleep, progress=progress)
    if reused:
        invalidate_and_wait(cloudfront, distribution_id, sleep=sleep, progress=progress)
    if drop_web_acl and not waf and _forget_web_acl(session, state, progress):
        save_state(root, state)
    return f"https://{cf_domain}"


_GONE = frozenset(
    {
        "404",
        "NoSuchBucket",
        "NoSuchDistribution",
        "NoSuchOriginAccessControl",
        "NotFound",
        "ResourceNotFoundException",
        "WAFNonexistentItemException",
    }
)


def _already_gone(exc: ClientError) -> bool:
    return _error_code(exc) in _GONE or _status_code(exc) == 404


def _delete_distribution(
    cloudfront,
    distribution_id: str,
    sleep,
    now,
    progress: Callable[[str], None] | None = None,
) -> None:
    try:
        cloudfront.get_distribution(Id=distribution_id)
    except ClientError as exc:
        if _already_gone(exc):
            return
        raise
    wait_until_deployed(
        cloudfront, distribution_id, sleep=sleep, now=now, progress=progress
    )
    current = cloudfront.get_distribution_config(Id=distribution_id)
    config = current["DistributionConfig"]
    etag = current["ETag"]
    if config.get("Enabled") or config.get("WebACLId"):
        config["Enabled"] = False
        config["WebACLId"] = ""
        report("disabling distribution", progress)
        cloudfront.update_distribution(
            DistributionConfig=config,
            Id=distribution_id,
            IfMatch=etag,
        )
        wait_until_deployed(
            cloudfront,
            distribution_id,
            sleep=sleep,
            now=now,
            progress=progress,
            waiting="waiting for distribution disabled",
        )
        current = cloudfront.get_distribution_config(Id=distribution_id)
        etag = current["ETag"]
    report("deleting distribution", progress)
    try:
        cloudfront.delete_distribution(Id=distribution_id, IfMatch=etag)
    except ClientError as exc:
        if _already_gone(exc):
            return
        raise


def _forget_web_acl(
    session: boto3.Session,
    state: dict[str, str],
    progress: Callable[[str], None] | None,
) -> bool:
    """Delete a detached web ACL and clear it from state. False if none is saved."""
    name = state.get("web_acl_name", "")
    acl_id = state.get("web_acl_id", "")
    if not name or not acl_id:
        return False
    waf_client = aws_client(session, "wafv2", "us-east-1")
    _delete_web_acl(waf_client, name, acl_id, progress)
    state.pop("web_acl_name", None)
    state.pop("web_acl_id", None)
    state.pop("web_acl_arn", None)
    return True


def _delete_web_acl(
    waf,
    name: str,
    acl_id: str,
    progress: Callable[[str], None] | None = None,
) -> None:
    report("deleting web ACL", progress)
    try:
        current = waf.get_web_acl(Name=name, Scope="CLOUDFRONT", Id=acl_id)
    except ClientError as exc:
        if _already_gone(exc):
            return
        raise
    try:
        waf.delete_web_acl(
            Name=name,
            Scope="CLOUDFRONT",
            Id=acl_id,
            LockToken=current["LockToken"],
        )
    except ClientError as exc:
        if _already_gone(exc):
            return
        raise


def _delete_certificate(acm, certificate_arn: str) -> None:
    try:
        acm.delete_certificate(CertificateArn=certificate_arn)
    except ClientError as exc:
        if _already_gone(exc):
            return
        raise


def _delete_oac(cloudfront, oac_id: str) -> None:
    try:
        current = cloudfront.get_origin_access_control(Id=oac_id)
    except ClientError as exc:
        if _already_gone(exc):
            return
        raise
    try:
        cloudfront.delete_origin_access_control(Id=oac_id, IfMatch=current["ETag"])
    except ClientError as exc:
        if _already_gone(exc):
            return
        raise


def _cloudease_bucket(bucket: str) -> None:
    if bucket.startswith("cloudease-"):
        return
    raise DeployError(
        f"Refusing to delete S3 bucket {bucket}. "
        "CloudEase only deletes buckets whose names start with cloudease-."
    )


def _raise_on_delete_errors(bucket: str, result: dict, *, stale: bool = False) -> None:
    errors = result.get("Errors") or []
    if not errors:
        return
    first = errors[0]
    key = first.get("Key", "")
    code = first.get("Code", "")
    if stale:
        raise DeployError(
            f"Could not delete {len(errors)} stale object(s) in {bucket}. "
            f"The deploy stopped. First error: {key} {code}."
        )
    raise DeployError(
        f"Could not delete {len(errors)} object(s) in {bucket}. "
        f"First error: {key} {code}."
    )


def _version_targets(page: dict) -> list[dict[str, str]]:
    targets: list[dict[str, str]] = []
    for item in list(page.get("Versions") or []) + list(
        page.get("DeleteMarkers") or []
    ):
        entry = {"Key": str(item["Key"])}
        version_id = item.get("VersionId")
        if version_id:
            entry["VersionId"] = str(version_id)
        targets.append(entry)
    return targets


def _list_objects_to_delete(s3, bucket: str) -> list[dict[str, str]]:
    objects: list[dict[str, str]] = []
    key_marker: str | None = None
    version_marker: str | None = None
    while True:
        kwargs: dict[str, str] = {"Bucket": bucket}
        if key_marker:
            kwargs["KeyMarker"] = key_marker
        if version_marker:
            kwargs["VersionIdMarker"] = version_marker
        try:
            page = s3.list_object_versions(**kwargs)
        except ClientError as exc:
            if _already_gone(exc):
                return []
            raise
        objects.extend(_version_targets(page))
        if not page.get("IsTruncated"):
            break
        key_marker = page.get("NextKeyMarker")
        version_marker = page.get("NextVersionIdMarker")
        if not key_marker:
            break
    return objects


def _delete_bucket(
    s3, bucket: str, progress: Callable[[str], None] | None = None
) -> None:
    _cloudease_bucket(bucket)
    report("emptying and deleting bucket", progress)
    objects = _list_objects_to_delete(s3, bucket)
    for start in range(0, len(objects), 1000):
        batch = objects[start : start + 1000]
        result = s3.delete_objects(Bucket=bucket, Delete={"Objects": batch})
        _raise_on_delete_errors(bucket, result)
    try:
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if _already_gone(exc):
            return
        raise


def destroy(
    folder: Path,
    session: boto3.Session | None = None,
    sleep=time.sleep,
    now=time.monotonic,
    role_arn: str | None = None,
    external_id: str | None = None,
    progress: Callable[[str], None] | None = None,
) -> None:
    """Delete the AWS resources named in this folder's state file."""
    root = Path(_canonical_folder(folder))
    if not root.is_dir():
        raise DeployError(f"Not a directory: {folder}")
    with _folder_lock(root):
        _destroy_locked(
            root,
            session=session,
            sleep=sleep,
            now=now,
            role_arn=role_arn,
            external_id=external_id,
            progress=progress,
        )


def _destroy_locked(
    root: Path,
    session: boto3.Session | None,
    sleep,
    now,
    role_arn: str | None,
    external_id: str | None,
    progress: Callable[[str], None] | None = None,
) -> None:
    state_path = root / STATE_NAME
    if not state_path.is_file():
        raise DeployError(f"No deployment state in {root}.")
    state = load_state(root)
    bucket = state.get("bucket")
    if bucket:
        _cloudease_bucket(bucket)
    session = session or boto3.Session()
    region = session_region(session, state)
    if role_arn:
        session = assume_role(session, role_arn, external_id, region)

    cloudfront = None
    distribution_id = state.get("distribution_id")
    if distribution_id:
        cloudfront = aws_client(session, "cloudfront", "us-east-1")
        _delete_distribution(cloudfront, distribution_id, sleep, now, progress)

    acl_name = state.get("web_acl_name")
    acl_id = state.get("web_acl_id")
    if acl_name and acl_id:
        waf = aws_client(session, "wafv2", "us-east-1")
        _delete_web_acl(waf, acl_name, acl_id, progress)

    certificate_arn = state.get("certificate_arn")
    if certificate_arn and state.get("certificate_requested") == "true":
        acm = aws_client(session, "acm", "us-east-1")
        _delete_certificate(acm, certificate_arn)
    elif certificate_arn:
        print(
            "Left the ACM certificate in place. CloudEase did not request it.",
            file=sys.stderr,
        )

    oac_id = state.get("oac_id")
    if oac_id:
        if cloudfront is None:
            cloudfront = aws_client(session, "cloudfront", "us-east-1")
        _delete_oac(cloudfront, oac_id)

    bucket = state.get("bucket")
    if bucket:
        s3 = aws_client(session, "s3", region)
        _delete_bucket(s3, bucket, progress)

    state_path.unlink()
    print(f"Removed the deployment for {root}.")


def show_status(
    folder: Path,
    session: boto3.Session | None = None,
    role_arn: str | None = None,
    external_id: str | None = None,
) -> str:
    """Report distribution, certificate, and WAF status. Do not change AWS."""
    root = Path(_canonical_folder(folder))
    if not root.is_dir():
        raise DeployError(f"Not a directory: {folder}")
    state_path = root / STATE_NAME
    if not state_path.is_file():
        raise DeployError(f"No deployment state in {root}.")
    state = load_state(root)
    distribution_id = state.get("distribution_id")
    if not distribution_id:
        raise DeployError(f"No deployment state in {root}.")
    session = session or boto3.Session()
    region = session_region(session, state)
    if role_arn:
        session = assume_role(session, role_arn, external_id, region)
    cloudfront = aws_client(session, "cloudfront", "us-east-1")
    try:
        current = cloudfront.get_distribution(Id=distribution_id)
    except ClientError as exc:
        if _error_code(exc) in {"NoSuchDistribution", "404"}:
            raise DeployError(
                "Saved CloudFront distribution was not found. " + _START_OVER
            ) from exc
        raise
    distribution = current["Distribution"]
    try:
        config = cloudfront.get_distribution_config(Id=distribution_id)[
            "DistributionConfig"
        ]
    except ClientError as exc:
        if _error_code(exc) in {"NoSuchDistribution", "404"}:
            raise DeployError(
                "Saved CloudFront distribution was not found. " + _START_OVER
            ) from exc
        raise
    lines = [
        f"status {distribution['Status']}",
        f"domain {distribution['DomainName']}",
    ]
    aliases = _alias_names(config)
    if aliases:
        lines.append(f"alias {aliases[0]}")
    bucket = state.get("bucket")
    if bucket:
        lines.append(f"bucket {bucket}")
    certificate_arn = state.get("certificate_arn")
    if certificate_arn:
        acm = aws_client(session, "acm", "us-east-1")
        lines.append(f"certificate {_status_certificate(acm, certificate_arn)}")
    lines.append(_waf_status_line(session, state, config))
    return "\n".join(lines)


def _status_certificate(acm, certificate_arn: str) -> str:
    try:
        certificate = _saved_certificate(acm, certificate_arn)
    except DeployError:
        return "not found"
    return str(certificate.get("Status") or "not found")


def _saved_web_acl_exists(waf, state: dict[str, str]) -> bool:
    name = state.get("web_acl_name", "")
    acl_id = state.get("web_acl_id", "")
    if not name or not acl_id:
        return False
    try:
        waf.get_web_acl(Name=name, Scope="CLOUDFRONT", Id=acl_id)
    except ClientError as exc:
        if _error_code(exc) in {"WAFNonexistentItemException", "404"}:
            return False
        raise
    return True


def _waf_status_line(session, state: dict[str, str], config: dict) -> str:
    if config.get("WebACLId"):
        return "waf attached"
    if not (state.get("web_acl_name") and state.get("web_acl_id")):
        return "waf not attached"
    waf = aws_client(session, "wafv2", "us-east-1")
    if _saved_web_acl_exists(waf, state):
        return "waf not attached (web ACL still exists and is billing)"
    return "waf not attached"


def dns_checklist(
    domain: str,
    cloudfront_host: str,
    validation_name: str = "",
    validation_value: str = "",
) -> str:
    """Copy-paste DNS records for a hostname that was just attached."""
    if validation_name and validation_value:
        validation = (
            "Validation CNAME. Leave this record in place so ACM can renew "
            "the certificate.\n"
            f"{validation_name} CNAME {validation_value}"
        )
    else:
        validation = "Validation CNAME was not returned."
    return (
        f"DNS checklist for {domain}\n"
        f"{validation}\n"
        "Site record. Use a CNAME, or an ALIAS or ANAME at the zone apex.\n"
        f"{domain} CNAME {cloudfront_host}"
    )


def monthly_cost_usd(
    transfer_gb: float = ASSUMED_TRANSFER_GB,
    requests: int = ASSUMED_REQUESTS,
    storage_gb: float = ASSUMED_STORAGE_GB,
) -> float:
    billable_gb = max(0.0, transfer_gb - FREE_TRANSFER_GB)
    billable_requests = max(0, requests - FREE_REQUESTS)
    return (
        billable_gb * TRANSFER_USD_PER_GB
        + (billable_requests / 10_000) * HTTPS_USD_PER_10K
        + storage_gb * STORAGE_USD_PER_GB
    )


def monthly_cost_total(waf: bool = False) -> float:
    """Same dollars as the CLI line, including WAF when it is on."""
    cost = monthly_cost_usd()
    if waf:
        cost += (
            WAF_ACL_USD
            + WAF_RULE_GROUP_USD
            + (ASSUMED_REQUESTS / 1_000_000) * WAF_USD_PER_MILLION
        )
    return cost


def monthly_cost_line(waf: bool = False) -> str:
    cost = monthly_cost_total(waf)
    detail = (
        f"({ASSUMED_TRANSFER_GB:g} GB transfer + {ASSUMED_REQUESTS / 1_000_000:g}M requests, "
        "CloudFront free tier, plus 1 GB S3 storage"
    )
    if waf:
        detail += ", plus WAF"
    return f"Estimated monthly cost (estimate only, not a bill): ~${cost:.2f} {detail})"


def monthly_cost_brief(waf: bool = False) -> str:
    """Short dashboard estimate. Same dollars as monthly_cost_line."""
    text = f"~${monthly_cost_total(waf):.2f}/mo"
    if waf:
        text += " with WAF"
    return f"{text}, estimate"


def report_success(
    url: str,
    domain: str | None,
    waf: bool,
    folder: Path | None = None,
) -> None:
    print(url)
    if domain:
        name = ""
        value = ""
        if folder is not None:
            state = load_state(folder)
            name = state.get("validation_name", "")
            value = state.get("validation_value", "")
        print(
            dns_checklist(
                domain,
                url.removeprefix("https://"),
                name,
                value,
            )
        )
    if waf:
        print(f"WAF attached: {MANAGED_RULE_GROUP}")
    print(monthly_cost_line(waf))


def _print_failure(exc: BaseException) -> None:
    if isinstance(exc, NoCredentialsError):
        print(
            "No AWS credentials found. Configure them with `aws configure` "
            "or AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY.",
            file=sys.stderr,
        )
        return
    print(exc, file=sys.stderr)


def _outcome_lines(text: str) -> tuple[str | None, str | None]:
    url = None
    cost = None
    for line in text.splitlines():
        if url is None and line.startswith("https://") and " " not in line:
            url = line
        if cost is None and line.startswith("Estimated monthly cost"):
            cost = line
    return url, cost


def form_page(
    result: str | None = None,
    folder: str = "",
    waf: bool = True,
    domain: str = "",
    *,
    url: str | None = None,
    cost: str | None = None,
    dns: str = "",
    role_arn: str = "",
    external_id: str = "",
    username: str = "",
    roles: list[SavedRole] | None = None,
    saved_role: str = "",
    blocked: bool = False,
    session_token: str = "",
) -> str:
    checked = " checked" if waf else ""
    summary = ""
    if url:
        summary += f'<p id="url">{html.escape(url)}</p>\n'
    if cost:
        summary += f'<p id="cost">{html.escape(cost)}</p>\n'
    if dns:
        summary += f'<pre id="dns">{html.escape(dns)}</pre>\n'
    result_html = ""
    if result is not None:
        result_html = f"<pre>{html.escape(result)}</pre>"
    role_value = html.escape(role_arn, quote=True)
    external_value = html.escape(external_id, quote=True)
    csrf = csrf_input(session_token)
    if username:
        nav = (
            f"<p>Logged in as {html.escape(username)}. "
            '<a href="/account">Account</a></p>\n'
            f'<form method="post" action="/logout">{csrf}'
            '<button type="submit">Log out</button></form>\n'
        )
        options = ['<option value="">Use the role fields below</option>']
        for role in roles or []:
            selected = " selected" if saved_role == str(role.id) else ""
            label = html.escape(role.name)
            options.append(f'<option value="{role.id}"{selected}>{label}</option>')
        saved_html = (
            '<p><label>Saved role <select name="saved_role">'
            + "".join(options)
            + "</select></label></p>\n"
        )
    else:
        nav = '<p><a href="/register">Register</a> <a href="/login">Log in</a></p>\n'
        saved_html = ""
    folder_value = html.escape(folder, quote=True)
    domain_value = html.escape(domain, quote=True)
    if blocked:
        deploy_button = '<button type="submit" disabled>Deploy</button>'
        plan_note = f'<p id="plan-block">{html.escape(INACTIVE_MESSAGE)}</p>\n'
    else:
        deploy_button = '<button type="submit">Deploy</button>'
        plan_note = ""
    return f"""<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>CloudEase</title></head>
<body>
<h1>CloudEase</h1>
{nav}<form method="post" action="/" autocomplete="off">
{csrf}
<p><label>Folder <input name="folder" value="{folder_value}" required></label></p>
{saved_html}<p><label>Role ARN <input name="role_arn" value="{role_value}" autocomplete="off"></label></p>
<p><label>External ID <input name="external_id" value="{external_value}" autocomplete="off"></label></p>
<p><label><input type="checkbox" name="waf" value="1"{checked}> Enable WAF</label></p>
<p><label>Domain <input name="domain" value="{domain_value}" autocomplete="off"></label></p>
{plan_note}<p>{deploy_button}</p>
</form>
{summary}{result_html}
</body>
</html>
"""


def _form_field(fields: dict[str, list[str]], name: str) -> str:
    values = fields.get(name) or [""]
    return values[0].strip()


def form_response(
    method: str,
    body: str,
    *,
    user_id: int | None = None,
    username: str = "",
    store: AccountStore | None = None,
    session_token: str = "",
) -> tuple[int, str]:
    roles: list[SavedRole] | None = None
    blocked = False
    if store is not None and user_id is not None:
        roles = store.list_roles(user_id)
        blocked = not store.can_deploy(user_id)
    if method != "POST":
        return 200, form_page(
            username=username,
            roles=roles,
            blocked=blocked,
            session_token=session_token,
        )
    fields = parse_qs(body, keep_blank_values=True)
    raw_folder = _form_field(fields, "folder")
    domain = _form_field(fields, "domain")
    role_arn = _form_field(fields, "role_arn")
    external_id = _form_field(fields, "external_id")
    saved_role = _form_field(fields, "saved_role")
    waf = "waf" in fields

    def page(
        message: str | None,
        *,
        found_url: str | None = None,
        found_cost: str | None = None,
        dns: str = "",
    ) -> str:
        return form_page(
            message,
            raw_folder,
            waf,
            domain,
            url=found_url,
            cost=found_cost,
            dns=dns,
            role_arn=role_arn,
            external_id=external_id,
            username=username,
            roles=roles,
            saved_role=saved_role,
            blocked=blocked,
            session_token=session_token,
        )

    if not csrf_valid(session_token, _form_field(fields, CSRF_FIELD)):
        return 403, page(CSRF_EXPIRED)
    if blocked:
        return 400, page(INACTIVE_MESSAGE)
    if not raw_folder:
        return 400, page("Folder is required.")
    # The form reads every file in the folder. Resolve the path, then keep it
    # under the home directory. The command line can still deploy any folder.
    fullpath, folder_error = _home_folder(raw_folder)
    if folder_error or fullpath is None:
        return 400, page(folder_error)
    home = os.path.realpath(Path.home())
    prefix = home + os.sep
    if fullpath.startswith(prefix):
        if not os.path.isdir(fullpath):
            if os.path.isfile(fullpath):
                message = (
                    f"Not a directory: {fullpath} is a file.\nEntered: {raw_folder}"
                )
            elif not os.path.exists(fullpath):
                message = f"No such folder: {fullpath}\nEntered: {raw_folder}"
            else:
                message = f"Not a directory: {fullpath}\nEntered: {raw_folder}"
            return 400, page(message)
        parsed_domain: str | None = None
        if domain:
            try:
                parsed_domain = normalize_domain(domain)
            except DeployError as exc:
                return 400, page(str(exc))
        parsed_role: str | None = None
        parsed_external: str | None = None
        if saved_role:
            saved = None
            if store is not None and user_id is not None:
                try:
                    saved = store.get_role(user_id, int(saved_role))
                except ValueError:
                    saved = None
            if saved is None:
                return 400, page("Saved role was not found.")
            try:
                parsed_role = normalize_role_arn(saved.role_arn)
            except DeployError as exc:
                return 400, page(str(exc))
            parsed_external = saved.external_id or None
        elif role_arn:
            try:
                parsed_role = normalize_role_arn(role_arn)
            except DeployError as exc:
                return 400, page(str(exc))
            parsed_external = external_id or None
        elif external_id:
            return 400, page("External ID requires a role ARN.")
        if not _deploy_lock.acquire(blocking=False):
            return 409, page(_DEPLOY_BUSY)
        try:
            stdout, stderr = StringIO(), StringIO()
            with redirect_stdout(stdout), redirect_stderr(stderr):
                try:
                    url = deploy(
                        Path(fullpath),
                        waf=waf,
                        domain=parsed_domain,
                        role_arn=parsed_role,
                        external_id=parsed_external,
                    )
                except (NoCredentialsError, DeployError, ClientError) as exc:
                    _print_failure(exc)
                    code = 1
                else:
                    report_success(url, parsed_domain, waf, Path(fullpath))
                    code = 0
            text = f"{stderr.getvalue()}{stdout.getvalue()}".strip()
            if not text:
                text = f"deploy exited {code}"
            status = 200 if code == 0 else 400
            found_url, found_cost = (None, None)
            dns = ""
            if code == 0:
                found_url, found_cost = _outcome_lines(text)
                if found_url and parsed_domain:
                    saved = load_state(Path(fullpath))
                    dns = dns_checklist(
                        parsed_domain,
                        found_url.removeprefix("https://"),
                        saved.get("validation_name", ""),
                        saved.get("validation_value", ""),
                    )
                if found_url and user_id is not None and store is not None:
                    site_name = fullpath.rstrip(os.sep).rsplit(os.sep, 1)[-1]
                    store.record_deploy(
                        user_id,
                        site_name or "site",
                        fullpath,
                        found_url,
                        waf=waf,
                        role_arn=parsed_role or "",
                        external_id=parsed_external or "",
                    )
            return status, page(
                text, found_url=found_url, found_cost=found_cost, dns=dns
            )
        finally:
            _deploy_lock.release()
    return 400, page(
        "Folder must be inside your home directory.\n"
        f"Entered: {raw_folder}\n"
        f"Resolved to: {fullpath}\n"
        f"Home directory: {home}"
    )


def _route(path: str) -> str:
    route = path.split("?", 1)[0]
    if len(route) > 1:
        route = route.rstrip("/")
    return route or "/"


def _see_other(
    location: str, cookie: str | None = None
) -> tuple[int, str, list[tuple[str, str]]]:
    headers = [("Location", location)]
    if cookie is not None:
        headers.append(("Set-Cookie", cookie))
    return 303, "", headers


def _missing_page() -> str:
    return (
        "<!DOCTYPE html><html><body><p>Not found.</p>"
        '<p><a href="/">CloudEase</a></p></body></html>'
    )


def _render_account(
    store: AccountStore,
    user_id: int,
    username: str,
    message: str = "",
    *,
    role_name: str = "",
    role_arn: str = "",
    external_id: str = "",
    session_token: str = "",
) -> str:
    return account_page(
        username,
        store.list_roles(user_id),
        store.list_deploys(user_id),
        message,
        role_name=role_name,
        role_arn=role_arn,
        external_id=external_id,
        plan=store.plan_for(user_id),
        session_token=session_token,
        allow_active=plan_override_enabled(),
    )


def _csrf_ok(session_token: str, fields: dict[str, list[str]]) -> bool:
    return csrf_valid(session_token, _form_field(fields, CSRF_FIELD))


def _register(
    method: str, body: str, store: AccountStore
) -> tuple[int, str, list[tuple[str, str]]]:
    if method != "POST":
        return 200, register_page(), []
    fields = parse_qs(body, keep_blank_values=True)
    if not _csrf_ok("", fields):
        return 403, register_page(CSRF_EXPIRED), []
    username = _form_field(fields, "username")
    password = _form_field(fields, "password")
    confirm = _form_field(fields, "confirm")
    email = _form_field(fields, "email")
    try:
        token = store.register(username, password, confirm, email=require_email(email))
    except AccountError as exc:
        return 400, register_page(str(exc), username, email), []
    return _see_other("/account", set_cookie_header(token))


def _login(
    method: str, body: str, store: AccountStore
) -> tuple[int, str, list[tuple[str, str]]]:
    if method != "POST":
        return 200, login_page(), []
    fields = parse_qs(body, keep_blank_values=True)
    if not _csrf_ok("", fields):
        return 403, login_page(CSRF_EXPIRED), []
    username = _form_field(fields, "username")
    password = _form_field(fields, "password")
    try:
        token = store.login(username, password)
    except AccountError as exc:
        return 400, login_page(str(exc), username), []
    return _see_other("/account", set_cookie_header(token))


def _account(
    method: str,
    body: str,
    store: AccountStore,
    user_id: int | None,
    username: str,
    session_token: str = "",
) -> tuple[int, str, list[tuple[str, str]]]:
    if user_id is None:
        if method == "POST":
            fields = parse_qs(body, keep_blank_values=True)
            if not _csrf_ok("", fields):
                return 403, login_page(CSRF_EXPIRED), []
        return 200, login_page("Log in to see your account."), []
    if method != "POST":
        _refresh_stripe_subscription(store, user_id)
        return (
            200,
            _render_account(store, user_id, username, session_token=session_token),
            [],
        )
    fields = parse_qs(body, keep_blank_values=True)
    if not _csrf_ok(session_token, fields):
        return (
            403,
            _render_account(
                store,
                user_id,
                username,
                CSRF_EXPIRED,
                session_token=session_token,
            ),
            [],
        )
    name = _form_field(fields, "name")
    role_arn = _form_field(fields, "role_arn")
    external_id = _form_field(fields, "external_id")
    try:
        parsed = normalize_role_arn(role_arn)
        store.add_role(user_id, name, parsed, external_id)
    except (AccountError, DeployError) as exc:
        return (
            400,
            _render_account(
                store,
                user_id,
                username,
                str(exc),
                role_name=name,
                role_arn=role_arn,
                external_id=external_id,
                session_token=session_token,
            ),
            [],
        )
    return _see_other("/account")


def _plan(
    method: str,
    body: str,
    store: AccountStore,
    user_id: int | None,
    username: str,
    session_token: str = "",
) -> tuple[int, str, list[tuple[str, str]]]:
    if method != "POST":
        return 404, _missing_page(), []
    fields = parse_qs(body, keep_blank_values=True)
    if user_id is None:
        if not _csrf_ok("", fields):
            return 403, login_page(CSRF_EXPIRED), []
        return 200, login_page("Log in to see your account."), []
    if not _csrf_ok(session_token, fields):
        return (
            403,
            _render_account(
                store, user_id, username, CSRF_EXPIRED, session_token=session_token
            ),
            [],
        )
    if not plan_override_enabled():
        return (
            403,
            _render_account(
                store,
                user_id,
                username,
                PLAN_OVERRIDE_DENIED,
                session_token=session_token,
            ),
            [],
        )
    choice = _form_field(fields, "plan")
    try:
        store.set_plan(user_id, choice)
    except AccountError as exc:
        return (
            400,
            _render_account(
                store, user_id, username, str(exc), session_token=session_token
            ),
            [],
        )
    return _see_other("/account")


def _refresh_stripe_subscription(store: AccountStore, user_id: int) -> None:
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


def _account_message(
    status: int,
    store: AccountStore,
    user_id: int,
    username: str,
    message: str,
    session_token: str,
) -> tuple[int, str, list[tuple[str, str]]]:
    return (
        status,
        _render_account(store, user_id, username, message, session_token=session_token),
        [],
    )


def _billing_checkout(
    method: str,
    body: str,
    store: AccountStore,
    user_id: int | None,
    username: str,
    session_token: str,
) -> tuple[int, str, list[tuple[str, str]]]:
    if method != "POST":
        return 404, _missing_page(), []
    fields = parse_qs(body, keep_blank_values=True)
    if user_id is None:
        if not _csrf_ok("", fields):
            return 403, login_page(CSRF_EXPIRED), []
        return 200, login_page("Log in to see your account."), []
    if not _csrf_ok(session_token, fields):
        return _account_message(
            403, store, user_id, username, CSRF_EXPIRED, session_token
        )
    if store.plan_for(user_id).status == "active":
        return _account_message(
            400,
            store,
            user_id,
            username,
            "This account already has an active plan.",
            session_token,
        )
    base = f"http://{UI_HOST}:{UI_PORT}"
    customer_id, _subscription_id = store.stripe_ids(user_id)
    try:
        url = billing.create_checkout(
            user_id,
            f"{base}/billing/return?session_id={{CHECKOUT_SESSION_ID}}",
            f"{base}/account",
            email=store.email_for(user_id),
            customer_id=customer_id,
        )
    except billing.BillingError as exc:
        return _account_message(400, store, user_id, username, str(exc), session_token)
    return _see_other(url)


def _billing_return(
    method: str,
    path: str,
    store: AccountStore,
    user_id: int | None,
    username: str,
    session_token: str,
) -> tuple[int, str, list[tuple[str, str]]]:
    if method != "GET":
        return 404, _missing_page(), []
    if user_id is None:
        return 200, login_page("Log in to see your account."), []
    query = path.split("?", 1)[1] if "?" in path else ""
    session_id = _form_field(parse_qs(query, keep_blank_values=True), "session_id")
    try:
        session = billing.retrieve_checkout(session_id)
    except billing.BillingError as exc:
        return _account_message(400, store, user_id, username, str(exc), session_token)
    change = billing.change_from_checkout(session)
    if (
        change is None
        or change.user_id != str(user_id)
        or not store.user_exists(user_id)
    ):
        return _account_message(
            400,
            store,
            user_id,
            username,
            "Checkout did not complete for this account.",
            session_token,
        )
    store.set_stripe_billing(
        user_id,
        customer_id=change.customer_id,
        subscription_id=change.subscription_id,
        plan=change.plan,
    )
    return _see_other("/account")


def _billing_portal(
    method: str,
    store: AccountStore,
    user_id: int | None,
    username: str,
    session_token: str,
) -> tuple[int, str, list[tuple[str, str]]]:
    if method != "GET":
        return 404, _missing_page(), []
    if user_id is None:
        return 200, login_page("Log in to see your account."), []
    customer_id, _subscription_id = store.stripe_ids(user_id)
    if not customer_id:
        return _account_message(
            400,
            store,
            user_id,
            username,
            "No Stripe subscription is stored for this account yet.",
            session_token,
        )
    try:
        url = billing.create_portal(
            customer_id,
            f"http://{UI_HOST}:{UI_PORT}/account",
        )
    except billing.BillingError as exc:
        return _account_message(400, store, user_id, username, str(exc), session_token)
    return _see_other(url)


def _user_for_billing_change(
    store: AccountStore, change: billing.SubscriptionChange
) -> int | None:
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
        print(
            f"CloudEase event={token} type={kind}",
            file=sys.stderr,
            flush=True,
        )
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


def _stripe_webhook(
    method: str,
    body: str,
    signature: str,
    store: AccountStore,
) -> tuple[int, str, list[tuple[str, str]]]:
    if method != "POST":
        return 404, _missing_page(), []
    try:
        event = billing.verify_webhook(body.encode(), signature)
    except billing.BillingError as exc:
        return 400, str(exc), []
    try:
        _apply_stripe_event(store, event)
    except sqlite3.Error:
        return 500, "unavailable", []
    return 200, "ok", []


def redeploy_response(
    body: str,
    *,
    user_id: int | None,
    username: str,
    store: AccountStore,
    session_token: str = "",
) -> tuple[int, str]:
    """Deploy one saved site again. The folder is checked in this function."""
    fields = parse_qs(body, keep_blank_values=True)
    if not _csrf_ok(session_token, fields):
        if user_id is None:
            return 403, login_page(CSRF_EXPIRED)
        return (
            403,
            _render_account(
                store, user_id, username, CSRF_EXPIRED, session_token=session_token
            ),
        )
    if user_id is None:
        return 200, login_page("Log in to see your account.")

    def show(message: str, status: int = 400) -> tuple[int, str]:
        return status, _render_account(
            store, user_id, username, message, session_token=session_token
        )

    if not store.can_deploy(user_id):
        return show(INACTIVE_MESSAGE)
    raw_id = _form_field(fields, "deploy_id")
    record = None
    try:
        record = store.get_deploy(user_id, int(raw_id))
    except ValueError:
        record = None
    if record is None or not record.folder:
        return show("Site was not found.")
    raw_folder = record.folder
    fullpath, folder_error = _home_folder(raw_folder)
    if folder_error or fullpath is None:
        return show(folder_error)
    home = os.path.realpath(Path.home())
    prefix = home + os.sep
    if fullpath.startswith(prefix):
        role_arn = record.role_arn or None
        external_id = record.external_id or None
        if role_arn:
            try:
                role_arn = normalize_role_arn(role_arn)
            except DeployError as exc:
                return show(str(exc))
        if not _deploy_lock.acquire(blocking=False):
            return show(_DEPLOY_BUSY, 409)
        try:
            stdout, stderr = StringIO(), StringIO()
            with redirect_stdout(stdout), redirect_stderr(stderr):
                try:
                    url = deploy(
                        Path(fullpath),
                        waf=record.waf,
                        domain=None,
                        role_arn=role_arn,
                        external_id=external_id,
                    )
                except (NoCredentialsError, DeployError, ClientError) as exc:
                    _print_failure(exc)
                    code = 1
                else:
                    report_success(url, None, record.waf)
                    code = 0
            text = f"{stderr.getvalue()}{stdout.getvalue()}".strip()
            if not text:
                text = f"deploy exited {code}"
            if code != 0:
                return show(text)
            found_url, _found_cost = _outcome_lines(text)
            if not found_url:
                return show(text)
            site_name = fullpath.rstrip(os.sep).rsplit(os.sep, 1)[-1]
            store.record_deploy(
                user_id,
                site_name or "site",
                fullpath,
                found_url,
                waf=record.waf,
                role_arn=role_arn or "",
                external_id=external_id or "",
            )
            return show("Redeployed.", 200)
        finally:
            _deploy_lock.release()
    return show(
        "Folder must be inside your home directory.\n"
        f"Entered: {raw_folder}\n"
        f"Resolved to: {fullpath}\n"
        f"Home directory: {home}"
    )


def _destroy_confirm_page(record: DeployRecord, session_token: str) -> str:
    site = html.escape(record.site_name)
    folder = html.escape(record.folder)
    csrf = csrf_input(session_token)
    deploy_id = html.escape(str(record.id), quote=True)
    return (
        "<!DOCTYPE html><html><body>"
        "<h1>Delete this deployment?</h1>"
        f'<p id="confirm-site">{site}</p>'
        f'<p id="confirm-folder">{folder}</p>'
        "<p>This permanently deletes the CloudFront distribution, web ACL, "
        "origin access control, and S3 bucket for this site. "
        "The bucket is deleted only when its name starts with cloudease-. "
        "A certificate is deleted only when CloudEase requested it. "
        "Files in the folder stay on this machine.</p>"
        f'<form method="post" action="/destroy">{csrf}'
        f'<input type="hidden" name="deploy_id" value="{deploy_id}">'
        '<input type="hidden" name="confirm" value="yes">'
        '<button type="submit">Delete this deployment</button></form>'
        '<p><a href="/account">Cancel</a></p>'
        "</body></html>"
    )


def destroy_response(
    body: str,
    *,
    user_id: int | None,
    username: str,
    store: AccountStore,
    session_token: str = "",
) -> tuple[int, str]:
    """Remove one saved site. The folder is checked in this function."""
    fields = parse_qs(body, keep_blank_values=True)
    if not _csrf_ok(session_token, fields):
        if user_id is None:
            return 403, login_page(CSRF_EXPIRED)
        return (
            403,
            _render_account(
                store, user_id, username, CSRF_EXPIRED, session_token=session_token
            ),
        )
    if user_id is None:
        return 200, login_page("Log in to see your account.")

    def show(message: str, status: int = 400) -> tuple[int, str]:
        return status, _render_account(
            store, user_id, username, message, session_token=session_token
        )

    raw_id = _form_field(fields, "deploy_id")
    record = None
    try:
        record = store.get_deploy(user_id, int(raw_id))
    except ValueError:
        record = None
    if record is None or not record.folder:
        return show("Site was not found.")
    raw_folder = record.folder
    fullpath, folder_error = _home_folder(raw_folder)
    if folder_error or fullpath is None:
        return show(folder_error)
    home = os.path.realpath(Path.home())
    prefix = home + os.sep
    if fullpath.startswith(prefix):
        role_arn = record.role_arn or None
        external_id = record.external_id or None
        if role_arn:
            try:
                role_arn = normalize_role_arn(role_arn)
            except DeployError as exc:
                return show(str(exc))
        if _form_field(fields, "confirm") != "yes":
            return 200, _destroy_confirm_page(record, session_token)
        if not _deploy_lock.acquire(blocking=False):
            return show(_DEPLOY_BUSY, 409)
        try:
            stdout, stderr = StringIO(), StringIO()
            with redirect_stdout(stdout), redirect_stderr(stderr):
                try:
                    destroy(
                        Path(fullpath),
                        role_arn=role_arn,
                        external_id=external_id,
                    )
                except (NoCredentialsError, DeployError, ClientError) as exc:
                    _print_failure(exc)
                    code = 1
                else:
                    code = 0
            text = f"{stderr.getvalue()}{stdout.getvalue()}".strip()
            if code != 0:
                if not text:
                    text = "destroy exited 1"
                return show(text)
            store.delete_deploy(user_id, record.id)
            return show("Removed the deployment.", 200)
        finally:
            _deploy_lock.release()
    return show(
        "Folder must be inside your home directory.\n"
        f"Entered: {raw_folder}\n"
        f"Resolved to: {fullpath}\n"
        f"Home directory: {home}"
    )


def _logout(
    method: str, body: str, token: str, store: AccountStore
) -> tuple[int, str, list[tuple[str, str]]]:
    if method != "POST":
        return 404, _missing_page(), []
    fields = parse_qs(body, keep_blank_values=True)
    if not _csrf_ok(token, fields):
        user = store.user_for_token(token)
        if user is None:
            return 403, login_page(CSRF_EXPIRED), []
        return (
            403,
            _render_account(store, user[0], user[1], CSRF_EXPIRED, session_token=token),
            [],
        )
    store.logout(token)
    return _see_other("/login", clear_cookie_header())


def ui_request(
    method: str,
    path: str,
    body: str,
    cookie_header: str | None,
    store: AccountStore,
    signature: str = "",
) -> tuple[int, str, list[tuple[str, str]]]:
    """Handle one local-form request, including account pages."""
    csrf_token = use_csrf(store.csrf_secret)
    try:
        return _ui_request(method, path, body, cookie_header, store, signature)
    finally:
        reset_csrf(csrf_token)


def _ui_request(
    method: str,
    path: str,
    body: str,
    cookie_header: str | None,
    store: AccountStore,
    signature: str = "",
) -> tuple[int, str, list[tuple[str, str]]]:
    route = _route(path)
    token = cookie_token(cookie_header)
    user = store.user_for_token(token)
    user_id = user[0] if user else None
    username = user[1] if user else ""
    if route == "/":
        status, page = form_response(
            method,
            body,
            user_id=user_id,
            username=username,
            store=store,
            session_token=token,
        )
        return status, page, []
    if route == "/register":
        return _register(method, body, store)
    if route == "/login":
        return _login(method, body, store)
    if route == "/account":
        return _account(method, body, store, user_id, username, token)
    if route == "/plan":
        return _plan(method, body, store, user_id, username, token)
    if route == "/billing/checkout":
        return _billing_checkout(method, body, store, user_id, username, token)
    if route == "/billing/return":
        return _billing_return(method, path, store, user_id, username, token)
    if route == "/billing/portal":
        return _billing_portal(method, store, user_id, username, token)
    if route == "/stripe/webhook":
        return _stripe_webhook(method, body, signature, store)
    if route == "/logout":
        return _logout(method, body, token, store)
    if route == "/redeploy":
        if method != "POST":
            return 404, _missing_page(), []
        status, page = redeploy_response(
            body,
            user_id=user_id,
            username=username,
            store=store,
            session_token=token,
        )
        return status, page, []
    if route == "/destroy":
        if method != "POST":
            return 404, _missing_page(), []
        status, page = destroy_response(
            body,
            user_id=user_id,
            username=username,
            store=store,
            session_token=token,
        )
        return status, page, []
    return 404, _missing_page(), []


class _FormServer(ThreadingHTTPServer):
    """Local form server that does not outlive Ctrl+C or share its port."""

    daemon_threads = True
    allow_reuse_address = False
    block_on_close = False
    accounts: AccountStore | None = None


def make_server(
    host: str = UI_HOST,
    port: int = UI_PORT,
    accounts: AccountStore | None = None,
) -> _FormServer:
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.0"

        def do_GET(self) -> None:
            self._dispatch("GET", "")

        def do_POST(self) -> None:
            try:
                length = self._content_length()
            except ValueError:
                self._respond(
                    400,
                    form_page("The form submission did not include a valid length."),
                )
                return
            if length < 0 or length > UI_MAX_BODY:
                self._respond(400, form_page("The form submission was too large."))
                return
            expect = (self.headers.get("Expect") or "").strip().lower()
            if expect == "100-continue":
                self.send_response_only(100)
                self.end_headers()
            body = self.rfile.read(length).decode("utf-8", "replace")
            self._dispatch("POST", body)

        def _store(self) -> AccountStore:
            current = getattr(self.server, "accounts", None)
            if current is None:
                current = AccountStore(default_db_path())
                self.server.accounts = current
            return current

        def _dispatch(self, method: str, body: str) -> None:
            # Anonymous deploy stays on the old path and does not open the
            # account file. Account pages and a session cookie do.
            token = cookie_token(self.headers.get("Cookie"))
            if _route(self.path) == "/" and not token:
                self._respond(*form_response(method, body))
                return
            self._respond(
                *ui_request(
                    method,
                    self.path,
                    body,
                    self.headers.get("Cookie"),
                    self._store(),
                    self.headers.get("Stripe-Signature") or "",
                )
            )

        def _content_length(self) -> int:
            raw = self.headers.get("Content-Length", "0")
            if raw is None or raw == "":
                return 0
            return int(raw)

        def _respond(
            self,
            status: int,
            page: str,
            headers: list[tuple[str, str]] | tuple[tuple[str, str], ...] = (),
        ) -> None:
            data = page.encode()
            self.send_response(status)
            for name, value in headers:
                self.send_header(name, value)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, fmt: str, *args) -> None:
            # Deploy capture redirects sys.stderr. Keep access logs on the
            # real terminal so a POST is visible while a deploy is running.
            print(fmt % args, file=sys.__stderr__)

    server = _FormServer((host, port), Handler)
    server.accounts = accounts
    return server


def serve_ui(host: str = UI_HOST, port: int = UI_PORT) -> None:
    httpd = make_server(host, port)
    print(f"CloudEase form at http://{host}:{port}")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        return
    finally:
        httpd.server_close()


def _take_option(
    args: list[str], index: int, arg: str, name: str
) -> tuple[str, int] | None:
    if arg == name:
        if index + 1 >= len(args) or args[index + 1].startswith("-"):
            return None
        return args[index + 1], 1
    value = arg.split("=", 1)[1]
    if not value:
        return None
    return value, 0


def parse_cli(
    args: list[str],
) -> (
    tuple[
        Path | None,
        bool,
        str | None,
        bool,
        str | None,
        str | None,
        bool,
        bool,
        bool,
    ]
    | None
):
    waf_flag: bool | None = None
    domain: str | None = None
    ui = False
    destroy = False
    showing = False
    confirmed = False
    role_arn: str | None = None
    external_id: str | None = None
    paths: list[str] = []
    index = 0
    while index < len(args):
        arg = args[index]
        if arg == "--waf" or arg == "--no-waf":
            if waf_flag is not None:
                return None
            waf_flag = arg == "--waf"
        elif arg == "--ui":
            ui = True
        elif arg == "--destroy":
            if destroy:
                return None
            destroy = True
        elif arg == "--status":
            if showing:
                return None
            showing = True
        elif arg == "--yes":
            if confirmed:
                return None
            confirmed = True
        elif arg == "--domain" or arg.startswith("--domain="):
            if domain is not None:
                return None
            taken = _take_option(args, index, arg, "--domain")
            if taken is None:
                return None
            domain, extra = taken
            index += extra
        elif arg == "--role-arn" or arg.startswith("--role-arn="):
            if role_arn is not None:
                return None
            taken = _take_option(args, index, arg, "--role-arn")
            if taken is None:
                return None
            role_arn, extra = taken
            index += extra
        elif arg == "--external-id" or arg.startswith("--external-id="):
            if external_id is not None:
                return None
            taken = _take_option(args, index, arg, "--external-id")
            if taken is None:
                return None
            external_id, extra = taken
            index += extra
        elif arg.startswith("-"):
            return None
        else:
            paths.append(arg)
        index += 1
    if ui:
        if (
            paths
            or waf_flag is not None
            or domain is not None
            or role_arn is not None
            or external_id is not None
            or destroy
            or showing
            or confirmed
        ):
            return None
        return None, False, None, True, None, None, False, False, False
    if external_id is not None and role_arn is None:
        return None
    if destroy and (waf_flag is not None or domain is not None or showing):
        return None
    if showing and (waf_flag is not None or domain is not None):
        return None
    if confirmed and not destroy:
        return None
    if len(paths) != 1:
        return None
    waf = False if destroy or showing else waf_flag is not False
    return (
        Path(paths[0]),
        waf,
        domain,
        False,
        role_arn,
        external_id,
        destroy,
        showing,
        confirmed,
    )


def package_version() -> str:
    """Return project.version from the installed package or pyproject.toml."""
    try:
        return importlib.metadata.version("cloudease")
    except importlib.metadata.PackageNotFoundError:
        path = Path(__file__).resolve().parent / "pyproject.toml"
        data = tomllib.loads(path.read_text())
        version = data["project"]["version"]
        if not isinstance(version, str) or not version:
            raise DeployError("project.version in pyproject.toml must be a string.")
        return version


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if args == ["--version"]:
        print(package_version())
        return 0
    parsed = parse_cli(args)
    if parsed is None:
        print(
            "Usage: python deploy.py /path/to/folder [--no-waf] "
            "[--domain example.com] [--role-arn ARN [--external-id ID]]\n"
            "       python deploy.py --status /path/to/folder "
            "[--role-arn ARN [--external-id ID]]\n"
            "       python deploy.py --destroy --yes /path/to/folder "
            "[--role-arn ARN [--external-id ID]]\n"
            "       python deploy.py --ui",
            file=sys.stderr,
        )
        return 2
    folder, waf, domain, ui, role_arn, external_id, removing, showing, confirmed = (
        parsed
    )
    if ui:
        try:
            serve_ui()
        except OSError as exc:
            hint = ""
            if exc.errno == errno.EADDRINUSE:
                hint = (
                    f"\nPort {UI_PORT} is already in use. Stop the other "
                    "CloudEase form and try again."
                )
            print(f"Could not start the form: {exc}{hint}", file=sys.stderr)
            return 1
        return 0
    if removing and not confirmed:
        print(
            "Refusing to destroy without --yes. "
            "Run python deploy.py --destroy --yes /path/to/folder",
            file=sys.stderr,
        )
        return 2
    if folder is None:
        print(f"Not a directory: {folder}", file=sys.stderr)
        return 2
    try:
        folder = Path(_canonical_folder(folder))
    except DeployError as exc:
        print(exc, file=sys.stderr)
        return 2
    except (OSError, RuntimeError, ValueError) as exc:
        print(f"Could not resolve '{folder}': {exc}", file=sys.stderr)
        return 2
    if not folder.is_dir():
        print(f"Not a directory: {folder}", file=sys.stderr)
        return 2
    if domain is not None:
        try:
            domain = normalize_domain(domain)
        except DeployError as exc:
            print(exc, file=sys.stderr)
            return 2
    if role_arn is not None:
        try:
            role_arn = normalize_role_arn(role_arn)
        except DeployError as exc:
            print(exc, file=sys.stderr)
            return 2
    if removing:
        try:
            destroy(
                folder,
                role_arn=role_arn,
                external_id=external_id,
            )
        except (NoCredentialsError, DeployError, ClientError) as exc:
            _print_failure(exc)
            return 1
        return 0
    if showing:
        try:
            print(
                show_status(
                    folder,
                    role_arn=role_arn,
                    external_id=external_id,
                )
            )
        except (NoCredentialsError, DeployError, ClientError) as exc:
            _print_failure(exc)
            return 1
        return 0
    try:
        url = deploy(
            folder,
            waf=waf,
            domain=domain,
            role_arn=role_arn,
            external_id=external_id,
        )
    except (NoCredentialsError, DeployError, ClientError) as exc:
        _print_failure(exc)
        return 1
    report_success(url, domain, waf, folder)
    return 0


if __name__ == "__main__":
    sys.exit(main())
