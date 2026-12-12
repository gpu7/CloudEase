"""Save and restore the hosted control-plane disk.

The Cloudflare container disk is empty after the instance stops. When
``CLOUDEASE_STATE_BUCKET`` is set, accounts and site files are copied to that
private bucket. Local ``python controlplane.py`` leaves the variable unset and
does not call S3.
"""

from __future__ import annotations

import os
import shutil
import sqlite3
import sys
import tempfile
import time
from pathlib import Path

import boto3
from botocore.exceptions import BotoCoreError, ClientError

_SQLITE_KEY = "control.sqlite"
_SITES_PREFIX = "sites/"
_ENCRYPTED = {"ServerSideEncryption": "AES256"}


def bucket_name() -> str | None:
    raw = os.environ.get("CLOUDEASE_STATE_BUCKET", "").strip()
    return raw or None


def db_file() -> Path:
    """Same default as controlplane.db_path. Kept separate to avoid a cycle."""
    raw = os.environ.get("CLOUDEASE_CONTROL_DB", "").strip()
    if raw:
        return Path(raw).expanduser()
    return Path.home() / ".cloudease" / "control.sqlite"


def _ready_flag() -> Path:
    return db_file().parent / ".state-ready"


def _region() -> str:
    return os.environ.get("AWS_DEFAULT_REGION", "").strip() or "us-east-1"


def _client():
    import deploy

    return deploy.aws_client(boto3.Session(), "s3", _region())


def _missing(exc: ClientError) -> bool:
    code = str(exc.response.get("Error", {}).get("Code", ""))
    status = exc.response.get("ResponseMetadata", {}).get("HTTPStatusCode")
    return code in {"404", "NoSuchKey", "NotFound"} or status == 404


def _list_keys(client, bucket: str, prefix: str) -> list[str]:
    keys: list[str] = []
    token: str | None = None
    while True:
        kwargs: dict = {"Bucket": bucket, "Prefix": prefix}
        if token:
            kwargs["ContinuationToken"] = token
        page = client.list_objects_v2(**kwargs)
        keys.extend(item["Key"] for item in page.get("Contents", []))
        if not page.get("IsTruncated"):
            return keys
        token = page.get("NextContinuationToken")
        if not token:
            return keys


def _safe_site_key(key: str) -> Path | None:
    if not key.startswith(_SITES_PREFIX):
        return None
    relative = key[len(_SITES_PREFIX) :]
    parts = Path(relative).parts
    if not relative or any(part in {"", ".", ".."} for part in parts):
        return None
    return Path(*parts)


def _upload_database(client, bucket: str, path: Path) -> None:
    if not path.is_file():
        return
    with tempfile.NamedTemporaryFile(
        prefix="cloudease-", suffix=".sqlite", delete=False
    ) as handle:
        snapshot = Path(handle.name)
    try:
        source = sqlite3.connect(path, timeout=30)
        try:
            dest = sqlite3.connect(snapshot)
            try:
                source.backup(dest)
            finally:
                dest.close()
        finally:
            source.close()
        client.upload_file(str(snapshot), bucket, _SQLITE_KEY, ExtraArgs=_ENCRYPTED)
    finally:
        snapshot.unlink(missing_ok=True)


def _upload_sites(client, bucket: str, root: Path) -> None:
    local: dict[str, Path] = {}
    if root.is_dir():
        for path in root.rglob("*"):
            if not path.is_file():
                continue
            relative = path.relative_to(root).as_posix()
            if _safe_site_key(_SITES_PREFIX + relative) is None:
                continue
            local[_SITES_PREFIX + relative] = path
    for key, path in local.items():
        client.upload_file(str(path), bucket, key, ExtraArgs=_ENCRYPTED)
    for key in _list_keys(client, bucket, _SITES_PREFIX):
        if key not in local and _safe_site_key(key) is not None:
            client.delete_object(Bucket=bucket, Key=key)


def backup_stamp(database: Path) -> Path:
    """Local time of the last successful upload. Not an S3 object."""
    return database.parent / ".state-backed-up"


def _record_backup(database: Path) -> None:
    stamp = backup_stamp(database)
    stamp.write_text(f"{int(time.time())}\n", encoding="utf-8")
    os.chmod(stamp, 0o600)


def backup_report(
    database: Path, now: float | None = None
) -> tuple[int | None, str | None]:
    """Age in seconds of the last successful upload, and why it is not fresh.

    An unset state bucket skips the check. This does not call S3. A reason of
    None means the check passed. The age is None when the bucket is unset or
    no successful upload has been recorded.
    """
    if not bucket_name():
        return None, None
    try:
        recorded = int(backup_stamp(database).read_text(encoding="utf-8").strip())
    except (OSError, ValueError):
        return None, "backup missing"
    current = time.time() if now is None else now
    age = max(0, int(current - recorded))
    if age >= 600:
        return age, "backup stale"
    return age, None


def backup(client=None, *, force: bool = False) -> bool:
    """Upload the database and site tree. Return False when sync is off.

    A successful upload records the time beside the database. A skipped or
    failed upload leaves the previous time in place.
    """
    bucket = bucket_name()
    if not bucket:
        return False
    if not force and not _ready_flag().is_file():
        return False
    client = client or _client()
    database = db_file()
    database.parent.mkdir(parents=True, exist_ok=True)
    _upload_database(client, bucket, database)
    _upload_sites(client, bucket, database.parent / "sites")
    _record_backup(database)
    return True


def _download_database(client, bucket: str, path: Path) -> None:
    try:
        client.head_object(Bucket=bucket, Key=_SQLITE_KEY)
    except ClientError as exc:
        if _missing(exc):
            return
        raise
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(
        prefix="cloudease-", suffix=".sqlite", delete=False
    ) as handle:
        incoming = Path(handle.name)
    try:
        client.download_file(bucket, _SQLITE_KEY, str(incoming))
        incoming.replace(path)
    finally:
        if incoming.exists():
            incoming.unlink()


def _download_sites(client, bucket: str, root: Path) -> None:
    staging = root.parent / ".sites-staging"
    if staging.exists():
        _remove_tree(staging)
    staging.mkdir(parents=True)
    for key in _list_keys(client, bucket, _SITES_PREFIX):
        relative = _safe_site_key(key)
        if relative is None:
            continue
        dest = staging / relative
        dest.parent.mkdir(parents=True, exist_ok=True)
        client.download_file(bucket, key, str(dest))
    if root.exists():
        _remove_tree(root)
    staging.rename(root)


def _remove_tree(path: Path) -> None:
    shutil.rmtree(path)


def restore(client=None) -> bool:
    """Download state before the server starts. Return False when sync is off.

    A failed download exits the process so an empty disk is not backed up over
    the bucket.
    """
    bucket = bucket_name()
    if not bucket:
        return False
    client = client or _client()
    try:
        database = db_file()
        _download_database(client, bucket, database)
        _download_sites(client, bucket, database.parent / "sites")
    except (BotoCoreError, ClientError, OSError, sqlite3.Error) as exc:
        raise SystemExit(f"CloudEase state restore failed: {exc}") from exc
    flag = _ready_flag()
    flag.parent.mkdir(parents=True, exist_ok=True)
    flag.write_text("ok\n")
    os.chmod(flag, 0o600)
    return True


def watch(interval: float = 60) -> None:
    """Keep backing up until the process is killed."""
    if not bucket_name():
        return
    while True:
        time.sleep(interval)
        try:
            backup()
        except (BotoCoreError, ClientError, OSError, sqlite3.Error) as exc:
            print(
                "CloudEase backup failed event=backup_failed "
                f"error={type(exc).__name__}",
                file=sys.stderr,
                flush=True,
            )
