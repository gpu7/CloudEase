"""State sync stays off unless a bucket is configured. No live AWS."""

import sqlite3
from pathlib import Path

import pytest
from botocore.exceptions import ClientError

import controlstate


class _Store:
    def __init__(self) -> None:
        self.objects: dict[tuple[str, str], bytes] = {}
        self.uploads: list[tuple[str, dict[str, str] | None]] = []

    def upload_file(
        self,
        filename: str,
        bucket: str,
        key: str,
        ExtraArgs: dict[str, str] | None = None,
    ) -> None:
        self.objects[(bucket, key)] = Path(filename).read_bytes()
        self.uploads.append((key, ExtraArgs))

    def download_file(self, bucket: str, key: str, filename: str) -> None:
        Path(filename).write_bytes(self.objects[(bucket, key)])

    def head_object(self, *, Bucket: str, Key: str) -> dict:
        if (Bucket, Key) not in self.objects:
            raise ClientError(
                {
                    "Error": {"Code": "404"},
                    "ResponseMetadata": {"HTTPStatusCode": 404},
                },
                "HeadObject",
            )
        return {}

    def list_objects_v2(self, **kwargs) -> dict:
        prefix = kwargs["Prefix"]
        keys = [key for (bucket, key) in self.objects if bucket == kwargs["Bucket"]]
        keys = [key for key in keys if key.startswith(prefix)]
        return {"Contents": [{"Key": key} for key in keys], "IsTruncated": False}

    def delete_object(self, *, Bucket: str, Key: str) -> None:
        self.objects.pop((Bucket, Key), None)


def test_sync_is_off_without_a_bucket(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("CLOUDEASE_STATE_BUCKET", raising=False)
    database = tmp_path / "control.sqlite"
    monkeypatch.setenv("CLOUDEASE_CONTROL_DB", str(database))

    def boom(*_args, **_kwargs):
        raise AssertionError("s3")

    monkeypatch.setattr(controlstate, "_client", boom)
    assert controlstate.backup(force=True) is False
    assert controlstate.restore() is False
    assert not controlstate.backup_stamp(database).exists()


def test_backup_and_restore_round_trip(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    database = tmp_path / "control.sqlite"
    monkeypatch.setenv("CLOUDEASE_CONTROL_DB", str(database))
    monkeypatch.setenv("CLOUDEASE_STATE_BUCKET", "cloudease-control-example")
    connection = sqlite3.connect(database)
    connection.execute("CREATE TABLE note (body TEXT)")
    connection.execute("INSERT INTO note (body) VALUES ('kept')")
    connection.commit()
    connection.close()
    site = database.parent / "sites" / "docs" / "index.html"
    site.parent.mkdir(parents=True)
    site.write_text("hello", encoding="utf-8")
    gone = database.parent / "sites" / "old.txt"
    gone.write_text("gone", encoding="utf-8")

    store = _Store()
    assert not controlstate.backup_stamp(database).exists()
    assert controlstate.backup(store, force=True) is True
    stamp = controlstate.backup_stamp(database)
    assert stamp.is_file()
    assert stamp.stat().st_mode & 0o777 == 0o600
    assert int(stamp.read_text(encoding="utf-8").strip()) > 0
    gone.unlink()
    assert controlstate.backup(store, force=True) is True
    recorded = stamp.read_text(encoding="utf-8")
    database.unlink()
    site.unlink()
    assert controlstate.restore(store) is True

    restored = sqlite3.connect(database)
    row = restored.execute("SELECT body FROM note").fetchone()
    restored.close()
    assert row == ("kept",)
    assert site.read_text(encoding="utf-8") == "hello"
    assert not gone.exists()
    assert (database.parent / ".state-ready").is_file()
    assert stamp.read_text(encoding="utf-8") == recorded
    assert store.uploads
    assert {key for key, _extra in store.uploads} >= {
        "control.sqlite",
        "sites/docs/index.html",
    }
    assert all(
        extra == {"ServerSideEncryption": "AES256"} for _key, extra in store.uploads
    )


def test_watch_logs_the_error_type_only(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("CLOUDEASE_STATE_BUCKET", "cloudease-control-example")
    calls = {"n": 0}

    def sleep(_interval: float) -> None:
        calls["n"] += 1
        if calls["n"] > 1:
            raise SystemExit

    def boom() -> bool:
        raise OSError("/secret/site/path")

    monkeypatch.setattr(controlstate.time, "sleep", sleep)
    monkeypatch.setattr(controlstate, "backup", boom)
    with pytest.raises(SystemExit):
        controlstate.watch(0)
    logged = capsys.readouterr().err
    assert "CloudEase backup failed event=backup_failed error=OSError" in logged
    assert "/secret/site/path" not in logged
