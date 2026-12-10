import errno
import http.client
import os
import re
import subprocess
import sys
import threading
import time
import tomllib
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import urlencode
from urllib.request import urlopen

import boto3
import pytest
from botocore.exceptions import ClientError, EndpointConnectionError
from botocore.validate import ParamValidator

import accounts
import deploy


def _body(fields: dict[str, str], session: str = "") -> str:
    payload = dict(fields)
    payload[accounts.CSRF_FIELD] = accounts.issue_csrf(session)
    return urlencode(payload)


def _csrf_from(page: str) -> str:
    return page.split('name="csrf" value="', 1)[1].split('"', 1)[0]


def _assert_api_shape(service: str, operation: str, params: dict) -> None:
    client = boto3.client(service, region_name="us-east-1")
    shape = client.meta.service_model.operation_model(operation).input_shape
    ParamValidator().validate(params, shape)


def _client_error(code: str, operation: str, status: int) -> ClientError:
    return ClientError(
        {
            "Error": {"Code": code, "Message": code},
            "ResponseMetadata": {"HTTPStatusCode": status},
        },
        operation,
    )


class FakeS3:
    def __init__(self) -> None:
        self.buckets: set[str] = set()
        self.created: list[dict] = []
        self.public_access: list[tuple[str, dict]] = []
        self.uploads: list[tuple[str, str, str, dict]] = []
        self.policies: list[tuple[str, str]] = []
        self.deleted_objects: list[dict] = []
        self.deleted_buckets: list[str] = []
        self.tags: list[tuple[str, dict]] = []
        self.extra_versions: list[dict] = []
        self.delete_errors: list[dict] = []

    def head_bucket(self, Bucket: str) -> None:
        if Bucket not in self.buckets:
            raise _client_error("404", "HeadBucket", 404)

    def head_object(self, Bucket: str, Key: str) -> dict:
        for _filename, bucket, key, _extra in reversed(self.uploads):
            if bucket == Bucket and key == Key:
                return {
                    "ETag": f'"{Key}-etag"',
                    "LastModified": "2026-12-07T16:52:29Z",
                }
        raise _client_error("404", "HeadObject", 404)

    def create_bucket(self, **kwargs) -> None:
        name = kwargs["Bucket"]
        self.buckets.add(name)
        self.created.append(kwargs)

    def put_public_access_block(
        self, Bucket: str, PublicAccessBlockConfiguration: dict
    ) -> None:
        self.public_access.append((Bucket, PublicAccessBlockConfiguration))

    def upload_file(
        self, Filename: str, Bucket: str, Key: str, ExtraArgs: dict | None = None
    ) -> None:
        self.uploads.append((Filename, Bucket, Key, ExtraArgs or {}))

    def put_bucket_policy(self, Bucket: str, Policy: str) -> None:
        self.policies.append((Bucket, Policy))

    def put_bucket_tagging(self, Bucket: str, Tagging: dict) -> None:
        self.tags.append((Bucket, Tagging))

    def list_objects_v2(
        self, Bucket: str, ContinuationToken: str | None = None
    ) -> dict:
        if Bucket not in self.buckets:
            raise _client_error("NoSuchBucket", "ListObjectsV2", 404)
        keys = [
            key for _filename, bucket, key, _extra in self.uploads if bucket == Bucket
        ]
        return {
            "Contents": [{"Key": key} for key in keys],
            "IsTruncated": False,
            "ContinuationToken": ContinuationToken,
        }

    def list_object_versions(
        self,
        Bucket: str,
        KeyMarker: str | None = None,
        VersionIdMarker: str | None = None,
    ) -> dict:
        if Bucket not in self.buckets:
            raise _client_error("NoSuchBucket", "ListObjectVersions", 404)
        versions = [
            {"Key": key, "VersionId": "null"}
            for _filename, bucket, key, _extra in self.uploads
            if bucket == Bucket
        ]
        markers = []
        for item in self.extra_versions:
            if item.get("Bucket") not in (None, Bucket):
                continue
            entry = {"Key": item["Key"], "VersionId": item["VersionId"]}
            if item.get("DeleteMarker"):
                markers.append(entry)
            else:
                versions.append(entry)
        return {
            "Versions": versions,
            "DeleteMarkers": markers,
            "IsTruncated": False,
            "KeyMarker": KeyMarker,
            "VersionIdMarker": VersionIdMarker,
        }

    def delete_objects(self, Bucket: str, Delete: dict) -> dict:
        params = {"Bucket": Bucket, "Delete": Delete}
        self.deleted_objects.append(params)
        if self.delete_errors:
            return {"Deleted": [], "Errors": list(self.delete_errors)}
        names = {item["Key"] for item in Delete["Objects"]}
        self.uploads = [
            row for row in self.uploads if not (row[1] == Bucket and row[2] in names)
        ]
        self.extra_versions = [
            item
            for item in self.extra_versions
            if item["Key"] not in names or item.get("Bucket") not in (None, Bucket)
        ]
        return {"Deleted": [{"Key": name} for name in names]}

    def delete_bucket(self, Bucket: str) -> None:
        if Bucket not in self.buckets:
            raise _client_error("NoSuchBucket", "DeleteBucket", 404)
        self.deleted_buckets.append(Bucket)
        self.buckets.remove(Bucket)


class FakeCloudFront:
    def __init__(self) -> None:
        self.oacs: dict[str, dict] = {}
        self.distributions: dict[str, dict] = {}
        self.invalidations: list[tuple[str, dict]] = []
        self.updates: list[tuple[str, str, dict]] = []
        self.deleted: list[tuple[str, str]] = []
        self.deleted_oacs: list[tuple[str, str]] = []
        self.distribution_tags: list[tuple[str, dict]] = []
        self._seq = 0

    def create_origin_access_control(self, OriginAccessControlConfig: dict) -> dict:
        self._seq += 1
        oac_id = f"OAC{self._seq}"
        self.oacs[oac_id] = OriginAccessControlConfig
        return {"OriginAccessControl": {"Id": oac_id}}

    def get_origin_access_control(self, Id: str) -> dict:
        if Id not in self.oacs:
            raise _client_error(
                "NoSuchOriginAccessControl", "GetOriginAccessControl", 404
            )
        return {"ETag": "oac-etag", "OriginAccessControl": {"Id": Id}}

    def delete_origin_access_control(self, Id: str, IfMatch: str) -> None:
        if Id not in self.oacs:
            raise _client_error(
                "NoSuchOriginAccessControl", "DeleteOriginAccessControl", 404
            )
        self.deleted_oacs.append((Id, IfMatch))
        del self.oacs[Id]

    def create_distribution(self, DistributionConfig: dict) -> dict:
        self._seq += 1
        dist_id = f"E{self._seq}"
        domain = f"d{self._seq}.cloudfront.net"
        self.distributions[dist_id] = {
            "Id": dist_id,
            "DomainName": domain,
            "Status": "Deployed",
            "Config": DistributionConfig,
        }
        return {
            "Distribution": {"Id": dist_id, "DomainName": domain, "Status": "Deployed"}
        }

    def tag_resource(self, Resource: str, Tags: dict) -> None:
        self.distribution_tags.append((Resource, Tags))

    def get_distribution(self, Id: str) -> dict:
        if Id not in self.distributions:
            raise _client_error("NoSuchDistribution", "GetDistribution", 404)
        dist = self.distributions[Id]
        return {
            "Distribution": {
                "Id": dist["Id"],
                "DomainName": dist["DomainName"],
                "Status": dist["Status"],
            }
        }

    def get_distribution_config(self, Id: str) -> dict:
        if Id not in self.distributions:
            raise _client_error("NoSuchDistribution", "GetDistributionConfig", 404)
        dist = self.distributions[Id]
        return {
            "ETag": dist.get("ETag", "etag-1"),
            "DistributionConfig": dict(dist["Config"]),
        }

    def update_distribution(
        self, DistributionConfig: dict, Id: str, IfMatch: str
    ) -> dict:
        if Id not in self.distributions:
            raise _client_error("NoSuchDistribution", "UpdateDistribution", 404)
        self.updates.append((Id, IfMatch, DistributionConfig))
        self.distributions[Id]["Config"] = DistributionConfig
        self.distributions[Id]["ETag"] = "etag-2"
        self.distributions[Id]["Status"] = "Deployed"
        dist = self.distributions[Id]
        return {
            "ETag": "etag-2",
            "Distribution": {
                "Id": dist["Id"],
                "DomainName": dist["DomainName"],
                "Status": dist["Status"],
            },
        }

    def create_invalidation(self, DistributionId: str, InvalidationBatch: dict) -> dict:
        self.invalidations.append((DistributionId, InvalidationBatch))
        return {"Invalidation": {"Id": "INV1", "Status": "InProgress"}}

    def get_invalidation(self, DistributionId: str, Id: str) -> dict:
        return {"Invalidation": {"Id": Id, "Status": "Completed"}}

    def delete_distribution(self, Id: str, IfMatch: str) -> None:
        if Id not in self.distributions:
            raise _client_error("NoSuchDistribution", "DeleteDistribution", 404)
        self.deleted.append((Id, IfMatch))
        del self.distributions[Id]


class FakeWAF:
    def __init__(self) -> None:
        self.created: list[dict] = []
        self.acls: dict[tuple[str, str], dict] = {}
        self.deleted: list[dict] = []

    def create_web_acl(self, **kwargs) -> dict:
        self.created.append(kwargs)
        acl_id = f"acl-{len(self.created)}"
        arn = (
            "arn:aws:wafv2:us-east-1:123456789012:global/webacl/"
            f"{kwargs['Name']}/{acl_id}"
        )
        summary = {"Name": kwargs["Name"], "Id": acl_id, "ARN": arn}
        self.acls[(kwargs["Name"], acl_id)] = summary
        return {"Summary": summary}

    def get_web_acl(self, Name: str, Scope: str, Id: str) -> dict:
        summary = self.acls.get((Name, Id))
        if summary is None or Scope != "CLOUDFRONT":
            raise _client_error("WAFNonexistentItemException", "GetWebACL", 404)
        return {"LockToken": "lock-1", "WebACL": summary}

    def delete_web_acl(self, Name: str, Scope: str, Id: str, LockToken: str) -> None:
        if (Name, Id) not in self.acls or Scope != "CLOUDFRONT":
            raise _client_error("WAFNonexistentItemException", "DeleteWebACL", 404)
        params = {"Name": Name, "Scope": Scope, "Id": Id, "LockToken": LockToken}
        self.deleted.append(params)
        del self.acls[(Name, Id)]


class FakeACM:
    def __init__(self) -> None:
        self.requested: list[dict] = []
        self.listed: list[dict] = []
        self.certs: dict[str, dict] = {}
        self.deleted: list[str] = []
        self.in_use = False
        self.next_status = "ISSUED"
        self._seq = 0

    def request_certificate(self, **kwargs) -> dict:
        self.requested.append(kwargs)
        self._seq += 1
        arn = f"arn:aws:acm:us-east-1:123456789012:certificate/cert-{self._seq}"
        domain = kwargs["DomainName"]
        self.certs[arn] = _certificate(arn, domain, self.next_status)
        return {"CertificateArn": arn}

    def describe_certificate(self, CertificateArn: str) -> dict:
        certificate = self.certs.get(CertificateArn)
        if certificate is None:
            raise _client_error("ResourceNotFoundException", "DescribeCertificate", 400)
        return {"Certificate": certificate}

    def list_certificates(self, **kwargs) -> dict:
        self.listed.append(kwargs)
        statuses = set(kwargs.get("CertificateStatuses") or [])
        summaries = []
        for certificate in self.certs.values():
            if statuses and certificate["Status"] not in statuses:
                continue
            summaries.append(
                {
                    "CertificateArn": certificate["CertificateArn"],
                    "DomainName": certificate["DomainName"],
                    "Status": certificate["Status"],
                }
            )
        return {"CertificateSummaryList": summaries}

    def delete_certificate(self, CertificateArn: str) -> None:
        if CertificateArn not in self.certs:
            raise _client_error("ResourceNotFoundException", "DeleteCertificate", 400)
        if self.in_use:
            raise _client_error("ResourceInUseException", "DeleteCertificate", 400)
        self.deleted.append(CertificateArn)
        del self.certs[CertificateArn]


def _certificate(arn: str, domain: str, status: str) -> dict:
    return {
        "CertificateArn": arn,
        "DomainName": domain,
        "Status": status,
        "DomainValidationOptions": [
            {
                "DomainName": domain,
                "ResourceRecord": {
                    "Name": f"_abc.{domain}.",
                    "Type": "CNAME",
                    "Value": "_xyz.acm-validations.aws.",
                },
            }
        ],
    }


class FakeSTS:
    def get_caller_identity(self) -> dict:
        return {"Account": "123456789012"}


class FakeSession:
    def __init__(self, region_name: str | None = "us-east-1") -> None:
        self.region_name = region_name
        self.s3 = FakeS3()
        self.cloudfront = FakeCloudFront()
        self.sts = FakeSTS()
        self.waf = FakeWAF()
        self.acm = FakeACM()
        self.clients: list[tuple[str, str | None]] = []
        self.configs: list = []

    def client(self, service_name: str, region_name: str | None = None, config=None):
        self.clients.append((service_name, region_name))
        self.configs.append(config)
        if service_name == "s3":
            return self.s3
        if service_name == "cloudfront":
            return self.cloudfront
        if service_name == "sts":
            return self.sts
        if service_name == "wafv2":
            return self.waf
        if service_name == "acm":
            return self.acm
        raise AssertionError(service_name)


def _site(tmp_path: Path) -> Path:
    site = tmp_path / "site"
    site.mkdir()
    (site / "index.html").write_text("<h1>Hi</h1>\n")
    (site / "assets").mkdir()
    (site / "assets" / "app.js").write_text("console.log(1)\n")
    (site / "assets" / "app.css").write_text("body{}\n")
    (site / ".DS_Store").write_text("nope")
    (site / ".cloudease.json").write_text("{}\n")
    git = site / ".git"
    git.mkdir()
    (git / "config").write_text("git")
    cache = site / "__pycache__"
    cache.mkdir()
    (cache / "x.pyc").write_bytes(b"pyc")
    return site


def test_wait_until_deployed_polls(capsys: pytest.CaptureFixture[str]) -> None:
    cloudfront = FakeCloudFront()
    cloudfront.distributions["E1"] = {
        "Id": "E1",
        "DomainName": "d1.cloudfront.net",
        "Status": "InProgress",
        "Config": {},
    }
    checks = {"count": 0}
    original = cloudfront.get_distribution

    def get_distribution(Id: str) -> dict:
        checks["count"] += 1
        if checks["count"] >= 2:
            cloudfront.distributions[Id]["Status"] = "Deployed"
        return original(Id)

    cloudfront.get_distribution = get_distribution
    deploy.wait_until_deployed(cloudfront, "E1", sleep=lambda _seconds: None)
    assert checks["count"] == 2
    err = capsys.readouterr().err
    assert "Deployed" in err
    assert "waiting for distribution status" in err
    assert "calling GetDistribution" in err
    assert "finished GetDistribution" in err
    assert "distribution E1 status InProgress" in err
    assert "distribution E1 status Deployed" in err
    assert re.search(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z ", err)


def test_content_types() -> None:
    assert deploy.content_type(Path("index.html")) == "text/html"
    assert deploy.content_type(Path("app.css")) == "text/css"
    assert deploy.content_type(Path("app.js")) == "text/javascript"
    assert deploy.content_type(Path("file.cloudeasebin")) == "application/octet-stream"


def test_iter_files_skips_state_and_junk(tmp_path: Path) -> None:
    keys = [key for _path, key in deploy.iter_files(_site(tmp_path))]
    assert keys == ["assets/app.css", "assets/app.js", "index.html"]


def test_main_rejects_bad_arguments(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert deploy.main([]) == 2
    assert "Usage:" in capsys.readouterr().err
    assert deploy.main([str(tmp_path / "missing")]) == 2
    assert deploy.main(["--waf", "--no-waf", str(tmp_path)]) == 2
    assert deploy.main(["--no-waf", "--no-waf", str(tmp_path)]) == 2
    assert deploy.main(["--ui", "--no-waf"]) == 2
    assert deploy.main(["--domain", str(tmp_path)]) == 2
    assert deploy.main(["--domain", "https://example.com", str(tmp_path)]) == 2
    assert (
        deploy.main(["--domain", "a.example", "--domain", "b.example", str(tmp_path)])
        == 2
    )
    assert deploy.parse_cli(["--ui"]) == (
        None,
        False,
        None,
        True,
        None,
        None,
        False,
        False,
        False,
    )
    assert deploy.main(["--yes", str(tmp_path)]) == 2
    assert deploy.main(["--destroy", "--yes", "--yes", str(tmp_path)]) == 2
    assert deploy.main(["--ui", "--yes"]) == 2
    assert deploy.main(["--status", "--yes", str(tmp_path)]) == 2
    assert deploy.main(["--destroy"]) == 2
    assert deploy.main(["--destroy", "--destroy", str(tmp_path)]) == 2
    assert deploy.main(["--destroy", "--ui"]) == 2
    assert deploy.main(["--destroy", "--no-waf", str(tmp_path)]) == 2
    assert deploy.main(["--destroy", "--domain", "example.com", str(tmp_path)]) == 2
    assert deploy.main(["--status"]) == 2
    assert deploy.main(["--status", "--status", str(tmp_path)]) == 2
    assert deploy.main(["--status", "--ui"]) == 2
    assert deploy.main(["--status", "--destroy", str(tmp_path)]) == 2
    assert deploy.main(["--status", "--no-waf", str(tmp_path)]) == 2
    assert deploy.main(["--status", "--waf", str(tmp_path)]) == 2
    assert deploy.main(["--status", "--domain", "example.com", str(tmp_path)]) == 2
    assert deploy.main(["--ui", str(tmp_path)]) == 2
    assert deploy.main(["--ui", "--waf"]) == 2
    assert deploy.main(["--domain", "example.com", "--ui"]) == 2
    assert deploy.main(["--ui", "--role-arn", _ROLE_ARN]) == 2
    assert deploy.main(["--external-id", "ext", "--ui"]) == 2
    assert deploy.main(["--role-arn", "not-an-arn", str(tmp_path)]) == 2
    assert "Role ARN" in capsys.readouterr().err


_ROLE_ARN = "arn:aws:iam::123456789012:role/CloudEaseDeploy"


def test_version_comes_from_pyproject(
    capsys: pytest.CaptureFixture[str],
) -> None:
    pyproject = tomllib.loads(Path("pyproject.toml").read_text())
    expected = pyproject["project"]["version"]
    assert isinstance(expected, str)
    assert deploy.package_version() == expected
    assert deploy.main(["--version"]) == 0
    assert capsys.readouterr().out.strip() == expected
    assert pyproject["project"]["scripts"]["cloudease"] == "deploy:main"
    assert deploy.main(["--version", "site"]) == 2
    assert "Usage:" in capsys.readouterr().err


def test_parse_role_flags() -> None:
    parsed = deploy.parse_cli(
        ["--role-arn", _ROLE_ARN, "--external-id", "ext-id", "site"]
    )
    assert parsed == (
        Path("site"),
        True,
        None,
        False,
        _ROLE_ARN,
        "ext-id",
        False,
        False,
        False,
    )
    parsed = deploy.parse_cli(
        [f"--role-arn={_ROLE_ARN}", "--external-id=ext-id", "--waf", "site"]
    )
    assert parsed == (
        Path("site"),
        True,
        None,
        False,
        _ROLE_ARN,
        "ext-id",
        False,
        False,
        False,
    )
    parsed = deploy.parse_cli(["--no-waf", "site"])
    assert parsed == (Path("site"), False, None, False, None, None, False, False, False)
    parsed = deploy.parse_cli(["--destroy", "--role-arn", _ROLE_ARN, "site"])
    assert parsed == (
        Path("site"),
        False,
        None,
        False,
        _ROLE_ARN,
        None,
        True,
        False,
        False,
    )
    parsed = deploy.parse_cli(["--destroy", "--yes", "--role-arn", _ROLE_ARN, "site"])
    assert parsed == (
        Path("site"),
        False,
        None,
        False,
        _ROLE_ARN,
        None,
        True,
        False,
        True,
    )
    parsed = deploy.parse_cli(["--status", "--role-arn", _ROLE_ARN, "site"])
    assert parsed == (
        Path("site"),
        False,
        None,
        False,
        _ROLE_ARN,
        None,
        False,
        True,
        False,
    )
    assert deploy.parse_cli(["--yes", "site"]) is None
    assert deploy.parse_cli(["--destroy", "--yes", "--yes", "site"]) is None
    assert deploy.parse_cli(["--status", "--yes", "site"]) is None
    assert deploy.parse_cli(["--waf", "--no-waf", "site"]) is None
    path_arn = "arn:aws:iam::123456789012:role/team/CloudEaseDeploy"
    assert deploy.normalize_role_arn(path_arn) == path_arn
    assert deploy.parse_cli(["--role-arn"]) is None
    assert deploy.parse_cli(["--role-arn="]) is None
    assert deploy.parse_cli(["--role-arn", "--waf", "site"]) is None
    assert deploy.parse_cli(["--external-id", "ext-id", "site"]) is None
    assert (
        deploy.parse_cli(["--role-arn", _ROLE_ARN, "--role-arn", _ROLE_ARN, "site"])
        is None
    )
    assert (
        deploy.parse_cli(["--external-id", "a", "--external-id", "b", "site"]) is None
    )
    with pytest.raises(deploy.DeployError):
        deploy.normalize_role_arn("arn:aws:iam::123:role/CloudEaseDeploy")


def test_assume_role_builds_session_from_temporary_credentials(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with_external = {
        "RoleArn": _ROLE_ARN,
        "RoleSessionName": "cloudease-deploy",
        "ExternalId": "ext-id",
    }
    without_external = {
        "RoleArn": _ROLE_ARN,
        "RoleSessionName": "cloudease-deploy",
    }
    _assert_api_shape("sts", "AssumeRole", with_external)
    _assert_api_shape("sts", "AssumeRole", without_external)

    source = FakeSession(region_name="us-west-2")
    calls: list[dict] = []

    def assume_role(**kwargs):
        calls.append(kwargs)
        return {
            "Credentials": {
                "AccessKeyId": "ASIAEXAMPLE",
                "SecretAccessKey": "secret",
                "SessionToken": "token",
            }
        }

    source.sts.assume_role = assume_role
    created: list[dict] = []

    def fake_session(**kwargs):
        created.append(kwargs)
        return FakeSession(region_name=kwargs.get("region_name"))

    monkeypatch.setattr(deploy.boto3, "Session", fake_session)
    assumed = deploy.assume_role(source, _ROLE_ARN, "ext-id", "us-west-2")
    assert calls == [with_external]
    assert created == [
        {
            "aws_access_key_id": "ASIAEXAMPLE",
            "aws_secret_access_key": "secret",
            "aws_session_token": "token",
            "region_name": "us-west-2",
        }
    ]
    assert assumed.region_name == "us-west-2"
    assert source.clients == [("sts", "us-west-2")]
    assert source.configs == [deploy.CONNECT_CLIENT_CONFIG]

    calls.clear()
    created.clear()
    deploy.assume_role(source, _ROLE_ARN, None, "us-east-1")
    assert calls == [without_external]


def test_call_with_backoff_retries_a_connection_error() -> None:
    calls = {"n": 0}
    sleeps: list[float] = []
    secret = "AKIAIOSFODNN7EXAMPLE"
    role = "arn:aws:iam::123456789012:role/CloudEaseDeployer"

    def attempt() -> str:
        calls["n"] += 1
        if calls["n"] < deploy.CONNECT_ATTEMPTS:
            raise EndpointConnectionError(
                endpoint_url="https://sts.us-east-1.amazonaws.com/",
                error=OSError(f"Name or service not known {secret} {role}"),
            )
        return "ok"

    lines: list[str] = []
    assert (
        deploy.call_with_backoff(
            "GetCallerIdentity", attempt, progress=lines.append, sleep=sleeps.append
        )
        == "ok"
    )
    assert calls["n"] == deploy.CONNECT_ATTEMPTS
    assert sleeps == [1, 2, 4]
    assert lines
    assert all("EndpointConnectionError" in line for line in lines)
    assert all(
        "OSError" in line and "during GetCallerIdentity" in line for line in lines
    )
    logged = "\n".join(lines)
    assert secret not in logged
    assert role not in logged
    assert "[redacted]" in logged


def test_call_with_backoff_does_not_retry_access_denied() -> None:
    calls = {"n": 0}

    def attempt() -> None:
        calls["n"] += 1
        raise ClientError(
            {"Error": {"Code": "AccessDenied", "Message": "no"}},
            "AssumeRole",
        )

    def fail_sleep(_seconds: float) -> None:
        raise AssertionError("sleep")

    with pytest.raises(ClientError):
        deploy.call_with_backoff("AssumeRole", attempt, sleep=fail_sleep)
    assert calls["n"] == 1


def test_deploy_uses_assumed_session(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    site = _site(tmp_path)
    (site / ".cloudease.json").unlink()
    caller = FakeSession()
    assumed = FakeSession()
    assumed.sts.get_caller_identity = lambda: {"Account": "999988887777"}
    seen: dict = {}

    def fake_assume(session, role_arn, external_id, region):
        seen["session"] = session
        seen["role_arn"] = role_arn
        seen["external_id"] = external_id
        seen["region"] = region
        return assumed

    monkeypatch.setattr(deploy, "assume_role", fake_assume)
    deploy.deploy(
        site,
        session=caller,
        sleep=lambda _seconds: None,
        role_arn=_ROLE_ARN,
        external_id="ext-id",
    )
    assert seen == {
        "session": caller,
        "role_arn": _ROLE_ARN,
        "external_id": "ext-id",
        "region": "us-east-1",
    }
    assert caller.s3.created == []
    assert assumed.s3.created
    _bucket, policy = assumed.s3.policies[0]
    assert "arn:aws:cloudfront::999988887777:distribution/" in policy
    assert "123456789012" not in policy
    state_text = (site / ".cloudease.json").read_text()
    assert _ROLE_ARN not in state_text


def test_hosted_deployer_arn_does_not_change_a_local_deploy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv(deploy.HOSTED_DEPLOYER_ROLE_ARN_ENV, raising=False)
    assert deploy.HOSTED_DEPLOYER_ROLE_NAME == "CloudEaseDeployer"
    assert deploy.hosted_deployer_role_arn() is None
    monkeypatch.setenv(deploy.HOSTED_DEPLOYER_ROLE_ARN_ENV, "  ")
    assert deploy.hosted_deployer_role_arn() is None
    hosted = "arn:aws:iam::123456789012:role/CloudEaseDeployer"
    monkeypatch.setenv(deploy.HOSTED_DEPLOYER_ROLE_ARN_ENV, f"  {hosted}  ")
    assert deploy.hosted_deployer_role_arn() == hosted
    monkeypatch.setenv(
        deploy.HOSTED_DEPLOYER_ROLE_ARN_ENV, "arn:aws:iam::123456789012:root"
    )
    with pytest.raises(deploy.DeployError):
        deploy.hosted_deployer_role_arn()

    monkeypatch.setenv(deploy.HOSTED_DEPLOYER_ROLE_ARN_ENV, hosted)
    site = _site(tmp_path)
    (site / ".cloudease.json").unlink()
    caller = FakeSession()
    assumed = FakeSession()
    seen: dict[str, str] = {}

    def fake_assume(_session, role_arn, _external_id, _region):
        seen["role_arn"] = role_arn
        return assumed

    monkeypatch.setattr(deploy, "assume_role", fake_assume)
    deploy.deploy(
        site,
        session=caller,
        sleep=lambda _seconds: None,
        role_arn=_ROLE_ARN,
        external_id="ext-id",
    )
    assert seen["role_arn"] == _ROLE_ARN

    def fail_assume(*_args, **_kwargs):
        raise AssertionError("local deploy should not assume a role")

    monkeypatch.setattr(deploy, "assume_role", fail_assume)
    deploy.deploy(site, session=assumed, sleep=lambda _seconds: None)
    saved = (site / ".cloudease.json").read_text()
    assert hosted not in saved
    assert "role_arn" not in deploy.load_state(site)


def test_deploy_progress_names_steps_without_secrets(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    site = _site(tmp_path)
    (site / ".cloudease.json").unlink()
    session = FakeSession()
    role = "arn:aws:iam::123456789012:role/CloudEaseDeploy"
    external = "ext-secret-value"
    key = "AKIAIOSFODNN7EXAMPLE"

    def fake_assume(current, role_arn, external_id, region):
        assert role_arn == role
        assert external_id == external
        assert region == "us-east-1"
        return current

    monkeypatch.setattr(deploy, "assume_role", fake_assume)
    deploy.deploy(
        site,
        session=session,
        sleep=lambda _seconds: None,
        role_arn=role,
        external_id=external,
    )
    err = capsys.readouterr().err
    assert "assuming role" in err
    assert "creating S3 bucket" in err
    assert "uploading files (3)" in err
    assert f"reading {site / 'index.html'}" in err
    assert "writing s3://" in err
    assert (
        "index.html etag index.html-etag modified 2026-12-07T16:52:29Z changed" in err
    )
    assert "preparing web ACL" in err
    assert "calling CreateWebACL" in err
    assert "finished CreateWebACL" in err
    assert "creating CloudFront distribution" in err
    assert "calling CreateDistribution" in err
    assert "finished CreateDistribution" in err
    assert "calling TagResource" in err
    assert "finished TagResource" in err
    assert "calling PutBucketPolicy" in err
    assert "finished PutBucketPolicy" in err
    assert "waiting for distribution status" in err
    assert "calling GetDistribution" in err
    assert "finished GetDistribution" in err
    assert re.search(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z assuming role", err)
    assert role not in err
    assert external not in err
    assert "arn:aws" not in err

    deploy.deploy(
        site,
        session=session,
        sleep=lambda _seconds: None,
        role_arn=role,
        external_id=external,
    )
    again = capsys.readouterr().err
    assert "updating S3 bucket" in again
    assert "calling GetWebACL" in again
    assert "finished GetWebACL" in again
    assert "updating CloudFront distribution" in again
    assert "calling GetDistribution" in again
    assert "waiting for invalidation" in again
    assert "creating invalidation /*" in again
    assert "invalidation INV1 created for /*" in again
    assert (
        "index.html etag index.html-etag modified 2026-12-07T16:52:29Z unchanged"
        in again
    )
    assert "calling TagResource" not in again
    assert "calling CreateInvalidation" in again
    assert "finished CreateInvalidation" in again
    assert "calling GetInvalidation" in again
    assert "finished GetInvalidation" in again
    assert role not in again
    assert external not in again

    failure = deploy.public_failure(
        deploy.DeployError(f"Could not assume {role} with {external} key {key}"),
        role,
        external,
    )
    assert failure.startswith("error: DeployError:")
    assert role not in failure
    assert external not in failure
    assert "AKIA" not in failure
    assert "[redacted]" in failure


def test_create_web_acl_failure_is_logged_without_secrets(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    site = _site(tmp_path)
    (site / ".cloudease.json").unlink()
    session = FakeSession()
    role = "arn:aws:iam::123456789012:role/CloudEaseDeploy"
    external = "ext-secret-value"

    def boom(**_kwargs: object) -> None:
        raise ClientError(
            {
                "Error": {
                    "Code": "AccessDeniedException",
                    "Message": (
                        f"User {role} with {external} cannot create "
                        "arn:aws:wafv2:us-east-1:123456789012:global/webacl/x/y"
                    ),
                },
                "ResponseMetadata": {"HTTPStatusCode": 400},
            },
            "CreateWebACL",
        )

    session.waf.create_web_acl = boom
    monkeypatch.setattr(deploy, "assume_role", lambda current, *_args: current)
    with pytest.raises(deploy.DeployError) as caught:
        deploy.deploy(
            site,
            session=session,
            sleep=lambda _seconds: None,
            role_arn=role,
            external_id=external,
        )
    message = str(caught.value)
    err = capsys.readouterr().err
    assert message.startswith("CreateWebACL failed: AccessDeniedException")
    assert "preparing web ACL" in err
    assert "calling CreateWebACL" in err
    assert "finished CreateWebACL" not in err
    assert "error: ClientError: CreateWebACL failed: AccessDeniedException" in err
    for text in (message, err):
        assert role not in text
        assert external not in text
        assert "arn:aws:wafv2" not in text


def test_deploy_without_role_does_not_assume(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    site = _site(tmp_path)
    (site / ".cloudease.json").unlink()
    session = FakeSession()

    def fail(*_args, **_kwargs):
        raise AssertionError("assume_role should not be called")

    monkeypatch.setattr(deploy, "assume_role", fail)
    deploy.deploy(site, session=session, sleep=lambda _seconds: None)
    assert session.s3.created


def test_empty_folder_stops_before_aws(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def fail_session(*_args, **_kwargs):
        raise AssertionError("boto3.Session should not be called")

    monkeypatch.setattr(deploy.boto3, "Session", fail_session)
    assert deploy.main([str(tmp_path)]) == 1


def test_deploy_creates_stack(tmp_path: Path) -> None:
    site = _site(tmp_path)
    (site / ".cloudease.json").unlink()
    session = FakeSession()

    url = deploy.deploy(site, session=session, sleep=lambda _seconds: None)

    bucket = session.s3.created[0]["Bucket"]
    assert bucket.startswith("cloudease-")
    assert "CreateBucketConfiguration" not in session.s3.created[0]
    blocked = session.s3.public_access[0][1]
    assert blocked == {
        "BlockPublicAcls": True,
        "IgnorePublicAcls": True,
        "BlockPublicPolicy": True,
        "RestrictPublicBuckets": True,
    }
    uploaded = {
        key: extra["ContentType"] for _path, _bucket, key, extra in session.s3.uploads
    }
    assert uploaded == {
        "assets/app.css": "text/css",
        "assets/app.js": "text/javascript",
        "index.html": "text/html",
    }
    cached = {
        key: extra["CacheControl"] for _path, _bucket, key, extra in session.s3.uploads
    }
    assert cached == {
        "assets/app.css": deploy.ASSET_CACHE_CONTROL,
        "assets/app.js": deploy.ASSET_CACHE_CONTROL,
        "index.html": deploy.HTML_CACHE_CONTROL,
    }
    assert session.configs
    assert all(config is deploy.AWS_CLIENT_CONFIG for config in session.configs)
    assert deploy.AWS_CLIENT_CONFIG.retries["mode"] == "standard"
    assert deploy.AWS_CLIENT_CONFIG.retries["max_attempts"] == deploy.AWS_RETRY_ATTEMPTS
    dist = next(iter(session.cloudfront.distributions.values()))
    assert url == f"https://{dist['DomainName']}"
    assert ("cloudfront", "us-east-1") in session.clients
    origin = dist["Config"]["Origins"]["Items"][0]
    assert origin["DomainName"] == f"{bucket}.s3.us-east-1.amazonaws.com"
    assert origin["S3OriginConfig"]["OriginAccessIdentity"] == ""
    assert origin["OriginAccessControlId"] in session.cloudfront.oacs
    behavior = dist["Config"]["DefaultCacheBehavior"]
    assert behavior["CachePolicyId"] == deploy.CACHE_POLICY_CACHING_OPTIMIZED
    assert behavior["ViewerProtocolPolicy"] == "redirect-to-https"
    assert dist["Config"]["ViewerCertificate"]["CloudFrontDefaultCertificate"] is True
    assert "Aliases" not in dist["Config"]
    assert dist["Config"]["DefaultRootObject"] == "index.html"
    errors = dist["Config"]["CustomErrorResponses"]["Items"]
    assert [item["ErrorCode"] for item in errors] == [403, 404]
    assert {item["ResponsePagePath"] for item in errors} == {"/index.html"}
    assert {item["ResponseCode"] for item in errors} == {"200"}
    assert {item["ErrorCachingMinTTL"] for item in errors} == {0}
    arn = next(iter(session.waf.acls.values()))["ARN"]
    assert dist["Config"]["WebACLId"] == arn
    service_names = {name for name, _region in session.clients}
    assert "wafv2" in service_names
    assert "acm" not in service_names
    _bucket, policy = session.s3.policies[0]
    assert f"arn:aws:cloudfront::123456789012:distribution/{dist['Id']}" in policy
    assert session.cloudfront.invalidations == []
    state = deploy.load_state(site)
    assert state["bucket"] == bucket
    assert state["distribution_id"] == dist["Id"]
    assert state["region"] == "us-east-1"
    assert state["web_acl_arn"] == arn
    assert session.s3.tags == [
        (bucket, {"TagSet": [{"Key": "cloudease", "Value": "true"}]})
    ]
    _assert_api_shape(
        "s3",
        "PutBucketTagging",
        {"Bucket": bucket, "Tagging": session.s3.tags[0][1]},
    )
    tagged = session.cloudfront.distribution_tags
    assert tagged == [
        (
            f"arn:aws:cloudfront::123456789012:distribution/{dist['Id']}",
            {"Items": [{"Key": "cloudease", "Value": "true"}]},
        )
    ]
    _assert_api_shape(
        "cloudfront",
        "CreateDistribution",
        {"DistributionConfig": dist["Config"]},
    )
    _assert_api_shape(
        "cloudfront",
        "TagResource",
        {"Resource": tagged[0][0], "Tags": tagged[0][1]},
    )
    assert session.waf.created[0]["Tags"] == [{"Key": "cloudease", "Value": "true"}]


def test_monthly_cost_estimate() -> None:
    assert (
        deploy.monthly_cost_usd(transfer_gb=10, requests=1_000_000, storage_gb=0) == 0
    )
    assert deploy.monthly_cost_line() == (
        "Estimated monthly cost (estimate only, not a bill): ~$0.02 "
        "(10 GB transfer + 1M requests, CloudFront free tier, plus 1 GB S3 storage)"
    )
    assert deploy.monthly_cost_line(waf=True) == (
        "Estimated monthly cost (estimate only, not a bill): ~$6.62 "
        "(10 GB transfer + 1M requests, CloudFront free tier, plus 1 GB S3 storage, "
        "plus WAF)"
    )
    assert deploy.monthly_cost_brief() == "~$0.02/mo, estimate"
    assert deploy.monthly_cost_brief(waf=True) == "~$6.62/mo with WAF, estimate"


def test_waf_creates_acl_and_sets_distribution(tmp_path: Path) -> None:
    site = _site(tmp_path)
    (site / ".cloudease.json").unlink()
    session = FakeSession()

    deploy.deploy(site, session=session, sleep=lambda _seconds: None, waf=True)

    created = session.waf.created[0]
    _assert_api_shape("wafv2", "CreateWebACL", created)
    assert created["Scope"] == "CLOUDFRONT"
    assert created["DefaultAction"] == {"Allow": {}}
    statement = created["Rules"][0]["Statement"]["ManagedRuleGroupStatement"]
    assert statement == {"VendorName": "AWS", "Name": deploy.MANAGED_RULE_GROUP}
    arn = next(iter(session.waf.acls.values()))["ARN"]
    dist = next(iter(session.cloudfront.distributions.values()))
    assert dist["Config"]["WebACLId"] == arn
    assert session.cloudfront.updates == []
    assert deploy.load_state(site)["web_acl_arn"] == arn
    assert ("wafv2", "us-east-1") in session.clients


def test_waf_reuses_acl(tmp_path: Path) -> None:
    site = _site(tmp_path)
    (site / ".cloudease.json").unlink()
    session = FakeSession()

    deploy.deploy(site, session=session, sleep=lambda _seconds: None, waf=True)
    deploy.deploy(site, session=session, sleep=lambda _seconds: None, waf=True)

    assert len(session.waf.created) == 1
    assert session.cloudfront.updates == []


def test_waf_updates_existing_distribution(tmp_path: Path) -> None:
    site = _site(tmp_path)
    (site / ".cloudease.json").unlink()
    session = FakeSession()

    deploy.deploy(site, session=session, sleep=lambda _seconds: None, waf=False)
    deploy.deploy(site, session=session, sleep=lambda _seconds: None, waf=True)

    assert len(session.cloudfront.updates) == 1
    dist_id, etag, config = session.cloudfront.updates[0]
    arn = next(iter(session.waf.acls.values()))["ARN"]
    assert config["WebACLId"] == arn
    _assert_api_shape(
        "cloudfront",
        "UpdateDistribution",
        {"DistributionConfig": config, "Id": dist_id, "IfMatch": etag},
    )


def test_saved_web_acl_missing_does_not_create_another(tmp_path: Path) -> None:
    site = _site(tmp_path)
    deploy.save_state(
        site,
        {
            "region": "us-east-1",
            "web_acl_name": "cloudease-missing",
            "web_acl_id": "gone",
        },
    )
    session = FakeSession()

    with pytest.raises(deploy.DeployError, match="web ACL"):
        deploy.deploy(site, session=session, sleep=lambda _seconds: None, waf=True)

    assert session.waf.created == []


def test_main_prints_waf_confirmation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    site = _site(tmp_path)
    seen: dict[str, bool] = {}

    def fake_deploy(
        folder: Path,
        session=None,
        sleep=None,
        now=None,
        waf: bool = False,
        domain: str | None = None,
        role_arn: str | None = None,
        external_id: str | None = None,
    ) -> str:
        seen["waf"] = waf
        return "https://d111.cloudfront.net"

    monkeypatch.setattr(deploy, "deploy", fake_deploy)

    assert deploy.main(["--waf", str(site)]) == 0
    assert seen["waf"] is True
    assert capsys.readouterr().out.splitlines() == [
        "https://d111.cloudfront.net",
        "WAF attached: AWSManagedRulesCommonRuleSet",
        deploy.monthly_cost_line(waf=True),
    ]


def test_main_resolves_a_relative_folder(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    site = _site(tmp_path)
    seen: dict[str, Path] = {}

    def fake_deploy(folder: Path, **_kwargs: object) -> str:
        seen["folder"] = folder
        return "https://d111.cloudfront.net"

    monkeypatch.setattr(deploy, "deploy", fake_deploy)
    monkeypatch.chdir(site)
    assert deploy.main(["."]) == 0
    assert seen["folder"] == Path(os.path.realpath(site))
    assert capsys.readouterr().out.splitlines()[0] == "https://d111.cloudfront.net"


def test_main_rejects_a_null_byte_in_the_folder(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert deploy.main([str(tmp_path) + "\x00"]) == 2
    assert "null character" in capsys.readouterr().err


def test_canonical_folder_rejects_the_filesystem_root() -> None:
    with pytest.raises(deploy.DeployError, match="not valid"):
        deploy._canonical_folder("/")


def test_canonical_folder_rejects_a_null_byte(tmp_path: Path) -> None:
    with pytest.raises(deploy.DeployError, match="null character"):
        deploy._canonical_folder(str(tmp_path) + "\x00")


def test_canonical_folder_accepts_a_temp_directory(tmp_path: Path) -> None:
    site = _site(tmp_path)
    assert deploy._canonical_folder(site) == os.path.realpath(site)
    assert deploy._canonical_folder(site / "assets" / "..") == os.path.realpath(site)


def test_main_prints_url(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    site = _site(tmp_path)

    monkeypatch.setattr(
        deploy,
        "deploy",
        lambda _folder, **_kwargs: "https://d111.cloudfront.net",
    )

    assert deploy.main([str(site)]) == 0
    assert capsys.readouterr().out.splitlines() == [
        "https://d111.cloudfront.net",
        "WAF attached: AWSManagedRulesCommonRuleSet",
        deploy.monthly_cost_line(waf=True),
    ]


def test_main_no_waf_skips_the_acl(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    site = _site(tmp_path)
    seen: dict[str, bool] = {}

    def fake_deploy(
        _folder: Path,
        session=None,
        sleep=None,
        now=None,
        waf: bool = True,
        domain: str | None = None,
        role_arn: str | None = None,
        external_id: str | None = None,
    ) -> str:
        seen["waf"] = waf
        return "https://d111.cloudfront.net"

    monkeypatch.setattr(deploy, "deploy", fake_deploy)
    assert deploy.main(["--no-waf", str(site)]) == 0
    assert seen["waf"] is False
    assert capsys.readouterr().out.splitlines() == [
        "https://d111.cloudfront.net",
        deploy.monthly_cost_line(),
    ]


def test_no_waf_detaches_without_deleting_the_acl(tmp_path: Path) -> None:
    site = _site(tmp_path)
    (site / ".cloudease.json").unlink()
    session = FakeSession()

    deploy.deploy(site, session=session, sleep=lambda _seconds: None, waf=False)
    dist = next(iter(session.cloudfront.distributions.values()))
    assert "WebACLId" not in dist["Config"]
    assert session.waf.created == []

    deploy.deploy(site, session=session, sleep=lambda _seconds: None)
    assert len(session.waf.created) == 1
    assert len(session.cloudfront.updates) == 1
    arn = next(iter(session.waf.acls.values()))["ARN"]
    assert dist["Config"]["WebACLId"] == arn

    deploy.deploy(site, session=session, sleep=lambda _seconds: None, waf=False)
    assert dist["Config"]["WebACLId"] == ""
    assert session.waf.deleted == []
    assert session.waf.acls
    assert len(session.cloudfront.updates) == 2
    assert deploy.load_state(site)["web_acl_arn"] == arn

    deploy.deploy(site, session=session, sleep=lambda _seconds: None)
    assert len(session.waf.created) == 1
    assert dist["Config"]["WebACLId"] == arn
    assert len(session.cloudfront.updates) == 3


def test_drop_web_acl_deletes_the_acl_and_clears_state(tmp_path: Path) -> None:
    site = _site(tmp_path)
    (site / ".cloudease.json").unlink()
    session = FakeSession()
    deploy.deploy(site, session=session, sleep=lambda _seconds: None)
    dist = next(iter(session.cloudfront.distributions.values()))
    before = deploy.load_state(site)
    assert before["web_acl_arn"]

    deploy.deploy(
        site,
        session=session,
        sleep=lambda _seconds: None,
        waf=False,
        drop_web_acl=True,
    )
    assert dist["Config"]["WebACLId"] == ""
    assert len(session.waf.deleted) == 1
    assert session.waf.acls == {}
    saved = deploy.load_state(site)
    assert "web_acl_name" not in saved
    assert "web_acl_id" not in saved
    assert "web_acl_arn" not in saved


def test_failed_web_acl_delete_keeps_the_saved_acl(tmp_path: Path) -> None:
    site = _site(tmp_path)
    (site / ".cloudease.json").unlink()
    session = FakeSession()
    deploy.deploy(site, session=session, sleep=lambda _seconds: None)
    before = deploy.load_state(site)

    def deny(**_kwargs: object) -> None:
        raise _client_error("AccessDeniedException", "DeleteWebACL", 403)

    session.waf.delete_web_acl = deny
    with pytest.raises(ClientError):
        deploy.deploy(
            site,
            session=session,
            sleep=lambda _seconds: None,
            waf=False,
            drop_web_acl=True,
        )
    saved = deploy.load_state(site)
    assert saved["web_acl_arn"] == before["web_acl_arn"]
    assert saved["web_acl_id"] == before["web_acl_id"]
    assert saved["web_acl_name"] == before["web_acl_name"]


def test_redeploy_adds_spa_errors_once(tmp_path: Path) -> None:
    site = _site(tmp_path)
    (site / ".cloudease.json").unlink()
    session = FakeSession()
    deploy.deploy(site, session=session, sleep=lambda _seconds: None, waf=False)
    dist = next(iter(session.cloudfront.distributions.values()))
    del dist["Config"]["CustomErrorResponses"]
    session.cloudfront.updates.clear()

    deploy.deploy(site, session=session, sleep=lambda _seconds: None, waf=False)

    assert len(session.cloudfront.updates) == 1
    dist_id, etag, config = session.cloudfront.updates[0]
    items = config["CustomErrorResponses"]["Items"]
    assert [item["ErrorCode"] for item in items] == [403, 404]
    assert config["CustomErrorResponses"]["Quantity"] == 2
    _assert_api_shape(
        "cloudfront",
        "UpdateDistribution",
        {"DistributionConfig": config, "Id": dist_id, "IfMatch": etag},
    )
    session.cloudfront.updates.clear()
    deploy.deploy(site, session=session, sleep=lambda _seconds: None, waf=False)
    assert session.cloudfront.updates == []


def test_status_reports_domain_alias_and_waf(tmp_path: Path) -> None:
    site = _site(tmp_path)
    (site / ".cloudease.json").unlink()
    session = FakeSession()
    deploy.deploy(
        site, session=session, sleep=lambda _seconds: None, domain="example.com"
    )
    dist = next(iter(session.cloudfront.distributions.values()))
    uploads = len(session.s3.uploads)
    updates = len(session.cloudfront.updates)
    invalidations = len(session.cloudfront.invalidations)

    state = deploy.load_state(site)
    before = len(session.clients)
    report = deploy.show_status(site, session=session)

    assert report == (
        "status Deployed\n"
        f"domain {dist['DomainName']}\n"
        "alias example.com\n"
        f"bucket {state['bucket']}\n"
        "certificate ISSUED\n"
        "waf attached"
    )
    added = session.clients[before:]
    assert ("s3", "us-east-1") not in added
    assert ("wafv2", "us-east-1") not in added
    assert ("acm", "us-east-1") in added
    assert len(session.s3.uploads) == uploads
    assert len(session.cloudfront.updates) == updates
    assert len(session.cloudfront.invalidations) == invalidations

    dist["Status"] = "InProgress"
    dist["Config"]["WebACLId"] = ""
    plain = deploy.show_status(site, session=session)
    assert plain == (
        "status InProgress\n"
        f"domain {dist['DomainName']}\n"
        "alias example.com\n"
        f"bucket {state['bucket']}\n"
        "certificate ISSUED\n"
        "waf not attached (web ACL still exists and is billing)"
    )


def test_status_without_waf_omits_the_alias(tmp_path: Path) -> None:
    site = _site(tmp_path)
    (site / ".cloudease.json").unlink()
    session = FakeSession()
    deploy.deploy(site, session=session, sleep=lambda _seconds: None, waf=False)
    dist = next(iter(session.cloudfront.distributions.values()))

    state = deploy.load_state(site)
    before = len(session.clients)
    report = deploy.show_status(site, session=session)

    assert report == (
        f"status Deployed\n"
        f"domain {dist['DomainName']}\n"
        f"bucket {state['bucket']}\n"
        "waf not attached"
    )
    assert "alias" not in report
    assert "certificate" not in report
    assert session.clients[before:] == [("cloudfront", "us-east-1")]


def test_status_names_a_detached_web_acl(tmp_path: Path) -> None:
    site = _site(tmp_path)
    (site / ".cloudease.json").unlink()
    session = FakeSession()
    deploy.deploy(site, session=session, sleep=lambda _seconds: None)
    deploy.deploy(site, session=session, sleep=lambda _seconds: None, waf=False)
    state = deploy.load_state(site)

    report = deploy.show_status(site, session=session)

    lines = report.splitlines()
    assert f"bucket {state['bucket']}" in lines
    assert "certificate" not in report
    assert "alias" not in report
    assert lines[-1] == "waf not attached (web ACL still exists and is billing)"

    session.waf.acls.clear()
    gone = deploy.show_status(site, session=session)
    assert gone.splitlines()[-1] == "waf not attached"
    assert "billing" not in gone


def test_status_reports_a_missing_certificate(tmp_path: Path) -> None:
    site = _site(tmp_path)
    (site / ".cloudease.json").unlink()
    session = FakeSession()
    deploy.deploy(site, session=session, sleep=lambda _seconds: None, waf=False)
    state = deploy.load_state(site)
    state["certificate_arn"] = "arn:aws:acm:us-east-1:123456789012:certificate/missing"
    deploy.save_state(site, state)

    report = deploy.show_status(site, session=session)

    assert "certificate not found" in report.splitlines()
    assert session.cloudfront.updates == []
    assert session.s3.uploads


def test_status_propagates_other_certificate_errors(tmp_path: Path) -> None:
    site = _site(tmp_path)
    (site / ".cloudease.json").unlink()
    session = FakeSession()
    deploy.deploy(site, session=session, sleep=lambda _seconds: None, waf=False)
    state = deploy.load_state(site)
    state["certificate_arn"] = "arn:aws:acm:us-east-1:123456789012:certificate/denied"
    deploy.save_state(site, state)

    def denied(CertificateArn: str) -> dict:
        raise _client_error("AccessDeniedException", "DescribeCertificate", 400)

    session.acm.describe_certificate = denied
    with pytest.raises(ClientError):
        deploy.show_status(site, session=session)


def test_status_requires_a_saved_distribution(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    site = _site(tmp_path)
    (site / ".cloudease.json").unlink()

    def fail_session(*_args, **_kwargs):
        raise AssertionError("boto3.Session should not be called")

    monkeypatch.setattr(deploy.boto3, "Session", fail_session)
    assert deploy.main(["--status", str(site)]) == 1
    assert "No deployment state" in capsys.readouterr().err

    deploy.save_state(site, {"region": "us-east-1", "distribution_id": "EGONE"})
    session = FakeSession()
    with pytest.raises(deploy.DeployError, match="not found"):
        deploy.show_status(site, session=session)
    assert session.clients == [("cloudfront", "us-east-1")]
    assert session.cloudfront.updates == []
    assert session.s3.created == []


def test_status_uses_the_assumed_session(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    site = _site(tmp_path)
    (site / ".cloudease.json").unlink()
    caller = FakeSession()
    assumed = FakeSession()
    deploy.deploy(site, session=assumed, sleep=lambda _seconds: None)
    seen: dict[str, object] = {}

    def fake_assume(session, role_arn, external_id, region):
        seen["session"] = session
        seen["role_arn"] = role_arn
        seen["external_id"] = external_id
        seen["region"] = region
        return assumed

    monkeypatch.setattr(deploy, "assume_role", fake_assume)
    before = assumed.clients.count(("cloudfront", "us-east-1"))
    report = deploy.show_status(
        site, session=caller, role_arn=_ROLE_ARN, external_id="ext-id"
    )
    assert seen == {
        "session": caller,
        "role_arn": _ROLE_ARN,
        "external_id": "ext-id",
        "region": "us-east-1",
    }
    assert caller.clients == []
    assert assumed.clients.count(("cloudfront", "us-east-1")) == before + 1
    assert report.endswith("waf attached")


def test_main_prints_status(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    site = _site(tmp_path)
    seen: dict[str, object] = {}

    def boom() -> Path:
        raise AssertionError("account file should stay closed")

    def fake_show(folder: Path, role_arn=None, external_id=None) -> str:
        seen["folder"] = folder
        seen["role_arn"] = role_arn
        seen["external_id"] = external_id
        return "status Deployed\ndomain d1.cloudfront.net\nwaf attached"

    monkeypatch.setattr(deploy, "default_db_path", boom)
    monkeypatch.setattr(deploy, "show_status", fake_show)
    assert (
        deploy.main(
            [
                "--status",
                "--role-arn",
                _ROLE_ARN,
                "--external-id",
                "ext-id",
                str(site),
            ]
        )
        == 0
    )
    assert seen == {
        "folder": site,
        "role_arn": _ROLE_ARN,
        "external_id": "ext-id",
    }
    assert capsys.readouterr().out == (
        "status Deployed\ndomain d1.cloudfront.net\nwaf attached\n"
    )


def test_second_deploy_reuses_bucket_and_invalidates(tmp_path: Path) -> None:
    site = _site(tmp_path)
    (site / ".cloudease.json").unlink()
    session = FakeSession()
    first = deploy.deploy(site, session=session, sleep=lambda _seconds: None)
    created_buckets = len(session.s3.created)
    created_distributions = len(session.cloudfront.distributions)

    second = deploy.deploy(site, session=session, sleep=lambda _seconds: None)

    assert second == first
    assert len(session.s3.created) == created_buckets
    assert len(session.cloudfront.distributions) == created_distributions
    assert len(session.cloudfront.invalidations) == 1
    assert len(session.s3.tags) == 1
    dist_id, batch = session.cloudfront.invalidations[0]
    assert dist_id == deploy.load_state(site)["distribution_id"]
    assert batch["Paths"]["Items"] == ["/*"]


def test_redeploy_deletes_objects_missing_from_the_folder(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _assert_api_shape(
        "s3",
        "DeleteObjects",
        {
            "Bucket": "cloudease-example",
            "Delete": {"Objects": [{"Key": "assets/app.js"}]},
        },
    )
    site = _site(tmp_path)
    (site / ".cloudease.json").unlink()
    session = FakeSession()
    deploy.deploy(site, session=session, sleep=lambda _seconds: None)
    assert session.s3.deleted_objects == []
    assert session.s3.deleted_buckets == []
    bucket = deploy.load_state(site)["bucket"]
    session.s3.uploads.append(("", bucket, "legacy/old.txt", {}))
    (site / "assets" / "app.js").unlink()
    capsys.readouterr()

    deploy.deploy(site, session=session, sleep=lambda _seconds: None)

    assert len(session.s3.deleted_objects) == 1
    deleted = [
        item["Key"] for item in session.s3.deleted_objects[0]["Delete"]["Objects"]
    ]
    assert deleted == ["assets/app.js", "legacy/old.txt"]
    assert ".cloudease.json" not in deleted
    assert "index.html" not in deleted
    assert "assets/app.css" not in deleted
    assert session.s3.deleted_objects[0]["Bucket"] == bucket
    assert bucket in session.s3.buckets
    assert session.s3.deleted_buckets == []
    assert (site / ".cloudease.json").is_file()
    assert "deleted assets/app.js" in capsys.readouterr().err
    _assert_api_shape("s3", "DeleteObjects", session.s3.deleted_objects[0])


def test_prune_reports_delete_object_errors(tmp_path: Path) -> None:
    site = _site(tmp_path)
    (site / ".cloudease.json").unlink()
    session = FakeSession()
    deploy.deploy(site, session=session, sleep=lambda _seconds: None)
    bucket = deploy.load_state(site)["bucket"]
    session.s3.uploads.append(("", bucket, "legacy/old.txt", {}))
    session.s3.delete_errors = [
        {"Key": "legacy/old.txt", "Code": "AccessDenied", "Message": "no"}
    ]

    with pytest.raises(deploy.DeployError, match="The deploy stopped") as raised:
        deploy.deploy(site, session=session, sleep=lambda _seconds: None)

    message = str(raised.value)
    assert "legacy/old.txt" in message
    assert "stale object" in message
    assert session.cloudfront.updates == []
    assert session.s3.deleted_buckets == []
    assert (site / ".cloudease.json").is_file()


def test_cache_control_splits_html_hashed_names_and_other_files() -> None:
    assert deploy.cache_control(Path("index.html")) == deploy.HTML_CACHE_CONTROL
    assert deploy.cache_control(Path("page.htm")) == deploy.HTML_CACHE_CONTROL
    assert deploy.cache_control(Path("index.a1b2c3d4.html")) == (
        deploy.HTML_CACHE_CONTROL
    )
    assert deploy.cache_control(Path("app.a1b2c3d4.js")) == deploy.HASHED_CACHE_CONTROL
    assert deploy.cache_control(Path("app-a1b2c3d4.js")) == deploy.HASHED_CACHE_CONTROL
    assert deploy.cache_control(Path("A1B2C3D4.css")) == deploy.HASHED_CACHE_CONTROL
    assert deploy.cache_control(Path("chunk.abc123.js")) == deploy.ASSET_CACHE_CONTROL
    assert deploy.cache_control(Path("jquery-3.7.1.min.js")) == (
        deploy.ASSET_CACHE_CONTROL
    )
    assert deploy.cache_control(Path("assets/app.js")) == deploy.ASSET_CACHE_CONTROL


def test_uploads_stay_within_the_worker_limit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    site = _site(tmp_path)
    (site / ".cloudease.json").unlink()
    session = FakeSession()
    monkeypatch.setattr(deploy, "UPLOAD_WORKERS", 2)
    state = {"in_flight": 0, "max": 0}
    gate = threading.Lock()
    original = session.s3.upload_file

    def slow_upload(*args, **kwargs):
        with gate:
            state["in_flight"] += 1
            state["max"] = max(state["max"], state["in_flight"])
        try:
            time.sleep(0.05)
            return original(*args, **kwargs)
        finally:
            with gate:
                state["in_flight"] -= 1

    session.s3.upload_file = slow_upload
    deploy.deploy(site, session=session, sleep=lambda _seconds: None)

    assert 1 < state["max"] <= 2
    uploaded = {key for _path, _bucket, key, _extra in session.s3.uploads}
    assert uploaded == {"index.html", "assets/app.js", "assets/app.css"}


_LOCK_SCRIPT = """
import fcntl, os, sys, time
fd = os.open(sys.argv[1], os.O_CREAT | os.O_RDWR, 0o600)
fcntl.flock(fd, fcntl.LOCK_EX)
print("locked", flush=True)
time.sleep(30)
"""


def _hold_folder_lock(root: Path) -> subprocess.Popen[str]:
    proc = subprocess.Popen(
        [sys.executable, "-c", _LOCK_SCRIPT, str(root / deploy.LOCK_NAME)],
        stdout=subprocess.PIPE,
        text=True,
    )
    assert proc.stdout is not None
    line = proc.stdout.readline()
    if line.strip() != "locked":
        proc.kill()
        proc.wait(timeout=5)
        raise AssertionError(f"lock helper failed: {line!r}")
    return proc


def _release_folder_lock(proc: subprocess.Popen[str]) -> None:
    if proc.poll() is None:
        proc.kill()
    proc.wait(timeout=5)


def test_same_folder_cannot_deploy_twice(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    site = _site(tmp_path).resolve()
    session = FakeSession()
    session.cloudfront.distributions["E1"] = {
        "Id": "E1",
        "DomainName": "d1.cloudfront.net",
        "Status": "Deployed",
        "Config": {"WebACLId": ""},
    }
    deploy.save_state(site, {"distribution_id": "E1", "region": "us-east-1"})
    holder = _hold_folder_lock(site)
    try:
        blocked = FakeSession()
        with pytest.raises(deploy.DeployError, match="already running"):
            deploy.deploy(site, session=blocked, sleep=lambda _seconds: None)
        assert blocked.clients == []
        with pytest.raises(deploy.DeployError, match="already running"):
            deploy.destroy(site, session=blocked, sleep=lambda _seconds: None)
        assert blocked.clients == []
        assert (site / ".cloudease.json").is_file()
        status = deploy.show_status(site, session=session)
        assert "status Deployed" in status
        assert session.clients == [("cloudfront", "us-east-1")]
        assert deploy.main([str(site)]) == 1
    finally:
        _release_folder_lock(holder)

    assert "already running" in capsys.readouterr().err
    (site / ".cloudease.json").unlink()
    deploy.deploy(site, session=session, sleep=lambda _seconds: None)
    uploaded = {key for _path, _bucket, key, _extra in session.s3.uploads}
    assert ".cloudease.lock" not in uploaded
    assert (site / ".cloudease.lock").is_file()


def test_form_shows_a_folder_lock(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    site = _form_site(tmp_path, monkeypatch).resolve()
    (site / "index.html").write_text("<h1>Hi</h1>\n")
    holder = _hold_folder_lock(site)
    try:
        status, page = deploy.form_response("POST", _body({"folder": str(site)}))
    finally:
        _release_folder_lock(holder)
    assert status == 400
    assert "already running for" in page
    assert deploy._DEPLOY_BUSY not in page


def test_saved_bucket_missing_does_not_create_another(tmp_path: Path) -> None:
    site = _site(tmp_path)
    deploy.save_state(
        site,
        {
            "bucket": "cloudease-missing",
            "region": "us-east-1",
            "oac_id": "OACMISSING",
            "distribution_id": "EMISSING",
        },
    )
    session = FakeSession()

    with pytest.raises(deploy.DeployError, match="cloudease-missing"):
        deploy.deploy(site, session=session, sleep=lambda _seconds: None)

    assert session.s3.created == []
    assert session.cloudfront.distributions == {}


def _advancing_clock():
    clock = {"now": 0.0}

    def now() -> float:
        return clock["now"]

    def sleep(seconds: float) -> None:
        clock["now"] += seconds

    return sleep, now


def test_normalize_domain() -> None:
    assert deploy.normalize_domain(" Example.COM. ") == "example.com"
    for bad in ("https://example.com", "example.com/a", "*.example.com", "example", ""):
        with pytest.raises(deploy.DeployError):
            deploy.normalize_domain(bad)


def test_domain_requests_certificate_and_sets_alias(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    site = _site(tmp_path)
    (site / ".cloudease.json").unlink()
    session = FakeSession()
    lines: list[str] = []

    url = deploy.deploy(
        site,
        session=session,
        sleep=lambda _seconds: None,
        domain="example.com",
        progress=lines.append,
    )

    requested = session.acm.requested[0]
    _assert_api_shape("acm", "RequestCertificate", requested)
    assert requested["DomainName"] == "example.com"
    assert requested["ValidationMethod"] == "DNS"
    assert requested["Tags"] == [{"Key": "cloudease", "Value": "true"}]
    assert deploy.load_state(site)["certificate_requested"] == "true"
    assert ("acm", "us-east-1") in session.clients
    dist = next(iter(session.cloudfront.distributions.values()))
    viewer = dist["Config"]["ViewerCertificate"]
    assert viewer["ACMCertificateArn"] == deploy.load_state(site)["certificate_arn"]
    assert viewer["SSLSupportMethod"] == "sni-only"
    assert viewer["MinimumProtocolVersion"] == "TLSv1.2_2021"
    assert "CloudFrontDefaultCertificate" not in viewer
    assert dist["Config"]["Aliases"] == {"Quantity": 1, "Items": ["example.com"]}
    assert session.cloudfront.updates == []
    _assert_api_shape(
        "cloudfront", "CreateDistribution", {"DistributionConfig": dist["Config"]}
    )
    assert url == f"https://{dist['DomainName']}"
    state = deploy.load_state(site)
    assert state["validation_name"] == "_abc.example.com."
    assert state["validation_value"] == "_xyz.acm-validations.aws."
    err = capsys.readouterr().err
    assert deploy.DNS_NOW in err
    assert "_abc.example.com. CNAME _xyz.acm-validations.aws." in err
    assert "You must control DNS" not in err
    assert "Add this CNAME and leave it" not in err
    phrases = [
        "requesting certificate",
        "waiting for certificate",
        deploy.DNS_NOW,
        "_abc.example.com. CNAME _xyz.acm-validations.aws.",
        "certificate example.com status ISSUED",
        "attaching domain",
    ]
    positions = []
    for phrase in phrases:
        found = [index for index, line in enumerate(lines) if line.endswith(phrase)]
        assert found
        positions.append(found[0])
    assert positions == sorted(positions)
    assert all("certificate/cert-" not in line for line in lines)


def test_domain_reuses_certificate(tmp_path: Path) -> None:
    site = _site(tmp_path)
    (site / ".cloudease.json").unlink()
    session = FakeSession()

    deploy.deploy(
        site, session=session, sleep=lambda _seconds: None, domain="example.com"
    )
    deploy.deploy(
        site, session=session, sleep=lambda _seconds: None, domain="example.com"
    )

    assert len(session.acm.requested) == 1
    assert session.cloudfront.updates == []


def test_domain_reuses_existing_issued_certificate(tmp_path: Path) -> None:
    site = _site(tmp_path)
    (site / ".cloudease.json").unlink()
    session = FakeSession()
    issued = "arn:aws:acm:us-east-1:123456789012:certificate/issued"
    pending = "arn:aws:acm:us-east-1:123456789012:certificate/pending"
    session.acm.certs[pending] = _certificate(
        pending, "example.com", "PENDING_VALIDATION"
    )
    session.acm.certs[issued] = _certificate(issued, "example.com", "ISSUED")

    deploy.deploy(
        site, session=session, sleep=lambda _seconds: None, domain="example.com"
    )

    assert session.acm.requested == []
    assert deploy.load_state(site)["certificate_arn"] == issued
    assert "certificate_requested" not in deploy.load_state(site)
    _assert_api_shape("acm", "ListCertificates", session.acm.listed[0])
    dist = next(iter(session.cloudfront.distributions.values()))
    assert dist["Config"]["ViewerCertificate"]["ACMCertificateArn"] == issued


def test_saved_certificate_for_other_domain_is_rejected(tmp_path: Path) -> None:
    site = _site(tmp_path)
    arn = "arn:aws:acm:us-east-1:123456789012:certificate/other"
    deploy.save_state(
        site,
        {
            "region": "us-east-1",
            "domain": "example.com",
            "certificate_arn": arn,
        },
    )
    session = FakeSession()
    session.acm.certs[arn] = _certificate(arn, "other.example.com", "ISSUED")

    with pytest.raises(deploy.DeployError, match="other.example.com"):
        deploy.deploy(
            site, session=session, sleep=lambda _seconds: None, domain="example.com"
        )

    assert session.acm.requested == []
    assert session.cloudfront.distributions == {}


def test_deploy_without_domain_leaves_existing_alias(tmp_path: Path) -> None:
    site = _site(tmp_path)
    (site / ".cloudease.json").unlink()
    session = FakeSession()

    deploy.deploy(
        site, session=session, sleep=lambda _seconds: None, domain="example.com"
    )
    deploy.deploy(site, session=session, sleep=lambda _seconds: None)

    dist = next(iter(session.cloudfront.distributions.values()))
    assert dist["Config"]["Aliases"]["Items"] == ["example.com"]
    assert session.cloudfront.updates == []
    state = deploy.load_state(site)
    assert state["domain"] == "example.com"
    assert state["validation_name"] == "_abc.example.com."
    assert state["validation_value"] == "_xyz.acm-validations.aws."


def test_domain_updates_existing_distribution(tmp_path: Path) -> None:
    site = _site(tmp_path)
    (site / ".cloudease.json").unlink()
    session = FakeSession()

    deploy.deploy(site, session=session, sleep=lambda _seconds: None)
    deploy.deploy(
        site, session=session, sleep=lambda _seconds: None, domain="example.com"
    )

    assert len(session.cloudfront.updates) == 1
    dist_id, etag, config = session.cloudfront.updates[0]
    assert config["Aliases"]["Items"] == ["example.com"]
    assert "CloudFrontDefaultCertificate" not in config["ViewerCertificate"]
    _assert_api_shape(
        "cloudfront",
        "UpdateDistribution",
        {"DistributionConfig": config, "Id": dist_id, "IfMatch": etag},
    )


def test_pending_certificate_does_not_attach_alias(tmp_path: Path) -> None:
    site = _site(tmp_path)
    (site / ".cloudease.json").unlink()
    session = FakeSession()
    session.acm.next_status = "PENDING_VALIDATION"
    sleep, now = _advancing_clock()
    lines: list[str] = []

    with pytest.raises(deploy.DeployError, match="Add the DNS record, then Redeploy"):
        deploy.deploy(
            site,
            session=session,
            sleep=sleep,
            now=now,
            domain="example.com",
            progress=lines.append,
        )

    assert len(session.acm.requested) == 1
    assert session.cloudfront.distributions == {}
    saved = deploy.load_state(site)
    assert "certificate_arn" in saved
    assert saved["validation_name"] == "_abc.example.com."
    assert saved["validation_value"] == "_xyz.acm-validations.aws."
    assert any(line.endswith(deploy.DNS_NOW) for line in lines)
    assert any(
        line.endswith("_abc.example.com. CNAME _xyz.acm-validations.aws.")
        for line in lines
    )

    with pytest.raises(deploy.DeployError, match="Add the DNS record, then Redeploy"):
        deploy.deploy(site, session=session, sleep=sleep, now=now, domain="example.com")

    assert len(session.acm.requested) == 1
    assert session.cloudfront.distributions == {}


def test_validation_records_include_every_acm_resource_record() -> None:
    certificate = {
        "DomainValidationOptions": [
            {
                "ResourceRecord": {
                    "Name": "_a.example.com.",
                    "Type": "CNAME",
                    "Value": "_a.acm-validations.aws.",
                }
            },
            {
                "ResourceRecord": {
                    "Name": "_b.example.com.",
                    "Type": "CNAME",
                    "Value": "_b.acm-validations.aws.",
                }
            },
            {"ResourceRecord": {"Name": "skip.example.com.", "Type": "EMAIL"}},
        ]
    }
    assert deploy._validation_records(certificate) == [
        ("_a.example.com.", "CNAME", "_a.acm-validations.aws."),
        ("_b.example.com.", "CNAME", "_b.acm-validations.aws."),
    ]
    lines = [
        "2026-12-10T00:00:00Z " + deploy.DNS_NOW,
        "2026-12-10T00:00:00Z _a.example.com. CNAME _a.acm-validations.aws.",
        "2026-12-10T00:00:01Z _b.example.com. CNAME _b.acm-validations.aws.",
        "2026-12-10T00:00:02Z certificate example.com status PENDING_VALIDATION",
        "2026-12-10T00:00:03Z updating S3 bucket",
    ]
    assert deploy.validation_records_for(lines, {}) == [
        ("_a.example.com.", "CNAME", "_a.acm-validations.aws."),
        ("_b.example.com.", "CNAME", "_b.acm-validations.aws."),
    ]
    saved = {
        "validation_name": "_a.example.com.",
        "validation_value": "_a.acm-validations.aws.",
    }
    assert deploy.validation_records_for(["uploading files (1)"], saved) == []
    assert deploy.validation_records_for(
        ["uploading files (1)"], saved, domain_job=True
    ) == [("_a.example.com.", "CNAME", "_a.acm-validations.aws.")]


def test_deploy_errors_do_not_tell_the_customer_to_use_the_cli() -> None:
    text = Path(__file__).resolve().parents[1].joinpath("deploy.py").read_text()
    assert "Delete .cloudease.json" not in text
    assert "run the same command again" not in text
    assert "This folder is already deployed" not in text
    assert deploy._START_OVER == "Destroy and redeploy."
    assert deploy._DIFFERENT_DOMAIN == "Destroy and redeploy to use a different domain."
    assert deploy._RETRY_DNS == "Add the DNS record, then Redeploy."


def test_saved_certificate_missing_does_not_request_another(tmp_path: Path) -> None:
    site = _site(tmp_path)
    deploy.save_state(
        site,
        {
            "region": "us-east-1",
            "domain": "example.com",
            "certificate_arn": "arn:aws:acm:us-east-1:123456789012:certificate/gone",
        },
    )
    session = FakeSession()

    with pytest.raises(deploy.DeployError, match="certificate"):
        deploy.deploy(
            site, session=session, sleep=lambda _seconds: None, domain="example.com"
        )

    assert session.acm.requested == []
    assert session.cloudfront.distributions == {}


def test_different_domain_is_rejected(tmp_path: Path) -> None:
    site = _site(tmp_path)
    deploy.save_state(site, {"region": "us-east-1", "domain": "example.com"})
    session = FakeSession()

    with pytest.raises(deploy.DeployError, match="example.com"):
        deploy.deploy(
            site,
            session=session,
            sleep=lambda _seconds: None,
            domain="www.example.com",
        )

    assert session.clients == []
    assert session.acm.requested == []


def test_waf_and_domain_update_distribution_once(tmp_path: Path) -> None:
    site = _site(tmp_path)
    (site / ".cloudease.json").unlink()
    session = FakeSession()

    deploy.deploy(site, session=session, sleep=lambda _seconds: None, waf=False)
    deploy.deploy(
        site,
        session=session,
        sleep=lambda _seconds: None,
        waf=True,
        domain="example.com",
    )

    assert len(session.cloudfront.updates) == 1
    _dist_id, _etag, config = session.cloudfront.updates[0]
    assert config["WebACLId"]
    assert config["Aliases"]["Items"] == ["example.com"]
    assert config["ViewerCertificate"]["SSLSupportMethod"] == "sni-only"


def test_main_prints_custom_domain(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    site = _site(tmp_path)
    seen: dict[str, object] = {}

    def fake_deploy(
        folder: Path,
        session=None,
        sleep=None,
        now=None,
        waf: bool = False,
        domain: str | None = None,
        role_arn: str | None = None,
        external_id: str | None = None,
    ) -> str:
        seen["waf"] = waf
        seen["domain"] = domain
        return "https://d111.cloudfront.net"

    monkeypatch.setattr(deploy, "deploy", fake_deploy)

    assert deploy.main(["--domain=Example.COM.", "--waf", str(site)]) == 0
    assert seen["domain"] == "example.com"
    assert seen["waf"] is True
    assert capsys.readouterr().out.splitlines() == [
        "https://d111.cloudfront.net",
        "DNS checklist for example.com",
        "Validation CNAME was not returned.",
        "Site record. Use a CNAME, or an ALIAS or ANAME at the zone apex.",
        "example.com CNAME d111.cloudfront.net",
        "WAF attached: AWSManagedRulesCommonRuleSet",
        deploy.monthly_cost_line(waf=True),
    ]


def test_domain_success_prints_saved_validation_cname(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    site = _site(tmp_path)
    (site / ".cloudease.json").unlink()
    session = FakeSession()
    url = deploy.deploy(
        site, session=session, sleep=lambda _seconds: None, domain="example.com"
    )
    state = deploy.load_state(site)
    host = url.removeprefix("https://")
    checklist = deploy.dns_checklist(
        "example.com",
        host,
        state["validation_name"],
        state["validation_value"],
    )
    assert checklist == (
        "DNS checklist for example.com\n"
        "Validation CNAME. Leave this record in place so ACM can renew "
        "the certificate.\n"
        "_abc.example.com. CNAME _xyz.acm-validations.aws.\n"
        "Site record. Use a CNAME, or an ALIAS or ANAME at the zone apex.\n"
        f"example.com CNAME {host}"
    )
    capsys.readouterr()
    deploy.report_success(url, "example.com", waf=True, folder=site)
    lines = capsys.readouterr().out.splitlines()
    assert lines[0] == url
    assert "\n".join(lines[1:6]) == checklist
    assert lines[6:] == [
        "WAF attached: AWSManagedRulesCommonRuleSet",
        deploy.monthly_cost_line(waf=True),
    ]


def test_create_bucket_sets_location_outside_us_east_1(tmp_path: Path) -> None:
    site = _site(tmp_path)
    (site / ".cloudease.json").unlink()
    session = FakeSession(region_name="eu-west-1")

    deploy.deploy(site, session=session, sleep=lambda _seconds: None)

    assert session.s3.created[0]["CreateBucketConfiguration"] == {
        "LocationConstraint": "eu-west-1"
    }
    assert session.clients[0] == ("s3", "eu-west-1")


def test_form_get_shows_fields() -> None:
    status, page = deploy.form_response("GET", "")
    assert status == 200
    assert 'name="folder"' in page
    assert 'name="waf" value="1" checked' in page
    assert "Enable WAF" in page
    assert 'type="checkbox"' in page
    assert 'name="domain" value=""' in page
    assert 'name="role_arn" value=""' in page
    assert 'name="external_id" value=""' in page
    assert 'autocomplete="off"' in page
    # CodeQL [py/incomplete-url-substring-sanitization] -- test, not a URL check.
    assert "example.com" not in page
    assert "placeholder" not in page


def _form_site(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    site = tmp_path / "site"
    site.mkdir()
    monkeypatch.setattr(deploy.Path, "home", lambda: tmp_path)
    return site


def test_form_post_calls_deploy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    site = _form_site(tmp_path, monkeypatch)
    seen: dict[str, object] = {}

    def fake_deploy(folder: Path, **kwargs: object) -> str:
        seen["folder"] = folder
        seen["waf"] = kwargs["waf"]
        seen["domain"] = kwargs["domain"]
        seen["role_arn"] = kwargs["role_arn"]
        seen["external_id"] = kwargs["external_id"]
        print("<script>alert(1)</script>")
        return "https://d111.cloudfront.net"

    monkeypatch.setattr(deploy, "deploy", fake_deploy)
    status, page = deploy.form_response(
        "POST",
        _body({"folder": str(site), "waf": "1", "domain": "example.com"}),
    )
    folder = os.path.realpath(site)
    assert status == 200
    assert seen["folder"] == Path(folder)
    assert seen["waf"] is True
    assert seen["domain"] == "example.com"
    assert seen["role_arn"] is None
    assert seen["external_id"] is None
    pre = page.split("<pre>", 1)[1].split("</pre>", 1)[0]
    assert pre.splitlines()[1] == "https://d111.cloudfront.net"
    assert page.split('id="url">', 1)[1].split("</p>", 1)[0] == (
        "https://d111.cloudfront.net"
    )
    assert page.split('id="cost">', 1)[1].split("</p>", 1)[
        0
    ] == deploy.monthly_cost_line(waf=True)
    assert page.split('id="dns">', 1)[1].split("</pre>", 1)[0] == deploy.dns_checklist(
        "example.com", "d111.cloudfront.net"
    )
    assert "<script>" not in page
    assert "&lt;script&gt;" in page
    assert f'value="{site}"' in page
    assert "checked" in page
    assert 'value="example.com"' in page


def test_form_unchecked_skips_waf(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    site = _form_site(tmp_path, monkeypatch)
    seen: dict[str, object] = {}

    def fake_deploy(_folder: Path, **kwargs: object) -> str:
        seen["waf"] = kwargs["waf"]
        print("uploaded")
        return "https://d111.cloudfront.net"

    monkeypatch.setattr(deploy, "deploy", fake_deploy)
    status, page = deploy.form_response("POST", _body({"folder": str(site)}))
    assert status == 200
    assert seen["waf"] is False
    assert 'name="waf" value="1"' in page
    assert 'name="waf" value="1" checked' not in page
    assert (
        page.split('id="cost">', 1)[1].split("</p>", 1)[0] == deploy.monthly_cost_line()
    )
    assert 'id="dns"' not in page


def test_form_shows_the_dns_checklist(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    site = _form_site(tmp_path, monkeypatch)
    deploy.save_state(
        site,
        {
            "validation_name": "_abc.example.com.",
            "validation_value": "_xyz.acm-validations.aws.",
        },
    )

    def fake_deploy(_folder: Path, **_kwargs: object) -> str:
        return "https://d111.cloudfront.net"

    monkeypatch.setattr(deploy, "deploy", fake_deploy)
    status, page = deploy.form_response(
        "POST",
        _body({"folder": str(site), "waf": "1", "domain": "example.com"}),
    )
    checklist = deploy.dns_checklist(
        "example.com",
        "d111.cloudfront.net",
        "_abc.example.com.",
        "_xyz.acm-validations.aws.",
    )
    assert status == 200
    assert page.split('id="dns">', 1)[1].split("</pre>", 1)[0] == checklist


def test_form_post_passes_role(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    site = _form_site(tmp_path, monkeypatch)
    seen: dict[str, object] = {}
    role = "arn:aws:iam::123456789012:role/CloudEaseDeploy"

    def fake_deploy(folder: Path, **kwargs: object) -> str:
        seen["folder"] = folder
        seen["role_arn"] = kwargs["role_arn"]
        seen["external_id"] = kwargs["external_id"]
        print("uploaded index.html")
        return "https://d111.cloudfront.net"

    monkeypatch.setattr(deploy, "deploy", fake_deploy)
    status, page = deploy.form_response(
        "POST",
        _body(
            {
                "folder": str(site),
                "role_arn": f"  {role}  ",
                "external_id": "ext<id",
            }
        ),
    )
    assert status == 200
    assert seen["folder"] == Path(os.path.realpath(site))
    assert seen["role_arn"] == role
    assert seen["external_id"] == "ext<id"
    assert f'name="role_arn" value="{role}"' in page
    assert 'name="external_id" value="ext&lt;id"' in page
    pre = page.split("<pre>", 1)[1].split("</pre>", 1)[0]
    assert "uploaded index.html" in pre
    assert page.split('id="url">', 1)[1].split("</p>", 1)[0] == (
        "https://d111.cloudfront.net"
    )
    assert (
        page.split('id="cost">', 1)[1].split("</p>", 1)[0] == deploy.monthly_cost_line()
    )


def test_form_rejects_bad_role_and_external_id_alone(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    site = _form_site(tmp_path, monkeypatch)

    def fake_deploy(_folder: Path, **_kwargs: object) -> str:
        raise AssertionError("deploy should not be called")

    monkeypatch.setattr(deploy, "deploy", fake_deploy)
    status, page = deploy.form_response(
        "POST",
        _body({"folder": str(site), "role_arn": "not-an-arn", "external_id": "ext"}),
    )
    assert status == 400
    assert "Role ARN" in page
    assert 'value="not-an-arn"' in page
    assert 'value="ext"' in page

    status, page = deploy.form_response(
        "POST",
        _body({"folder": str(site), "external_id": "ext"}),
    )
    assert status == 400
    assert "External ID requires a role ARN." in page


def test_form_rejects_folder_outside_home(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(deploy.Path, "home", lambda: tmp_path)
    outside = tmp_path.parent / f"outside-{tmp_path.name}"
    outside.mkdir()

    def fake_deploy(_folder: Path, **_kwargs: object) -> str:
        raise AssertionError("deploy should not be called")

    monkeypatch.setattr(deploy, "deploy", fake_deploy)
    status, page = deploy.form_response("POST", _body({"folder": str(outside)}))
    assert status == 400
    assert "home directory" in page
    assert f"Entered: {outside}" in page
    assert f"Resolved to: {os.path.realpath(outside)}" in page
    assert f"Home directory: {os.path.realpath(tmp_path)}" in page


def test_form_rejects_parent_traversal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    site = _form_site(tmp_path, monkeypatch)
    traversed = site / ".." / ".."

    def fake_deploy(_folder: Path, **_kwargs: object) -> str:
        raise AssertionError("deploy should not be called")

    monkeypatch.setattr(deploy, "deploy", fake_deploy)
    status, page = deploy.form_response("POST", _body({"folder": str(traversed)}))
    assert status == 400
    assert "home directory" in page
    assert f"Resolved to: {os.path.realpath(traversed)}" in page


def test_form_post_without_folder_does_not_deploy(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def fake_deploy(_folder: Path, **_kwargs: object) -> str:
        raise AssertionError("deploy should not be called")

    monkeypatch.setattr(deploy, "deploy", fake_deploy)
    status, page = deploy.form_response("POST", _body({"folder": "  "}))
    assert status == 400
    assert "Folder is required." in page


def test_form_rejects_missing_folder(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _form_site(tmp_path, monkeypatch)
    missing = tmp_path / "missing"

    def fake_deploy(_folder: Path, **_kwargs: object) -> str:
        raise AssertionError("deploy should not be called")

    monkeypatch.setattr(deploy, "deploy", fake_deploy)
    status, page = deploy.form_response("POST", _body({"folder": str(missing)}))
    assert status == 400
    assert f"No such folder: {os.path.realpath(missing)}" in page
    assert f"Entered: {missing}" in page


def test_form_rejects_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _form_site(tmp_path, monkeypatch)
    target = tmp_path / "index.html"
    target.write_text("hi")

    def fake_deploy(_folder: Path, **_kwargs: object) -> str:
        raise AssertionError("deploy should not be called")

    monkeypatch.setattr(deploy, "deploy", fake_deploy)
    status, page = deploy.form_response("POST", _body({"folder": str(target)}))
    assert status == 400
    assert f"Not a directory: {os.path.realpath(target)} is a file." in page
    assert f"Entered: {target}" in page


def test_form_explains_unresolvable_folder(monkeypatch: pytest.MonkeyPatch) -> None:
    def no_home() -> Path:
        raise RuntimeError("no home")

    monkeypatch.setattr(deploy.Path, "home", no_home)

    def fake_deploy(_folder: Path, **_kwargs: object) -> str:
        raise AssertionError("deploy should not be called")

    monkeypatch.setattr(deploy, "deploy", fake_deploy)
    status, page = deploy.form_response("POST", _body({"folder": "site"}))
    assert status == 400
    assert "Could not resolve" in page
    assert "site" in page
    assert "no home" in page


def test_form_second_post_is_accepted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    site = _form_site(tmp_path, monkeypatch)
    calls = {"n": 0}

    def fake_deploy(_folder: Path, **_kwargs: object) -> str:
        calls["n"] += 1
        return "https://d111.cloudfront.net"

    monkeypatch.setattr(deploy, "deploy", fake_deploy)
    body = _body({"folder": str(site)})
    first, _page = deploy.form_response("POST", body)
    second, page = deploy.form_response("POST", body)
    assert first == 200
    assert second == 200
    assert calls["n"] == 2
    assert "already running" not in page


def test_form_rejects_overlapping_deploy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    site = _form_site(tmp_path, monkeypatch)

    def fake_deploy(_folder: Path, **_kwargs: object) -> str:
        raise AssertionError("deploy should not be called")

    monkeypatch.setattr(deploy, "deploy", fake_deploy)
    assert deploy._deploy_lock.acquire(blocking=False)
    try:
        status, page = deploy.form_response("POST", _body({"folder": str(site)}))
    finally:
        deploy._deploy_lock.release()
    assert status == 409
    assert "A deploy is already running in this process." in page
    assert "does not cancel it." in page


def test_form_http_round_trip(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    site = _form_site(tmp_path, monkeypatch)
    folder = os.path.realpath(site)

    def fake_deploy(folder: Path, **_kwargs: object) -> str:
        return f"ran {folder}"

    monkeypatch.setattr(deploy, "deploy", fake_deploy)
    server = deploy.make_server("127.0.0.1", 0)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    host, port = server.server_address[:2]
    try:
        with urlopen(f"http://{host}:{port}/") as response:
            page = response.read().decode()
            assert response.status == 200
        assert 'name="folder"' in page
        data = _body({"folder": str(site), "domain": "example.com"}).encode()
        with urlopen(f"http://{host}:{port}/", data=data) as response:
            body = response.read().decode()
            assert response.status == 200
        pre = body.split("<pre>", 1)[1].split("</pre>", 1)[0]
        assert pre.splitlines()[0] == f"ran {folder}"
        assert 'value="example.com"' in body
        try:
            urlopen(f"http://{host}:{port}/", data=_body({"folder": ""}).encode())
        except HTTPError as exc:
            assert exc.code == 400
        else:
            raise AssertionError("empty folder should fail")
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def test_form_bad_content_length_keeps_serving() -> None:
    server = deploy.make_server("127.0.0.1", 0)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    host, port = server.server_address[:2]
    try:
        conn = http.client.HTTPConnection(host, port, timeout=5)
        conn.request("POST", "/", body=b"x", headers={"Content-Length": "nope"})
        response = conn.getresponse()
        page = response.read().decode()
        assert response.status == 400
        assert "valid length" in page
        conn.close()
        conn = http.client.HTTPConnection(host, port, timeout=5)
        conn.request("GET", "/")
        follow = conn.getresponse()
        assert follow.status == 200
        follow.read()
        conn.close()
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def test_form_refuses_a_second_server() -> None:
    first = deploy.make_server("127.0.0.1", 0)
    port = first.server_address[1]
    try:
        assert first.daemon_threads is True
        assert first.allow_reuse_address is False
        with pytest.raises(OSError):
            deploy.make_server("127.0.0.1", port)
    finally:
        first.server_close()


def test_main_explains_port_in_use(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def fail(_host: str = "127.0.0.1", _port: int = 8765) -> None:
        raise OSError(errno.EADDRINUSE, "Address already in use")

    monkeypatch.setattr(deploy, "serve_ui", fail)
    assert deploy.main(["--ui"]) == 1
    err = capsys.readouterr().err
    assert "already in use" in err
    assert "Stop the other" in err


def test_destroy_removes_the_stack(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    site = _site(tmp_path)
    (site / ".cloudease.json").unlink()
    session = FakeSession()
    deploy.deploy(site, session=session, sleep=lambda _seconds: None)
    state = deploy.load_state(site)
    bucket = state["bucket"]
    dist_id = state["distribution_id"]
    oac_id = state["oac_id"]
    capsys.readouterr()
    lines: list[str] = []

    deploy.destroy(
        site,
        session=session,
        sleep=lambda _seconds: None,
        progress=lines.append,
    )

    update_id, update_etag, config = session.cloudfront.updates[-1]
    assert update_id == dist_id
    assert update_etag == "etag-1"
    assert config["Enabled"] is False
    assert config["WebACLId"] == ""
    assert session.cloudfront.deleted == [(dist_id, "etag-2")]
    assert session.cloudfront.distributions == {}
    assert session.waf.deleted[0]["Name"] == state["web_acl_name"]
    assert session.waf.deleted[0]["Id"] == state["web_acl_id"]
    assert session.waf.deleted[0]["Scope"] == "CLOUDFRONT"
    assert session.waf.deleted[0]["LockToken"] == "lock-1"
    assert session.waf.acls == {}
    assert session.cloudfront.deleted_oacs == [(oac_id, "oac-etag")]
    keys = [item["Key"] for item in session.s3.deleted_objects[0]["Delete"]["Objects"]]
    assert keys == ["assets/app.css", "assets/app.js", "index.html"]
    assert session.s3.deleted_buckets == [bucket]
    assert bucket not in session.s3.buckets
    assert not (site / ".cloudease.json").exists()
    assert (site / "index.html").is_file()
    captured = capsys.readouterr()
    assert captured.out.strip() == f"Removed the deployment for {site.resolve()}."
    phrases = [
        "waiting for distribution status",
        "disabling distribution",
        "waiting for distribution disabled",
        "deleting distribution",
        "deleting web ACL",
        "emptying and deleting bucket",
    ]
    positions = []
    for phrase in phrases:
        found = [index for index, line in enumerate(lines) if line.endswith(phrase)]
        assert found
        positions.append(found[0])
        assert re.search(
            rf"^\d{{4}}-\d{{2}}-\d{{2}}T\d{{2}}:\d{{2}}:\d{{2}}Z {re.escape(phrase)}$",
            captured.err,
            re.MULTILINE,
        )
    assert positions == sorted(positions)
    _assert_api_shape(
        "cloudfront",
        "UpdateDistribution",
        {"DistributionConfig": config, "Id": dist_id, "IfMatch": "etag-1"},
    )
    _assert_api_shape(
        "cloudfront",
        "DeleteDistribution",
        {"Id": dist_id, "IfMatch": "etag-2"},
    )
    _assert_api_shape("wafv2", "DeleteWebACL", session.waf.deleted[0])
    _assert_api_shape(
        "cloudfront",
        "DeleteOriginAccessControl",
        {"Id": oac_id, "IfMatch": "oac-etag"},
    )
    _assert_api_shape("s3", "ListObjectVersions", {"Bucket": bucket})
    _assert_api_shape("s3", "DeleteObjects", session.s3.deleted_objects[0])
    _assert_api_shape("s3", "DeleteBucket", {"Bucket": bucket})

    again = FakeSession()
    with pytest.raises(deploy.DeployError, match="No deployment state"):
        deploy.destroy(site, session=again, sleep=lambda _seconds: None)
    assert again.clients == []


def test_destroy_deletes_the_saved_certificate(tmp_path: Path) -> None:
    site = _site(tmp_path)
    (site / ".cloudease.json").unlink()
    session = FakeSession()
    deploy.deploy(
        site, session=session, sleep=lambda _seconds: None, domain="example.com"
    )
    arn = deploy.load_state(site)["certificate_arn"]

    deploy.destroy(site, session=session, sleep=lambda _seconds: None)

    assert session.acm.deleted == [arn]
    assert arn not in session.acm.certs
    assert not (site / ".cloudease.json").exists()
    _assert_api_shape("acm", "DeleteCertificate", {"CertificateArn": arn})


def test_destroy_skips_resources_that_are_already_gone(tmp_path: Path) -> None:
    site = _site(tmp_path)
    (site / ".cloudease.json").unlink()
    session = FakeSession()
    deploy.deploy(
        site, session=session, sleep=lambda _seconds: None, domain="example.com"
    )
    session.cloudfront.distributions.clear()
    session.cloudfront.oacs.clear()
    session.waf.acls.clear()
    session.acm.certs.clear()
    session.s3.buckets.clear()

    deploy.destroy(site, session=session, sleep=lambda _seconds: None)

    assert session.cloudfront.deleted == []
    assert session.cloudfront.deleted_oacs == []
    assert session.waf.deleted == []
    assert session.acm.deleted == []
    assert session.s3.deleted_buckets == []
    assert not (site / ".cloudease.json").exists()


def test_destroy_keeps_state_when_the_certificate_is_in_use(tmp_path: Path) -> None:
    site = _site(tmp_path)
    (site / ".cloudease.json").unlink()
    session = FakeSession()
    deploy.deploy(
        site, session=session, sleep=lambda _seconds: None, domain="example.com"
    )
    session.acm.in_use = True

    with pytest.raises(ClientError):
        deploy.destroy(site, session=session, sleep=lambda _seconds: None)

    assert (site / ".cloudease.json").is_file()
    assert session.acm.deleted == []
    assert (site / "index.html").is_file()


def test_destroy_skips_disable_when_the_distribution_is_off(tmp_path: Path) -> None:
    site = _site(tmp_path)
    (site / ".cloudease.json").unlink()
    session = FakeSession()
    deploy.deploy(site, session=session, sleep=lambda _seconds: None)
    dist = next(iter(session.cloudfront.distributions.values()))
    dist["Config"]["Enabled"] = False
    dist["Config"]["WebACLId"] = ""
    session.cloudfront.updates.clear()
    lines: list[str] = []

    deploy.destroy(
        site,
        session=session,
        sleep=lambda _seconds: None,
        progress=lines.append,
    )

    assert session.cloudfront.updates == []
    assert any(line.endswith("deleting distribution") for line in lines)
    assert not any(line.endswith("disabling distribution") for line in lines)
    assert not any(line.endswith("waiting for distribution disabled") for line in lines)
    assert session.cloudfront.deleted[0][1] == "etag-1"
    assert not (site / ".cloudease.json").exists()


def test_destroy_with_only_a_bucket_calls_s3(tmp_path: Path) -> None:
    site = tmp_path / "site"
    site.mkdir()
    (site / ".cloudease.json").write_text(
        '{"bucket": "cloudease-abcd", "region": "us-east-1"}\n'
    )
    session = FakeSession()
    session.s3.buckets.add("cloudease-abcd")

    deploy.destroy(site, session=session, sleep=lambda _seconds: None)

    assert [name for name, _region in session.clients] == ["s3"]
    assert session.s3.deleted_buckets == ["cloudease-abcd"]
    assert session.s3.deleted_objects == []
    assert not (site / ".cloudease.json").exists()


def test_destroy_refuses_a_bucket_outside_the_prefix(tmp_path: Path) -> None:
    site = tmp_path / "site"
    site.mkdir()
    (site / "index.html").write_text("hi\n")
    deploy.save_state(
        site,
        {
            "bucket": "other-bucket",
            "region": "us-east-1",
            "distribution_id": "E1",
            "certificate_arn": "arn:aws:acm:us-east-1:123456789012:certificate/old",
            "certificate_requested": "true",
        },
    )
    session = FakeSession()

    with pytest.raises(deploy.DeployError, match="cloudease-"):
        deploy.destroy(site, session=session, sleep=lambda _seconds: None)

    assert session.clients == []
    assert session.cloudfront.deleted == []
    assert session.acm.deleted == []
    assert session.s3.deleted_buckets == []
    assert (site / ".cloudease.json").is_file()


def test_destroy_deletes_object_versions(
    tmp_path: Path,
) -> None:
    site = _site(tmp_path)
    (site / ".cloudease.json").unlink()
    session = FakeSession()
    deploy.deploy(site, session=session, sleep=lambda _seconds: None)
    bucket = deploy.load_state(site)["bucket"]
    session.s3.extra_versions = [
        {"Bucket": bucket, "Key": "old.txt", "VersionId": "v1"},
        {
            "Bucket": bucket,
            "Key": "old.txt",
            "VersionId": "v2",
            "DeleteMarker": True,
        },
    ]
    session.s3.deleted_objects.clear()

    deploy.destroy(site, session=session, sleep=lambda _seconds: None)

    objects = session.s3.deleted_objects[0]["Delete"]["Objects"]
    pairs = {(item["Key"], item["VersionId"]) for item in objects}
    assert ("index.html", "null") in pairs
    assert ("old.txt", "v1") in pairs
    assert ("old.txt", "v2") in pairs
    assert session.s3.deleted_buckets == [bucket]
    assert not (site / ".cloudease.json").exists()
    _assert_api_shape("s3", "DeleteObjects", session.s3.deleted_objects[0])


def test_destroy_stops_when_object_delete_reports_an_error(tmp_path: Path) -> None:
    site = _site(tmp_path)
    (site / ".cloudease.json").unlink()
    session = FakeSession()
    deploy.deploy(site, session=session, sleep=lambda _seconds: None)
    session.s3.delete_errors = [
        {"Key": "index.html", "Code": "AccessDenied", "Message": "no"}
    ]

    with pytest.raises(deploy.DeployError, match="index.html"):
        deploy.destroy(site, session=session, sleep=lambda _seconds: None)

    assert session.s3.deleted_buckets == []
    assert (site / ".cloudease.json").is_file()


def test_destroy_leaves_a_reused_certificate(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    site = _site(tmp_path)
    (site / ".cloudease.json").unlink()
    session = FakeSession()
    issued = "arn:aws:acm:us-east-1:123456789012:certificate/issued"
    session.acm.certs[issued] = _certificate(issued, "example.com", "ISSUED")
    deploy.deploy(
        site, session=session, sleep=lambda _seconds: None, domain="example.com"
    )
    assert "certificate_requested" not in deploy.load_state(site)
    capsys.readouterr()

    deploy.destroy(site, session=session, sleep=lambda _seconds: None)

    assert session.acm.deleted == []
    assert issued in session.acm.certs
    assert "did not request" in capsys.readouterr().err
    assert not (site / ".cloudease.json").exists()


def test_destroy_leaves_a_certificate_without_the_flag(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    site = tmp_path / "site"
    site.mkdir()
    (site / "index.html").write_text("hi\n")
    arn = "arn:aws:acm:us-east-1:123456789012:certificate/old"
    deploy.save_state(
        site,
        {
            "region": "us-east-1",
            "bucket": "cloudease-old",
            "certificate_arn": arn,
        },
    )
    session = FakeSession()
    session.s3.buckets.add("cloudease-old")
    session.acm.certs[arn] = _certificate(arn, "example.com", "ISSUED")

    deploy.destroy(site, session=session, sleep=lambda _seconds: None)

    assert session.acm.deleted == []
    assert [name for name, _region in session.clients] == ["s3"]
    assert "did not request" in capsys.readouterr().err
    assert not (site / ".cloudease.json").exists()


def test_destroy_uses_assumed_session(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    site = _site(tmp_path)
    (site / ".cloudease.json").unlink()
    caller = FakeSession()
    assumed = FakeSession()
    deploy.deploy(site, session=assumed, sleep=lambda _seconds: None)
    seen: dict[str, object] = {}

    def fake_assume(session, role_arn, external_id, region):
        seen["session"] = session
        seen["role_arn"] = role_arn
        seen["external_id"] = external_id
        seen["region"] = region
        return assumed

    monkeypatch.setattr(deploy, "assume_role", fake_assume)
    deploy.destroy(
        site,
        session=caller,
        sleep=lambda _seconds: None,
        role_arn=_ROLE_ARN,
        external_id="ext-id",
    )

    assert seen["session"] is caller
    assert seen["role_arn"] == _ROLE_ARN
    assert seen["external_id"] == "ext-id"
    assert seen["region"] == "us-east-1"
    assert assumed.s3.deleted_buckets
    assert caller.s3.deleted_buckets == []
    assert not (site / ".cloudease.json").exists()


def test_main_destroy_does_not_open_the_account_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    site = tmp_path / "notes"
    site.mkdir()
    calls: list[Path] = []

    def boom() -> Path:
        raise AssertionError("account file should stay closed")

    def fake_destroy(folder: Path, **_kwargs: object) -> None:
        calls.append(folder)
        print(f"Removed the deployment for {folder}.")

    monkeypatch.setattr(deploy, "default_db_path", boom)
    monkeypatch.setattr(deploy, "destroy", fake_destroy)
    assert deploy.main(["--destroy", str(site)]) == 2
    assert calls == []
    assert "--yes" in capsys.readouterr().err

    assert deploy.main(["--destroy", "--yes", str(site)]) == 0
    assert calls == [Path(str(site))]
    assert f"Removed the deployment for {site}." in capsys.readouterr().out

    def fail_destroy(_folder: Path, **_kwargs: object) -> None:
        raise deploy.DeployError("still in use")

    monkeypatch.setattr(deploy, "destroy", fail_destroy)
    assert deploy.main(["--destroy", "--yes", str(site)]) == 1
    assert "still in use" in capsys.readouterr().err
