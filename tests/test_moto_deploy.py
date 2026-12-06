"""Opt-in deploy and destroy against moto. Not part of the default test run.

Set CLOUDEASE_MOTO=1 and install the moto dependency group. These tests use
moto's local AWS mock. They do not call live AWS. Domain and ACM stay on the
FakeSession tests.

botocore's CreateDistribution input does not accept Tags. Deploy still passes
Tags. This file translates that one call to CreateDistributionWithTags so the
rest of deploy and destroy run against moto. It does not change deploy.py.
"""

import os
from pathlib import Path

import pytest

import deploy

pytestmark = pytest.mark.skipif(
    os.environ.get("CLOUDEASE_MOTO") != "1",
    reason="Set CLOUDEASE_MOTO=1 to run the moto deploy and destroy tests.",
)


class _CloudFrontCreate:
    """Translate the Tags argument botocore rejects on CreateDistribution."""

    def __init__(self, raw) -> None:
        self._raw = raw

    def __getattr__(self, name: str):
        return getattr(self._raw, name)

    def create_distribution(self, DistributionConfig: dict, Tags: dict | None = None):
        if not Tags:
            return self._raw.create_distribution(DistributionConfig=DistributionConfig)
        return self._raw.create_distribution_with_tags(
            DistributionConfigWithTags={
                "DistributionConfig": DistributionConfig,
                "Tags": Tags,
            }
        )


def _clock():
    clock = {"now": 0.0}

    def now() -> float:
        return clock["now"]

    def sleep(seconds: float) -> None:
        clock["now"] += seconds

    return sleep, now


def _site(tmp_path: Path) -> Path:
    site = tmp_path / "site"
    site.mkdir()
    (site / "index.html").write_text("<h1>Hi</h1>\n")
    return site


def test_moto_deploy_redeploy_and_destroy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    moto = pytest.importorskip("moto")
    original_client = deploy.boto3.Session.client

    def client(self, service_name: str, region_name: str | None = None, config=None):
        raw = original_client(
            self, service_name, region_name=region_name, config=config
        )
        if service_name == "cloudfront":
            return _CloudFrontCreate(raw)
        return raw

    monkeypatch.setattr(deploy.boto3.Session, "client", client)
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "testing")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testing")
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-1")
    monkeypatch.delenv("AWS_PROFILE", raising=False)
    monkeypatch.delenv("AWS_SESSION_TOKEN", raising=False)
    site = _site(tmp_path)
    sleep, now = _clock()
    with moto.mock_aws():
        first = deploy.deploy(site, sleep=sleep, now=now)
        state = deploy.load_state(site)
        cloudfront = deploy.boto3.client("cloudfront", region_name="us-east-1")
        described = cloudfront.get_distribution(Id=state["distribution_id"])
        domain = described["Distribution"]["DomainName"]
        assert first == f"https://{domain}"
        second = deploy.deploy(site, sleep=sleep, now=now)
        assert second == first
        deploy.destroy(site, sleep=sleep, now=now)
        assert not (site / ".cloudease.json").exists()
        with pytest.raises(deploy.ClientError):
            cloudfront.get_distribution(Id=state["distribution_id"])
