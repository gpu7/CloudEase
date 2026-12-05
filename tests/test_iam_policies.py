"""IAM templates stay separate and use obvious placeholders."""

import json
from pathlib import Path

IAM = Path(__file__).resolve().parents[1] / "iam"

DEPLOY_DELETE_ACTIONS = {
    "cloudfront:DeleteDistribution",
    "cloudfront:DeleteOriginAccessControl",
    "wafv2:DeleteWebACL",
    "acm:DeleteCertificate",
    "s3:DeleteBucket",
}


def _load(name: str) -> tuple[str, dict]:
    text = (IAM / name).read_text()
    return text, json.loads(text)


def _actions(statement: dict) -> set[str]:
    action = statement["Action"]
    if isinstance(action, str):
        return {action}
    return set(action)


def test_trust_placeholders_are_marked() -> None:
    text, policy = _load("cloudease-trust.json")
    assert "111111111111" not in text
    assert "${aws:PrincipalAccount}" not in text
    assert "CUSTOMER_ACCOUNT_ID" not in text
    statement = policy["Statement"][0]
    assert statement["Principal"]["AWS"] == (
        "arn:aws:iam::REPLACE_WITH_CLOUDEASE_ACCOUNT_ID:root"
    )
    assert statement["Condition"]["StringEquals"]["sts:ExternalId"] == (
        "REPLACE_WITH_CLOUDEASE_EXTERNAL_ID"
    )


def test_deploy_scopes_resources_to_the_customer_account() -> None:
    text, policy = _load("cloudease-deploy.json")
    assert "${aws:PrincipalAccount}" not in text
    assert "111111111111" not in text
    assert "REPLACE_WITH_CLOUDEASE_ACCOUNT_ID" not in text
    by_sid = {item["Sid"]: item for item in policy["Statement"]}
    assert by_sid["CloudFrontDistributions"]["Resource"] == (
        "arn:aws:cloudfront::CUSTOMER_ACCOUNT_ID:distribution/*"
    )
    assert by_sid["CloudFrontOriginAccessControl"]["Resource"] == (
        "arn:aws:cloudfront::CUSTOMER_ACCOUNT_ID:origin-access-control/*"
    )
    assert by_sid["WebAcl"]["Resource"] == (
        "arn:aws:wafv2:us-east-1:CUSTOMER_ACCOUNT_ID:global/webacl/cloudease-*/*"
    )
    assert by_sid["CertificateRead"]["Resource"] == (
        "arn:aws:acm:us-east-1:CUSTOMER_ACCOUNT_ID:certificate/*"
    )
    assert by_sid["CloudFrontCreate"]["Resource"] == "*"
    assert "s3:PutBucketTagging" in _actions(by_sid["S3Buckets"])
    assert "cloudfront:CreateDistribution" in _actions(by_sid["CloudFrontCreate"])
    assert "cloudfront:CreateOriginAccessControl" in _actions(
        by_sid["CloudFrontCreate"]
    )
    assert by_sid["CertificateRequest"]["Resource"] == "*"
    assert by_sid["CertificateList"]["Resource"] == "*"
    assert by_sid["CallerIdentity"]["Resource"] == "*"
    deploy_actions: set[str] = set()
    for statement in policy["Statement"]:
        deploy_actions.update(_actions(statement))
    assert DEPLOY_DELETE_ACTIONS.isdisjoint(deploy_actions)
    for sid in (
        "CloudFrontCreate",
        "CloudFrontDistributions",
        "CloudFrontOriginAccessControl",
        "WebAcl",
        "CertificateRequest",
        "CertificateRead",
        "CertificateList",
    ):
        region = statement_region(by_sid[sid])
        assert region == "us-east-1"


def statement_region(statement: dict) -> str:
    return statement["Condition"]["StringEquals"]["aws:RequestedRegion"]


def test_teardown_stays_a_separate_scoped_policy() -> None:
    deploy_text, _deploy = _load("cloudease-deploy.json")
    text, policy = _load("cloudease-teardown.json")
    assert "${aws:PrincipalAccount}" not in text
    assert "111111111111" not in text
    assert "cloudfront:DeleteDistribution" not in deploy_text
    by_sid = {item["Sid"]: item for item in policy["Statement"]}
    assert _actions(by_sid["S3Teardown"]) == {
        "s3:ListBucket",
        "s3:DeleteObject",
        "s3:DeleteBucket",
    }
    assert by_sid["S3Teardown"]["Resource"] == [
        "arn:aws:s3:::cloudease-*",
        "arn:aws:s3:::cloudease-*/*",
    ]
    distributions = by_sid["CloudFrontDistributionTeardown"]
    assert distributions["Resource"] == (
        "arn:aws:cloudfront::CUSTOMER_ACCOUNT_ID:distribution/*"
    )
    assert "cloudfront:DeleteDistribution" in _actions(distributions)
    assert "cloudfront:GetOriginAccessControl" not in _actions(distributions)
    controls = by_sid["CloudFrontOriginAccessControlTeardown"]
    assert controls["Resource"] == (
        "arn:aws:cloudfront::CUSTOMER_ACCOUNT_ID:origin-access-control/*"
    )
    assert _actions(controls) == {
        "cloudfront:GetOriginAccessControl",
        "cloudfront:DeleteOriginAccessControl",
    }
    assert by_sid["WebAclTeardown"]["Resource"] == (
        "arn:aws:wafv2:us-east-1:CUSTOMER_ACCOUNT_ID:global/webacl/cloudease-*/*"
    )
    assert "wafv2:DeleteWebACL" in _actions(by_sid["WebAclTeardown"])
    assert by_sid["CertificateTeardown"]["Action"] == "acm:DeleteCertificate"
    assert by_sid["CertificateTeardown"]["Resource"] == (
        "arn:aws:acm:us-east-1:CUSTOMER_ACCOUNT_ID:certificate/*"
    )
    for statement in policy["Statement"]:
        if statement["Sid"] == "S3Teardown":
            continue
        assert statement_region(statement) == "us-east-1"
