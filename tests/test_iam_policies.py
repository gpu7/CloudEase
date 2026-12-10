"""IAM templates stay separate and use obvious placeholders."""

import fnmatch
import io
import json
import re
import urllib.error
import urllib.request
from email.message import Message
from pathlib import Path
from typing import Self

import pytest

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
    assert ":root" not in text
    statement = policy["Statement"][0]
    assert statement["Principal"]["AWS"] == "REPLACE_WITH_CLOUDEASE_DEPLOYER_ROLE_ARN"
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
    assert _actions(by_sid["WebAcl"]) == {
        "wafv2:CreateWebACL",
        "wafv2:GetWebACL",
        "wafv2:TagResource",
    }
    assert by_sid["WebAclManagedRuleGroup"]["Action"] == "wafv2:CreateWebACL"
    assert by_sid["WebAclManagedRuleGroup"]["Resource"] == (
        "arn:aws:wafv2:us-east-1:CUSTOMER_ACCOUNT_ID:global/managedruleset/*/*"
    )
    assert by_sid["CertificateRead"]["Resource"] == (
        "arn:aws:acm:us-east-1:CUSTOMER_ACCOUNT_ID:certificate/*"
    )
    assert by_sid["CloudFrontCreate"]["Resource"] == "*"
    assert "s3:PutBucketTagging" in _actions(by_sid["S3Buckets"])
    assert _actions(by_sid["S3Objects"]) == {
        "s3:PutObject",
        "s3:GetObject",
        "s3:DeleteObject",
        "s3:AbortMultipartUpload",
    }
    assert "cloudfront:CreateDistribution" in _actions(by_sid["CloudFrontCreate"])
    assert "cloudfront:TagResource" in _actions(by_sid["CloudFrontDistributions"])
    assert "cloudfront:UpdateDistribution" not in _actions(
        by_sid["CloudFrontDistributions"]
    )
    update = by_sid["CloudFrontDistributionUpdate"]
    assert _actions(update) == {"cloudfront:UpdateDistribution"}
    assert update["Resource"] == (
        "arn:aws:cloudfront::CUSTOMER_ACCOUNT_ID:distribution/*"
    )
    assert _resource_tag(update) == "true"
    assert _resource_tag(by_sid["CloudFrontDistributions"]) is None
    assert _resource_tag(by_sid["CertificateRequest"]) is None
    assert "cloudfront:CreateOriginAccessControl" in _actions(
        by_sid["CloudFrontCreate"]
    )
    assert by_sid["CertificateRequest"]["Resource"] == "*"
    assert _actions(by_sid["CertificateRequest"]) == {
        "acm:RequestCertificate",
        "acm:AddTagsToCertificate",
    }
    assert by_sid["CertificateList"]["Resource"] == "*"
    assert by_sid["CallerIdentity"]["Resource"] == "*"
    deploy_actions: set[str] = set()
    for statement in policy["Statement"]:
        deploy_actions.update(_actions(statement))
    assert DEPLOY_DELETE_ACTIONS.isdisjoint(deploy_actions)
    assert "wafv2:ListWebACLs" not in deploy_actions
    assert "acm:UpdateCertificate" not in deploy_actions
    for sid in (
        "CloudFrontCreate",
        "CloudFrontDistributions",
        "CloudFrontDistributionUpdate",
        "CloudFrontOriginAccessControl",
        "WebAcl",
        "WebAclManagedRuleGroup",
        "CertificateRequest",
        "CertificateRead",
        "CertificateList",
    ):
        region = statement_region(by_sid[sid])
        assert region == "us-east-1"


def statement_region(statement: dict) -> str:
    return statement["Condition"]["StringEquals"]["aws:RequestedRegion"]


def _resource_tag(statement: dict) -> str | None:
    equals = statement.get("Condition", {}).get("StringEquals", {})
    value = equals.get("aws:ResourceTag/cloudease")
    if value is None:
        return None
    return str(value)


_EXTERNAL_ID = {"Fn::Select": [2, {"Fn::Split": ["/", {"Ref": "AWS::StackId"}]}]}


def _template_resource(value: object) -> object:
    if isinstance(value, str) and "CUSTOMER_ACCOUNT_ID" in value:
        return {"Fn::Sub": value.replace("CUSTOMER_ACCOUNT_ID", "${AWS::AccountId}")}
    if isinstance(value, list):
        return [_template_resource(item) for item in value]
    return value


def test_role_template_matches_the_deploy_policy() -> None:
    text, template = _load("cloudease-role.json")
    _, deploy = _load("cloudease-deploy.json")
    assert "102052607156" not in text
    assert "111111111111" not in text
    assert "${aws:PrincipalAccount}" not in text
    assert "CloudEaseTeardown" not in text
    assert ":root" not in text
    assert "CloudEaseAccountId" not in template["Parameters"]
    parameter = template["Parameters"]["DeployerRoleArn"]
    assert parameter["AllowedPattern"] == r"arn:aws:iam::[0-9]{12}:role/[!-~]+"
    assert "Default" not in parameter
    pattern = re.compile(parameter["AllowedPattern"])
    assert pattern.fullmatch("arn:aws:iam::123456789012:role/CloudEaseDeployer")
    assert pattern.fullmatch("arn:aws:iam::123456789012:role/team/CloudEaseDeployer")
    assert pattern.fullmatch("arn:aws:iam::123456789012:root") is None
    role = template["Resources"]["CloudEaseDeployRole"]
    assert role["Type"] == "AWS::IAM::Role"
    properties = role["Properties"]
    assert properties["RoleName"] == "CloudEaseDeploy"
    trust = properties["AssumeRolePolicyDocument"]["Statement"][0]
    assert trust["Sid"] == "CloudEaseControlPlane"
    assert trust["Action"] == "sts:AssumeRole"
    assert trust["Principal"]["AWS"] == {"Ref": "DeployerRoleArn"}
    assert trust["Condition"]["StringEquals"]["sts:ExternalId"] == _EXTERNAL_ID
    inline = properties["Policies"][0]
    assert inline["PolicyName"] == "CloudEaseDeploy"
    expected = []
    for statement in deploy["Statement"]:
        copied = json.loads(json.dumps(statement))
        copied["Resource"] = _template_resource(copied["Resource"])
        expected.append(copied)
    assert inline["PolicyDocument"]["Statement"] == expected
    rendered = json.dumps(inline["PolicyDocument"])
    for action in DEPLOY_DELETE_ACTIONS:
        assert action not in rendered
    outputs = template["Outputs"]
    assert set(outputs) == {"RoleArn", "ExternalId"}
    assert outputs["RoleArn"]["Value"] == {"Fn::GetAtt": ["CloudEaseDeployRole", "Arn"]}
    assert outputs["ExternalId"]["Value"] == _EXTERNAL_ID


def test_teardown_stays_a_separate_scoped_policy() -> None:
    deploy_text, _deploy = _load("cloudease-deploy.json")
    text, policy = _load("cloudease-teardown.json")
    assert "${aws:PrincipalAccount}" not in text
    assert "111111111111" not in text
    assert "cloudfront:DeleteDistribution" not in deploy_text
    assert "acm:AddTagsToCertificate" in deploy_text
    assert "acm:AddTagsToCertificate" not in text
    by_sid = {item["Sid"]: item for item in policy["Statement"]}
    assert _actions(by_sid["S3Teardown"]) == {
        "s3:ListBucket",
        "s3:ListBucketVersions",
        "s3:ListBucketMultipartUploads",
        "s3:DeleteObject",
        "s3:DeleteObjectVersion",
        "s3:DeleteBucket",
    }
    for action in (
        "s3:ListBucketVersions",
        "s3:ListBucketMultipartUploads",
        "s3:DeleteObjectVersion",
    ):
        assert action not in deploy_text
    assert by_sid["S3Teardown"]["Resource"] == [
        "arn:aws:s3:::cloudease-*",
        "arn:aws:s3:::cloudease-*/*",
    ]
    read = by_sid["CloudFrontDistributionRead"]
    assert read["Resource"] == (
        "arn:aws:cloudfront::CUSTOMER_ACCOUNT_ID:distribution/*"
    )
    assert _actions(read) == {
        "cloudfront:GetDistribution",
        "cloudfront:GetDistributionConfig",
    }
    assert _resource_tag(read) is None
    distributions = by_sid["CloudFrontDistributionTeardown"]
    assert distributions["Resource"] == (
        "arn:aws:cloudfront::CUSTOMER_ACCOUNT_ID:distribution/*"
    )
    assert _actions(distributions) == {
        "cloudfront:UpdateDistribution",
        "cloudfront:DeleteDistribution",
    }
    assert _resource_tag(distributions) == "true"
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
    assert _resource_tag(by_sid["CertificateTeardown"]) == "true"
    assert "acm:UpdateCertificate" not in text
    for statement in policy["Statement"]:
        if statement["Sid"] == "S3Teardown":
            continue
        assert statement_region(statement) == "us-east-1"


def test_connect_template_trusts_the_deployer_and_calls_back() -> None:
    text, template = _load("cloudease-connect.json")
    _, role_template = _load("cloudease-role.json")
    assert ":root" not in text
    assert "CUSTOMER_ACCOUNT_ID" not in text
    assert "102052607156" not in text
    assert "111111111111" not in text
    assert re.search(r"\d{12}", text) is None
    for parameter in template["Parameters"].values():
        assert "Default" not in parameter
    assert template["Parameters"]["DeployerRoleArn"]["AllowedPattern"] == (
        r"arn:aws:iam::[0-9]{12}:role/[!-~]+"
    )
    assert template["Parameters"]["CallbackUrl"]["AllowedPattern"] == r"https://.+"
    role_name = template["Parameters"]["RoleName"]
    assert role_name["AllowedPattern"] == r"CloudEaseDeploy-[0-9a-f]{8}"
    assert role_name["MinLength"] == 24
    assert role_name["MaxLength"] == 24
    name_pattern = re.compile(role_name["AllowedPattern"])
    assert name_pattern.fullmatch("CloudEaseDeploy-a1b2c3d4")
    assert name_pattern.fullmatch("CloudEaseDeploy") is None
    assert name_pattern.fullmatch("CloudEaseDeployer") is None
    role = template["Resources"]["CloudEaseDeployRole"]
    assert role["Properties"]["RoleName"] == {"Ref": "RoleName"}
    trust = role["Properties"]["AssumeRolePolicyDocument"]["Statement"][0]
    assert trust["Principal"]["AWS"] == {"Ref": "DeployerRoleArn"}
    assert trust["Condition"]["StringEquals"]["sts:ExternalId"] == _EXTERNAL_ID
    policies = {item["PolicyName"]: item for item in role["Properties"]["Policies"]}
    expected = role_template["Resources"]["CloudEaseDeployRole"]["Properties"][
        "Policies"
    ][0]["PolicyDocument"]["Statement"]
    assert policies["CloudEaseDeploy"]["PolicyDocument"]["Statement"] == expected
    deploy_text = json.dumps(policies["CloudEaseDeploy"])
    teardown_text = json.dumps(policies["CloudEaseTeardown"])
    for action in DEPLOY_DELETE_ACTIONS:
        assert action not in deploy_text
        assert action in teardown_text
    assert "iam:*" not in deploy_text
    assert "iam:*" not in teardown_text
    assert "wafv2:ListWebACLs" not in text
    assert "wafv2:TagResource" in deploy_text
    assert "wafv2:TagResource" not in teardown_text
    assert (
        "arn:aws:wafv2:us-east-1:${AWS::AccountId}:global/managedruleset/*/*"
    ) in deploy_text
    teardown = policies["CloudEaseTeardown"]["PolicyDocument"]["Statement"]
    teardown_by_sid = {item["Sid"]: item for item in teardown}
    _, teardown_policy = _load("cloudease-teardown.json")
    expected_s3 = {item["Sid"]: item for item in teardown_policy["Statement"]}[
        "S3Teardown"
    ]
    assert _actions(teardown_by_sid["S3Teardown"]) == _actions(expected_s3)
    assert teardown_by_sid["S3Teardown"]["Resource"] == expected_s3["Resource"]
    assert _actions(teardown_by_sid["WebAclTeardown"]) == {
        "wafv2:GetWebACL",
        "wafv2:DeleteWebACL",
    }
    assert teardown_by_sid["WebAclTeardown"]["Resource"] == {
        "Fn::Sub": "arn:aws:wafv2:us-east-1:${AWS::AccountId}:global/webacl/cloudease-*/*"
    }
    connect_read = teardown_by_sid["CloudFrontDistributionRead"]
    assert _actions(connect_read) == {
        "cloudfront:GetDistribution",
        "cloudfront:GetDistributionConfig",
    }
    assert _resource_tag(connect_read) is None
    connect_distributions = teardown_by_sid["CloudFrontDistributionTeardown"]
    assert _actions(connect_distributions) == {
        "cloudfront:UpdateDistribution",
        "cloudfront:DeleteDistribution",
    }
    assert _resource_tag(connect_distributions) == "true"
    assert _resource_tag(teardown_by_sid["CertificateTeardown"]) == "true"
    assert "acm:UpdateCertificate" not in text
    callback = template["Resources"]["ConnectCallback"]
    assert callback["DependsOn"] == "CloudEaseDeployRole"
    assert callback["Properties"]["ExternalId"] == _EXTERNAL_ID
    assert callback["Properties"]["RoleArn"] == {
        "Fn::GetAtt": ["CloudEaseDeployRole", "Arn"]
    }
    function = template["Resources"]["CallbackFunction"]["Properties"]
    source = function["Code"]["ZipFile"]
    assert function["Timeout"] == 60
    assert len(source.encode()) <= 4096
    assert 'RequestType") != "Delete"' in source
    assert "CallbackUrl" in source
    assert "ConnectionToken" in source
    assert "CloudEaseConnect/0.1" in source
    assert "callback HTTP" in source
    managed = template["Resources"]["CallbackRole"]["Properties"]["ManagedPolicyArns"]
    assert managed == [
        "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
    ]
    assert template["Outputs"]["ExternalId"]["Value"] == _EXTERNAL_ID


class _LambdaResponse:
    def __init__(self, status: int, body: bytes) -> None:
        self.status = status
        self._body = body

    def read(self, _limit: int = -1) -> bytes:
        return self._body

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *_args: object) -> bool:
        return False


def _callback_handler():
    _text, template = _load("cloudease-connect.json")
    source = template["Resources"]["CallbackFunction"]["Properties"]["Code"]["ZipFile"]
    namespace: dict[str, object] = {}
    exec(source, namespace)  # noqa: S102
    return namespace["handler"]


def _callback_event(request_type: str = "Create") -> dict[str, object]:
    return {
        "RequestType": request_type,
        "ResponseURL": "https://cloudformation-response.example/put",
        "StackId": (
            "arn:aws:cloudformation:us-east-1:123456789012:stack/"
            "CloudEaseDeploy-abcd1234/guid"
        ),
        "RequestId": "req",
        "LogicalResourceId": "ConnectCallback",
        "ResourceProperties": {
            "CallbackUrl": "https://control.example/connect/callback",
            "ConnectionToken": "token-value-should-stay-out",
            "RoleArn": "arn:aws:iam::123456789012:role/CloudEaseDeploy-abcd1234",
            "ExternalId": "guid",
        },
    }


def test_connect_callback_lambda_reports_the_http_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    handler = _callback_handler()
    sent: list[dict[str, str]] = []
    agents: list[str | None] = []

    def fake_urlopen(req: urllib.request.Request, timeout: int | None = None):
        if req.get_method() == "PUT":
            sent.append(json.loads(req.data.decode()))
            return _LambdaResponse(200, b"")
        agents.append(req.get_header("User-agent"))
        raise urllib.error.HTTPError(
            req.full_url,
            403,
            "Forbidden",
            Message(),
            io.BytesIO(b"error code: 1010\n"),
        )

    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)
    handler(_callback_event(), None)
    assert agents == ["CloudEaseConnect/0.1"]
    assert sent[0]["Status"] == "FAILED"
    assert "callback HTTP 403:" in sent[0]["Reason"]
    assert "error code: 1010" in sent[0]["Reason"]
    assert "token-value-should-stay-out" not in sent[0]["Reason"]


def test_connect_callback_lambda_accepts_a_saved_response(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    handler = _callback_handler()
    sent: list[dict[str, str]] = []

    def fake_urlopen(req: urllib.request.Request, timeout: int | None = None):
        if req.get_method() == "PUT":
            sent.append(json.loads(req.data.decode()))
            return _LambdaResponse(200, b"")
        assert req.get_header("User-agent") == "CloudEaseConnect/0.1"
        return _LambdaResponse(200, b"saved")

    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)
    handler(_callback_event(), None)
    assert sent[0]["Status"] == "SUCCESS"


def test_connect_callback_lambda_skips_delete(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    handler = _callback_handler()
    methods: list[str] = []

    def fake_urlopen(req: urllib.request.Request, timeout: int | None = None):
        methods.append(req.get_method())
        return _LambdaResponse(200, b"")

    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)
    handler(_callback_event("Delete"), None)
    assert methods == ["PUT"]


def test_deployer_role_trusts_one_user_and_requires_an_external_id() -> None:
    trust_text, trust = _load("cloudease-deployer-trust.json")
    role_text, role = _load("cloudease-deployer.json")
    user_text, user = _load("cloudease-control-user.json")
    for text in (trust_text, role_text, user_text):
        assert ":root" not in text
        assert "111111111111" not in text
        assert "102052607156" not in text
        assert re.search(r"\d{12}", text) is None
        assert "${aws:PrincipalAccount}" not in text
    statement = trust["Statement"][0]
    assert statement["Principal"]["AWS"] == "REPLACE_WITH_CLOUDEASE_CONTROL_USER_ARN"
    assert statement["Action"] == "sts:AssumeRole"
    assert "Condition" not in statement
    assume = role["Statement"][0]
    assert assume["Action"] == "sts:AssumeRole"
    resources = assume["Resource"]
    assert resources == [
        "arn:aws:iam::*:role/CloudEaseDeploy",
        "arn:aws:iam::*:role/CloudEaseDeploy-*",
    ]

    def assumable(name: str) -> bool:
        arn = f"arn:aws:iam::123456789012:role/{name}"
        return any(fnmatch.fnmatchcase(arn, pattern) for pattern in resources)

    assert assumable("CloudEaseDeploy")
    assert assumable("CloudEaseDeploy-a1b2c3d4")
    assert not assumable("CloudEaseDeployer")
    assert assume["Condition"]["Null"]["sts:ExternalId"] == "false"
    by_sid = {item["Sid"]: item for item in user["Statement"]}
    assert by_sid["AssumeDeployer"]["Resource"] == (
        "REPLACE_WITH_CLOUDEASE_DEPLOYER_ROLE_ARN"
    )
    assert by_sid["ControlStateList"]["Action"] == "s3:ListBucket"
    assert by_sid["ControlStateObjects"]["Resource"] == (
        "arn:aws:s3:::REPLACE_WITH_CLOUDEASE_STATE_BUCKET/*"
    )
