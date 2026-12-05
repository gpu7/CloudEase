"""Deploy a static folder to a private S3 bucket and CloudFront."""

from __future__ import annotations

import json
import mimetypes
import secrets
import sys
import time
from pathlib import Path

import boto3
from botocore.exceptions import ClientError, NoCredentialsError

STATE_NAME = ".cloudease.json"
CACHE_POLICY_CACHING_OPTIMIZED = "658327ea-f89d-4fab-a63d-7e88639e58f6"
MANAGED_RULE_GROUP = "AWSManagedRulesCommonRuleSet"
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
POLL_SECONDS = 15
DEPLOY_TIMEOUT_SECONDS = 30 * 60
SKIP_DIR_NAMES = {".git", "__pycache__"}
SKIP_FILE_NAMES = {STATE_NAME, ".DS_Store"}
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
                f"Cannot access S3 bucket {bucket}. "
                "Delete .cloudease.json in the site folder to start over."
            ) from exc
        raise
    return True


def ensure_bucket(s3, bucket: str | None, region: str) -> str:
    if bucket:
        if bucket_exists(s3, bucket):
            return bucket
        raise DeployError(
            f"Saved bucket {bucket} was not found. "
            "Delete .cloudease.json in the site folder to start over."
        )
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
        return name
    raise DeployError("Could not allocate a unique S3 bucket name.")


def upload_files(s3, bucket: str, files: list[tuple[Path, str]]) -> None:
    for path, key in files:
        s3.upload_file(
            str(path),
            bucket,
            key,
            ExtraArgs={"ContentType": content_type(path)},
        )
        print(f"uploaded {key}", file=sys.stderr)


def ensure_oac(cloudfront, oac_id: str | None) -> str:
    if oac_id:
        try:
            cloudfront.get_origin_access_control(Id=oac_id)
        except ClientError as exc:
            if _error_code(exc) in {"NoSuchOriginAccessControl", "404"}:
                raise DeployError(
                    "Saved origin access control was not found. "
                    "Delete .cloudease.json in the site folder to start over."
                ) from exc
            raise
        return oac_id
    created = cloudfront.create_origin_access_control(
        OriginAccessControlConfig={
            "Name": f"cloudease-{secrets.token_hex(4)}",
            "Description": "CloudEase S3 origin",
            "SigningProtocol": "sigv4",
            "SigningBehavior": "always",
            "OriginAccessControlOriginType": "s3",
        }
    )
    return created["OriginAccessControl"]["Id"]


def origin_domain(bucket: str, region: str) -> str:
    return f"{bucket}.s3.{region}.amazonaws.com"


def _waf_visibility(metric_name: str) -> dict[str, object]:
    return {
        "SampledRequestsEnabled": True,
        "CloudWatchMetricsEnabled": True,
        "MetricName": metric_name,
    }


def ensure_web_acl(waf, state: dict[str, str]) -> dict[str, str]:
    name = state.get("web_acl_name")
    acl_id = state.get("web_acl_id")
    if name and acl_id:
        try:
            current = waf.get_web_acl(Name=name, Scope="CLOUDFRONT", Id=acl_id)
        except ClientError as exc:
            if _error_code(exc) in {"WAFNonexistentItemException", "404"}:
                raise DeployError(
                    "Saved web ACL was not found. "
                    "Delete .cloudease.json in the site folder to start over."
                ) from exc
            raise
        acl = current["WebACL"]
        return {
            "web_acl_name": acl["Name"],
            "web_acl_id": acl["Id"],
            "web_acl_arn": acl["ARN"],
        }

    created_name = f"cloudease-{secrets.token_hex(4)}"
    created = waf.create_web_acl(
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
    )
    summary = created["Summary"]
    return {
        "web_acl_name": summary["Name"],
        "web_acl_id": summary["Id"],
        "web_acl_arn": summary["ARN"],
    }


def ensure_distribution(
    cloudfront,
    distribution_id: str | None,
    bucket: str,
    region: str,
    oac_id: str,
    web_acl_arn: str | None = None,
) -> tuple[str, str, bool]:
    """Return distribution id, domain name, and whether an existing one was reused."""
    if distribution_id:
        try:
            current = cloudfront.get_distribution(Id=distribution_id)
        except ClientError as exc:
            if _error_code(exc) in {"NoSuchDistribution", "404"}:
                raise DeployError(
                    "Saved CloudFront distribution was not found. "
                    "Delete .cloudease.json in the site folder to start over."
                ) from exc
            raise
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
        "ViewerCertificate": {"CloudFrontDefaultCertificate": True},
    }
    if web_acl_arn:
        config["WebACLId"] = web_acl_arn
    created = cloudfront.create_distribution(DistributionConfig=config)
    distribution = created["Distribution"]
    return distribution["Id"], distribution["DomainName"], False


def attach_web_acl(cloudfront, distribution_id: str, web_acl_arn: str) -> None:
    current = cloudfront.get_distribution_config(Id=distribution_id)
    config = current["DistributionConfig"]
    if config.get("WebACLId") == web_acl_arn:
        return
    config["WebACLId"] = web_acl_arn
    cloudfront.update_distribution(
        DistributionConfig=config,
        Id=distribution_id,
        IfMatch=current["ETag"],
    )


def put_bucket_policy(s3, bucket: str, account_id: str, distribution_id: str) -> None:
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
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps(policy))


def wait_until_deployed(
    cloudfront,
    distribution_id: str,
    sleep=time.sleep,
    now=time.monotonic,
) -> None:
    deadline = now() + DEPLOY_TIMEOUT_SECONDS
    while True:
        current = cloudfront.get_distribution(Id=distribution_id)
        status = current["Distribution"]["Status"]
        print(f"distribution {distribution_id} status {status}", file=sys.stderr)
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
) -> None:
    created = cloudfront.create_invalidation(
        DistributionId=distribution_id,
        InvalidationBatch={
            "Paths": {"Quantity": 1, "Items": ["/*"]},
            "CallerReference": f"cloudease-{secrets.token_hex(8)}",
        },
    )
    invalidation_id = created["Invalidation"]["Id"]
    deadline = now() + DEPLOY_TIMEOUT_SECONDS
    while True:
        current = cloudfront.get_invalidation(
            DistributionId=distribution_id,
            Id=invalidation_id,
        )
        status = current["Invalidation"]["Status"]
        print(f"invalidation {invalidation_id} status {status}", file=sys.stderr)
        if status == "Completed":
            return
        if now() >= deadline:
            raise DeployError(
                f"Timed out waiting for invalidation {invalidation_id} to complete."
            )
        sleep(POLL_SECONDS)


def deploy(
    folder: Path,
    session: boto3.Session | None = None,
    sleep=time.sleep,
    waf: bool = False,
) -> str:
    root = folder.resolve()
    if not root.is_dir():
        raise DeployError(f"Not a directory: {folder}")
    files = iter_files(root)
    if not files:
        raise DeployError(f"No files to upload in {root}")

    state = load_state(root)
    session = session or boto3.Session()
    region = session_region(session, state)
    s3 = session.client("s3", region_name=region)
    cloudfront = session.client("cloudfront", region_name="us-east-1")
    sts = session.client("sts", region_name=region)

    bucket = ensure_bucket(s3, state.get("bucket"), region)
    state["bucket"] = bucket
    state["region"] = region
    save_state(root, state)

    upload_files(s3, bucket, files)

    oac_id = ensure_oac(cloudfront, state.get("oac_id"))
    state["oac_id"] = oac_id
    save_state(root, state)

    web_acl_arn = None
    if waf:
        waf_client = session.client("wafv2", region_name="us-east-1")
        state.update(ensure_web_acl(waf_client, state))
        save_state(root, state)
        web_acl_arn = state["web_acl_arn"]

    distribution_id, domain, reused = ensure_distribution(
        cloudfront,
        state.get("distribution_id"),
        bucket,
        region,
        oac_id,
        web_acl_arn,
    )
    state["distribution_id"] = distribution_id
    save_state(root, state)

    account_id = sts.get_caller_identity()["Account"]
    put_bucket_policy(s3, bucket, account_id, distribution_id)
    if waf and reused and web_acl_arn:
        attach_web_acl(cloudfront, distribution_id, web_acl_arn)
    wait_until_deployed(cloudfront, distribution_id, sleep=sleep)
    if reused:
        invalidate_and_wait(cloudfront, distribution_id, sleep=sleep)
    return f"https://{domain}"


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


def monthly_cost_line() -> str:
    cost = monthly_cost_usd()
    return (
        f"Estimated monthly cost: ~${cost:.2f} "
        f"({ASSUMED_TRANSFER_GB:g} GB transfer + {ASSUMED_REQUESTS / 1_000_000:g}M requests, "
        "CloudFront free tier, plus 1 GB S3 storage)"
    )


def parse_cli(args: list[str]) -> tuple[Path, bool] | None:
    waf = False
    paths: list[str] = []
    for arg in args:
        if arg == "--waf":
            waf = True
        elif arg.startswith("-"):
            return None
        else:
            paths.append(arg)
    if len(paths) != 1:
        return None
    return Path(paths[0]), waf


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    parsed = parse_cli(args)
    if parsed is None:
        print("Usage: python deploy.py /path/to/folder [--waf]", file=sys.stderr)
        return 2
    folder, waf = parsed
    if not folder.is_dir():
        print(f"Not a directory: {folder}", file=sys.stderr)
        return 2
    try:
        url = deploy(folder, waf=waf)
    except NoCredentialsError:
        print(
            "No AWS credentials found. Configure them with `aws configure` "
            "or AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY.",
            file=sys.stderr,
        )
        return 1
    except (DeployError, ClientError) as exc:
        print(exc, file=sys.stderr)
        return 1
    print(url)
    if waf:
        print(f"WAF attached: {MANAGED_RULE_GROUP}")
    print(monthly_cost_line())
    return 0


if __name__ == "__main__":
    sys.exit(main())
