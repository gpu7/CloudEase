# CloudEase
One-click static site deployment to AWS CloudFront — simple, fast, and AWS-native.

Deploy a local folder of static files to a private S3 bucket and a CloudFront distribution. The site is served on the default `*.cloudfront.net` certificate. This prototype does not set up a custom domain or an ACM certificate.

## Usage

```bash
pip install boto3
python deploy.py /path/to/folder
python deploy.py /path/to/folder --waf
```

The command prints the HTTPS URL when the distribution is deployed, then a rough monthly cost estimate for a small site (10 GB transfer, 1 million requests, and 1 GB of S3 storage). That figure is an estimate, not a bill. The first deploy usually takes several minutes. The distribution uses price class 100 (United States, Canada, and Europe). CloudFront charges apply until you delete it.

`--waf` creates or reuses a WAFv2 web ACL in `us-east-1` and attaches it to the distribution. The ACL allows requests by default and includes the AWS managed rule group `AWSManagedRulesCommonRuleSet`. A later `--waf` run of the same folder reuses that ACL. The name and ARN are stored in `.cloudease.json`. A web ACL costs about $5 per month, the rule group about $1 per month, and request inspection about $0.60 per million requests. Leave the flag off to skip WAF. When it is attached, the command prints `WAF attached: AWSManagedRulesCommonRuleSet`.

The site root URL serves `index.html`. A second run of the same folder reuses the bucket and distribution, uploads the files again, and invalidates `/*`. Reuse state is stored in `.cloudease.json` inside that folder and is not uploaded. If the saved bucket or distribution is gone, delete `.cloudease.json` before deploying again.

## AWS credentials

CloudEase uses the standard boto3 credential chain.

```bash
aws configure
```

Or export keys for the current shell:

```bash
export AWS_ACCESS_KEY_ID=your-access-key
export AWS_SECRET_ACCESS_KEY=your-secret-key
export AWS_DEFAULT_REGION=us-east-1
```

The bucket is created in that region. If no region is set, the bucket is created in `us-east-1`.

The credentials need permission for:

- `sts:GetCallerIdentity`
- `s3:CreateBucket`, `s3:HeadBucket`, `s3:PutObject`, `s3:PutBucketPolicy`, `s3:PutPublicAccessBlock`
- `cloudfront:CreateOriginAccessControl`, `cloudfront:CreateDistribution`, `cloudfront:GetDistribution`, `cloudfront:GetDistributionConfig`, `cloudfront:UpdateDistribution`, `cloudfront:CreateInvalidation`, `cloudfront:GetInvalidation`
- `wafv2:CreateWebACL`, `wafv2:GetWebACL` when you pass `--waf`

The bucket blocks public access. CloudFront reads it through an origin access control.

## Remove a deployment

The bucket name and distribution id are in the site folder's `.cloudease.json`.

1. Disable the distribution in the CloudFront console and wait until its status is Deployed.
2. Delete the distribution.
3. Delete the bucket:

```bash
aws s3 rb s3://BUCKET --force
```

4. If you used `--waf`, delete that web ACL in `us-east-1` after the distribution is gone. Its name and id are in `.cloudease.json`.

## CI

Pushes and pull requests to `main` run on Python 3.12 with [uv](https://docs.astral.sh/uv/): `ruff check`, `ruff format --check`, and `pytest`.

```bash
uv sync --python 3.12 --dev
uv run ruff check .
uv run ruff format --check .
uv run pytest
```

The same Ruff checks are in `.pre-commit-config.yaml`. Security reports go to the contact in [SECURITY.md](SECURITY.md). Do not open a public issue.
