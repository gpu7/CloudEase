# CloudEase
One-click static site deployment to AWS CloudFront — simple, fast, and AWS-native.

Deploy a local folder of static files to a private S3 bucket and a CloudFront distribution. The site is served on the default `*.cloudfront.net` certificate. This prototype does not set up a custom domain, an ACM certificate, or a WAF.

## Usage

```bash
pip install boto3
python deploy.py /path/to/folder
```

The command prints the HTTPS URL when the distribution is deployed, then a rough monthly cost estimate for a small site (10 GB transfer, 1 million requests, and 1 GB of S3 storage). That figure is an estimate, not a bill. The first deploy usually takes several minutes. The distribution uses price class 100 (United States, Canada, and Europe). CloudFront charges apply until you delete it.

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
- `cloudfront:CreateOriginAccessControl`, `cloudfront:CreateDistribution`, `cloudfront:GetDistribution`, `cloudfront:CreateInvalidation`, `cloudfront:GetInvalidation`

The bucket blocks public access. CloudFront reads it through an origin access control.

## Remove a deployment

The bucket name and distribution id are in the site folder's `.cloudease.json`.

1. Disable the distribution in the CloudFront console and wait until its status is Deployed.
2. Delete the distribution.
3. Delete the bucket:

```bash
aws s3 rb s3://BUCKET --force
```

## CI

Pushes and pull requests to `main` run on Python 3.12 with [uv](https://docs.astral.sh/uv/): `ruff check`, `ruff format --check`, and `pytest`.

```bash
uv sync --python 3.12 --dev
uv run ruff check .
uv run ruff format --check .
uv run pytest
```

The same Ruff checks are in `.pre-commit-config.yaml`. Security reports go to the contact in [SECURITY.md](SECURITY.md). Do not open a public issue.
