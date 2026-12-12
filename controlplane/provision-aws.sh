#!/bin/sh
# Create or update the hosted deployer role, its user, and the state bucket.
# The access key is written to ~/.cloudease/control-plane.env and is not printed.
set -eu

ROOT=$(CDPATH= cd "$(dirname "$0")/.." && pwd)
IAM="$ROOT/iam"
USER_NAME=cloudease-control-plane
ROLE_NAME=CloudEaseDeployer
if [ -n "${CLOUDEASE_CONTROL_PLANE_ENV:-}" ]; then
    ENV_FILE=$CLOUDEASE_CONTROL_PLANE_ENV
else
    ENV_FILE=$HOME/.cloudease/control-plane.env
fi
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

ACCOUNT=$(aws sts get-caller-identity --query Account --output text)
case "$ACCOUNT" in
    [0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]) ;;
    *)
        echo "AWS account id was not a 12-digit number." >&2
        exit 1
        ;;
esac
BUCKET="cloudease-control-${ACCOUNT}"

if ! aws iam get-user --user-name "$USER_NAME" >/dev/null 2>&1; then
    aws iam create-user --user-name "$USER_NAME" >/dev/null
fi
USER_ARN=$(aws iam get-user --user-name "$USER_NAME" --query User.Arn --output text)

python3 - "$IAM/cloudease-deployer-trust.json" "$tmp/trust.json" \
    REPLACE_WITH_CLOUDEASE_CONTROL_USER_ARN "$USER_ARN" <<'PY'
import pathlib, sys
src, dst, placeholder, value = sys.argv[1:]
text = pathlib.Path(src).read_text()
if placeholder not in text:
    raise SystemExit(f"{src} is missing {placeholder}")
if "REPLACE_WITH_" in value or value.endswith(":root"):
    raise SystemExit("refusing to trust this principal")
pathlib.Path(dst).write_text(text.replace(placeholder, value))
PY

# A user created a moment ago is not always visible to CreateRole yet.
role_ready=0
attempt=0
while [ "$attempt" -lt 8 ]; do
    attempt=$((attempt + 1))
    if aws iam get-role --role-name "$ROLE_NAME" >/dev/null 2>&1; then
        if aws iam update-assume-role-policy \
            --role-name "$ROLE_NAME" \
            --policy-document "file://$tmp/trust.json" \
            >"$tmp/role-err" 2>&1; then
            role_ready=1
            break
        fi
    elif aws iam create-role \
        --role-name "$ROLE_NAME" \
        --assume-role-policy-document "file://$tmp/trust.json" \
        --description "Assumes customer CloudEaseDeploy and CloudEaseDeploy-* roles for the hosted control plane." \
        >"$tmp/role-err" 2>&1; then
        role_ready=1
        break
    fi
    if ! grep -q "Invalid principal" "$tmp/role-err"; then
        cat "$tmp/role-err" >&2
        exit 1
    fi
    sleep 3
done
if [ "$role_ready" -ne 1 ]; then
    echo "CloudEaseDeployer trust was not accepted." >&2
    cat "$tmp/role-err" >&2
    exit 1
fi
aws iam put-role-policy \
    --role-name "$ROLE_NAME" \
    --policy-name CloudEaseDeployer \
    --policy-document "file://$IAM/cloudease-deployer.json" >/dev/null
ROLE_ARN=$(aws iam get-role --role-name "$ROLE_NAME" --query Role.Arn --output text)

python3 - "$IAM/cloudease-control-user.json" "$tmp/user.json" \
    "$ROLE_ARN" "$BUCKET" <<'PY'
import pathlib, sys
src, dst, role_arn, bucket = sys.argv[1:]
text = pathlib.Path(src).read_text()
text = text.replace("REPLACE_WITH_CLOUDEASE_DEPLOYER_ROLE_ARN", role_arn)
text = text.replace("REPLACE_WITH_CLOUDEASE_STATE_BUCKET", bucket)
if "REPLACE_WITH_" in text or ":root" in text:
    raise SystemExit("user policy still has a placeholder")
pathlib.Path(dst).write_text(text)
PY
aws iam put-user-policy \
    --user-name "$USER_NAME" \
    --policy-name CloudEaseControlPlane \
    --policy-document "file://$tmp/user.json" >/dev/null

if aws s3api head-bucket --bucket "$BUCKET" >/dev/null 2>"$tmp/head-bucket"; then
    :
else
    if grep -Eq '404|Not Found|NoSuchBucket' "$tmp/head-bucket"; then
        aws s3api create-bucket --bucket "$BUCKET" --region us-east-1 >/dev/null
    else
        echo "Cannot use state bucket $BUCKET." >&2
        cat "$tmp/head-bucket" >&2
        exit 1
    fi
fi
aws s3api put-public-access-block \
    --bucket "$BUCKET" \
    --public-access-block-configuration \
    BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true \
    >/dev/null
aws s3api put-bucket-encryption \
    --bucket "$BUCKET" \
    --server-side-encryption-configuration \
    '{"Rules":[{"ApplyServerSideEncryptionByDefault":{"SSEAlgorithm":"AES256"},"BucketKeyEnabled":true}]}' \
    >/dev/null
aws s3api put-bucket-versioning \
    --bucket "$BUCKET" \
    --versioning-configuration Status=Enabled \
    >/dev/null
# Replaces the whole lifecycle configuration. Safe to re-run.
# Noncurrent versions expire after 30 days. Current versions are kept.
# This does not delete or rename the bucket.
cat >"$tmp/lifecycle.json" <<'JSON'
{
  "Rules": [
    {
      "ID": "expire-noncurrent-versions",
      "Status": "Enabled",
      "Filter": {"Prefix": ""},
      "NoncurrentVersionExpiration": {"NoncurrentDays": 30}
    }
  ]
}
JSON
aws s3api put-bucket-lifecycle-configuration \
    --bucket "$BUCKET" \
    --lifecycle-configuration "file://$tmp/lifecycle.json" \
    >/dev/null
aws s3api put-object \
    --bucket "$BUCKET" \
    --key templates/cloudease-connect.json \
    --body "$IAM/cloudease-connect.json" \
    --content-type application/json \
    --region us-east-1 \
    >/dev/null

export CLOUDEASE_DEPLOYER_ROLE_ARN="$ROLE_ARN"
export CLOUDEASE_STATE_BUCKET="$BUCKET"
export CLOUDEASE_CONTROL_PLANE_ENV="$ENV_FILE"
python3 - <<'PY'
import json
import os
import subprocess
import stat
from pathlib import Path

user = "cloudease-control-plane"
path = Path(os.environ["CLOUDEASE_CONTROL_PLANE_ENV"]).expanduser()
listed = json.loads(
    subprocess.check_output(
        [
            "aws",
            "iam",
            "list-access-keys",
            "--user-name",
            user,
            "--output",
            "json",
        ]
    )
)
keys = listed.get("AccessKeyMetadata", [])
path.parent.mkdir(mode=0o700, exist_ok=True)
os.chmod(path.parent, 0o700)

def load(file_path: Path) -> dict[str, str]:
    found: dict[str, str] = {}
    if not file_path.is_file():
        return found
    for line in file_path.read_text().splitlines():
        if not line or line.startswith("#") or "=" not in line:
            continue
        name, value = line.split("=", 1)
        found[name] = value
    return found

def write(file_path: Path, values: dict[str, str]) -> None:
    order = [
        "AWS_ACCESS_KEY_ID",
        "AWS_SECRET_ACCESS_KEY",
        "AWS_DEFAULT_REGION",
        "CLOUDEASE_DEPLOYER_ROLE_ARN",
        "CLOUDEASE_STATE_BUCKET",
    ]
    lines = [f"{name}={values[name]}" for name in order]
    file_path.write_text("\n".join(lines) + "\n")
    os.chmod(file_path, stat.S_IRUSR | stat.S_IWUSR)

current = load(path)
current["AWS_DEFAULT_REGION"] = "us-east-1"
current["CLOUDEASE_DEPLOYER_ROLE_ARN"] = os.environ["CLOUDEASE_DEPLOYER_ROLE_ARN"]
current["CLOUDEASE_STATE_BUCKET"] = os.environ["CLOUDEASE_STATE_BUCKET"]
have_secret = bool(current.get("AWS_ACCESS_KEY_ID") and current.get("AWS_SECRET_ACCESS_KEY"))
if keys and not have_secret:
    raise SystemExit(
        "cloudease-control-plane already has an access key, and "
        f"{path} does not contain it. AWS cannot show the secret again. "
        "Delete the old key only if you mean to replace it, then rerun."
    )
if not keys:
    created = json.loads(
        subprocess.check_output(
            [
                "aws",
                "iam",
                "create-access-key",
                "--user-name",
                user,
                "--output",
                "json",
            ]
        )
    )["AccessKey"]
    current["AWS_ACCESS_KEY_ID"] = created["AccessKeyId"]
    current["AWS_SECRET_ACCESS_KEY"] = created["SecretAccessKey"]
write(path, current)
PY

echo "CloudEaseDeployer: $ROLE_ARN"
echo "State bucket: $BUCKET"
echo "Connect template: s3://$BUCKET/templates/cloudease-connect.json"
echo "Credentials file: $ENV_FILE"
echo "The access key was not printed."
