#!/bin/sh
# Deploy the Worker and upload container secrets. Does not print secret values.
set -eu

ROOT=$(CDPATH= cd "$(dirname "$0")/.." && pwd)
DIR="$ROOT/controlplane"
if [ -n "${CLOUDEASE_CONTROL_PLANE_ENV:-}" ]; then
    ENV_FILE=$CLOUDEASE_CONTROL_PLANE_ENV
else
    ENV_FILE=$HOME/.cloudease/control-plane.env
fi

if [ ! -f "$ENV_FILE" ]; then
    echo "Missing $ENV_FILE. Run controlplane/provision-aws.sh first." >&2
    exit 1
fi

cd "$DIR"
npm install

log=$(mktemp)
trap 'rm -f "$log"' EXIT
if ! npx wrangler deploy >"$log" 2>&1; then
    cat "$log" >&2
    exit 1
fi
cat "$log"

CONTROL_URL=$(python3 - "$log" <<'PY'
import re
import sys
from pathlib import Path
text = Path(sys.argv[1]).read_text()
found = re.findall(r"https://[A-Za-z0-9.-]+\.workers\.dev", text)
if not found:
    raise SystemExit(1)
print(found[0])
PY
) || CONTROL_URL=""

if [ -z "$CONTROL_URL" ]; then
    echo "Deploy finished, but no workers.dev URL was in the output." >&2
    echo "Set CLOUDEASE_CONTROL_PLANE_URL with: npx wrangler secret put CLOUDEASE_CONTROL_PLANE_URL" >&2
    exit 1
fi

export CLOUDEASE_CONTROL_PLANE_ENV="$ENV_FILE"
export CLOUDEASE_CONTROL_PLANE_URL="$CONTROL_URL"
python3 - <<'PY'
import os
import subprocess
from pathlib import Path

path = Path(os.environ["CLOUDEASE_CONTROL_PLANE_ENV"]).expanduser()
values: dict[str, str] = {}
for line in path.read_text().splitlines():
    if not line or line.startswith("#") or "=" not in line:
        continue
    name, value = line.split("=", 1)
    values[name] = value

values["CLOUDEASE_CONTROL_PLANE_URL"] = os.environ["CLOUDEASE_CONTROL_PLANE_URL"]
required = [
    "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY",
    "CLOUDEASE_DEPLOYER_ROLE_ARN",
    "CLOUDEASE_STATE_BUCKET",
    "CLOUDEASE_CONTROL_PLANE_URL",
]
missing = [name for name in required if not values.get(name)]
if missing:
    raise SystemExit("Missing values for: " + ", ".join(missing))

# Keep the public URL next to the other operator values. The file is mode 0600.
lines = []
seen = set()
for line in path.read_text().splitlines():
    if not line or line.startswith("#") or "=" not in line:
        lines.append(line)
        continue
    name, _value = line.split("=", 1)
    if name == "CLOUDEASE_CONTROL_PLANE_URL":
        continue
    lines.append(line)
    seen.add(name)
lines.append(
    "CLOUDEASE_CONTROL_PLANE_URL=" + values["CLOUDEASE_CONTROL_PLANE_URL"]
)
path.write_text("\n".join(lines) + "\n")
os.chmod(path, 0o600)

for name in required:
    subprocess.run(
        ["npx", "wrangler", "secret", "put", name],
        input=values[name],
        text=True,
        check=True,
    )
PY

echo "Control plane URL: $CONTROL_URL"
echo "Worker secrets were uploaded and were not printed."
echo "Optional: npx wrangler secret put CLOUDEASE_STRIPE_SECRET_KEY"
echo "Live Stripe stays off until CLOUDEASE_STRIPE_LIVE is 1."
