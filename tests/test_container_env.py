import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_price_change_changes_the_container_stamp() -> None:
    script = """
import { containerEnvironment, envStamp } from "./controlplane/container-env.mjs";

const first = containerEnvironment({
  CLOUDEASE_STRIPE_SECRET_KEY: "sk_test_example",
  CLOUDEASE_STRIPE_PRICE_ID: "price_old",
  CLOUDEASE_STRIPE_WEBHOOK_SECRET: "",
});
const second = containerEnvironment({
  CLOUDEASE_STRIPE_SECRET_KEY: "sk_test_example",
  CLOUDEASE_STRIPE_PRICE_ID: "price_new",
});
const stampA = await envStamp(first);
const stampB = await envStamp(second);
if (stampA === stampB) throw new Error("stamp did not change");
if (second.CLOUDEASE_STRIPE_PRICE_ID !== "price_new") {
  throw new Error("new price was not kept");
}
if (stampB.includes("price_new") || stampB.includes("sk_test_example")) {
  throw new Error("stamp contains a secret value");
}
if ("CLOUDEASE_STRIPE_WEBHOOK_SECRET" in first) {
  throw new Error("empty webhook was kept");
}
const restarted = containerEnvironment({
  CLOUDEASE_STRIPE_PRICE_ID: "price_new",
  CLOUDEASE_CONTAINER_EPOCH: "2",
});
if ((await envStamp(restarted)) === stampB) {
  throw new Error("epoch did not change the stamp");
}
"""
    completed = subprocess.run(
        ["node", "--input-type=module", "-e", script],
        cwd=ROOT,
        check=False,
        capture_output=True,
        text=True,
    )
    assert completed.returncode == 0, completed.stderr
