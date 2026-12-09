export const SECRET_NAMES = [
  "AWS_ACCESS_KEY_ID",
  "AWS_SECRET_ACCESS_KEY",
  "CLOUDEASE_DEPLOYER_ROLE_ARN",
  "CLOUDEASE_CONTROL_PLANE_URL",
  "CLOUDEASE_PUBLIC_URL",
  "CLOUDEASE_STATE_BUCKET",
  "CLOUDEASE_STRIPE_SECRET_KEY",
  "CLOUDEASE_STRIPE_PRICE_ID",
  "CLOUDEASE_STRIPE_WEBHOOK_SECRET",
  "CLOUDEASE_STRIPE_LIVE",
  "CLOUDEASE_CONTAINER_EPOCH",
  "CLOUDEASE_BOT_TOKEN",
  "CLOUDEASE_BOT_USER",
  "CLOUDEASE_DATA_KEY",
];

export function containerEnvironment(env) {
  const values = { AWS_DEFAULT_REGION: "us-east-1" };
  if (!env) {
    return values;
  }
  for (const name of SECRET_NAMES) {
    const value = env[name];
    if (typeof value === "string" && value !== "") {
      values[name] = value;
    }
  }
  return values;
}

export async function envStamp(values) {
  const lines = Object.keys(values)
    .sort()
    .map((name) => `${name}=${values[name]}`);
  const digest = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(lines.join("\n")),
  );
  return [...new Uint8Array(digest)]
    .map((byte) => byte.toString(16).padStart(2, "0"))
    .join("");
}
