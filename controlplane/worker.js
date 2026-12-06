import { Container, getContainer } from "@cloudflare/containers";

const SECRET_NAMES = [
  "AWS_ACCESS_KEY_ID",
  "AWS_SECRET_ACCESS_KEY",
  "CLOUDEASE_DEPLOYER_ROLE_ARN",
  "CLOUDEASE_CONTROL_PLANE_URL",
  "CLOUDEASE_STATE_BUCKET",
  "CLOUDEASE_STRIPE_SECRET_KEY",
  "CLOUDEASE_STRIPE_PRICE_ID",
  "CLOUDEASE_STRIPE_WEBHOOK_SECRET",
];

function containerEnvironment(env) {
  const values = { AWS_DEFAULT_REGION: "us-east-1" };
  for (const name of SECRET_NAMES) {
    const value = env[name];
    if (typeof value === "string" && value !== "") {
      values[name] = value;
    }
  }
  return values;
}

export class ControlPlane extends Container {
  defaultPort = 8080;
  sleepAfter = "10m";
  enableInternet = true;

  constructor(ctx, env) {
    super(ctx, env);
    // Read at construction. The container keeps these until it next starts.
    this.envVars = containerEnvironment(env);
  }
}

export default {
  async fetch(request, env) {
    return getContainer(env.CONTROL).fetch(request);
  },
};
