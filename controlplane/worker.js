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
  "CLOUDEASE_BOT_TOKEN",
  "CLOUDEASE_BOT_USER",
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

function decodeProgress(encoded) {
  const binary = atob(encoded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return new TextDecoder().decode(bytes);
}

export class ControlPlane extends Container {
  defaultPort = 8080;
  sleepAfter = "10m";
  enableInternet = true;

  constructor(ctx, env) {
    super(ctx, env);
    // Read at construction. The container keeps these until it next starts.
    this.envVars = containerEnvironment(env);
    this.progressJob = "";
    this.progressCount = 0;
  }

  async fetch(request) {
    const response = await super.fetch(request);
    const encoded = response.headers.get("X-CloudEase-Progress");
    if (!encoded) {
      return response;
    }
    let text;
    try {
      text = decodeProgress(encoded);
    } catch {
      return response;
    }
    const lines = text.split("\n");
    const jobId = lines[0] || "";
    const steps = lines.slice(1).filter((line) => line !== "");
    if (jobId !== this.progressJob) {
      this.progressJob = jobId;
      this.progressCount = 0;
    }
    for (let i = this.progressCount; i < steps.length; i++) {
      console.log(steps[i]);
    }
    this.progressCount = steps.length;
    return response;
  }
}

export default {
  async fetch(request, env) {
    return getContainer(env.CONTROL).fetch(request);
  },
};
