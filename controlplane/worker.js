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
  "CLOUDEASE_STRIPE_LIVE",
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

const STALE_BOT_USER = '{"error":"The bot user is not available."}';
const BOT_RETRY = "X-CloudEase-Bot-Retry";

function secretPresent(value) {
  return typeof value === "string" && value !== "";
}

function botSecretsReady(env) {
  if (!env) {
    return false;
  }
  return (
    secretPresent(env.CLOUDEASE_BOT_TOKEN) &&
    secretPresent(env.CLOUDEASE_BOT_USER)
  );
}

function isBotPath(url) {
  let path = "";
  try {
    path = new URL(url).pathname;
  } catch {
    return false;
  }
  return path === "/bot" || path.startsWith("/bot/");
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
    // fetch refreshes this. A running container keeps the env from its start.
    this.envVars = containerEnvironment(env);
    this.progressJob = "";
    this.progressCount = 0;
  }

  async applyContainerEnv() {
    const next = containerEnvironment(this.env);
    this.envVars = next;
    const names = Object.keys(next).sort().join("\n");
    const stored = await this.ctx.storage.get("containerEnvNames");
    if (stored === names) {
      return;
    }
    if (this.container.running) {
      await this.destroy();
    }
    await this.ctx.storage.put("containerEnvNames", names);
  }

  async fetch(request) {
    await this.ctx.blockConcurrencyWhile(() => this.applyContainerEnv());
    const response = await this.forward(request);
    if (!isBotPath(request.url) || request.headers.get(BOT_RETRY) === "1") {
      return response;
    }
    const body = await response.clone().text();
    if (body !== STALE_BOT_USER || !botSecretsReady(this.env)) {
      return response;
    }
    // The previous image returns this after a valid token when the username
    // was never registered. Start the current image once; it creates the account.
    await this.destroy();
    const headers = new Headers(request.headers);
    headers.set(BOT_RETRY, "1");
    return this.fetch(new Request(request, { headers }));
  }

  async forward(request) {
    const response = await super.fetch(request);
    return this.logProgress(response);
  }

  logProgress(response) {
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
