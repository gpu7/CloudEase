import { Container, getContainer } from "@cloudflare/containers";

import { containerEnvironment, envStamp } from "./container-env.mjs";
import { RESET_FAILED_PAGE, VERIFY_FAILED_PAGE, takeMail } from "./mail-header.mjs";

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

async function deliverMail(response, env) {
  const headers = new Headers(response.headers);
  const payload = takeMail(headers);
  if (!payload) {
    return new Response(response.body, {
      status: response.status,
      statusText: response.statusText,
      headers,
    });
  }
  let sent = false;
  if (!payload.failed) {
    try {
      if (env && env.MAIL && typeof env.MAIL.fetch === "function") {
        const result = await env.MAIL.fetch("https://cloudease-mail/", {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({
            kind: payload.kind,
            to: payload.to,
            text: payload.text,
          }),
        });
        const body = await result.json();
        sent = Boolean(result.ok && body && body.ok === true);
      }
    } catch {
      sent = false;
    }
  }
  if (!sent) {
    headers.set("content-type", "text/html; charset=utf-8");
    headers.delete("content-length");
    const page = payload.kind === "verify" ? VERIFY_FAILED_PAGE : RESET_FAILED_PAGE;
    return new Response(page, { status: 200, headers });
  }
  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
}

export class ControlPlane extends Container {
  defaultPort = 8080;
  sleepAfter = "10m";
  enableInternet = true;

  constructor(ctx, env) {
    super(ctx, env);
    this.envVars = containerEnvironment(env);
    this.requestEnv = null;
    this.pendingEnvStamp = "";
    this.progressJob = "";
    this.progressCount = 0;
  }

  async useContainerEnv(values) {
    this.requestEnv = values;
  }

  async waitUntilStopped() {
    for (let attempt = 0; attempt < 60; attempt++) {
      if (!this.container.running) {
        return true;
      }
      await scheduler.wait(500);
    }
    return !this.container.running;
  }

  async applyContainerEnv() {
    const next = this.requestEnv || containerEnvironment(this.env);
    this.envVars = next;
    const stamp = await envStamp(next);
    const stored = await this.ctx.storage.get("containerEnvStamp");
    if (stored === stamp) {
      this.pendingEnvStamp = "";
      return true;
    }
    if (this.container.running) {
      await this.destroy();
      if (!(await this.waitUntilStopped())) {
        return false;
      }
    }
    this.pendingEnvStamp = stamp;
    return true;
  }

  async fetch(request) {
    const ready = await this.ctx.blockConcurrencyWhile(() =>
      this.applyContainerEnv(),
    );
    if (!ready) {
      return new Response("Container is restarting. Try again.", { status: 503 });
    }
    const response = await this.forward(request);
    await this.keepAwake(response);
    if (this.pendingEnvStamp && this.container.running) {
      await this.ctx.storage.put("containerEnvStamp", this.pendingEnvStamp);
      this.pendingEnvStamp = "";
    }
    const delivered = await deliverMail(response, this.env);
    if (!isBotPath(request.url) || request.headers.get(BOT_RETRY) === "1") {
      return delivered;
    }
    const body = await delivered.clone().text();
    if (body !== STALE_BOT_USER || !botSecretsReady(this.env)) {
      return delivered;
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

  async keepAwake(response) {
    if (!response || response.headers.get("X-CloudEase-Busy") !== "1") {
      return;
    }
    try {
      this.renewActivityTimeout();
      await this.scheduleBusyAlarm();
    } catch {
      // The page still returns. The next request can renew the timer.
    }
  }

  async scheduleBusyAlarm() {
    const soon = Date.now() + 3 * 60 * 1000;
    const current = await this.ctx.storage.getAlarm();
    if (current == null || current > soon) {
      await this.ctx.storage.setAlarm(soon);
    }
  }

  async alarm(alarmProps) {
    let busy = false;
    try {
      if (this.container && this.container.running) {
        const response = await this.containerFetch("http://container/stay");
        busy = (await response.text()).trim() === "busy";
        if (busy) {
          this.renewActivityTimeout();
        }
      }
    } catch {
      busy = false;
    }
    if (typeof super.alarm === "function") {
      await super.alarm(alarmProps);
    }
    if (busy) {
      try {
        await this.scheduleBusyAlarm();
      } catch {
        // super.alarm() already kept the sleep handler.
      }
    }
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
    const stub = getContainer(env.CONTROL);
    await stub.useContainerEnv(containerEnvironment(env));
    return stub.fetch(request);
  },
};
