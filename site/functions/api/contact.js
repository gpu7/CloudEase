import { tooMany } from "../rate-limit.mjs";

const MAX_MESSAGE = 4000;
const WAIT = "Please wait a few minutes before sending another message.";

function clean(value) {
  return String(value || "").replace(/[\r\n]+/g, " ").trim();
}

function json(status, body) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json; charset=utf-8" },
  });
}

function page(status, message) {
  const html = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${status === 200 ? "Message sent" : "Message not sent"} | CloudEase</title>
<link rel="stylesheet" href="/styles.css">
</head>
<body>
<main>
<h1>${status === 200 ? "Message sent" : "Message not sent"}</h1>
<p>${message}</p>
<p><a href="/contacts">Back to contacts</a></p>
</main>
</body>
</html>`;
  return new Response(html, {
    status,
    headers: { "content-type": "text/html; charset=utf-8" },
  });
}

export async function onRequestPost(context) {
  const type = context.request.headers.get("content-type") || "";
  const asJson = type.includes("application/json");
  const respond = (status, ok, error) => {
    if (asJson) return json(status, ok ? { ok: true } : { ok: false, error });
    return page(status, ok ? "Thanks. Your message was sent." : error);
  };
  const ip = context.request.headers.get("cf-connecting-ip") || "";
  if (tooMany(ip)) {
    return respond(429, false, WAIT);
  }
  let payload;
  try {
    if (asJson) {
      payload = await context.request.json();
    } else {
      const form = await context.request.formData();
      payload = {
        name: form.get("name"),
        email: form.get("email"),
        phone: form.get("phone"),
        message: form.get("message"),
        company: form.get("company"),
        turnstile: form.get("cf-turnstile-response"),
      };
    }
  } catch {
    return respond(400, false, "Could not send that message.");
  }
  if (!payload || typeof payload !== "object") {
    return respond(400, false, "Could not send that message.");
  }
  if (String(payload.company || "").trim()) {
    return respond(200, true);
  }
  const name = clean(payload.name);
  const email = clean(payload.email);
  const phone = clean(payload.phone);
  const message = String(payload.message || "").replace(/\r\n/g, "\n").trim();
  const emailOk = /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) && email.length <= 200;
  if (!name || name.length > 200 || !emailOk || !message || message.length > MAX_MESSAGE) {
    return respond(400, false, "Could not send that message.");
  }
  if (phone.length > 40) {
    return respond(400, false, "Could not send that message.");
  }
  const token = clean(payload.turnstile || payload["cf-turnstile-response"]);
  if (!context.env.TURNSTILE_SECRET || !token) {
    return respond(400, false, "Could not send that message.");
  }
  try {
    const check = await fetch("https://challenges.cloudflare.com/turnstile/v0/siteverify", {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        secret: context.env.TURNSTILE_SECRET,
        response: token,
      }),
    });
    const verdict = await check.json();
    if (!verdict || !verdict.success) {
      return respond(400, false, "Could not send that message.");
    }
  } catch {
    return respond(500, false, "Could not send that message.");
  }
  if (!context.env.MAIL || typeof context.env.MAIL.fetch !== "function") {
    return respond(500, false, "Could not send that message.");
  }
  try {
    const sent = await context.env.MAIL.fetch("https://cloudease-mail/", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ name, email, phone, message }),
    });
    const payloadSent = await sent.json();
    if (!sent.ok || !payloadSent || !payloadSent.ok) {
      return respond(500, false, "Could not send that message.");
    }
  } catch {
    return respond(500, false, "Could not send that message.");
  }
  return respond(200, true);
}
