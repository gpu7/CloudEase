const TO = "richardcaseyhpc@protonmail.com";
const FROM = "contact@cloudease.us";
const MAX_MESSAGE = 4000;

function clean(value) {
  return String(value || "").replace(/[\r\n]+/g, " ").trim();
}

function json(status, body) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json; charset=utf-8" },
  });
}

export default {
  async fetch(request, env) {
    if (request.method !== "POST") {
      return json(405, { ok: false, error: "Could not send that message." });
    }
    let payload;
    try {
      payload = await request.json();
    } catch {
      return json(400, { ok: false, error: "Could not send that message." });
    }
    if (!payload || typeof payload !== "object") {
      return json(400, { ok: false, error: "Could not send that message." });
    }
    const name = clean(payload.name);
    const email = clean(payload.email);
    const phone = clean(payload.phone);
    const message = String(payload.message || "").replace(/\r\n/g, "\n").trim();
    const emailOk = /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) && email.length <= 200;
    if (!name || name.length > 200 || !emailOk || !message || message.length > MAX_MESSAGE) {
      return json(400, { ok: false, error: "Could not send that message." });
    }
    if (phone.length > 40) {
      return json(400, { ok: false, error: "Could not send that message." });
    }
    if (!env.EMAIL || typeof env.EMAIL.send !== "function") {
      return json(500, { ok: false, error: "Could not send that message." });
    }
    const text = [
      "Name: " + name,
      "Email: " + email,
      "Phone: " + (phone || "(none)"),
      "",
      message,
    ].join("\n");
    try {
      await env.EMAIL.send({
        to: TO,
        from: FROM,
        replyTo: email,
        subject: "CloudEase support",
        text,
      });
    } catch (error) {
      const code = error && error.code;
      if (code) console.log("email send failed", code);
      return json(500, { ok: false, error: "Could not send that message." });
    }
    return json(200, { ok: true });
  },
};
