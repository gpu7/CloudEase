import { outbound } from "./message.mjs";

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
    const mail = outbound(payload);
    if (!mail) {
      return json(400, { ok: false, error: "Could not send that message." });
    }
    const sender = env[mail.binding];
    if (!sender || typeof sender.send !== "function") {
      return json(500, { ok: false, error: "Could not send that message." });
    }
    try {
      await sender.send(mail.message);
    } catch (error) {
      const code = error && error.code;
      if (code) console.log("email send failed", code);
      return json(500, { ok: false, error: "Could not send that message." });
    }
    return json(200, { ok: true });
  },
};
