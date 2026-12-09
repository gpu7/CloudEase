export const SUPPORT_TO = "richardcaseyhpc@protonmail.com";
export const FROM = "contact@cloudease.us";
const MAX_MESSAGE = 4000;

function clean(value) {
  return String(value || "").replace(/[\r\n]+/g, " ").trim();
}

function emailOk(email) {
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) && email.length <= 200;
}

export function outbound(payload) {
  if (!payload || typeof payload !== "object") {
    return null;
  }
  if (payload.kind === "reset") {
    const to = clean(payload.to);
    const text = String(payload.text || "").replace(/\r\n/g, "\n").trim();
    if (!emailOk(to) || !text || text.length > MAX_MESSAGE) {
      return null;
    }
    return {
      binding: "RESET",
      message: {
        to,
        from: FROM,
        subject: "Reset your CloudEase password",
        text,
      },
    };
  }
  if (payload.kind) {
    return null;
  }
  const name = clean(payload.name);
  const email = clean(payload.email);
  const phone = clean(payload.phone);
  const message = String(payload.message || "").replace(/\r\n/g, "\n").trim();
  if (!name || name.length > 200 || !emailOk(email) || !message || message.length > MAX_MESSAGE) {
    return null;
  }
  if (phone.length > 40) {
    return null;
  }
  return {
    binding: "EMAIL",
    message: {
      to: SUPPORT_TO,
      from: FROM,
      replyTo: email,
      subject: "CloudEase support",
      text: ["Name: " + name, "Email: " + email, "Phone: " + (phone || "(none)"), "", message].join(
        "\n",
      ),
    },
  };
}
