import assert from "node:assert/strict";
import test from "node:test";

import { FROM, outbound, SUPPORT_TO } from "./message.mjs";

test("support mail still goes to the proton address", () => {
  const mail = outbound({
    name: "Ada",
    email: "ada@example.com",
    phone: "",
    message: "Hello",
  });
  assert.equal(mail.binding, "EMAIL");
  assert.equal(mail.message.to, SUPPORT_TO);
  assert.equal(mail.message.to, "richardcaseyhpc@protonmail.com");
  assert.equal(mail.message.from, FROM);
  assert.equal(mail.message.replyTo, "ada@example.com");
  assert.equal(mail.message.subject, "CloudEase support");
  assert.match(mail.message.text, /Hello/);
});

test("a reset goes to the address in the payload", () => {
  const mail = outbound({
    kind: "reset",
    to: "ada@example.com",
    text: "Use this link once.",
  });
  assert.equal(mail.binding, "RESET");
  assert.equal(mail.message.to, "ada@example.com");
  assert.equal(mail.message.from, FROM);
  assert.equal(mail.message.replyTo, undefined);
  assert.equal(mail.message.text, "Use this link once.");
});

test("a verification goes to the address in the payload", () => {
  const mail = outbound({
    kind: "verify",
    to: "ada@example.com",
    text: "Use this link once.",
  });
  assert.equal(mail.binding, "RESET");
  assert.equal(mail.message.to, "ada@example.com");
  assert.equal(mail.message.from, FROM);
  assert.equal(mail.message.replyTo, undefined);
  assert.equal(mail.message.subject, "Verify your CloudEase email");
  assert.equal(mail.message.text, "Use this link once.");
});

test("a reset without an address is refused", () => {
  assert.equal(outbound({ kind: "reset", to: "not-an-email", text: "x" }), null);
  assert.equal(outbound({ kind: "other", to: "ada@example.com", text: "x" }), null);
});
