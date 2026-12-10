import assert from "node:assert/strict";
import test from "node:test";

import { MAIL_HEADER, takeMail } from "./mail-header.mjs";

function encoded(payload) {
  return Buffer.from(JSON.stringify(payload), "utf8").toString("base64");
}

test("takeMail reads a reset payload and removes the header", () => {
  const payload = { kind: "reset", to: "ada@example.com", text: "link" };
  const headers = new Headers({ [MAIL_HEADER]: encoded(payload) });
  assert.deepEqual(takeMail(headers), payload);
  assert.equal(headers.get(MAIL_HEADER), null);
});

test("a bad header is removed and marked failed", () => {
  const headers = new Headers({ [MAIL_HEADER]: "not-base64" });
  assert.deepEqual(takeMail(headers), { failed: true });
  assert.equal(headers.get(MAIL_HEADER), null);
});

test("takeMail reads a verify payload and removes the header", () => {
  const payload = { kind: "verify", to: "ada@example.com", text: "link" };
  const headers = new Headers({ [MAIL_HEADER]: encoded(payload) });
  assert.deepEqual(takeMail(headers), payload);
  assert.equal(headers.get(MAIL_HEADER), null);
});

test("an unknown mail kind is removed and marked failed", () => {
  const payload = { kind: "other", to: "ada@example.com", text: "link" };
  const headers = new Headers({ [MAIL_HEADER]: encoded(payload) });
  assert.deepEqual(takeMail(headers), { failed: true });
  assert.equal(headers.get(MAIL_HEADER), null);
});

test("a response without the header is left alone", () => {
  const headers = new Headers({ "content-type": "text/html" });
  assert.equal(takeMail(headers), null);
  assert.equal(headers.get("content-type"), "text/html");
});
