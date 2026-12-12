import assert from "node:assert/strict";
import test from "node:test";

import { canonicalRedirect } from "./canonical.mjs";

test("the old Pages host redirects and keeps the path", () => {
  assert.equal(
    canonicalRedirect("https://cloudease-4gs.pages.dev/pricing?x=1"),
    "https://cloudease.us/pricing/?x=1",
  );
  assert.equal(
    canonicalRedirect("https://cloudease-4gs.pages.dev/"),
    "https://cloudease.us/",
  );
});

test("www redirects to the apex and keeps the path", () => {
  assert.equal(
    canonicalRedirect("https://www.cloudease.us/"),
    "https://cloudease.us/",
  );
  assert.equal(
    canonicalRedirect("https://www.cloudease.us/pricing?x=1"),
    "https://cloudease.us/pricing/?x=1",
  );
});

test("only the directory pages gain a trailing slash", () => {
  assert.equal(
    canonicalRedirect("https://www.cloudease.us/pricing/"),
    "https://cloudease.us/pricing/",
  );
  assert.equal(
    canonicalRedirect("https://www.cloudease.us/404"),
    "https://cloudease.us/404",
  );
  assert.equal(
    canonicalRedirect("https://cloudease-4gs.pages.dev/og.png"),
    "https://cloudease.us/og.png",
  );
  assert.equal(
    canonicalRedirect("https://cloudease-4gs.pages.dev/sitemap.xml"),
    "https://cloudease.us/sitemap.xml",
  );
});

test("the live site and preview hosts stay put", () => {
  assert.equal(canonicalRedirect("https://cloudease.us/"), null);
  assert.equal(
    canonicalRedirect("https://7335990b.cloudease-4gs.pages.dev/pricing"),
    null,
  );
  assert.equal(canonicalRedirect("not a url"), null);
});
