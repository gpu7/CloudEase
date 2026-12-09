import assert from "node:assert/strict";
import test from "node:test";

import { resetLimits, tooMany } from "./rate-limit.mjs";

const WINDOW_MS = 10 * 60 * 1000;

test("five posts are allowed and the sixth waits", () => {
  resetLimits();
  const now = 1_000_000;
  for (let i = 0; i < 5; i += 1) {
    assert.equal(tooMany("1.2.3.4", now + i), false);
  }
  assert.equal(tooMany("1.2.3.4", now + 5), true);
  assert.equal(tooMany("5.6.7.8", now + 5), false);
});

test("the same address is allowed again after the window", () => {
  resetLimits();
  const now = 2_000_000;
  for (let i = 0; i < 5; i += 1) {
    assert.equal(tooMany("1.2.3.4", now), false);
  }
  assert.equal(tooMany("1.2.3.4", now + WINDOW_MS), false);
});

test("a missing address shares one bucket", () => {
  resetLimits();
  const now = 3_000_000;
  for (let i = 0; i < 5; i += 1) {
    assert.equal(tooMany("", now), false);
  }
  assert.equal(tooMany("", now), true);
  assert.equal(tooMany(undefined, now), true);
});
