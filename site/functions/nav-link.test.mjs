import assert from "node:assert/strict";
import test from "node:test";

import {
  DASHBOARD_HREF,
  LOGIN_HREF,
  decorateNav,
  hasNavCookie,
  navCookie,
  nextTarget,
} from "./nav-link.mjs";

const HEADER = `<nav>
<a href="/">Home</a>
<a href="/pricing">Pricing</a>
<a href="/contacts">Contact</a>
<a href="${LOGIN_HREF}">Log in</a>
</nav>`;

test("a logged-out page has no Dashboard link", () => {
  assert.equal(decorateNav(HEADER, ""), HEADER);
  assert.equal(decorateNav(HEADER, "cloudease_nav=0"), HEADER);
  assert.equal(hasNavCookie("cloudease_nav=12"), false);
});

test("a flagged page inserts Dashboard before Log in", () => {
  assert.equal(hasNavCookie("theme=light; cloudease_nav=1"), true);
  const page = decorateNav(HEADER, "cloudease_nav=1");
  assert.ok(page.includes(`<a href="${DASHBOARD_HREF}">Dashboard</a>`));
  assert.ok(page.indexOf(">Dashboard</a>") < page.indexOf(">Log in</a>"));
  assert.ok(page.includes('href="/"'));
  assert.ok(page.includes('href="/pricing"'));
  assert.ok(page.includes('href="/contacts"'));
  assert.equal(decorateNav(page, "cloudease_nav=1"), page);
});

test("next is limited to the control plane dashboard and login", () => {
  assert.equal(nextTarget(`${DASHBOARD_HREF}/`), `${DASHBOARD_HREF}/`);
  assert.equal(nextTarget(LOGIN_HREF), LOGIN_HREF);
  assert.equal(nextTarget("https://example.com"), "/");
  assert.equal(nextTarget(`${DASHBOARD_HREF}/account`), "/");
  assert.equal(nextTarget(null), "/");
  assert.match(navCookie(true), /cloudease_nav=1;.*Max-Age=86400/);
  assert.match(navCookie(false), /cloudease_nav=;.*Max-Age=0/);
});
