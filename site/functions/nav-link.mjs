export const DASHBOARD_HREF =
  "https://cloudease-control-plane.cloudease.workers.dev";
export const LOGIN_HREF = `${DASHBOARD_HREF}/login`;
export const NAV_COOKIE = "cloudease_nav";

const ALLOWED_NEXT = new Set([`${DASHBOARD_HREF}/`, LOGIN_HREF]);

const LOGIN_LINK = `<a href="${LOGIN_HREF}">Log in</a>`;
const DASHBOARD_LINK = `<a href="${DASHBOARD_HREF}">Dashboard</a>`;

export function nextTarget(raw) {
  return ALLOWED_NEXT.has(raw) ? raw : "/";
}

export function hasNavCookie(header) {
  return String(header || "")
    .split(";")
    .some((part) => part.trim() === `${NAV_COOKIE}=1`);
}

export function withDashboard(html) {
  if (html.includes(">Dashboard</a>") || !html.includes(LOGIN_LINK)) {
    return html;
  }
  return html.replace(LOGIN_LINK, `${DASHBOARD_LINK}\n${LOGIN_LINK}`);
}

export function decorateNav(html, cookieHeader) {
  if (!hasNavCookie(cookieHeader)) {
    return html;
  }
  return withDashboard(html);
}

export function navCookie(on) {
  const value = on ? `${NAV_COOKIE}=1` : `${NAV_COOKIE}=`;
  const age = on ? "86400" : "0";
  return `${value}; HttpOnly; Secure; Path=/; SameSite=Lax; Max-Age=${age}`;
}
