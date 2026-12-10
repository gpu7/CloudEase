const PAGES_HOST = "cloudease-4gs.pages.dev";
const WWW_HOST = "www.cloudease.us";
const CANONICAL_ORIGIN = "https://cloudease.us";
const DIRECTORY_PATHS = new Set([
  "/pricing",
  "/faq",
  "/contacts",
  "/privacy",
  "/terms",
]);

export function canonicalRedirect(raw) {
  let url;
  try {
    url = new URL(raw);
  } catch {
    return null;
  }
  if (url.hostname !== PAGES_HOST && url.hostname !== WWW_HOST) return null;
  let pathname = url.pathname;
  if (DIRECTORY_PATHS.has(pathname)) pathname += "/";
  const target = new URL(pathname + url.search, CANONICAL_ORIGIN);
  return target.toString();
}
