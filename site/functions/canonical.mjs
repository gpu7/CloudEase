const PAGES_HOST = "cloudease-4gs.pages.dev";
const WWW_HOST = "www.cloudease.us";
const CANONICAL_ORIGIN = "https://cloudease.us";

export function canonicalRedirect(raw) {
  let url;
  try {
    url = new URL(raw);
  } catch {
    return null;
  }
  if (url.hostname !== PAGES_HOST && url.hostname !== WWW_HOST) return null;
  const target = new URL(url.pathname + url.search, CANONICAL_ORIGIN);
  return target.toString();
}
