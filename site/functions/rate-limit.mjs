const WINDOW_MS = 10 * 60 * 1000;
const MAX_POSTS = 5;
const hits = new Map();

export function tooMany(ip, now = Date.now()) {
  const key = ip || "unknown";
  const recent = (hits.get(key) || []).filter((stamp) => now - stamp < WINDOW_MS);
  if (recent.length >= MAX_POSTS) {
    hits.set(key, recent);
    return true;
  }
  recent.push(now);
  hits.set(key, recent);
  return false;
}

export function resetLimits() {
  hits.clear();
}
