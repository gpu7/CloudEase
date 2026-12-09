import { navCookie, nextTarget } from "../nav-link.mjs";

export function onRequestGet(context) {
  const next = nextTarget(new URL(context.request.url).searchParams.get("next"));
  return new Response(null, {
    status: 302,
    headers: {
      Location: next,
      "Cache-Control": "no-store",
      "Set-Cookie": navCookie(false),
    },
  });
}
