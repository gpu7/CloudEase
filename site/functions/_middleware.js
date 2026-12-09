import { decorateNav, hasNavCookie } from "./nav-link.mjs";

export async function onRequest(context) {
  const response = await context.next();
  const type = response.headers.get("content-type") || "";
  if (!type.includes("text/html")) {
    return response;
  }
  if (!hasNavCookie(context.request.headers.get("cookie"))) {
    return response;
  }
  const headers = new Headers(response.headers);
  headers.delete("content-length");
  const html = decorateNav(
    await response.text(),
    context.request.headers.get("cookie"),
  );
  return new Response(html, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
}
