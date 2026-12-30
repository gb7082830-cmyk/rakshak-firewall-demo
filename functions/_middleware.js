// Cloudflare Pages Middleware Function for Rakshak Firewall.
// Runs on all routes before serving static assets on Cloudflare Pages.

import { evaluateEdgeRequest } from "../waf-rules.js";

export async function onRequest(context) {
  const { request, env = {} } = context;
  const url = new URL(request.url);
  const cf = request.cf || {};

  const rawIp =
    request.headers.get("cf-connecting-ip") ||
    request.headers.get("x-forwarded-for") ||
    "";
  const ip = String(rawIp).split(",")[0].trim().replace(/^::ffff:/i, "");

  const blocked = await evaluateEdgeRequest({
    pathname: url.pathname || "/",
    search: url.search || "",
    method: request.method || "GET",
    userAgent: request.headers.get("user-agent") || "",
    ip,
    country: cf.country || request.headers.get("cf-ipcountry") || "",
    city: cf.city || "",
    rakshakUrl: (env.RAKSHAK_URL || "https://www.rakshakfirewall.com").trim(),
    siteId: (env.RAKSHAK_SITE_ID || "").trim(),
    ingestSecret: (env.RAKSHAK_INGEST_SECRET || "").trim(),
    wafMode: (env.RAKSHAK_WAF_MODE || "enforce").trim(),
    waitUntil: typeof context.waitUntil === "function" ? (p) => context.waitUntil(p) : undefined,
  });

  if (blocked) return blocked;
  return context.next();
}
