// Netlify Edge Function for Rakshak Firewall.
// Delegates WAF inspection, Rakshak /api/check-ip blocking, and /api/ingest logging to waf-rules.js.

import { evaluateEdgeRequest } from "../../waf-rules.js";

function readEnv(name, fallback = "") {
  try {
    if (typeof Netlify !== "undefined" && Netlify.env && typeof Netlify.env.get === "function") {
      return (Netlify.env.get(name) || fallback).trim();
    }
  } catch (_) {}
  return fallback;
}

function extractVisitorIp(req, context) {
  const raw =
    req.headers.get("x-nf-client-connection-ip") ||
    req.headers.get("cf-connecting-ip") ||
    req.headers.get("x-forwarded-for") ||
    (context && context.ip) ||
    "";
  return String(raw).split(",")[0].trim().replace(/^::ffff:/i, "");
}

export default async function handler(req, context) {
  const url = new URL(req.url);
  const geo = (context && context.geo) || {};

  const blocked = await evaluateEdgeRequest({
    pathname: url.pathname || "/",
    search: url.search || "",
    method: req.method || "GET",
    userAgent: req.headers.get("user-agent") || "",
    ip: extractVisitorIp(req, context),
    country: (geo.country && geo.country.code) || req.headers.get("cf-ipcountry") || "",
    city: geo.city || "",
    rakshakUrl: readEnv("RAKSHAK_URL", "https://www.rakshakfirewall.com"),
    siteId: readEnv("RAKSHAK_SITE_ID"),
    ingestSecret: readEnv("RAKSHAK_INGEST_SECRET"),
    wafMode: readEnv("RAKSHAK_WAF_MODE", "enforce"),
    waitUntil: context && typeof context.waitUntil === "function" ? (p) => context.waitUntil(p) : undefined,
  });

  if (blocked) return blocked;
  return context.next();
}
