// Netlify Edge Function for Rakshak Firewall:
// 1. Edge WAF signature inspection via shared waf-rules.js (SQLi, XSS, LFI, RCE, dotfile scans, scanner UAs)
// 2. Optional Rakshak Cloud /api/check-ip blocking & async /api/ingest logging via Netlify env vars

import { buildBlockedHtml, inspectRequest, isSafeStaticAsset } from "../../waf-rules.js";

function readEnv(name, fallback = "") {
  try {
    if (typeof Netlify !== "undefined" && Netlify.env && typeof Netlify.env.get === "function") {
      return (Netlify.env.get(name) || fallback).trim();
    }
  } catch (_) {}
  return fallback;
}

function createTimeoutSignal(ms) {
  return typeof AbortSignal !== "undefined" && typeof AbortSignal.timeout === "function"
    ? AbortSignal.timeout(ms)
    : undefined;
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

function forwardIngest(context, { rakshakUrl, siteId, ingestSecret, visitorIp, visitorCountry, visitorCity, requestPath, reqMethod, userAgent }) {
  if (!siteId || !ingestSecret || !visitorIp) return;
  const init = {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "x-ingest-secret": ingestSecret,
      "x-visitor-ip": visitorIp,
      "x-visitor-country": visitorCountry,
      "x-visitor-city": visitorCity ? encodeURIComponent(visitorCity) : "",
    },
    body: JSON.stringify({
      site_id: siteId,
      url: requestPath,
      method: reqMethod,
      user_agent: (userAgent || "").slice(0, 500),
    }),
  };
  const sig = createTimeoutSignal(2500);
  if (sig) init.signal = sig;
  const p = fetch(`${rakshakUrl}/api/ingest`, init).catch(() => {});
  if (context && typeof context.waitUntil === "function") {
    context.waitUntil(p);
  }
}

export default async function handler(req, context) {
  const url = new URL(req.url);
  const pathname = url.pathname || "/";
  const reqMethod = (req.method || "GET").toUpperCase();

  if (isSafeStaticAsset(pathname, reqMethod, url.search)) {
    return context.next();
  }

  const rakshakUrl = readEnv("RAKSHAK_URL", "https://www.rakshakfirewall.com").replace(/\/+$/, "");
  const siteId = readEnv("RAKSHAK_SITE_ID");
  const ingestSecret = readEnv("RAKSHAK_INGEST_SECRET");
  const wafMode = readEnv("RAKSHAK_WAF_MODE", "enforce").toLowerCase();

  const visitorIp = extractVisitorIp(req, context);
  const geo = (context && context.geo) || {};
  const visitorCountry = (geo.country && geo.country.code) || req.headers.get("cf-ipcountry") || "";
  const visitorCity = geo.city || "";
  const requestPath = (pathname + (url.search || "")).slice(0, 2000);
  const userAgent = req.headers.get("user-agent") || "";

  const waf = inspectRequest({
    pathname,
    search: url.search || "",
    method: reqMethod,
    userAgent,
  });

  if (waf.matched && wafMode === "enforce") {
    forwardIngest(context, {
      rakshakUrl,
      siteId,
      ingestSecret,
      visitorIp,
      visitorCountry,
      visitorCity,
      requestPath,
      reqMethod,
      userAgent,
    });
    return new Response(
      buildBlockedHtml({
        message: `Blocked suspicious ${waf.primary.category} pattern.`,
        rule: waf.primary.name,
        ip: visitorIp,
      }),
      {
        status: 403,
        headers: {
          "Content-Type": "text/html; charset=utf-8",
          "Cache-Control": "no-store, no-cache, must-revalidate",
          "X-Rakshak-WAF": waf.primary.id,
        },
      }
    );
  }

  if (siteId && ingestSecret && visitorIp) {
    let check = { blocked: false, message: "" };
    try {
      const checkInit = {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "x-ingest-secret": ingestSecret,
        },
        body: JSON.stringify({
          site_id: siteId,
          ip: visitorIp,
          country: visitorCountry,
          path: requestPath,
          method: reqMethod,
        }),
      };
      const sig = createTimeoutSignal(5000);
      if (sig) checkInit.signal = sig;
      const res = await fetch(`${rakshakUrl}/api/check-ip`, checkInit);
      if (res.ok) check = await res.json();
    } catch {
      check = { blocked: false, message: "" };
    }

    if (check && check.blocked === true) {
      return new Response(
        buildBlockedHtml({
          message: check.message || "Your IP address is on the website blocklist.",
          rule: "Rakshak IP Blocklist",
          ip: visitorIp,
        }),
        {
          status: 403,
          headers: {
            "Content-Type": "text/html; charset=utf-8",
            "Cache-Control": "no-store, no-cache, must-revalidate",
          },
        }
      );
    }

    forwardIngest(context, {
      rakshakUrl,
      siteId,
      ingestSecret,
      visitorIp,
      visitorCountry,
      visitorCity,
      requestPath,
      reqMethod,
      userAgent,
    });
  }

  return context.next();
}
