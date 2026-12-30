// Vercel Edge Middleware for Rakshak Firewall:
// 1. Edge WAF signature inspection (SQLi, XSS, LFI/traversal, RCE, dotfile scans, scanner UAs)
// 2. Trusted Cloudflare peer IP validation
// 3. Remote Rakshak IP block check (POST /api/check-ip) & async telemetry (POST /api/ingest)

import { buildBlockedHtml, inspectRequest, isSafeStaticAsset } from "./waf-rules.js";

export const config = {
  matcher: "/:path*",
};

const env = typeof process !== "undefined" && process.env ? process.env : {};
const RAKSHAK_URL = (env.RAKSHAK_URL || "https://www.rakshakfirewall.com").replace(/\/+$/, "");
const SITE_ID = (env.RAKSHAK_SITE_ID || "").trim();
const INGEST_SECRET = (env.RAKSHAK_INGEST_SECRET || "").trim();
// "enforce" blocks matched WAF signatures at the edge with HTTP 403; "monitor" logs only.
const WAF_MODE = (env.RAKSHAK_WAF_MODE || "enforce").trim().toLowerCase();
const CHECK_TIMEOUT_MS = 5000;

const CF_IPV4_CIDRS = [
  [0xadf53000, 20],
  [0x6715f400, 22],
  [0x6716c800, 22],
  [0x671f0400, 22],
  [0x8d654000, 18],
  [0x6ca2c000, 18],
  [0xbe5df000, 20],
  [0xbc726000, 20],
  [0xc5eaf000, 22],
  [0xc6298000, 17],
  [0xa29e0000, 15],
  [0x68100000, 13],
  [0x68180000, 14],
  [0xac400000, 13],
  [0x83004800, 22],
];
const CF_V6_RE =
  /^(?:2400:cb00:|2606:4700:|2803:f800:|2405:b500:|2405:8100:|2a06:98c[0-7]:|2c0f:f248:)/i;

function normalizeIpToken(raw) {
  if (!raw) return "";
  let first = String(raw).split(",")[0]?.trim() || "";
  if (!first) return "";
  if (first.startsWith("[")) {
    const closeIdx = first.indexOf("]");
    if (closeIdx > 1) first = first.slice(1, closeIdx).trim();
  }
  const mappedV4 = /^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/i.exec(first);
  if (mappedV4) return mappedV4[1];
  const colonCount = (first.match(/:/g) || []).length;
  if (colonCount === 1 && /^\d{1,3}(?:\.\d{1,3}){3}:\d+$/.test(first)) {
    return first.slice(0, first.indexOf(":"));
  }
  return first;
}

function isCloudflarePeer(ip) {
  const clean = normalizeIpToken(ip);
  if (!clean) return false;
  const p = clean.split(".");
  if (p.length === 4) {
    let n = 0;
    for (let i = 0; i < 4; i++) {
      const v = Number(p[i]);
      if (!Number.isInteger(v) || v < 0 || v > 255) return false;
      n = ((n << 8) | v) >>> 0;
    }
    for (let j = 0; j < CF_IPV4_CIDRS.length; j++) {
      const [net, bits] = CF_IPV4_CIDRS[j];
      const mask = bits === 0 ? 0 : (~0 << (32 - bits)) >>> 0;
      if ((n & mask) === (net & mask)) return true;
    }
    return false;
  }
  return CF_V6_RE.test(clean);
}

function hasTrustedCloudflareEdge(req) {
  if (!req.headers.get("cf-ray")) return false;
  const peerIp = normalizeIpToken(
    req.headers.get("x-real-ip") ||
      req.headers.get("x-vercel-forwarded-for") ||
      req.headers.get("x-forwarded-for")
  );
  if (req.headers.get("x-vercel-id") || peerIp) {
    return isCloudflarePeer(peerIp);
  }
  return true;
}

function extractVisitorIp(req) {
  const cfIp = normalizeIpToken(req.headers.get("cf-connecting-ip"));
  if (hasTrustedCloudflareEdge(req) && cfIp) return cfIp;
  const vercelFwd = normalizeIpToken(req.headers.get("x-vercel-forwarded-for"));
  if (vercelFwd) return vercelFwd;
  const realIp = normalizeIpToken(req.headers.get("x-real-ip"));
  if (realIp) return realIp;
  const fwd = normalizeIpToken(req.headers.get("x-forwarded-for"));
  if (fwd) return fwd;
  return "";
}

function createTimeoutSignal(ms) {
  return typeof AbortSignal !== "undefined" && typeof AbortSignal.timeout === "function"
    ? AbortSignal.timeout(ms)
    : undefined;
}

function forwardIngest(ctx, { visitorIp, visitorCountry, visitorCityHeader, requestPath, reqMethod, userAgent }) {
  if (!SITE_ID || !INGEST_SECRET || !visitorIp) return;
  const hasWaitUntil = Boolean(ctx && typeof ctx.waitUntil === "function");
  const ingestInit = {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "x-ingest-secret": INGEST_SECRET,
      "x-visitor-ip": visitorIp,
      "x-visitor-country": visitorCountry,
      "x-visitor-city": visitorCityHeader,
    },
    body: JSON.stringify({
      site_id: SITE_ID,
      url: requestPath,
      method: reqMethod,
      user_agent: (userAgent || "").slice(0, 500),
    }),
  };
  if (!hasWaitUntil) {
    const ingestSignal = createTimeoutSignal(2500);
    if (ingestSignal) ingestInit.signal = ingestSignal;
  }
  const p = fetch(`${RAKSHAK_URL}/api/ingest`, ingestInit).catch(() => {});
  if (hasWaitUntil) {
    ctx.waitUntil(p);
  }
}

export default async function middleware(req, ctx) {
  let url;
  try {
    url = new URL(req.url, "http://localhost");
  } catch {
    return new Response("Bad Request", { status: 400 });
  }

  const pathname = url.pathname || "/";
  const reqMethod = (req.method || "GET").toUpperCase();
  if (isSafeStaticAsset(pathname, reqMethod, url.search)) return;

  const visitorIp = extractVisitorIp(req);
  const hasCfEdge = hasTrustedCloudflareEdge(req);
  const visitorCountry =
    (hasCfEdge ? req.headers.get("cf-ipcountry") : "") ||
    req.headers.get("x-vercel-ip-country") ||
    "";
  const visitorCityRaw =
    (hasCfEdge ? req.headers.get("cf-ipcity") : "") ||
    req.headers.get("x-vercel-ip-city") ||
    "";
  const visitorCityHeader = visitorCityRaw ? encodeURIComponent(visitorCityRaw) : "";
  const requestPath = (pathname + (url.search || "")).slice(0, 2000);
  const userAgent = req.headers.get("user-agent") || "";

  // 1. Edge WAF signature inspection (active even before remote Rakshak sync).
  const waf = inspectRequest({
    pathname,
    search: url.search || "",
    method: reqMethod,
    userAgent,
  });

  if (waf.matched && WAF_MODE === "enforce") {
    forwardIngest(ctx, {
      visitorIp,
      visitorCountry,
      visitorCityHeader,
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

  // 2. Remote Rakshak blocklist check when server credentials are configured.
  if (!SITE_ID || !INGEST_SECRET || !visitorIp) return;

  let check = { blocked: false, message: "" };
  try {
    const checkInit = {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "x-ingest-secret": INGEST_SECRET,
      },
      body: JSON.stringify({
        site_id: SITE_ID,
        ip: visitorIp,
        country: visitorCountry,
        path: requestPath,
        method: reqMethod,
      }),
      cache: "no-store",
    };
    const checkSignal = createTimeoutSignal(CHECK_TIMEOUT_MS);
    if (checkSignal) checkInit.signal = checkSignal;

    const response = await fetch(`${RAKSHAK_URL}/api/check-ip`, checkInit);
    if (response.ok) {
      check = await response.json();
    }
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

  forwardIngest(ctx, {
    visitorIp,
    visitorCountry,
    visitorCityHeader,
    requestPath,
    reqMethod,
    userAgent,
  });
}
