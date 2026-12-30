// Vercel Edge Middleware for Rakshak Firewall.
// Delegates WAF inspection, Rakshak /api/check-ip blocking, and /api/ingest logging to waf-rules.js.

import { evaluateEdgeRequest } from "./waf-rules.js";

export const config = {
  matcher: "/:path*",
};

const env = typeof process !== "undefined" && process.env ? process.env : {};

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
  return (
    normalizeIpToken(req.headers.get("x-vercel-forwarded-for")) ||
    normalizeIpToken(req.headers.get("x-real-ip")) ||
    normalizeIpToken(req.headers.get("x-forwarded-for")) ||
    ""
  );
}

export default async function middleware(req, ctx) {
  let url;
  try {
    url = new URL(req.url, "http://localhost");
  } catch {
    return new Response("Bad Request", { status: 400 });
  }

  const hasCfEdge = hasTrustedCloudflareEdge(req);
  const blocked = await evaluateEdgeRequest({
    pathname: url.pathname || "/",
    search: url.search || "",
    method: req.method || "GET",
    userAgent: req.headers.get("user-agent") || "",
    ip: extractVisitorIp(req),
    country: (hasCfEdge ? req.headers.get("cf-ipcountry") : "") || req.headers.get("x-vercel-ip-country") || "",
    city: (hasCfEdge ? req.headers.get("cf-ipcity") : "") || req.headers.get("x-vercel-ip-city") || "",
    rakshakUrl: env.RAKSHAK_URL || "https://www.rakshakfirewall.com",
    siteId: (env.RAKSHAK_SITE_ID || "").trim(),
    ingestSecret: (env.RAKSHAK_INGEST_SECRET || "").trim(),
    wafMode: (env.RAKSHAK_WAF_MODE || "enforce").trim(),
    waitUntil: ctx && typeof ctx.waitUntil === "function" ? (p) => ctx.waitUntil(p) : undefined,
  });

  if (blocked) return blocked;
}
