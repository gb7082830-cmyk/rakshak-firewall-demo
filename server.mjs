import http from "node:http";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import middleware from "./middleware.js";
import { buildBlockedHtml, inspectRequest } from "./waf-rules.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PORT = Number(process.env.PORT || 3000);
const HOST =
  process.env.HOST ||
  (process.env.RENDER || process.env.KOYEB_APP_NAME || process.env.RAILWAY_ENVIRONMENT
    ? "0.0.0.0"
    : "127.0.0.1");
const MAX_BODY_BYTES = 64 * 1024;
const RATE_WINDOW_MS = 10_000;

const PUBLIC_FILES = new Map([
  ["/", { file: "index.html", mime: "text/html; charset=utf-8" }],
  ["/index.html", { file: "index.html", mime: "text/html; charset=utf-8" }],
  ["/styles.css", { file: "styles.css", mime: "text/css; charset=utf-8" }],
  ["/app.js", { file: "app.js", mime: "application/javascript; charset=utf-8" }],
  ["/config.js", { file: "config.js", mime: "application/javascript; charset=utf-8" }],
  ["/rakshak.js", { file: "rakshak.js", mime: "application/javascript; charset=utf-8" }],
  ["/waf-rules.js", { file: "waf-rules.js", mime: "application/javascript; charset=utf-8" }],
]);

const securityState = {
  mode: process.env.RAKSHAK_WAF_MODE === "monitor" ? "monitor" : "enforce",
  rateLimitMax: 15,
  autoBanSeconds: 120,
  stats: {
    total: 0,
    allowed: 0,
    flagged: 0,
    blocked: 0,
    rateLimited: 0,
  },
  blocklist: new Set(["203.0.113.66"]),
  allowlist: new Set(),
  tempBans: new Map(), // ip -> { expiresAt, reason }
  rateBuckets: new Map(), // ip -> number[]
  events: [], // newest first, max 100
};

const sseClients = new Set();

function securityHeaders(extra = {}) {
  return {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
    ...extra,
  };
}

function pruneExpiredBans(now = Date.now()) {
  for (const [ip, ban] of securityState.tempBans.entries()) {
    if (ban.expiresAt <= now) securityState.tempBans.delete(ip);
  }
}

function snapshotState() {
  pruneExpiredBans();
  return {
    mode: securityState.mode,
    rateLimitMax: securityState.rateLimitMax,
    autoBanSeconds: securityState.autoBanSeconds,
    stats: { ...securityState.stats },
    blocklist: Array.from(securityState.blocklist),
    allowlist: Array.from(securityState.allowlist),
    tempBans: Array.from(securityState.tempBans.entries()).map(([ip, info]) => ({
      ip,
      reason: info.reason,
      remainingSeconds: Math.max(0, Math.ceil((info.expiresAt - Date.now()) / 1000)),
    })),
    events: securityState.events.slice(0, 60),
  };
}

function broadcast(eventName, payload) {
  const msg = `event: ${eventName}\ndata: ${JSON.stringify(payload)}\n\n`;
  for (const res of sseClients) {
    try {
      res.write(msg);
    } catch {
      sseClients.delete(res);
    }
  }
}

function recordEvent(entry) {
  securityState.stats.total += 1;
  if (entry.statusCode === 429) {
    securityState.stats.rateLimited += 1;
    securityState.stats.blocked += 1;
  } else if (entry.statusCode === 403) {
    securityState.stats.blocked += 1;
  } else if (entry.suspicious) {
    securityState.stats.flagged += 1;
  } else {
    securityState.stats.allowed += 1;
  }

  securityState.events.unshift(entry);
  if (securityState.events.length > 100) {
    securityState.events.length = 100;
  }
  broadcast("security_event", { entry, state: snapshotState() });
}

function checkRateLimit(ip, now = Date.now()) {
  const prev = securityState.rateBuckets.get(ip) || [];
  const recent = prev.filter((ts) => now - ts < RATE_WINDOW_MS);
  recent.push(now);
  securityState.rateBuckets.set(ip, recent);

  if (recent.length > securityState.rateLimitMax) {
    securityState.tempBans.set(ip, {
      expiresAt: now + securityState.autoBanSeconds * 1000,
      reason: `Exceeded ${securityState.rateLimitMax} req / 10s`,
    });
    return { exceeded: true, count: recent.length };
  }
  return { exceeded: false, count: recent.length };
}

function isSameOriginAdmin(req) {
  const origin = req.headers.origin;
  if (!origin) return true; // non-browser CLI requests
  const expectedHost = String(req.headers["x-forwarded-host"] || req.headers.host || "").toLowerCase();
  if (!expectedHost) return false;
  try {
    const u = new URL(origin);
    return u.host.toLowerCase() === expectedHost;
  } catch {
    return false;
  }
}

function normalizeIp(raw) {
  const s = String(raw || "").split(",")[0].trim();
  if (!s) return "127.0.0.1";
  return s.replace(/^::ffff:/i, "").slice(0, 64);
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    let bytes = 0;
    const chunks = [];
    req.on("data", (chunk) => {
      bytes += chunk.length;
      if (bytes > MAX_BODY_BYTES) {
        reject(Object.assign(new Error("Payload too large"), { statusCode: 413 }));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    req.on("error", reject);
  });
}

function sendJson(res, statusCode, data, extraHeaders = {}) {
  res.writeHead(
    statusCode,
    securityHeaders({
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      ...extraHeaders,
    })
  );
  res.end(JSON.stringify(data));
}

function evaluateSecurity({ ip, pathname, search, method, userAgent, body, forceBlock }) {
  const now = Date.now();
  pruneExpiredBans(now);

  if (securityState.allowlist.has(ip)) {
    const waf = inspectRequest({ pathname, search, method, userAgent, body });
    return {
      statusCode: 200,
      decision: "200 Allowlisted",
      rule: waf.matched ? `${waf.primary.name} (bypassed)` : "Allowlisted IP",
      category: waf.matched ? waf.primary.category : "allowlist",
      suspicious: waf.matched,
      findings: waf.findings,
    };
  }

  if (forceBlock || securityState.blocklist.has(ip)) {
    return {
      statusCode: 403,
      decision: "403 Blocked",
      rule: forceBlock ? "Simulated Blocklist" : "IP Blocklist",
      category: "blocklist",
      suspicious: true,
      findings: [],
      message: "Your IP address is on the active blocklist.",
    };
  }

  const tempBan = securityState.tempBans.get(ip);
  if (tempBan) {
    const rem = Math.max(1, Math.ceil((tempBan.expiresAt - now) / 1000));
    return {
      statusCode: 403,
      decision: "403 Auto-Banned",
      rule: `Auto-Ban (${rem}s left)`,
      category: "ddos",
      suspicious: true,
      findings: [],
      message: `Temporary IP ban active (${tempBan.reason}). Retry in ${rem}s.`,
    };
  }

  const rl = checkRateLimit(ip, now);
  if (rl.exceeded) {
    return {
      statusCode: 429,
      decision: "429 Rate Limited",
      rule: `Sliding Window (${rl.count}/${securityState.rateLimitMax} in 10s)`,
      category: "ddos",
      suspicious: true,
      findings: [],
      message: `Rate limit exceeded. IP temporarily banned for ${securityState.autoBanSeconds}s.`,
    };
  }

  const waf = inspectRequest({ pathname, search, method, userAgent, body });
  if (waf.matched) {
    const enforce = securityState.mode === "enforce";
    return {
      statusCode: enforce ? 403 : 200,
      decision: enforce ? "403 WAF Blocked" : "200 WAF Flagged",
      rule: waf.primary.name,
      category: waf.primary.category,
      suspicious: true,
      findings: waf.findings,
      message: enforce
        ? `Blocked by WAF rule: ${waf.primary.name} (${waf.primary.severity}).`
        : "",
    };
  }

  return {
    statusCode: 200,
    decision: "200 Allowed",
    rule: "Clean Request",
    category: "normal",
    suspicious: false,
    findings: [],
  };
}

const server = http.createServer(async (req, res) => {
  let fullUrl;
  try {
    fullUrl = new URL(req.url || "/", `http://${HOST}:${PORT}`);
  } catch {
    res.writeHead(400, securityHeaders({ "Content-Type": "text/plain; charset=utf-8" }));
    res.end("Bad Request");
    return;
  }

  const pathname = fullUrl.pathname;
  const method = (req.method || "GET").toUpperCase();

  // Live SSE feed for the dashboard
  if (pathname === "/api/live/stream" && method === "GET") {
    res.writeHead(
      200,
      securityHeaders({
        "Content-Type": "text/event-stream; charset=utf-8",
        "Cache-Control": "no-cache, no-transform",
        Connection: "keep-alive",
      })
    );
    res.write(`event: state\ndata: ${JSON.stringify(snapshotState())}\n\n`);
    sseClients.add(res);
    req.on("close", () => sseClients.delete(res));
    return;
  }

  if (pathname === "/api/live/state" && method === "GET") {
    sendJson(res, 200, snapshotState());
    return;
  }

  if (pathname.startsWith("/api/live/") && method === "POST") {
    if (!isSameOriginAdmin(req)) {
      sendJson(res, 403, { error: "Cross-origin state mutation blocked." });
      return;
    }

    let raw = "";
    try {
      raw = await readBody(req);
    } catch (err) {
      sendJson(res, err.statusCode || 400, { error: err.message });
      return;
    }

    let body = {};
    try {
      body = raw ? JSON.parse(raw) : {};
    } catch {
      sendJson(res, 400, { error: "Invalid JSON body." });
      return;
    }

    if (pathname === "/api/live/ip") {
      const action = String(body.action || "");
      const ip = normalizeIp(body.ip);
      if (action === "block") {
        securityState.allowlist.delete(ip);
        securityState.blocklist.add(ip);
      } else if (action === "unblock") {
        securityState.blocklist.delete(ip);
        securityState.tempBans.delete(ip);
      } else if (action === "allow") {
        securityState.blocklist.delete(ip);
        securityState.tempBans.delete(ip);
        securityState.allowlist.add(ip);
      } else if (action === "unallow") {
        securityState.allowlist.delete(ip);
      } else if (action === "clear_bans") {
        securityState.tempBans.clear();
        securityState.rateBuckets.clear();
      } else {
        sendJson(res, 400, { error: "Unsupported IP action." });
        return;
      }
      const snap = snapshotState();
      broadcast("state", snap);
      sendJson(res, 200, snap);
      return;
    }

    if (pathname === "/api/live/rules") {
      if (body.mode === "enforce" || body.mode === "monitor") {
        securityState.mode = body.mode;
      }
      if (Number.isInteger(Number(body.rateLimitMax)) && Number(body.rateLimitMax) >= 2 && Number(body.rateLimitMax) <= 500) {
        securityState.rateLimitMax = Number(body.rateLimitMax);
      }
      if (Number.isInteger(Number(body.autoBanSeconds)) && Number(body.autoBanSeconds) >= 5 && Number(body.autoBanSeconds) <= 3600) {
        securityState.autoBanSeconds = Number(body.autoBanSeconds);
      }
      const snap = snapshotState();
      broadcast("state", snap);
      sendJson(res, 200, snap);
      return;
    }

    if (pathname === "/api/live/clear") {
      securityState.events = [];
      securityState.stats = { total: 0, allowed: 0, flagged: 0, blocked: 0, rateLimited: 0 };
      const snap = snapshotState();
      broadcast("state", snap);
      sendJson(res, 200, snap);
      return;
    }
  }

  // Interactive security probe endpoint (runs real WAF + rate limiter + blocklist + optional Rakshak sync)
  if (pathname === "/demo/probe") {
    let bodyText = "";
    if (method !== "GET" && method !== "HEAD") {
      try {
        bodyText = await readBody(req);
      } catch (err) {
        sendJson(res, err.statusCode || 400, { error: err.message });
        return;
      }
    }

    const ip = normalizeIp(req.headers["x-forwarded-for"] || req.socket.remoteAddress);
    const forceBlock = req.headers["x-demo-force-block"] === "1";
    const targetRaw = fullUrl.searchParams.get("path") || "/";
    let targetUrl;
    try {
      targetUrl = new URL(targetRaw, `http://${HOST}:${PORT}`);
    } catch {
      targetUrl = new URL("/", `http://${HOST}:${PORT}`);
    }
    const probeMethod = String(req.headers["x-demo-method"] || method).toUpperCase();
    const probeUa = String(req.headers["x-demo-user-agent"] || req.headers["user-agent"] || "");

    const verdict = evaluateSecurity({
      ip,
      pathname: targetUrl.pathname,
      search: targetUrl.search,
      method: probeMethod,
      userAgent: probeUa,
      body: bodyText,
      forceBlock,
    });

    // Optionally run real upstream Rakshak check-ip / ingest when server secrets are configured.
    let upstreamStatus = null;
    if (verdict.statusCode === 200 && process.env.RAKSHAK_SITE_ID && process.env.RAKSHAK_INGEST_SECRET) {
      const mwRes = await middleware(
        new Request(`http://${HOST}:${PORT}${targetUrl.pathname}${targetUrl.search}`, {
          method: probeMethod,
          headers: {
            "x-forwarded-for": ip,
            "user-agent": probeUa,
          },
        }),
        { waitUntil: (p) => void Promise.resolve(p) }
      );
      if (mwRes) {
        upstreamStatus = mwRes.status;
        if (mwRes.status === 403) {
          verdict.statusCode = 403;
          verdict.decision = "403 Upstream Rakshak";
          verdict.rule = "Rakshak /api/check-ip";
        }
      }
    }

    recordEvent({
      time: new Date().toLocaleTimeString(),
      ip,
      method: probeMethod,
      path: `${targetUrl.pathname}${targetUrl.search}`,
      rule: verdict.rule,
      category: verdict.category,
      suspicious: verdict.suspicious,
      statusCode: verdict.statusCode,
      decision: verdict.decision,
      source: "probe",
    });

    if (verdict.statusCode === 403 || verdict.statusCode === 429) {
      const extra = verdict.statusCode === 429 ? { "Retry-After": String(securityState.autoBanSeconds) } : {};
      res.writeHead(
        verdict.statusCode,
        securityHeaders({
          "Content-Type": "text/html; charset=utf-8",
          "Cache-Control": "no-store",
          "X-Rakshak-Decision": verdict.decision,
          ...extra,
        })
      );
      res.end(
        buildBlockedHtml({
          title: verdict.statusCode === 429 ? "Rate Limit Exceeded" : "Access Restricted",
          message: verdict.message,
          rule: verdict.rule,
          ip,
        })
      );
      return;
    }

    sendJson(res, 200, {
      ok: true,
      mode: securityState.mode,
      ip,
      method: probeMethod,
      path: `${targetUrl.pathname}${targetUrl.search}`,
      verdict,
      upstreamStatus,
    });
    return;
  }

  // Serve only allowlisted public frontend files; run WAF + rate-limit on all other routes.
  const pub = PUBLIC_FILES.get(pathname);
  if (pub && (method === "GET" || method === "HEAD") && !fullUrl.search) {
    const filePath = path.join(__dirname, pub.file);
    res.writeHead(
      200,
      securityHeaders({
        "Content-Type": pub.mime,
        "Cache-Control": "no-cache",
      })
    );
    if (method === "HEAD") {
      res.end();
      return;
    }
    fs.createReadStream(filePath).pipe(res);
    return;
  }

  // Direct traffic hitting any non-allowlisted route (e.g., curl http://127.0.0.1:3000/.env or /?id=1' OR 1=1)
  let bodyText = "";
  if (method !== "GET" && method !== "HEAD") {
    try {
      bodyText = await readBody(req);
    } catch (err) {
      sendJson(res, err.statusCode || 400, { error: err.message });
      return;
    }
  }

  const ip = normalizeIp(req.headers["x-forwarded-for"] || req.socket.remoteAddress);
  const verdict = evaluateSecurity({
    ip,
    pathname,
    search: fullUrl.search,
    method,
    userAgent: String(req.headers["user-agent"] || ""),
    body: bodyText,
    forceBlock: false,
  });

  recordEvent({
    time: new Date().toLocaleTimeString(),
    ip,
    method,
    path: `${pathname}${fullUrl.search}`,
    rule: verdict.rule,
    category: verdict.category,
    suspicious: verdict.suspicious,
    statusCode: verdict.statusCode,
    decision: verdict.decision,
    source: "http",
  });

  if (verdict.statusCode === 403 || verdict.statusCode === 429) {
    res.writeHead(
      verdict.statusCode,
      securityHeaders({
        "Content-Type": "text/html; charset=utf-8",
        "Cache-Control": "no-store",
      })
    );
    res.end(
      buildBlockedHtml({
        title: verdict.statusCode === 429 ? "Rate Limit Exceeded" : "Access Restricted",
        message: verdict.message,
        rule: verdict.rule,
        ip,
      })
    );
    return;
  }

  res.writeHead(404, securityHeaders({ "Content-Type": "text/plain; charset=utf-8" }));
  res.end("Not Found");
});

server.listen(PORT, HOST, () => {
  console.log(`Rakshak Live Security Demo listening on http://${HOST}:${PORT}`);
});
