// Shared zero-dependency WAF signature & evasion-normalization engine.
// Used by Vercel Edge middleware (middleware.js), Node server (server.mjs), and static UI (app.js).

export const STATIC_ASSET_RE =
  /\.(?:js|mjs|css|map|png|jpe?g|gif|webp|avif|svg|ico|bmp|woff2?|ttf|otf|eot|mp4|webm|mp3|wav)$/i;

const SENSITIVE_PATH_RE =
  /(?:^|\/)(?:\.env(?:\.|$)|\.git(?:\/|$)|\.htaccess|\.htpasswd|\.aws\/credentials|wp-login\.php|wp-admin(?:\/|$)|xmlrpc\.php|phpmyadmin(?:\/|$)|actuator(?:\/|$)|server-status|config\.php|id_rsa(?:\.pub)?$)/i;

const TRAVERSAL_RE =
  /(?:\.\.[\\/]|%2e%2e|%252e|\/etc\/passwd|\/etc\/shadow|\/proc\/self\/environ|win\.ini|boot\.ini)/i;

const SQLI_RE =
  /(?:\bunion\b[\s\S]{0,24}\bselect\b|\bselect\b[\s\S]{0,40}\bfrom\b|\bor\s+1\s*=\s*1\b|\band\s+1\s*=\s*1\b|'\s*(?:or|and)\s*'[^']*'\s*=\s*'|;\s*(?:drop|delete|truncate|alter|insert|update)\b|\b(?:sleep|benchmark)\s*\(|\bwaitfor\s+delay\b|--\s*$|\/\*[\s\S]*\*\/)/i;

const XSS_RE =
  /(?:<\s*script\b|javascript\s*:|data\s*:\s*text\/html|\bon(?:error|load|mouseover|focus|click)\s*=|<\s*(?:svg|iframe|object|embed)\b[^>]*\b(?:on\w+|srcdoc)\s*=|document\.cookie|\beval\s*\()/i;

const RCE_RE =
  /(?:[;&|`]\s*(?:cat|ls|id|whoami|uname|curl|wget|nc|bash|sh|python|perl|php)\b|\$\([^)]+\)|\/bin\/(?:ba)?sh\b|cmd\.exe|powershell\.exe)/i;

const BAD_BOT_UA_RE =
  /(?:sqlmap|nikto|nmap|masscan|gobuster|dirbuster|feroxbuster|nuclei|wpscan|hydra|zgrab|acunetix|nessus|openvas|havij|python-urllib\/|curl\/.*exploit)/i;

const RULE_TABLE = [
  { id: "waf_lfi_traversal", name: "Path Traversal / LFI", category: "lfi", severity: "critical", re: TRAVERSAL_RE, target: "url" },
  { id: "waf_sensitive_scan", name: "Sensitive Path / Dotfile Probe", category: "scanning", severity: "high", re: SENSITIVE_PATH_RE, target: "path" },
  { id: "waf_rce_cmdi", name: "Command Injection", category: "rce", severity: "critical", re: RCE_RE, target: "url_and_body" },
  { id: "waf_sqli", name: "SQL Injection", category: "sql_injection", severity: "critical", re: SQLI_RE, target: "url_and_body" },
  { id: "waf_xss", name: "Cross-Site Scripting (XSS)", category: "xss", severity: "high", re: XSS_RE, target: "url_and_body" },
];

export function decodeSafe(input) {
  let current = String(input || "");
  for (let i = 0; i < 2; i++) {
    try {
      const next = decodeURIComponent(current);
      if (next === current) break;
      current = next;
    } catch {
      break;
    }
  }
  return current;
}

export function isSafeStaticAsset(pathname, method, search) {
  const m = (method || "GET").toUpperCase();
  const hasQuery = Boolean(search && search.length > 1);
  const noTraversal = !pathname.includes("..") && !/%2e/i.test(pathname);
  return (
    pathname.startsWith("/_next/static") ||
    pathname.startsWith("/_next/image") ||
    ((m === "GET" || m === "HEAD") &&
      !hasQuery &&
      noTraversal &&
      (/\.webmanifest$/i.test(pathname) || STATIC_ASSET_RE.test(pathname)))
  );
}

/**
 * Inspects request path, decoded query, user-agent, and optional body against WAF signatures.
 * Returns { matched, blocked, findings, primary }.
 */
export function inspectRequest({ pathname = "/", search = "", method = "GET", userAgent = "", body = "" }) {
  const rawUrl = `${pathname}${search}`;
  const decodedUrl = decodeSafe(rawUrl);
  const decodedPath = decodeSafe(pathname);
  const decodedBody = decodeSafe(body);
  const combinedUrlAndBody = `${decodedUrl}\n${decodedBody}`;

  const findings = [];

  if (!["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"].includes(method.toUpperCase())) {
    findings.push({
      id: "waf_bad_method",
      name: "Disallowed HTTP Method",
      category: "protocol",
      severity: "medium",
    });
  }

  for (const rule of RULE_TABLE) {
    const haystack =
      rule.target === "path"
        ? decodedPath
        : rule.target === "url"
          ? `${rawUrl}\n${decodedUrl}`
          : combinedUrlAndBody;
    if (rule.re.test(haystack)) {
      findings.push({
        id: rule.id,
        name: rule.name,
        category: rule.category,
        severity: rule.severity,
      });
    }
  }

  if (BAD_BOT_UA_RE.test(userAgent || "")) {
    findings.push({
      id: "waf_scanner_ua",
      name: "Known Attack Scanner User-Agent",
      category: "bot",
      severity: "high",
    });
  }

  const primary = findings[0] || null;
  return {
    matched: findings.length > 0,
    findings,
    primary,
  };
}

export function escapeHtml(value) {
  return String(value)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#039;");
}

export function buildBlockedHtml({ title = "Access Restricted", message = "", rule = "", ip = "" }) {
  const safeMsg = message ? escapeHtml(String(message).slice(0, 300)) : "";
  const safeRule = rule ? escapeHtml(String(rule).slice(0, 120)) : "";
  const safeIp = ip ? escapeHtml(String(ip).slice(0, 64)) : "";

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>${escapeHtml(title)}</title>
  <style>
    * { box-sizing: border-box; }
    html, body { margin: 0; min-height: 100%; }
    body { font-family: system-ui, sans-serif; background: #0a0a0a; color: #fafafa; display: grid; place-items: center; padding: 1.5rem; }
    main { max-width: 32rem; width: 100%; border: 1px solid #262626; background: #121212; border-radius: 0.75rem; padding: 2.25rem; text-align: center; box-shadow: 0 24px 64px rgba(0,0,0,.55); }
    h1 { font-size: 1.35rem; margin: 0.5rem 0; }
    p { color: #a1a1aa; font-size: 0.9rem; line-height: 1.6; }
    .msg { margin-top: 1rem; padding: 0.85rem 1rem; border-radius: 0.5rem; border: 1px solid #262626; background: #1a1a1a; font-size: 0.88rem; font-weight: 600; word-break: break-word; }
    .meta { margin-top: 0.75rem; font-size: 0.78rem; color: #94a3b8; font-family: ui-monospace, monospace; }
    .brand { margin-top: 1.5rem; font-size: 0.75rem; color: #71717a; }
  </style>
</head>
<body>
  <main>
    <h1>${escapeHtml(title)}</h1>
    <p>Your request was blocked by the Rakshak Firewall security layer.</p>
    ${safeMsg ? `<div class="msg">${safeMsg}</div>` : ""}
    ${safeRule || safeIp ? `<div class="meta">${safeRule ? `Rule: ${safeRule}` : ""}${safeRule && safeIp ? " &middot; " : ""}${safeIp ? `IP: ${safeIp}` : ""}</div>` : ""}
    <div class="brand">HTTP 403 &middot; Protected by Rakshak Firewall</div>
  </main>
</body>
</html>`;
}

function createTimeoutSignal(ms) {
  return typeof AbortSignal !== "undefined" && typeof AbortSignal.timeout === "function"
    ? AbortSignal.timeout(ms)
    : undefined;
}

function forwardEdgeIngest({
  rakshakUrl,
  siteId,
  ingestSecret,
  ip,
  country,
  city,
  requestPath,
  method,
  userAgent,
  waitUntil,
}) {
  if (!siteId || !ingestSecret || !ip) return;
  const init = {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "x-ingest-secret": ingestSecret,
      "x-visitor-ip": ip,
      "x-visitor-country": country || "",
      "x-visitor-city": city ? encodeURIComponent(city) : "",
    },
    body: JSON.stringify({
      site_id: siteId,
      url: requestPath,
      method,
      user_agent: (userAgent || "").slice(0, 500),
    }),
  };
  const sig = createTimeoutSignal(2500);
  if (sig) init.signal = sig;
  const p = fetch(`${rakshakUrl}/api/ingest`, init).catch(() => {});
  if (typeof waitUntil === "function") {
    waitUntil(p);
  }
}

/**
 * Unified Edge WAF + Rakshak Cloud evaluator shared by Vercel, Netlify, and Cloudflare Pages.
 * Returns a 403 Response if blocked, or null when the request is allowed to proceed.
 */
export async function evaluateEdgeRequest({
  pathname = "/",
  search = "",
  method = "GET",
  userAgent = "",
  ip = "",
  country = "",
  city = "",
  rakshakUrl = "https://www.rakshakfirewall.com",
  siteId = "",
  ingestSecret = "",
  wafMode = "enforce",
  waitUntil,
}) {
  const reqMethod = (method || "GET").toUpperCase();
  if (isSafeStaticAsset(pathname, reqMethod, search)) {
    return null;
  }

  const baseUrl = String(rakshakUrl || "https://www.rakshakfirewall.com").replace(/\/+$/, "");
  const requestPath = `${pathname}${search}`.slice(0, 2000);
  const mode = String(wafMode || "enforce").trim().toLowerCase();

  const waf = inspectRequest({ pathname, search, method: reqMethod, userAgent });
  if (waf.matched && mode === "enforce") {
    forwardEdgeIngest({
      rakshakUrl: baseUrl,
      siteId,
      ingestSecret,
      ip,
      country,
      city,
      requestPath,
      method: reqMethod,
      userAgent,
      waitUntil,
    });
    return new Response(
      buildBlockedHtml({
        message: `Blocked suspicious ${waf.primary.category} pattern.`,
        rule: waf.primary.name,
        ip,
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

  if (!siteId || !ingestSecret || !ip) {
    return null;
  }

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
        ip,
        country,
        path: requestPath,
        method: reqMethod,
      }),
    };
    const sig = createTimeoutSignal(5000);
    if (sig) checkInit.signal = sig;
    const res = await fetch(`${baseUrl}/api/check-ip`, checkInit);
    if (res.ok) {
      check = await res.json();
    }
  } catch {
    check = { blocked: false, message: "" };
  }

  if (check && check.blocked === true) {
    return new Response(
      buildBlockedHtml({
        message: check.message || "Your IP address is on the website blocklist.",
        rule: "Rakshak IP Blocklist",
        ip,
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

  forwardEdgeIngest({
    rakshakUrl: baseUrl,
    siteId,
    ingestSecret,
    ip,
    country,
    city,
    requestPath,
    method: reqMethod,
    userAgent,
    waitUntil,
  });

  return null;
}

