import { inspectRequest } from "./waf-rules.js";

const LIVE_STATE_KEY = "rakshak_demo_live_state_v1";

const el = {
  hostPill: document.getElementById("host-mode-pill"),
  wafPill: document.getElementById("waf-mode-pill"),
  telPill: document.getElementById("telemetry-pill"),
  liveClock: document.getElementById("live-clock"),
  ssePill: document.getElementById("sse-indicator"),
  btnToggleStream: document.getElementById("btn-toggle-stream"),
  statTotal: document.getElementById("stat-total"),
  statAllowed: document.getElementById("stat-allowed"),
  statFlagged: document.getElementById("stat-flagged"),
  statBlocked: document.getElementById("stat-blocked"),
  wafModeSelect: document.getElementById("waf-mode-select"),
  rateLimitInput: document.getElementById("rate-limit-input"),
  autoBanInput: document.getElementById("autoban-input"),
  btnSaveRules: document.getElementById("btn-save-rules"),
  btnClearBans: document.getElementById("btn-clear-bans"),
  manageIpInput: document.getElementById("manage-ip-input"),
  btnIpBlock: document.getElementById("btn-ip-block"),
  btnIpAllow: document.getElementById("btn-ip-allow"),
  btnIpUnblock: document.getElementById("btn-ip-unblock"),
  blockChips: document.getElementById("blocklist-chips"),
  allowChips: document.getElementById("allowlist-chips"),
  tempBanChips: document.getElementById("tempban-chips"),
  simIp: document.getElementById("sim-ip"),
  simUa: document.getElementById("sim-ua"),
  simMethod: document.getElementById("sim-method"),
  customPath: document.getElementById("custom-path"),
  customBody: document.getElementById("custom-body"),
  btnCustomProbe: document.getElementById("btn-custom-probe"),
  previewBox: document.getElementById("probe-preview"),
  previewTitle: document.getElementById("preview-title"),
  previewStatus: document.getElementById("preview-status"),
  previewBody: document.getElementById("preview-body"),
  logBody: document.getElementById("log-tbody"),
  btnClearLog: document.getElementById("btn-clear-log"),
  form: document.getElementById("credentials-form"),
  origin: document.getElementById("cfg-origin"),
  siteId: document.getElementById("cfg-site-id"),
  browserKey: document.getElementById("cfg-browser-key"),
  edgeMode: document.getElementById("cfg-edge-mode"),
  feedback: document.getElementById("config-feedback"),
  btnSendLive: document.getElementById("btn-send-live"),
  btnClearCfg: document.getElementById("btn-clear-cfg"),
};

let isLocalBackend = location.hostname === "127.0.0.1" || location.hostname === "localhost";
let autoFeedEnabled = true;
let lastAppliedState = null;

async function detectLiveBackend() {
  if (location.hostname.endsWith("github.io")) {
    isLocalBackend = false;
    return false;
  }
  try {
    const res = await fetch("/api/live/state", { cache: "no-store" });
    const ct = res.headers.get("content-type") || "";
    if (res.ok && ct.includes("application/json")) {
      isLocalBackend = true;
      const state = await res.json();
      applyState(state);
      return true;
    }
  } catch (_) {}
  isLocalBackend = false;
  return false;
}

function defaultStaticState() {
  return {
    mode: "enforce",
    rateLimitMax: 15,
    autoBanSeconds: 120,
    stats: { total: 0, allowed: 0, flagged: 0, blocked: 0, rateLimited: 0 },
    blocklist: ["203.0.113.66"],
    allowlist: [],
    tempBans: [],
    events: [],
  };
}

function loadStaticState() {
  const base = defaultStaticState();
  try {
    const raw = window.localStorage.getItem(LIVE_STATE_KEY);
    if (!raw) return base;
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed !== "object") return base;
    return {
      ...base,
      ...parsed,
      stats: { ...base.stats, ...(parsed.stats || {}) },
      blocklist: Array.isArray(parsed.blocklist) ? parsed.blocklist : base.blocklist,
      allowlist: Array.isArray(parsed.allowlist) ? parsed.allowlist : [],
      tempBans: Array.isArray(parsed.tempBans) ? parsed.tempBans : [],
      events: Array.isArray(parsed.events) ? parsed.events.slice(0, 60) : [],
    };
  } catch (_) {
    return base;
  }
}

function saveStaticState(state) {
  try {
    const copy = {
      mode: state.mode,
      rateLimitMax: state.rateLimitMax,
      autoBanSeconds: state.autoBanSeconds,
      stats: state.stats,
      blocklist: state.blocklist,
      allowlist: state.allowlist,
      tempBans: state.tempBans,
      events: (state.events || []).slice(0, 60),
    };
    window.localStorage.setItem(LIVE_STATE_KEY, JSON.stringify(copy));
  } catch (_) {}
}

// Persistent client-side state when deployed on static GitHub Pages without Node backend.
const staticFallbackState = loadStaticState();

function client() {
  return window.RakshakDemoClient;
}

function renderChips(container, items, chipClass, emptyText) {
  container.textContent = "";
  if (!items || items.length === 0) {
    const span = document.createElement("span");
    span.className = "hint";
    span.textContent = emptyText;
    container.appendChild(span);
    return;
  }
  for (const item of items) {
    const chip = document.createElement("span");
    chip.className = `chip ${chipClass}`;
    chip.textContent = typeof item === "string" ? item : `${item.ip} (${item.remainingSeconds}s)`;
    container.appendChild(chip);
  }
}

function renderEvents(events) {
  el.logBody.textContent = "";
  if (!events || events.length === 0) {
    const tr = document.createElement("tr");
    tr.className = "empty-row";
    const td = document.createElement("td");
    td.colSpan = 6;
    td.textContent = "Waiting for requests... Trigger a preset or send curl traffic to this server.";
    tr.appendChild(td);
    el.logBody.appendChild(tr);
    return;
  }

  for (const entry of events.slice(0, 60)) {
    const tr = document.createElement("tr");
    const badgeClass =
      entry.statusCode === 403 || entry.statusCode === 429
        ? "pill pill-danger"
        : entry.suspicious
          ? "pill pill-warn"
          : "pill pill-ok";

    const vals = [
      entry.time,
      entry.source || "http",
      entry.ip,
      `${entry.method || "GET"} ${entry.path}`,
      `${entry.rule} (${entry.category})`,
    ];
    for (const v of vals) {
      const td = document.createElement("td");
      td.textContent = v;
      tr.appendChild(td);
    }

    const tdDec = document.createElement("td");
    const pill = document.createElement("span");
    pill.className = badgeClass;
    pill.textContent = entry.decision;
    tdDec.appendChild(pill);
    tr.appendChild(tdDec);

    el.logBody.appendChild(tr);
  }
}

function applyState(state) {
  lastAppliedState = state;
  el.statTotal.textContent = String(state.stats.total);
  el.statAllowed.textContent = String(state.stats.allowed);
  el.statFlagged.textContent = String(state.stats.flagged);
  el.statBlocked.textContent = String(state.stats.blocked);

  el.wafModeSelect.value = state.mode;
  el.rateLimitInput.value = String(state.rateLimitMax);
  el.autoBanInput.value = String(state.autoBanSeconds);

  el.wafPill.textContent = state.mode === "enforce" ? "WAF: Enforce" : "WAF: Monitor";
  el.wafPill.className = state.mode === "enforce" ? "pill pill-ok" : "pill pill-warn";
  el.liveClock.textContent = `Live: ${new Date().toLocaleTimeString()}`;

  renderChips(el.blockChips, state.blocklist, "chip-danger", "None");
  renderChips(el.allowChips, state.allowlist, "chip-ok", "None");
  renderChips(el.tempBanChips, state.tempBans, "chip-warn", "None");
  renderEvents(state.events);

  if (!isLocalBackend) {
    saveStaticState(state);
  }
}

function syncCloudConfig() {
  const cfg = client().readConfig();
  el.origin.value = cfg.origin;
  el.siteId.value = cfg.siteId;
  el.browserKey.value = cfg.browserKey;
  el.edgeMode.checked = cfg.edgeMiddlewareActive;

  if (location.hostname.endsWith("github.io")) {
    el.hostPill.textContent = "GitHub Pages (Static)";
    el.hostPill.className = "pill pill-ok";
  } else if (isLocalBackend) {
    el.hostPill.textContent = `Live WAF Server (${location.hostname})`;
    el.hostPill.className = "pill pill-ok";
  } else {
    el.hostPill.textContent = `Host: ${location.hostname}`;
    el.hostPill.className = "pill pill-muted";
  }

  if (cfg.edgeMiddlewareActive) {
    el.telPill.textContent = "Edge Middleware + WAF";
    el.telPill.className = "pill pill-ok";
  } else if (cfg.siteId && cfg.browserKey) {
    el.telPill.textContent = "Cloud Sync + Local WAF";
    el.telPill.className = "pill pill-ok";
  } else {
    el.telPill.textContent = "Local WAF Active";
    el.telPill.className = "pill pill-warn";
  }
}

function showPreview(title, statusCode, bodyObj) {
  el.previewBox.hidden = false;
  el.previewTitle.textContent = title;
  el.previewStatus.textContent =
    statusCode === 403 ? "403 Blocked" : statusCode === 429 ? "429 Rate Limited" : `${statusCode} OK`;
  el.previewStatus.className =
    statusCode === 403 || statusCode === 429 ? "pill pill-danger" : "pill pill-ok";
  el.previewBody.textContent = typeof bodyObj === "string" ? bodyObj : JSON.stringify(bodyObj, null, 2);
}

async function postLiveJson(endpoint, payload) {
  const res = await fetch(endpoint, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
  return res.json();
}

async function runProbe({ path, ua, method, body, ip: customIp, sendCloud = true, updatePreview = true }) {
  const ip = (customIp || el.simIp.value || "198.51.100.7").trim();
  const reqMethod = (method || el.simMethod.value || "GET").toUpperCase();
  const reqUa = ua !== undefined ? ua : el.simUa.value || "Mozilla/5.0";
  const reqBody = body || "";

  if (isLocalBackend) {
    const fetchOpts = {
      method: reqMethod === "POST" ? "POST" : "GET",
      headers: {
        "x-forwarded-for": ip,
        "x-demo-method": reqMethod,
        "x-demo-user-agent": reqUa,
      },
    };
    if (fetchOpts.method === "POST") {
      fetchOpts.body = reqBody;
    }

    const res = await fetch(`/demo/probe?path=${encodeURIComponent(path)}`, fetchOpts);
    const text = await res.text();
    let parsed;
    try {
      parsed = JSON.parse(text);
    } catch {
      parsed = { http_status: res.status, html_response_preview: text.slice(0, 400) };
    }
    if (updatePreview) {
      showPreview(`Live WAF Probe: ${reqMethod} ${path}`, res.status, parsed);
    }
    if (sendCloud) {
      void client().sendVisit(path);
    }
    return;
  }

  // Static fallback (e.g. GitHub Pages): run full WAF + rate limiter + auto-ban in browser + Rakshak telemetry.
  const now = Date.now();
  staticFallbackState.tempBans = staticFallbackState.tempBans.filter((b) => b.expiresAt > now);
  staticFallbackState._buckets = staticFallbackState._buckets || {};

  const u = new URL(path, location.origin);
  const waf = inspectRequest({
    pathname: u.pathname,
    search: u.search,
    method: reqMethod,
    userAgent: reqUa,
    body: reqBody,
  });

  let statusCode = 200;
  let rule = "Clean Request";
  let category = "normal";
  let suspicious = false;
  let decision = "200 Allowed";

  if (staticFallbackState.allowlist.includes(ip)) {
    rule = waf.matched ? `${waf.primary.name} (bypassed)` : "Allowlisted IP";
    category = waf.matched ? waf.primary.category : "allowlist";
    suspicious = waf.matched;
    decision = "200 Allowlisted";
  } else if (staticFallbackState.blocklist.includes(ip)) {
    statusCode = 403;
    rule = "IP Blocklist";
    category = "blocklist";
    suspicious = true;
    decision = "403 Blocked";
  } else {
    const activeBan = staticFallbackState.tempBans.find((b) => b.ip === ip);
    if (activeBan) {
      const rem = Math.max(1, Math.ceil((activeBan.expiresAt - now) / 1000));
      statusCode = 403;
      rule = `Auto-Ban (${rem}s left)`;
      category = "ddos";
      suspicious = true;
      decision = "403 Auto-Banned";
    } else {
      const prev = (staticFallbackState._buckets[ip] || []).filter((ts) => now - ts < 10_000);
      prev.push(now);
      staticFallbackState._buckets[ip] = prev;
      if (prev.length > staticFallbackState.rateLimitMax) {
        statusCode = 429;
        rule = `Sliding Window (${prev.length}/${staticFallbackState.rateLimitMax} in 10s)`;
        category = "ddos";
        suspicious = true;
        decision = "429 Rate Limited";
        staticFallbackState.tempBans.push({
          ip,
          expiresAt: now + staticFallbackState.autoBanSeconds * 1000,
          remainingSeconds: staticFallbackState.autoBanSeconds,
        });
      } else if (waf.matched) {
        const enforce = staticFallbackState.mode === "enforce";
        statusCode = enforce ? 403 : 200;
        rule = waf.primary.name;
        category = waf.primary.category;
        suspicious = true;
        decision = enforce ? "403 WAF Blocked" : "200 WAF Flagged";
      }
    }
  }

  for (const b of staticFallbackState.tempBans) {
    b.remainingSeconds = Math.max(0, Math.ceil((b.expiresAt - now) / 1000));
  }

  const entry = {
    time: new Date().toLocaleTimeString(),
    source: "github-pages",
    ip,
    method: reqMethod,
    path,
    rule,
    category,
    suspicious,
    statusCode,
    decision,
  };
  staticFallbackState.stats.total += 1;
  if (statusCode === 403 || statusCode === 429) staticFallbackState.stats.blocked += 1;
  else if (suspicious) staticFallbackState.stats.flagged += 1;
  else staticFallbackState.stats.allowed += 1;
  staticFallbackState.events.unshift(entry);
  if (staticFallbackState.events.length > 60) {
    staticFallbackState.events.length = 60;
  }
  applyState(staticFallbackState);
  const tel = sendCloud ? await client().sendVisit(path) : { skipped: true, reason: "background_feed" };
  if (updatePreview) {
    showPreview(`Probe: ${reqMethod} ${path}`, statusCode, { entry, browser_ingest: tel });
  }
}

function connectLiveStream() {
  if (!isLocalBackend) {
    el.ssePill.textContent = "GitHub Pages Mode";
    el.ssePill.className = "pill pill-ok";
    applyState(staticFallbackState);
    return;
  }

  const es = new EventSource("/api/live/stream");
  es.onopen = () => {
    el.ssePill.textContent = "SSE: Connected";
    el.ssePill.className = "pill pill-ok";
  };
  es.addEventListener("state", (ev) => {
    applyState(JSON.parse(ev.data));
  });
  es.addEventListener("security_event", (ev) => {
    const data = JSON.parse(ev.data);
    applyState(data.state);
  });
  es.onerror = () => {
    el.ssePill.textContent = "SSE: Reconnecting...";
    el.ssePill.className = "pill pill-warn";
  };
}

el.btnSaveRules.addEventListener("click", async () => {
  const payload = {
    mode: el.wafModeSelect.value,
    rateLimitMax: Number(el.rateLimitInput.value),
    autoBanSeconds: Number(el.autoBanInput.value),
  };
  if (isLocalBackend) {
    applyState(await postLiveJson("/api/live/rules", payload));
  } else {
    staticFallbackState.mode = payload.mode;
    staticFallbackState.rateLimitMax = payload.rateLimitMax;
    staticFallbackState.autoBanSeconds = payload.autoBanSeconds;
    applyState(staticFallbackState);
  }
});

el.btnClearBans.addEventListener("click", async () => {
  if (isLocalBackend) {
    applyState(await postLiveJson("/api/live/ip", { action: "clear_bans" }));
  } else {
    staticFallbackState.tempBans = [];
    staticFallbackState._buckets = {};
    applyState(staticFallbackState);
  }
});

for (const [btn, action] of [
  [el.btnIpBlock, "block"],
  [el.btnIpAllow, "allow"],
  [el.btnIpUnblock, "unblock"],
]) {
  btn.addEventListener("click", async () => {
    const ip = (el.manageIpInput.value || "").trim();
    if (!ip) return;
    if (isLocalBackend) {
      applyState(await postLiveJson("/api/live/ip", { action, ip }));
    } else {
      if (action === "block") {
        staticFallbackState.allowlist = staticFallbackState.allowlist.filter((x) => x !== ip);
        if (!staticFallbackState.blocklist.includes(ip)) staticFallbackState.blocklist.push(ip);
      } else if (action === "allow") {
        staticFallbackState.blocklist = staticFallbackState.blocklist.filter((x) => x !== ip);
        staticFallbackState.tempBans = staticFallbackState.tempBans.filter((b) => b.ip !== ip);
        if (!staticFallbackState.allowlist.includes(ip)) staticFallbackState.allowlist.push(ip);
      } else if (action === "unblock") {
        staticFallbackState.blocklist = staticFallbackState.blocklist.filter((x) => x !== ip);
        staticFallbackState.allowlist = staticFallbackState.allowlist.filter((x) => x !== ip);
        staticFallbackState.tempBans = staticFallbackState.tempBans.filter((b) => b.ip !== ip);
      }
      applyState(staticFallbackState);
    }
  });
}

document.querySelectorAll(".preset-btn").forEach((btn) => {
  btn.addEventListener("click", async () => {
    const p = btn.getAttribute("data-path");
    const ua = btn.getAttribute("data-ua") || "Mozilla/5.0";
    const kind = btn.getAttribute("data-kind");
    if (kind === "flood") {
      for (let i = 1; i <= 18; i++) {
        await runProbe({ path: `/?flood_req=${i}`, ua, method: "GET" });
      }
    } else {
      await runProbe({ path: p, ua, method: "GET" });
    }
  });
});

el.btnCustomProbe.addEventListener("click", () => {
  let p = (el.customPath.value || "/").trim();
  if (!p.startsWith("/")) p = `/${p}`;
  void runProbe({
    path: p,
    ua: el.simUa.value,
    method: el.simMethod.value,
    body: el.customBody.value,
  });
});

el.btnClearLog.addEventListener("click", async () => {
  if (isLocalBackend) {
    applyState(await postLiveJson("/api/live/clear", {}));
  } else {
    staticFallbackState.events = [];
    staticFallbackState.stats = { total: 0, allowed: 0, flagged: 0, blocked: 0, rateLimited: 0 };
    applyState(staticFallbackState);
  }
});

el.form.addEventListener("submit", (e) => {
  e.preventDefault();
  const data = {
    origin: el.origin.value.trim() || "https://www.rakshakfirewall.com",
    siteId: el.siteId.value.trim(),
    browserKey: el.browserKey.value.trim(),
    edgeMiddlewareActive: el.edgeMode.checked,
  };
  window.localStorage.setItem(client().STORAGE_KEY, JSON.stringify(data));
  syncCloudConfig();
  el.feedback.textContent = "Saved remote Rakshak credentials to localStorage.";
});

el.btnClearCfg.addEventListener("click", () => {
  window.localStorage.removeItem(client().STORAGE_KEY);
  syncCloudConfig();
  el.feedback.textContent = "Reset to config.js defaults.";
});

el.btnSendLive.addEventListener("click", async () => {
  const res = await client().sendVisit(`/?demo_ping=${Date.now()}`);
  el.feedback.textContent = res.skipped
    ? `Not sent (${res.reason}). Enter Site ID and Browser Key first.`
    : res.ok
      ? `Live visit sent to ${res.endpoint} (HTTP ${res.status}).`
      : `Request finished with status ${res.status || res.error}.`;
  showPreview("Remote Rakshak Telemetry Ping", res.status || 200, res);
});

const LIVE_TRAFFIC_SAMPLES = [
  { path: "/", ua: "Mozilla/5.0", ip: "203.0.113.24", method: "GET" },
  { path: "/pricing", ua: "Mozilla/5.0", ip: "192.0.2.15", method: "GET" },
  { path: "/.env", ua: "Mozilla/5.0", ip: "192.0.2.88", method: "GET" },
  { path: "/docs/api", ua: "Mozilla/5.0", ip: "198.51.100.42", method: "GET" },
  { path: "/login?user=admin%27%20OR%201=1--", ua: "Mozilla/5.0", ip: "198.51.100.7", method: "GET" },
  { path: "/search?q=%3Cscript%3Ealert(1)%3C/script%3E", ua: "Mozilla/5.0", ip: "203.0.113.91", method: "GET" },
  { path: "/api/items", ua: "sqlmap/1.8", ip: "198.51.100.77", method: "GET" },
  { path: "/blog/launch-notes", ua: "Mozilla/5.0", ip: "192.0.2.19", method: "GET" },
  { path: "/../../etc/passwd", ua: "curl/8.4.0", ip: "203.0.113.66", method: "GET" },
  { path: "/status", ua: "Mozilla/5.0", ip: "198.51.100.12", method: "GET" },
];

el.btnToggleStream.addEventListener("click", () => {
  autoFeedEnabled = !autoFeedEnabled;
  el.btnToggleStream.textContent = autoFeedEnabled ? "Auto-Feed: ON" : "Auto-Feed: PAUSED";
  el.btnToggleStream.className = autoFeedEnabled ? "btn btn-primary btn-sm" : "btn btn-secondary btn-sm";
});

function startLiveLoops() {
  let cursor = 0;

  // Seed initial live activity on a fresh visit so the console is immediately populated.
  if (!isLocalBackend && staticFallbackState.events.length === 0) {
    for (let i = 0; i < 4; i++) {
      const s = LIVE_TRAFFIC_SAMPLES[cursor % LIVE_TRAFFIC_SAMPLES.length];
      cursor += 1;
      void runProbe({ ...s, sendCloud: false, updatePreview: false });
    }
  }

  // 1-second ticker for live clock and auto-ban countdowns.
  window.setInterval(() => {
    el.liveClock.textContent = `Live: ${new Date().toLocaleTimeString()}`;
    if (!isLocalBackend && staticFallbackState.tempBans.length > 0) {
      const now = Date.now();
      staticFallbackState.tempBans = staticFallbackState.tempBans
        .filter((b) => b.expiresAt > now)
        .map((b) => ({
          ...b,
          remainingSeconds: Math.max(0, Math.ceil((b.expiresAt - now) / 1000)),
        }));
      renderChips(el.tempBanChips, staticFallbackState.tempBans, "chip-warn", "None");
    } else if (isLocalBackend && lastAppliedState && lastAppliedState.tempBans && lastAppliedState.tempBans.length > 0) {
      lastAppliedState.tempBans = lastAppliedState.tempBans
        .map((b) => ({ ...b, remainingSeconds: Math.max(0, b.remainingSeconds - 1) }))
        .filter((b) => b.remainingSeconds > 0);
      renderChips(el.tempBanChips, lastAppliedState.tempBans, "chip-warn", "None");
    }
  }, 1000);

  // Automatic live request feed every 2.5 seconds.
  window.setInterval(() => {
    if (!autoFeedEnabled || document.hidden) return;
    const sample = LIVE_TRAFFIC_SAMPLES[cursor % LIVE_TRAFFIC_SAMPLES.length];
    cursor += 1;
    void runProbe({ ...sample, sendCloud: false, updatePreview: false });
  }, 2500);
}

(async function init() {
  await detectLiveBackend();
  syncCloudConfig();
  connectLiveStream();
  startLiveLoops();
})();
