// CSP-safe externalized Rakshak Firewall browser telemetry client.
// Works with strict `script-src 'self'` CSP on GitHub Pages or any static host.
(function () {
  "use strict";

  var LS_KEY = "rakshak_demo_credentials";

  function readConfig() {
    var base = window.RAKSHAK_DEMO_CONFIG || {};
    var saved = {};
    try {
      var raw = window.localStorage.getItem(LS_KEY);
      if (raw) saved = JSON.parse(raw) || {};
    } catch (_) {}

    return {
      origin: String(saved.origin || base.origin || "https://www.rakshakfirewall.com").replace(/\/+$/, ""),
      siteId: String(saved.siteId || base.siteId || "").trim(),
      browserKey: String(saved.browserKey || base.browserKey || "").trim(),
      edgeMiddlewareActive: Boolean(
        typeof saved.edgeMiddlewareActive === "boolean"
          ? saved.edgeMiddlewareActive
          : base.edgeMiddlewareActive
      )
    };
  }

  var lastPath = "";

  async function sendVisit(customPath) {
    var cfg = readConfig();
    if (cfg.edgeMiddlewareActive) {
      return { skipped: true, reason: "edge_middleware_active" };
    }
    if (!cfg.siteId || !cfg.browserKey) {
      return { skipped: true, reason: "missing_credentials" };
    }

    var current =
      typeof customPath === "string" && customPath.length > 0
        ? customPath
        : location.pathname + location.search + location.hash;

    if (!customPath && (!current || current === lastPath)) {
      return { skipped: true, reason: "duplicate_path" };
    }
    lastPath = current;

    var endpoint = cfg.origin + "/api/ingest";
    var payload = {
      site_id: cfg.siteId,
      key: cfg.browserKey,
      url: current.slice(0, 2000),
      referrer: document.referrer || ""
    };

    try {
      var res = await fetch(endpoint, {
        method: "POST",
        keepalive: true,
        headers: {
          "Content-Type": "application/json",
          "x-site-key": cfg.browserKey
        },
        body: JSON.stringify(payload)
      });
      return {
        skipped: false,
        ok: res.ok,
        status: res.status,
        endpoint: endpoint,
        payload: payload
      };
    } catch (err) {
      return {
        skipped: false,
        ok: false,
        status: 0,
        error: err && err.message ? err.message : "Network error",
        endpoint: endpoint,
        payload: payload
      };
    }
  }

  // Expose helper for the interactive demo UI without needing inline scripts.
  window.RakshakDemoClient = {
    STORAGE_KEY: LS_KEY,
    readConfig: readConfig,
    sendVisit: sendVisit
  };

  sendVisit();
  window.addEventListener("rakshak:navigate", function () {
    void sendVisit();
  });

  if (!window.__rakshakNavPatched) {
    window.__rakshakNavPatched = true;
    ["pushState", "replaceState"].forEach(function (fn) {
      var orig = history[fn];
      if (typeof orig === "function") {
        history[fn] = function () {
          var out = orig.apply(this, arguments);
          setTimeout(function () {
            window.dispatchEvent(new Event("rakshak:navigate"));
          }, 0);
          return out;
        };
      }
    });
    window.addEventListener("popstate", function () {
      window.dispatchEvent(new Event("rakshak:navigate"));
    });
    window.addEventListener("hashchange", function () {
      window.dispatchEvent(new Event("rakshak:navigate"));
    });
  }
})();
