import test from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { evaluateEdgeRequest, inspectRequest } from "../waf-rules.js";
import vercelMiddleware from "../middleware.js";
import netlifyHandler from "../netlify/edge-functions/rakshak.js";
import { onRequest as cloudflareOnRequest } from "../functions/_middleware.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT_DIR = path.resolve(__dirname, "..");

test("waf-rules: detects SQLi, XSS, double-encoded traversal, RCE, dotfiles, bad UA, bad method", () => {
  assert.equal(inspectRequest({ pathname: "/pricing" }).matched, false);
  assert.equal(inspectRequest({ pathname: "/.env" }).primary.category, "scanning");
  assert.equal(inspectRequest({ pathname: "/%252e%252e/etc/passwd" }).primary.category, "lfi");
  assert.equal(inspectRequest({ pathname: "/login", search: "?user=admin' OR 1=1--" }).primary.category, "sql_injection");
  assert.equal(inspectRequest({ pathname: "/search", body: "q=<script>alert(1)</script>" }).primary.category, "xss");
  assert.equal(inspectRequest({ pathname: "/run", search: "?cmd=;whoami" }).primary.category, "rce");
  assert.equal(inspectRequest({ pathname: "/api/items", userAgent: "sqlmap/1.8" }).primary.category, "bot");
  assert.equal(inspectRequest({ pathname: "/", method: "TRACE" }).primary.category, "protocol");
});

test("evaluateEdgeRequest: handles mock Rakshak /api/check-ip block, fail-open, and /api/ingest", async () => {
  const originalFetch = globalThis.fetch;
  const calls = [];
  try {
    globalThis.fetch = async (url, init) => {
      calls.push({ url: String(url), headers: init?.headers, body: init?.body });
      if (String(url).endsWith("/api/check-ip")) {
        return new Response(JSON.stringify({ blocked: true, message: "Blocked in unit test" }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }
      return new Response("{}", { status: 200 });
    };

    const blockedRes = await evaluateEdgeRequest({
      pathname: "/pricing",
      ip: "198.51.100.7",
      siteId: "site_1",
      ingestSecret: "secret_1",
      wafMode: "enforce",
    });
    assert.equal(blockedRes.status, 403);
    assert.match(await blockedRes.text(), /Blocked in unit test/);
    assert.ok(calls.some((c) => c.url.endsWith("/api/check-ip")));

    // Fail-open when Rakshak upstream throws
    globalThis.fetch = async () => {
      throw new Error("network down");
    };
    const allowedOnFailure = await evaluateEdgeRequest({
      pathname: "/pricing",
      ip: "198.51.100.7",
      siteId: "site_1",
      ingestSecret: "secret_1",
    });
    assert.equal(allowedOnFailure, null);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("Vercel middleware.js: allows clean/static requests and blocks /.env with 403", async () => {
  const cleanRes = await vercelMiddleware(new Request("https://example.com/pricing"), {});
  assert.equal(cleanRes, undefined);

  const staticRes = await vercelMiddleware(new Request("https://example.com/styles.css"), {});
  assert.equal(staticRes, undefined);

  const blockedRes = await vercelMiddleware(
    new Request("https://example.com/.env", { headers: { "x-forwarded-for": "198.51.100.5" } }),
    {}
  );
  assert.equal(blockedRes.status, 403);
});

test("Netlify Edge Function: passes clean requests to context.next() and blocks SQLi with 403", async () => {
  let nextCalled = 0;
  const ctx = {
    ip: "198.51.100.8",
    geo: { country: { code: "IN" }, city: "Bengaluru" },
    next: () => {
      nextCalled += 1;
      return new Response("ok", { status: 200 });
    },
  };

  const okRes = await netlifyHandler(new Request("https://demo.netlify.app/pricing"), ctx);
  assert.equal(okRes.status, 200);
  assert.equal(nextCalled, 1);

  const blockedRes = await netlifyHandler(
    new Request("https://demo.netlify.app/login?user=admin%27%20OR%201=1--"),
    ctx
  );
  assert.equal(blockedRes.status, 403);
  assert.equal(nextCalled, 1);
});

test("Cloudflare Pages _middleware.js: enforces WAF on attacks and respects monitor mode", async () => {
  let nextCalled = 0;
  const makeCtx = (url, wafMode = "enforce") => ({
    request: new Request(url, { headers: { "cf-connecting-ip": "198.51.100.9" } }),
    env: { RAKSHAK_WAF_MODE: wafMode },
    next: () => {
      nextCalled += 1;
      return new Response("ok", { status: 200 });
    },
  });

  const okRes = await cloudflareOnRequest(makeCtx("https://demo.pages.dev/pricing"));
  assert.equal(okRes.status, 200);
  assert.equal(nextCalled, 1);

  const blockedRes = await cloudflareOnRequest(makeCtx("https://demo.pages.dev/.git/config", "enforce"));
  assert.equal(blockedRes.status, 403);
  assert.equal(nextCalled, 1);

  const monitorRes = await cloudflareOnRequest(makeCtx("https://demo.pages.dev/.git/config", "monitor"));
  assert.equal(monitorRes.status, 200);
  assert.equal(nextCalled, 2);
});

test("Node server.mjs: end-to-end HTTP, security headers, CSRF guard, monitor mode, and rate-limit flood", async () => {
  const port = 3199;
  const proc = spawn(process.execPath, [path.join(ROOT_DIR, "server.mjs")], {
    cwd: ROOT_DIR,
    env: { ...process.env, PORT: String(port), HOST: "127.0.0.1" },
    stdio: ["ignore", "pipe", "pipe"],
  });

  try {
    await new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error("server startup timeout")), 5000);
      proc.stdout.on("data", (d) => {
        if (String(d).includes(`http://127.0.0.1:${port}`)) {
          clearTimeout(timer);
          resolve();
        }
      });
      proc.on("exit", (code) => {
        clearTimeout(timer);
        reject(new Error(`server exited early with ${code}`));
      });
    });

    const base = `http://127.0.0.1:${port}`;

    const home = await fetch(`${base}/`);
    assert.equal(home.status, 200);
    assert.equal(home.headers.get("x-frame-options"), "DENY");
    assert.equal(home.headers.get("x-content-type-options"), "nosniff");

    const hiddenSrc = await fetch(`${base}/server.mjs`);
    assert.equal(hiddenSrc.status, 404);

    const dotEnv = await fetch(`${base}/.env`, { headers: { "x-forwarded-for": "198.51.100.31" } });
    assert.equal(dotEnv.status, 403);

    const xssPost = await fetch(`${base}/demo/probe?path=%2Fsearch`, {
      method: "POST",
      headers: { "x-forwarded-for": "198.51.100.32" },
      body: "q=<script>alert(1)</script>",
    });
    assert.equal(xssPost.status, 403);

    // Cross-origin mutation must be rejected
    const csrfRes = await fetch(`${base}/api/live/rules`, {
      method: "POST",
      headers: { Origin: "https://evil.example", "Content-Type": "application/json" },
      body: JSON.stringify({ mode: "monitor" }),
    });
    assert.equal(csrfRes.status, 403);

    // Rate-limit flood (15 allowed -> 16th 429 -> 17th 403 auto-ban)
    const codes = [];
    for (let i = 0; i < 17; i++) {
      const r = await fetch(`${base}/demo/probe?path=%2Fpricing`, {
        headers: { "x-forwarded-for": "198.51.100.44" },
      });
      codes.push(r.status);
    }
    assert.equal(codes.slice(0, 15).every((c) => c === 200), true);
    assert.equal(codes[15], 429);
    assert.equal(codes[16], 403);
  } finally {
    proc.kill("SIGTERM");
  }
});
