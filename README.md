# Rakshak Firewall — Live Security & WAF Demo Site

A standalone, zero-dependency security demo website with a **real WAF signature engine**, **sliding-window rate limiter + auto-ban**, **live IP blocklist/allowlist**, **real-time SSE event stream**, and **Vercel Edge Middleware** + **GitHub Pages** compatibility.

## Architecture

- [`waf-rules.mjs`](waf-rules.mjs) — Shared evasion-decoding WAF engine (URL double-decode, SQLi, XSS, Path Traversal/LFI, Command Injection, sensitive dotfiles, disallowed HTTP methods, scanner UAs).
- [`server.mjs`](server.mjs) — Live local Node.js server (`127.0.0.1:3000`) with:
  - Allowlisted static file serving (never exposes `server.mjs`, `.env`, or `middleware.js`)
  - Sliding-window per-IP rate limiter (`HTTP 429`) + automatic temporary IP bans (`HTTP 403`)
  - Live IP blocklist & allowlist management (`/api/live/ip`)
  - Enforce / Monitor WAF mode switching (`/api/live/rules`)
  - Real-time Server-Sent Events stream (`/api/live/stream`)
  - 64 KB request body cap (`413`) and hardened security headers (`CSP`, `X-Frame-Options: DENY`, `nosniff`, `COOP`, `CORP`)
- [`middleware.js`](middleware.js) & [`vercel.json`](vercel.json) — Production Vercel Edge Middleware combining local Edge WAF inspection with Rakshak Cloud `/api/check-ip` + `/api/ingest`.
- [`rakshak.js`](rakshak.js) & [`config.js`](config.js) — CSP-safe externalized Rakshak telemetry script (`script-src 'self'`).

## Run Locally

```bash
node server.mjs
# Open http://127.0.0.1:3000
```

## Deploy Live

- **Netlify (Active Edge WAF + HTTP 403 Blocking):** Import [`gb7082830-cmyk/rakshak-firewall-demo`](https://github.com/gb7082830-cmyk/rakshak-firewall-demo) in Netlify (`netlify.toml` + `netlify/edge-functions/rakshak.js` run automatically). Optionally set `RAKSHAK_SITE_ID`, `RAKSHAK_INGEST_SECRET`, and `RAKSHAK_WAF_MODE=enforce` in Netlify Environment Variables.
- **Vercel (Active Edge WAF + HTTP 403 Blocking):** Import the repo into Vercel (`middleware.js` + `vercel.json`), optionally set `RAKSHAK_SITE_ID`, `RAKSHAK_INGEST_SECRET`, and `RAKSHAK_WAF_MODE=enforce` in Vercel Environment Variables.
- **GitHub Pages (Static + Live Auto-Updating WAF Console):** Already live on `main` (`config.js` + `rakshak.js`).
