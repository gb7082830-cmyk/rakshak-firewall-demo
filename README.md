# Rakshak Firewall — Multi-Platform Live Security & WAF Demo

A standalone, zero-dependency security demo website with a **real WAF signature engine**, **sliding-window rate limiter + auto-ban**, **live IP blocklist/allowlist**, **real-time SSE event stream**, and ready-to-deploy adapters for **all major free hosting platforms**.

## Architecture

- [`waf-rules.js`](waf-rules.js) — Shared evasion-decoding WAF engine + unified `evaluateEdgeRequest` helper (URL double-decode, SQLi, XSS, Path Traversal/LFI, Command Injection, sensitive dotfiles, disallowed HTTP methods, scanner UAs).
- [`server.mjs`](server.mjs) — Live Node.js server (`127.0.0.1:3000` locally, `0.0.0.0:$PORT` on Render/Koyeb/Railway) with allowlisted static serving, sliding-window rate limiter (`429`), auto-ban (`403`), SSE stream (`/api/live/stream`), and same-origin CSRF protection.
- [`middleware.js`](middleware.js) & [`vercel.json`](vercel.json) — **Vercel** Edge Middleware + security headers.
- [`netlify/edge-functions/rakshak.js`](netlify/edge-functions/rakshak.js) & [`netlify.toml`](netlify.toml) — **Netlify** Edge Function + security headers.
- [`functions/_middleware.js`](functions/_middleware.js) & [`_headers`](_headers) — **Cloudflare Pages** Middleware Function + security headers.
- [`Procfile`](Procfile) & [`render.yaml`](render.yaml) — **Render** / **Koyeb** Node.js web service config.
- [`rakshak.js`](rakshak.js) & [`config.js`](config.js) — CSP-safe externalized browser telemetry client (`script-src 'self'`).

## Local Preview & Tests

```bash
npm test
npm start
# Open http://127.0.0.1:3000
```

## Deploy Live

- **GitHub Pages:** Already live on `main` at `https://gb7082830-cmyk.github.io/rakshak-firewall-demo/` (auto-updating client WAF + persistent `localStorage` + Rakshak telemetry).
- **Netlify / Vercel / Cloudflare Pages:** Connect [`gb7082830-cmyk/rakshak-firewall-demo`](https://github.com/gb7082830-cmyk/rakshak-firewall-demo) with root `.` and zero build command. Optionally set `RAKSHAK_SITE_ID`, `RAKSHAK_INGEST_SECRET`, and `RAKSHAK_WAF_MODE=enforce`.
- **Render / Koyeb:** Deploy as a Node web service running `node server.mjs`.
