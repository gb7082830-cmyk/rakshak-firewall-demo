// Public Rakshak client configuration for static/GitHub Pages hosting.
// Never put RAKSHAK_INGEST_SECRET here; secrets belong only in Vercel Env Vars.
window.RAKSHAK_DEMO_CONFIG = {
  origin: "https://www.rakshakfirewall.com",
  siteId: "",
  browserKey: "",
  // Set to true when deploying with Vercel Edge Middleware (middleware.js)
  // so rakshak.js skips duplicate browser /api/ingest calls.
  edgeMiddlewareActive: false
};
