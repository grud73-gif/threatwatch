// ThreatWatch service worker: makes the dashboard installable as an app.
// It deliberately caches nothing from /api, so the data is always live and
// nothing sensitive is left on the device. When offline, it shows a short notice.
const OFFLINE = `<!doctype html><meta name=viewport content="width=device-width,initial-scale=1">
<body style="background:#020617;color:#cbd5e1;font:15px system-ui;display:grid;place-items:center;height:100vh;margin:0">
<div style="text-align:center"><h1 style="color:#f8fafc;font-size:20px">ThreatWatch is offline</h1>
<p>Check your connection, then reload.</p></div>`;

self.addEventListener("install", () => self.skipWaiting());
self.addEventListener("activate", (e) => e.waitUntil(self.clients.claim()));
self.addEventListener("fetch", (e) => {
  if (e.request.mode !== "navigate") return; // everything else goes straight to the network
  e.respondWith(fetch(e.request).catch(() => new Response(OFFLINE, { headers: { "Content-Type": "text/html" } })));
});
