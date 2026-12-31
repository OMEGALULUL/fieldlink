// Only here so phones offer "Install". Nothing is cached: settings on screen must always be live.
self.addEventListener("install", () => self.skipWaiting());
self.addEventListener("activate", e => e.waitUntil(self.clients.claim()));
self.addEventListener("fetch", e => {
  if (e.request.mode !== "navigate") return;
  e.respondWith(fetch(e.request).catch(() => new Response(
    "<!doctype html><meta name=viewport content='width=device-width'><body style='font:18px sans-serif;padding:32px;line-height:1.5'><h1>Can't reach the office</h1><p>Check that your VPN is on, then <a href='/'>try again</a>.",
    { headers: { "Content-Type": "text/html" } })));
});
