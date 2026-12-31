// Only here so phones offer "Install". Nothing is cached: settings on screen must always be live.
self.addEventListener("install", () => self.skipWaiting());
self.addEventListener("activate", e => e.waitUntil(self.clients.claim()));
const PAGE = `<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Offline - FieldLink</title>
<style>:root{color-scheme:light dark}body{margin:0;font:1.125rem/1.5 system-ui,sans-serif;background:#e3ebf0;color:#071a29}p.top{margin:0;padding:.9rem 1.1rem;background:#8f180a;color:#fff;font-weight:600}
main{max-width:34rem;margin:auto;padding:2rem 1.1rem}button{font:inherit;font-weight:600;min-height:3.1rem;padding:.6rem 1.4rem;border:0;border-radius:.3rem;background:#07477d;color:#fff}
@media(prefers-color-scheme:dark){body{background:#091620;color:#f1f7fa}p.top{background:#ffb9aa;color:#122431}button{background:#93cffb;color:#04182a}}</style>
<p class="top" role="status">You're offline</p><main><h1>Can't reach the office</h1><p>Check your signal, and your VPN if you use one. FieldLink opens by itself as soon as it can.</p><button onclick="location.reload()">Try again</button></main>
<script>addEventListener("online",()=>location.reload());setInterval(()=>fetch("/api/state",{redirect:"manual"}).then(r=>{if(r.ok||r.type==="opaqueredirect")location.reload()}).catch(()=>{}),5000)</script></html>`;
self.addEventListener("fetch", e => {
  if (e.request.mode !== "navigate") return;
  e.respondWith(fetch(e.request).catch(() => new Response(PAGE, { headers: { "Content-Type": "text/html; charset=utf-8" } })));
});
