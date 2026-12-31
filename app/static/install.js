"use strict";
(async () => {
  const $ = id => document.getElementById(id), ua = navigator.userAgent, show = (...ids) => ids.forEach(id => $(id).hidden = false);
  const inside = /FieldLinkApp/.test(ua) || navigator.standalone || matchMedia("(display-mode: standalone)").matches;
  const android = /Android/.test(ua), iphone = /iPhone|iPad|iPod/.test(ua) || (/Macintosh/.test(ua) && navigator.maxTouchPoints > 1);
  let i = {};
  try { i = await (await fetch("/api/install")).json(); } catch { /* the page still works without the extras */ }
  $("server").textContent = i.address ? `From your office server at ${i.address}` : "";
  $("address").textContent = i.address ? `${i.address}/install` : location.href;
  $("qr").src = "/install-qr.svg";
  $("reach").hidden = !!i.outside;
  if (i.code) $("code").textContent = i.code; else $("codebox").hidden = true;
  if (!i.certificate) { $("byprofile").hidden = true; $("sharetitle").hidden = true; } else $("byshare").hidden = true; // Safari alone can't trust the server's own certificate
  $("cert").hidden = !i.certificate || inside;
  if (iphone && /CriOS|FxiOS|EdgiOS|OPiOS|DuckDuckGo/.test(ua)) show("safari");
  const app = +(ua.match(/FieldLinkApp\/(\d+)/) || [])[1] || 0;
  if (app && app < i.apk) { $(app >= 3 ? "updatesold" : "updates").hidden = true; return show("newer"); }
  if (inside) return show("inside");
  if (android) show("android"); else if (iphone) show("iphone"); else { show("computer", "android", "iphone"); return; }
  show("others");
  $("others").addEventListener("click", () => { show("android", "iphone"); $("others").hidden = true; });
})();
