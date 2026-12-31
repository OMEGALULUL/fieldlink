"use strict";
// ---------- small helpers ----------
const $app = document.getElementById("app"), $toast = document.getElementById("toast"), $say = document.getElementById("say"), $strip = document.getElementById("strip");
let S = {}, devices = [], skew = 0, stopView = () => {}, waitTimer;

// Handlers live on the element, so patch() can swap them without rebuilding it.
function listen(el, on) {
  el._on ||= {};
  for (const [type, fn] of Object.entries(on)) { if (!(type in el._on)) el.addEventListener(type, e => el._on[type]?.(e)); el._on[type] = fn; }
}
const nodes = kids => [kids].flat(9).filter(k => k != null && k !== false && k !== "").map(k => k instanceof Node ? k : document.createTextNode(String(k)));
// Makes parent show kids by changing only what differs. Live screens use it, so focus, a screen reader's place and
// the button under your thumb all stay put. data-key marks things that may change order.
function patch(parent, ...kids) {
  const keyed = new Map([...parent.childNodes].filter(c => c.dataset?.key).map(c => [c.dataset.key, c])), had = document.activeElement;
  let at = parent.firstChild;
  for (const n of nodes(kids)) {
    const key = n.dataset?.key, old = key ? keyed.get(key) : at && !at.dataset?.key ? at : null;
    if (!old || old.nodeName !== n.nodeName) { parent.insertBefore(n, at); continue; }
    if (old === at) at = at.nextSibling; else parent.insertBefore(old, at);
    if (old.nodeType === 3) { if (old.data !== n.data) old.data = n.data; continue; }
    for (const { name, value } of [...n.attributes]) if (old.getAttribute(name) !== value) old.setAttribute(name, value);
    for (const { name } of [...old.attributes]) if (!n.hasAttribute(name) && !(name === "open" && old.nodeName === "DETAILS")) old.removeAttribute(name);
    if (n._on || old._on) { for (const type in old._on) old._on[type] = null; listen(old, n._on || {}); }
    patch(old, [...n.childNodes]);
  }
  while (at) { const next = at.nextSibling; at.remove(); at = next; }
  if (had !== document.activeElement && parent.contains(had)) had.focus({ preventScroll: true });
}
function h(tag, attrs, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v == null || v === false) continue;
    if (k.startsWith("on")) listen(el, { [k.slice(2)]: v });
    else if (k === "value") el.value = v;
    else if (k === "checked") el.checked = v;
    else el.setAttribute(k, v === true ? "" : v);
  }
  el.append(...kids.flat(9).filter(k => k != null && k !== false).map(k => k instanceof Node ? k : String(k)));
  return el;
}
const ICONS = {
  offline: "M3 3l18 18M8.5 8.6A6 6 0 0 0 6 13a4 4 0 0 0 1 7h10M10.6 6.2A6 6 0 0 1 17.7 11 4.5 4.5 0 0 1 20.6 17.6", update: "M12 3v12M7 10l5 5 5-5M5 20h14", online: "M5 13l4 4L19 7",
  back: "M15 4 7 12l8 8", devices: "M12 9v12M8 21h8M7 13a7 7 0 0 1 0-9M17 13a7 7 0 0 0 0-9M12 9a1 1 0 1 0 0-2 1 1 0 0 0 0 2", log: "M5 4h14v16H5zM8 9h8M8 13h8M8 17h5",
  more: "M4 7h16M4 12h16M4 17h16", go: "M9 5l7 7-7 7",
};
function icon(name, size = 24) {
  const s = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  for (const [k, v] of Object.entries({ viewBox: "0 0 24 24", width: size, height: size, fill: "none", stroke: "currentColor", "stroke-width": 2, "stroke-linecap": "round", "stroke-linejoin": "round", "aria-hidden": "true" })) s.setAttribute(k, v);
  const p = document.createElementNS("http://www.w3.org/2000/svg", "path");
  p.setAttribute("d", ICONS[name]); s.append(p); return s;
}
// An open panel hides everything outside it, from eyes and from screen readers, so messages move inside it.
function host() { const to = [...document.querySelectorAll("dialog[open]")].pop() || document.body; for (const el of [$toast, $say]) if (el.parentNode !== to) to.append(el); }
function toast(msg, stay) {
  host();
  const hide = () => $toast.classList.remove("on");
  $toast.classList.add("on"); $toast.replaceChildren(h("p", {}, msg), h("button", { onclick: hide }, "Close"));
  clearTimeout(toast.t); if (!stay) toast.t = setTimeout(hide, 5000 + msg.length * 60);
}
const oops = e => toast(e.message, true); // problems stay until closed
const say = msg => { host(); $say.textContent = ""; setTimeout(() => $say.textContent = msg, 50); }; // heard, not seen
// Puts keyboard and screen reader users somewhere sensible after the page under them changed.
function land() {
  const bar = $app.querySelector(".wait[data-new]");
  (bar || $app.querySelector("h1"))?.focus({ preventScroll: true });
  if (bar) { bar.removeAttribute("data-new"); bar.scrollIntoView({ block: "nearest" }); }
}
async function api(path, body, method) {
  let r;
  try {
    r = await fetch("/api/" + path, { redirect: "manual", method: method || (body === undefined ? "GET" : "POST"), headers: { "X-FieldLink": "1", ...(body === undefined ? {} : { "Content-Type": "application/json" }) }, body: body === undefined ? undefined : JSON.stringify(body) });
  } catch { Link.lost(); throw Object.assign(new Error(Link.why()), { offline: true }); }
  if (r.type === "opaqueredirect") { // Cloudflare Access wants a new login, which only a page load can show
    const last = +(sessionStorage.getItem("relogin") || 0);
    if (!document.querySelector("dialog[open]") && Date.now() - last > 30000) { sessionStorage.setItem("relogin", Date.now()); location.reload(); }
    throw Object.assign(new Error("Your Cloudflare login has ended. Reload the page to log in again."), { offline: true });
  }
  const data = await r.json().catch(() => null);
  if (!data && r.status >= 500) { Link.lost(); throw Object.assign(new Error(Link.why()), { offline: true }); } // Cloudflare answering for a server that is off
  Link.found();
  if (!data) throw new Error("The server sent something unexpected.");
  if (r.status === 401 && S.user) { S.user = null; closeSheets(); render(); }
  if (!r.ok) throw Object.assign(new Error(data.error), { status: r.status });
  return data;
}
// ---------- the strip at the top: no connection, or something new ----------
const Link = {
  down: false, misses: 0, good: Date.now(), loaded: "", newest: "", app: +(navigator.userAgent.match(/FieldLinkApp\/(\d+)/) || [])[1] || 0,
  why: () => navigator.onLine === false ? "Your phone is offline. Check your signal or Wi-Fi." : "Can't reach the office server. Check your signal, and your VPN if you use one.",
  lost() {
    // One missed answer is normal on a phone. Look again before saying so.
    if (++Link.misses === 1 && navigator.onLine !== false) return void setTimeout(Link.beat, 1200);
    if (!Link.down) { Link.down = true; Link.back = false; say(Link.why()); }
    Link.draw();
  },
  found() {
    const was = Link.down; Link.good = Date.now(); Link.misses = 0; Link.down = false;
    if (was) { Link.back = true; say("Back online"); setTimeout(() => { Link.back = false; Link.draw(); }, 4000); Link.draw(); if (!S.version) boot(); }
  },
  async beat() {
    try { const s = await api("state"); Link.loaded ||= s.version; Link.newest = s.version; Link.apk = s.apk; Link.draw(); } catch { /* api() has already noted it */ }
  },
  later(what) { try { sessionStorage.setItem("later-" + what, Date.now()); } catch { /* fine, it just asks again */ } Link.draw(); },
  waiting(what) { try { return Date.now() - (sessionStorage.getItem("later-" + what) || 0) < 3600000; } catch { return false; } },
  draw() {
    const row = (kind, mark, title, text, ...buttons) => h("div", { class: "strip " + kind }, h("div", {}, icon(mark, 26), h("p", {}, h("b", {}, title), text && " ", text), buttons.length ? h("div", { class: "side" }, buttons) : ""));
    const at = new Date(Link.good).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }), fresh = Link.loaded && Link.newest !== Link.loaded;
    patch($strip, Link.down ? row("off", "offline", navigator.onLine === false ? "Your phone is offline." : "Can't reach the office server.", S.user ? `What you see is from ${at}. Trying again by itself.` : "Trying again by itself.")
      : Link.back ? row("on", "online", "Back online.", "")
      : fresh && !Link.waiting(Link.newest) ? row("new", "update", `FieldLink ${Link.newest} is ready.`, "", h("button", { onclick: () => { Link.loaded = ""; location.reload(); } }, "Update now"), h("button", { onclick: () => Link.later(Link.newest) }, "Later"))
      : Link.app && Link.app < Link.apk && !Link.waiting("apk" + Link.apk) ? row("new", "update", "A newer Android app is ready.", "", h("button", { onclick: () => location.href = "/install" }, "Update"), h("button", { onclick: () => Link.later("apk" + Link.apk) }, "Later")) : "");
    document.documentElement.style.setProperty("--strip", $strip.offsetHeight + "px");
  },
};
addEventListener("offline", () => { Link.misses = 1; Link.lost(); });
addEventListener("online", () => Link.beat());
addEventListener("resize", () => Link.draw());
document.addEventListener("visibilitychange", () => { if (!document.hidden) Link.beat(); });
(function pulse() { setTimeout(async () => { if (!document.hidden) await Link.beat(); pulse(); }, Link.down ? 4000 : 20000); })();

const can = role => ["viewer", "tech", "admin"].indexOf(S.user.role) >= ["viewer", "tech", "admin"].indexOf(role);
const kindName = k => k === "mikrotik" ? "MikroTik" : "Ubiquiti";
const when = t => new Date(t * 1000).toLocaleString([], { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" });
function ago(t) {
  const s = Date.now() / 1000 + skew - t;
  return s < 90 ? "just now" : s < 5400 ? `${Math.round(s / 60)} min ago` : s < 129600 ? `${Math.round(s / 3600)} h ago` : `${Math.round(s / 86400)} days ago`;
}
// Runs fn now and then every ms, pausing while the phone is locked.
function every(ms, fn) {
  let alive = true, t;
  const loop = async () => { if (!alive) return; if (!document.hidden) await fn(); if (alive) t = setTimeout(loop, ms); };
  loop();
  return () => { alive = false; clearTimeout(t); };
}
async function busy(btn, label, fn) {
  const was = btn.textContent; btn.disabled = true; btn.textContent = label;
  try { return await fn(); } finally { btn.disabled = false; btn.textContent = was; }
}

// ---------- form pieces ----------
let ids = 0;
function field(label, input, hint) {
  const box = input.matches("input,select,textarea") ? input : input.querySelector("input,select,textarea"), id = box.id ||= "f" + ++ids;
  if (hint) box.setAttribute("aria-describedby", id + "h");
  return h("div", { class: "field" }, h("label", { for: id }, label), box.type === "password" ? peek(box) : input, hint && h("small", { id: id + "h" }, hint));
}
function peek(box) {
  const b = h("button", { class: "btn", type: "button", "aria-label": "Show password", "aria-pressed": "false", onclick: () => { const on = box.type === "password"; box.type = on ? "text" : "password"; b.textContent = on ? "Hide" : "Show"; b.setAttribute("aria-pressed", String(on)); } }, "Show");
  return h("div", { class: "peek" }, box, b);
}
function text(name, value = "", more = {}) { return h("input", { class: "in", name, value, autocapitalize: "none", autocorrect: "off", spellcheck: "false", autocomplete: "off", ...more }); }
function pick(name, options, value) { return h("select", { class: "in", name }, options.map(([v, l]) => h("option", { value: v, selected: String(v) === String(value) }, l))); }
function tick(name, label, checked) { return h("label", { class: "switch" }, h("input", { type: "checkbox", name, checked }), h("span", {}, label)); }
function choiceInput(name, value) {
  if (!CHOICES[name]) return text(name, value);
  const id = "dl" + ++ids;
  return h("div", {}, text(name, value, { list: id }), h("datalist", { id }, CHOICES[name].map(v => h("option", { value: v }))));
}
function sheet(title, body, { submit, label, busyLabel = "Working", danger, extra } = {}) {
  const err = h("p", { class: "err", role: "alert" });
  const go = submit && h("button", { class: "btn main" + (danger ? " danger" : "") }, label);
  if (danger && go) go.classList.remove("main");
  const id = "t" + ++ids, cancel = h("button", { class: "btn", type: "button", autofocus: danger, onclick: () => d.close() }, submit ? "Cancel" : "Close");
  const d = h("dialog", { "aria-labelledby": id }, h(submit ? "form" : "div", {
    onsubmit: async e => {
      e.preventDefault(); err.textContent = "";
      try { await busy(go, busyLabel, async () => { if (await submit(e.target.elements, d) !== false) d.close(); }); }
      catch (x) { err.textContent = x.message; err.scrollIntoView({ block: "nearest" }); }
    },
  }, h("h2", { id }, title), body, err, h("div", { class: "btns" }, cancel, extra, go)));
  d.addEventListener("close", () => { d.remove(); host(); setTimeout(() => { if (document.activeElement === document.body && !document.querySelector("dialog") && S.user) land(); }, 60); });
  document.body.append(d); d.showModal();
  return d;
}
const closeSheets = () => document.querySelectorAll("dialog").forEach(d => d.close());

// ---------- frame ----------
function frame({ title, sub, back, tabs, nav, wait }, ...body) {
  const page = h("main", { class: "page", id: "main", tabindex: "-1" }, body);
  document.title = `${title} - FieldLink`;
  $app.replaceChildren(
    h("a", { class: "skip", href: "#main", onclick: e => { e.preventDefault(); page.focus(); } }, "Skip to content"),
    h("header", { class: "top" }, h("div", { class: "row" }, back && h("button", { class: "back", "aria-label": "Back", onclick: () => location.hash = back }, icon("back")),
      h("div", {}, h("h1", { tabindex: "-1" }, title), sub && h("p", {}, sub))),
      tabs && h("nav", { class: "tabs", "aria-label": "Device sections" }, tabs.map(([l, to, on]) => h("a", { href: to, "aria-current": on ? "page" : null }, l)))),
    wait || "", page,
    h("nav", { class: "nav", "aria-label": "Main" }, h("div", {}, [["Devices", "#/", "devices"], can("tech") && ["Log", "#/log", "log"], ["More", "#/more", "more"]].filter(Boolean)
      .map(([l, to, i]) => h("a", { href: to, "aria-current": nav === l ? "page" : null }, icon(i), l)))));
  if (!document.querySelector("dialog")) land();
  return page;
}
async function loadDevices() {
  const r = await api("devices");
  const before = devices; devices = r.devices; skew = r.now - Date.now() / 1000;
  for (const d of before) if (d.pending && d.pending.deadline < r.now && !devices.find(x => x.id === d.id)?.pending) toast(`${d.name} went back to its old settings.`);
}
const left = p => Math.max(0, Math.ceil(p.deadline - (Date.now() / 1000 + skew)));
const mmss = s => `${Math.floor(s / 60)}:${String(s % 60).padStart(2, "0")}`;

// ---------- first screens ----------
function door(title, lead, form) {
  $app.replaceChildren(h("main", { class: "door" }, h("header", {}, h("img", { src: "/static/icon.svg", alt: "" }), h("h1", {}, title), h("p", {}, lead)), form));
  document.title = title === "FieldLink" ? "Log in - FieldLink" : title;
  form.querySelector("input").focus();
}
function doorForm(fields, label, submit) {
  const err = h("p", { class: "err", role: "alert" }), btn = h("button", { class: "btn main wide", style: "margin-top:1.4rem" }, label);
  return h("form", { onsubmit: async e => {
    e.preventDefault(); err.textContent = "";
    try { await busy(btn, "Checking", () => submit(e.target.elements)); await boot(); } catch (x) { err.textContent = x.message; }
  } }, fields, err, btn, !installed && h("p", { class: "more" }, h("a", { href: "/install" }, "Put FieldLink on this phone")));
}
const installed = /FieldLinkApp/.test(navigator.userAgent) || navigator.standalone || matchMedia("(display-mode: standalone)").matches;
const showLogin = () => door("FieldLink", "Your antennas and routers, from wherever you're standing.", doorForm([
  S.demo && h("p", { class: "soft" }, "Demo: log in as demo with the password demo-password."),
  field("Username", text("username", "", { autocomplete: "username", required: true })),
  field("Password", text("password", "", { type: "password", autocomplete: "current-password", required: true }))], "Log in",
  f => api("login", { username: f.username.value, password: f.password.value })));
const showSetup = () => door("Set up FieldLink", "Create the first admin account. The setup code is in the FieldLink window on the server.", doorForm([
  field("Setup code", text("code", "", { required: true })),
  field("Your username", text("username", "", { autocomplete: "username", required: true })),
  field("Password", text("password", "", { type: "password", autocomplete: "new-password", required: true }), "At least 10 characters.")], "Create admin account",
  f => api("setup", { code: f.code.value, username: f.username.value, password: f.password.value })));

// ---------- device list ----------
let search = "", onlyDown = false;
function viewDevices() {
  const list = h("div");
  const box = h("input", { class: "in", type: "search", placeholder: "Search name, site or IP", "aria-label": "Search devices", value: search, oninput: e => { search = e.target.value; draw(); clearTimeout(box.t); box.t = setTimeout(() => say(`${list.querySelectorAll("a.item").length} devices found`), 900); } });
  const show = v => () => { onlyDown = v; draw(); say(`${list.querySelectorAll("a.item").length} devices shown`); }, filter = h("div", { class: "pick", role: "group", "aria-label": "Which devices to show" });
  function draw() {
    const nDown = devices.filter(d => d.state && !d.state.up).length;
    patch(filter, h("button", { "aria-pressed": String(!onlyDown), onclick: show(false) }, `All ${devices.length}`), h("button", { "aria-pressed": String(onlyDown), onclick: show(true) }, `Down ${nDown}`));
    const q = search.trim().toLowerCase(), hit = devices.filter(d => (!onlyDown || d.state && !d.state.up) && `${d.name} ${d.site} ${d.host} ${d.public_host} ${kindName(d.kind)}`.toLowerCase().includes(q));
    const groups = {};
    for (const d of hit) (groups[d.temp_until ? "Opened by address" : d.site || "No site"] ||= []).push(d);
    const rank = d => d.pending ? 0 : d.state && !d.state.up ? 1 : 2; // trouble first within each site
    patch(list, !devices.length ? [h("div", { class: "empty" }, h("h2", {}, "No devices yet"), h("p", {}, can("admin") ? "Connect to an antenna by its IP address, or add your devices one by one, from a file, or by scanning a range." : can("tech") ? "Connect to an antenna by its IP address, or ask an admin to add your devices." : "Ask an admin to add your antennas."),
      can("admin") && h("div", { class: "btns" }, h("a", { class: "btn main", href: "#/more" }, "Add devices")))]
      : !hit.length ? [h("div", { class: "empty" }, h("h2", {}, onlyDown && !q ? "Everything is up" : "Nothing matches"), h("p", {}, onlyDown && !q ? "No device is down right now." : "Try part of the name, site or IP address."))]
      : Object.entries(groups).flatMap(([site, ds]) => [h("div", { class: "group", "data-key": "g" + site }, h("h2", {}, site), h("span", { class: "soft small" }, `${ds.filter(d => d.state?.up).length} of ${ds.length} up`)),
        h("ul", { class: "list", "data-key": "l" + site }, [...ds].sort((a, b) => rank(a) - rank(b)).map(d => h("li", { "data-key": d.id }, h("a", { class: "item", href: `#/d/${d.id}` },
          h("span", { class: "dot " + (!d.state ? "unknown" : d.state.up ? "" : "down"), "aria-hidden": "true" }),
          h("span", { class: "grow" }, h("b", {}, d.name), h("span", { class: "soft small num" }, `${d.address}${d.via === "public" ? " (public)" : ""}, ${kindName(d.kind)}`)),
          h("span", { class: "side num" }, d.pending ? h("span", { class: "tag" }, `Undo in ${mmss(left(d.pending))}`) : !d.state ? h("span", { class: "soft" }, "Checking") : d.state.up ? h("span", { class: "good" }, d.state.ms != null ? `Up, ${d.state.ms} ms` : "Up") : h("span", { class: "bad" }, "Down", d.state.at && [h("br"), `seen ${ago(d.state.at)}`]))))))]));
  }
  frame({ title: "Devices", nav: "Devices" }, can("tech") && h("button", { class: "btn main wide", style: "margin-bottom:.9rem", onclick: connectSheet }, "Connect to an address"), box, filter, h("div", { style: "margin-top:1.4rem" }, list));
  draw();
  return every(5000, async () => { try { await loadDevices(); draw(); } catch (e) { if (!devices.length) patch(list, h("div", { class: "empty" }, h("h2", {}, "No connection"), h("p", {}, e.message))); } });
}

// ---------- one device ----------
function waitBar(d) {
  const p = d.pending; if (!p) return null;
  const clock = h("span", { class: "clock", role: "timer" }, mmss(left(p)));
  clearInterval(waitTimer); waitTimer = setInterval(() => {
    const s = left(p); if (clock.textContent === mmss(s)) return;
    clock.textContent = mmss(s); if ([60, 30, 10].includes(s)) say(`${s} seconds left to keep the change on ${d.name}`);
  }, 500);
  const isNew = waitBar.last !== d.id + p.since; waitBar.last = d.id + p.since;
  const act = (what, label, done) => async e => {
    try { await busy(e.currentTarget, label, () => api(`devices/${d.id}/${what}`, {})); toast(done); } catch (x) { oops(x); }
    await loadDevices().catch(() => {}); render();
  };
  const lines = [...new Set(p.summary.split("\n"))];
  return h("section", { class: "wait", tabindex: "-1", "aria-labelledby": "waiting", "data-new": isNew }, h("div", {}, h("div", { class: "line" }, clock,
    h("p", { id: "waiting" }, h("b", {}, "The change is live. Keep it?"), h("br"), "If nobody answers, the old settings come back.")),
    waitBar.note && h("p", { style: "margin-top:.5rem" }, waitBar.note),
    can("tech") && h("div", { class: "btns" }, h("button", { class: "btn main", onclick: act("keep", "Keeping", "Kept.") }, "Keep changes"),
      h("button", { class: "btn", onclick: act("extend", "Adding", `You have ${S.undo_minutes} more minutes.`) }, "More time"),
      h("button", { class: "btn", onclick: act("undo", "Undoing", "Undone. The device is restarting with its old settings.") }, "Undo now")),
    h("details", {}, h("summary", {}, "What changed"), h("ul", {}, lines.slice(-6).map(l => h("li", {}, l)), h("li", {}, `Made by ${p.who}`)))));
}
async function viewDevice(id, tab, query) {
  let d = devices.find(x => x.id === id);
  if (!d) { await loadDevices(); d = devices.find(x => x.id === id); }
  if (!d) { location.hash = "/"; return; }
  const mk = d.kind === "mikrotik", base = `#/d/${id}/`;
  const tabs = [["Status", "status"], ["Troubleshoot", "trouble"], can("tech") || mk ? ["Settings", "settings"] : null, can("tech") && ["Console", "console"], can("tech") && ["Backups", "backups"], can("tech") && ["Log", "log"]].filter(Boolean);
  const page = frame({ title: d.name, sub: [d.address + (d.via === "public" ? " (public address)" : ""), d.site].filter(Boolean).join(", "), back: tab === "settings" && query.get("path") ? base + "settings" : "/", nav: "Devices", wait: waitBar(d),
    tabs: tabs.map(([l, t]) => [l, base + t, t === tab]) });
  // Keep the waiting bar honest while someone else, or the device itself, acts.
  const sig = x => (x?.via || "") + (x?.pending ? x.pending.deadline + x.pending.summary : ""), was = sig(d);
  const stopWatch = every(4000, async () => { await loadDevices().catch(() => {}); const now = devices.find(x => x.id === id); if (sig(now) !== was && !document.querySelector("dialog")) render(); });
  const stop = await ({ status: tabStatus, trouble: tabTrouble, settings: mk ? tabMenus : tabConfig, console: tabConsole, backups: tabBackups, log: tabLog }[tab] || tabStatus)(page, d, query);
  return () => { stopWatch(); clearInterval(waitTimer); stop?.(); };
}
const refresh = async () => { await loadDevices().catch(() => {}); render(); };
function afterChange(r) {
  // With auto-undo on, the yellow bar says it. A pop-up on top could cover its buttons.
  if (r.pending) waitBar.note = r.answered ? "" : "It stopped answering, which is normal while it applies the change. If it doesn't come back, it undoes itself.";
  else toast(r.answered ? "Saved." : "The device stopped answering. Check it in a moment.");
}
const grade = s => s == null ? "soft" : s > -35 ? "fair" : s >= -65 ? "good" : s >= -75 ? "fair" : "bad";
const verdict = s => s > -35 ? "Too strong, lower the power" : s >= -65 ? "Strong" : s >= -75 ? "Usable" : "Weak";
function mast(s, n = 6) { const on = s == null ? 0 : Math.max(1, Math.min(n, Math.round((s + 92) / 45 * n))); return h("div", { class: "mast " + grade(s), "aria-hidden": "true" }, Array.from({ length: n }, (_, i) => h("i", { class: i < on ? "on" : "" }))); }
const facts = pairs => h("dl", { class: "facts" }, pairs.filter(([, v]) => v != null && v !== "").map(([k, v]) => [h("dt", {}, k), h("dd", { class: "num" }, v)]));

function tabStatus(page, d) {
  const out = h("div", {}, h("p", { class: "soft" }, "Asking the device…"));
  let got = false;
  if (d.temp_until && can("tech")) page.append(h("div", { class: "panel" }, h("h2", {}, "Opened by address"), h("p", { class: "soft", style: "margin-top:4px" }, "It leaves the list a day after it was last used, unless you save it."),
    h("div", { class: "btns", style: "margin-top:12px" }, h("button", { class: "btn", onclick: () => saveSheet(d) }, "Save to the list"))));
  page.append(out, h("div", { class: "btns" }, h("button", { class: "btn main", onclick: () => aim(d) }, "Aim antenna"), can("tech") && h("button", { class: "btn", onclick: e => openPage(e, d) }, "Open its web page")),
    h("div", { class: "btns" }, can("tech") && h("button", { class: "btn danger", onclick: () => sheet(`Restart ${d.name}?`, h("p", { style: "margin-top:8px" }, "Everyone behind it loses connection for a minute or two."), { danger: true, label: "Restart", busyLabel: "Restarting", submit: async () => { await api(`devices/${d.id}/reboot`, {}); toast("Restarting."); } }) }, "Restart"),
      can("admin") && h("button", { class: "btn", onclick: () => editDevice(d) }, "Edit device")));
  return every(5000, async () => {
    let s;
    try { s = await api(`devices/${d.id}/status`); got = true; }
    catch (e) { if (e.offline && got) return; patch(out, h("div", { class: "panel" }, h("h2", { class: "bad" }, got ? "Lost contact" : "Can't reach it"), h("p", { style: "margin-top:4px" }, e.message))); return; }
    const r = s.radios[0];
    patch(out,
      d.notes ? h("div", { class: "panel" }, h("h2", {}, "Site notes"), h("p", { style: "white-space:pre-wrap" }, d.notes)) : "",
      h("section", { class: "panel" }, h("h2", { style: "margin-bottom:.8rem" }, "Wireless link"), s.links.length ? s.links.map(l => h("div", { class: "link" }, mast(l.signal), h("div", { style: "min-width:0" },
        h("div", { class: "dbm " + grade(l.signal) }, l.signal ?? "?", h("small", {}, "dBm")), h("p", { style: "margin:.15rem 0 .5rem" }, l.signal != null && h("b", { class: grade(l.signal) }, verdict(l.signal)), l.signal != null && " to ", h("b", {}, l.name)),
        facts([["Quality", l.quality != null ? `${Math.round(l.quality)}%` : null], ["Far side hears", l.remote_signal != null ? `${l.remote_signal} dBm` : null], ["Noise", l.noise != null ? `${l.noise} dBm` : null],
          ["Send", l.tx], ["Receive", l.rx], ["Distance", l.distance], ["Per chain", l.chains.length > 1 ? l.chains.join(" / ") : null]])))) : h("p", {}, r ? "No wireless link is up right now." : "This device has no wireless links.")),
      h("section", { class: "panel" }, h("h2", { style: "margin-bottom:.5rem" }, "Device"), facts([["Reported name", s.name !== d.name ? s.name : null], ["Model", s.model], ["Version", s.version], ["Up for", s.uptime], ["CPU", s.cpu != null ? `${s.cpu}%` : null], ["Memory used", s.memory != null ? `${s.memory}%` : null],
        ...s.radios.flatMap(x => [[s.radios.length > 1 ? `${x.name} network` : "Network name", x.ssid], ["Mode", x.mode], ["Frequency", x.frequency && (/^\d+$/.test(x.frequency) ? `${x.frequency} MHz` : x.frequency)], ["Channel width", x.width && (/^\d+$/.test(x.width) ? `${x.width} MHz` : x.width)]])]),
        s.ports.length ? h("ul", { class: "ports", "aria-label": "Ports" }, s.ports.map(p => h("li", { class: p.up ? "up" : "" }, `${p.name} ${p.off ? "off" : p.up ? "up" : "down"}`))) : ""));
  });
}
// ---------- troubleshooting ----------
const span = s => s >= 86400 ? `${Math.floor(s / 86400)} d ${Math.floor(s % 86400 / 3600)} h` : s >= 3600 ? `${Math.floor(s / 3600)} h ${Math.floor(s % 3600 / 60)} min` : `${Math.max(1, Math.round(s / 60))} min`;
const speed = p => !p.mbps ? "" : (p.mbps >= 1000 ? `${p.mbps / 1000} Gbps` : `${p.mbps} Mbps`) + (p.half ? " half duplex" : "");
const plural = (n, one) => `${n} ${one}${n === 1 ? "" : "s"}`;
let eventKind = "";
function tabTrouble(page, d) {
  const out = h("div", {}, h("p", { class: "soft" }, "Reading ports, PPP, signal and the log…")), first = {}, act = can("tech");
  const send = async (body, done) => { await api(`devices/${d.id}/fix`, body); toast(done); update(); };
  const target = text("to", "", { placeholder: "8.8.8.8", inputmode: "url", "aria-label": "Address to ping" }), result = h("div", { role: "status" }), quick = h("div", { class: "quick" }), go = h("button", { class: "btn main" }, "Ping");
  const pinger = h("div", { hidden: true });
  page.append(out, pinger);
  if (act) pinger.append(h("div", { class: "group" }, h("h2", {}, "Ping from this device")), quick, h("form", { class: "cmdline", onsubmit: async e => {
    e.preventDefault(); const to = target.value.trim() || "8.8.8.8"; result.replaceChildren();
    try {
      const r = await busy(go, "Pinging", () => api(`devices/${d.id}/ping`, { address: to })), lost = r.sent - r.received;
      result.replaceChildren(h("div", { class: "panel", style: "margin-top:12px" }, h("h2", { class: !r.received ? "bad" : lost ? "fair" : "good" }, !r.received ? `No answer from ${to}` : lost ? `${to} lost ${lost} of ${r.sent}` : `${to} answers`), r.received ? h("p", { class: "num" }, `Average ${r.average} ms, slowest ${r.worst} ms`) : h("p", {}, "It may be down, unreachable from here, or set not to answer pings.")));
    } catch (x) { result.replaceChildren(h("p", { class: "err" }, x.message)); }
  } }, target, go), result);
  const more = (now, was) => now > was ? h("span", { class: "tag" }, `+${now - was} now`) : null;
  const line = (mark, title, sub, right, open) => h("li", {}, h(open ? "button" : "div", { class: "item", onclick: open }, h("span", { class: "dot " + mark, "aria-hidden": "true" }), h("span", { class: "grow" }, h("b", {}, title), h("span", { class: "soft small" }, sub)), h("span", { class: "side num" }, right, open && icon("go", 22))));
  const count = (x, was) => [x.drops != null && h("span", { class: x.drops ? "" : "soft" }, plural(x.drops, "drop")), more(x.drops, was.drops)];
  function port(p) {
    const cable = h("div"), s = sheet(p.name, [h("div", { style: "margin-top:12px" }, facts([["Now", p.off ? "Switched off" : p.up ? "Up" : "Down"], ["Speed", speed(p)], [p.since_boot ? "Drops since restart" : "Drops in the log", String(p.drops)], ["Last went down", p.last_down], ["Last came up", p.last_up], ["Damaged packets", p.errors ? String(p.errors) : "0"]])), cable], {
      extra: act && [p.wired && p.restart && !p.up && !p.off && h("button", { class: "btn", type: "button", onclick: async e => { try { const r = await busy(e.currentTarget, "Testing", () => api(`devices/${d.id}/cable`, { name: p.name })); cable.replaceChildren(h("h2", { style: "margin-top:18px" }, "Cable test"), facts(r.map((x, i) => [`Pair ${i + 1}`, x.state === "normal" ? "Good" : `${x.state === "open" ? "Broken or not connected" : x.state === "shorted" ? "Shorted" : x.state}${x.metres && /\d/.test(x.metres) ? ` at about ${x.metres} m` : ""}`]))); } catch (x) { oops(x); } } }, "Test the cable"),
        p.restart && !p.off && h("button", { class: "btn danger", type: "button", onclick: () => { s.close(); sheet(`Restart ${p.name}?`, h("p", { style: "margin-top:8px" }, "It goes off for about 8 seconds, then the router switches it back on by itself. Everything on that port loses connection for that time."), { danger: true, label: "Restart port", busyLabel: "Restarting", submit: () => send({ what: "interface", name: p.name }, `${p.name} is restarting.`) }); } }, "Restart port")] });
  }
  function ppp(c) {
    const s = sheet(c.name, h("div", { style: "margin-top:12px" }, facts([["Now", c.off ? "Switched off" : c.up ? "Connected" : c.state || "Not connected"], ["Connected for", c.uptime], ["Address", c.address], ["Drops", String(c.drops)], ["Last drop", c.last_down]])), {
      extra: act && c.restart && !c.off && h("button", { class: "btn main", type: "button", onclick: () => { s.close(); sheet(`Reconnect ${c.name}?`, h("p", { style: "margin-top:8px" }, "It disconnects for about 8 seconds, then the router dials again by itself."), { label: "Reconnect", busyLabel: "Reconnecting", submit: () => send({ what: "interface", name: c.name }, "Reconnecting.") }); } }, "Reconnect") });
  }
  const client = c => { const s = sheet(c.name, h("div", { style: "margin-top:12px" }, facts([["Now", c.online ? "Connected" : "Not connected"], ["Drops in the log", String(c.drops)], ["Last drop", c.last]])), { extra: act && c.online && h("button", { class: "btn", type: "button", onclick: async e => { try { await busy(e.currentTarget, "Disconnecting", () => send({ what: "session", name: c.name }, "Disconnected. It should log in again by itself.")); s.close(); } catch (x) { oops(x); } } }, "Disconnect so it logs in again") }); };
  let shown = false;
  const update = async () => {
    let r;
    try { r = await api(`devices/${d.id}/health`); }
    catch (e) { if (e.offline && shown) return; const msg = h("div", { class: "panel", "data-key": "lost" }, h("h2", { class: "bad" }, shown ? "Lost contact" : "Can't reach it"), h("p", { style: "margin-top:4px" }, e.message)); if (!shown) patch(out, msg); else if (!out.querySelector("[data-key=lost]")) out.prepend(msg); return; }
    const gapFacts = () => facts(r.outages.map(o => [when(o.since), o.until ? `for ${span(o.until - o.since)}` : "until now"]));
    pinger.hidden = !r.reachable;
    if (!r.reachable) {
      const open = r.outages.find(o => !o.until), f = r.findings[0];
      patch(out, h("div", { class: "panel" }, h("h2", { class: "bad" }, open ? `Down for ${span(r.now - open.since)}` : "Can't reach it"), h("p", { style: "margin-top:4px" }, open ? `The office lost contact ${when(open.since)}. It keeps trying.` : r.error)),
        h("div", { class: "group" }, h("h2", {}, "Where to look")), h("ul", { class: "list" }, h("li", {}, h("div", { class: "item top-line" }, h("span", { class: "dot " + (f.level === "bad" ? "down" : "warn"), "aria-hidden": "true" }), h("span", { class: "grow" }, h("b", {}, f.title), h("span", { class: "small" }, f.advice))))),
        r.outages.length > 1 ? h("div", {}, h("div", { class: "group" }, h("h2", {}, "Lost contact, 7 days")), h("div", { class: "panel" }, gapFacts())) : "");
      return;
    }
    if (!shown) { quick.replaceChildren(...[r.gateway && ["Gateway", r.gateway], ["Internet", "8.8.8.8"], ["DNS name", "google.com"]].filter(Boolean).map(([l, a]) => h("button", { type: "button", onclick: () => { target.value = a; go.click(); } }, l))); shown = true; }
    for (const x of [...r.ports, ...r.ppp.clients]) first[x.name] ||= { drops: x.drops, errors: x.errors };
    const day = r.outages.filter(o => (o.until || r.now) > r.now - 86400), kinds = [["", "All"], ["port", "Ethernet"], ["ppp", "PPP"], ["wireless", "Wireless"], ["power", "Power and restarts"]].filter(([k]) => !k || r.events.some(e => e.kind === k));
    patch(out,
      h("div", { class: "group" }, h("h2", {}, "What stands out")), h("ul", { class: "list" }, r.findings.map(f => h("li", {}, h("div", { class: "item top-line" }, h("span", { class: "dot " + ({ bad: "down", fair: "warn" }[f.level] || ""), role: "img", "aria-label": { bad: "Problem", fair: "Worth checking" }[f.level] || "Good" }), h("span", { class: "grow" }, h("b", {}, f.title), h("span", { class: "small" }, f.advice)))))),
      h("div", { class: "group" }, h("h2", {}, "Uptime")), h("div", { class: "panel" }, h("div", { class: "dbm" }, r.uptime ? span(r.uptime) : "Unknown"), r.uptime ? h("p", { class: "soft" }, `Running since ${when(r.now - r.uptime)}`) : "",
        h("div", { style: "margin-top:12px" }, facts([...r.power.map(x => [x.label, x.value]), ["Lost contact, 24 hours", day.length ? `${day.length}x` : "Never"], ["Lost contact, 7 days", r.outages.length ? `${r.outages.length}x` : "Never"]])),
        r.outages.length ? h("details", { style: "margin-top:.5rem" }, h("summary", {}, "When the office lost contact"), gapFacts()) : ""),
      h("div", { class: "group" }, h("h2", {}, "Ports")), r.ports.length ? h("ul", { class: "list" }, r.ports.map(p => line(p.off ? "unknown" : p.up ? (first[p.name].drops < p.drops ? "warn" : "") : p.drops || p.last_down ? "down" : "unknown", p.name, p.off ? "Switched off" : p.up ? ["Up", speed(p)].filter(Boolean).join(", ") : p.last_down ? `Down since ${p.last_down}` : "No link", count(p, first[p.name]), () => port(p)))) : h("p", { class: "soft" }, "This firmware doesn't report its ports."),
      act || r.ports.length ? h("p", { class: "soft small", style: "margin-top:8px" }, "Counts update by themselves. Move a cable and watch for a yellow +1.") : "",
      r.ppp.clients.length || r.ppp.dropped.length ? [h("div", { class: "group" }, h("h2", {}, "PPP")), h("ul", { class: "list" }, r.ppp.clients.map(c => line(c.off ? "unknown" : c.up ? "" : "down", c.name, c.off ? "Switched off" : c.up ? ["Connected", c.uptime && `for ${c.uptime}`, c.address].filter(Boolean).join(", ") : c.state || "Not connected", count(c, first[c.name]), () => ppp(c))),
        r.ppp.dropped.map(c => line(c.online ? "" : "down", c.name, `Client, last drop ${c.last}`, h("span", {}, plural(c.drops, "drop")), () => client(c))))] : "",
      h("div", { class: "group" }, h("h2", {}, "Drops and events"), h("span", { class: "soft small" }, "Newest first")),
      r.log_off ? h("p", { class: "soft", style: "margin-bottom:10px" }, "This antenna isn't keeping a log. Switch on System Log under Services on its own web page to see when drops happen.") : "",
      kinds.length > 2 ? h("div", { class: "quick", style: "margin-top:0", role: "group", "aria-label": "Which events to show" }, kinds.map(([k, l]) => h("button", { "aria-pressed": String(eventKind === k), onclick: e => { eventKind = k; for (const b of e.currentTarget.parentNode.children) b.setAttribute("aria-pressed", String(b === e.currentTarget)); for (const li of out.querySelectorAll("[data-kind]")) li.hidden = !!k && li.dataset.kind !== k; say(`${out.querySelectorAll("[data-kind]:not([hidden])").length} events shown`); } }, l))) : "",
      r.events.length ? h("ul", { class: "list events" }, r.events.slice(0, 60).map(e => h("li", { "data-kind": e.kind, hidden: !!eventKind && e.kind !== eventKind }, h("span", { class: "dot " + (e.bad ? "down" : ""), role: "img", "aria-label": e.bad ? "Drop" : "Fine" }), h("div", { style: "min-width:0" }, h("p", { class: "soft small num" }, e.time || "No time given"), h("p", { style: "overflow-wrap:anywhere" }, e.text))))) : h("p", { class: "soft" }, "No drops in its log."));
  };
  return every(5000, update);
}
async function openPage(e, d) {
  const w = window.open("", "_blank"); // opened now, or phones block it as a pop-up
  try {
    const { port, ticket, url: outside } = await busy(e.currentTarget, "Opening", () => api(`devices/${d.id}/webpage`, {}));
    const url = outside || `${location.protocol}//${location.hostname}:${port}/`;
    if (w) w.location = `${url}?fieldlink_ticket=${ticket}`;
    const login = h("div");
    sheet("The device's own page", [h("p", { style: "margin-top:8px" }, "It opened in a new tab. Changes made there don't have auto-undo."), h("p", { style: "margin-top:8px" }, h("a", { href: url, target: "_blank", rel: "noopener" }, "Open it again")), login], {
      extra: h("button", { class: "btn", type: "button", onclick: async ev => { ev.target.remove(); const c = await api(`devices/${d.id}/reveal`, {}); login.replaceChildren(h("div", { style: "margin-top:12px" }, facts([["Username", c.username], ["Password", c.password]]))); } }, "Show its login"),
    });
  } catch (x) { w?.close(); oops(x); }
}

// ---------- aiming screen ----------
function aim(d) {
  let best = null, trail = [], sound = null, pickMac = "", lock;
  const num = h("div", { class: "dbm" }, "…"), who = h("p", {}), more = h("p", { class: "num" }), bestEl = h("p", { class: "best num" }), tower = h("div", { class: "tower" }), graph = h("div"), choose = h("div");
  const beep = h("button", { class: "btn", "aria-pressed": "false", onclick: () => {
    beep.setAttribute("aria-pressed", String(!sound));
    if (sound) { sound.ctx.close(); sound = null; beep.textContent = "Turn sound on"; return; }
    const ctx = new (window.AudioContext || window.webkitAudioContext)(), osc = ctx.createOscillator(), gain = ctx.createGain();
    gain.gain.value = 0; osc.connect(gain).connect(ctx.destination); osc.start(); sound = { ctx, osc, gain }; beep.textContent = "Turn sound off";
  } }, "Turn sound on");
  const speak = () => say(who.textContent + (num.textContent === "…" || num.textContent === "–" ? "" : `, ${num.textContent} dBm. ${bestEl.textContent}`));
  const el = h("dialog", { class: "aim", "aria-labelledby": "aiming", onclose: () => { stop(); sound?.ctx.close(); lock?.release().catch(() => {}); clearInterval(talk); document.title = was; el.remove(); host(); } }, h("div", {}, h("div", {}, h("h2", { id: "aiming" }, `Aim ${d.name}`), choose), h("div", { class: "body" }, tower, h("div", { class: "read" }, num, who, more, bestEl, graph)),
    h("div", { class: "btns", style: "margin:0" }, beep, h("button", { class: "btn", onclick: () => { best = null; trail = []; bestEl.textContent = ""; } }, "Reset best"), h("button", { class: "btn main", onclick: () => el.close() }, "Done"))));
  const was = document.title; document.title = `Aim ${d.name}`; // the Android app keeps the screen on for this title
  document.body.append(el); el.showModal();
  const talk = setInterval(speak, 6000); // often enough to steer by, slow enough to listen to
  navigator.wakeLock?.request("screen").then(l => lock = l).catch(() => {});
  const stop = every(1000, async () => {
    let links;
    try { links = await api(`devices/${d.id}/links`); } catch (e) { num.textContent = "…"; who.textContent = e.message; if (sound) sound.gain.gain.value = 0; return; }
    if (links.length > 1 && choose.childElementCount === 0) choose.append(h("select", { class: "in", style: "margin-top:8px", "aria-label": "Which link", onchange: e => { pickMac = e.target.value; best = null; trail = []; } }, links.map(l => h("option", { value: l.mac }, l.name))));
    const l = links.find(x => x.mac === pickMac) || links[0];
    if (!l || l.signal == null) { num.textContent = "–"; who.textContent = "No link yet. Keep sweeping slowly."; patch(tower, mast(null, 12)); if (sound) sound.gain.gain.value = 0; return; }
    const s = l.signal; best = best == null ? s : Math.max(best, s); trail = [...trail, s].slice(-60);
    num.textContent = s; num.className = "dbm " + grade(s); who.textContent = verdict(s);
    more.textContent = [l.chains.length > 1 && `Chains ${l.chains.join(" / ")}`, l.quality != null && `Quality ${Math.round(l.quality)}%`].filter(Boolean).join(", ");
    bestEl.textContent = s >= best ? `Best so far: ${best}` : `Best so far: ${best}, you're ${best - s} off`;
    patch(tower, mast(s, 12));
    if (sound) { sound.osc.frequency.value = 220 + Math.max(0, s + 95) * 18; sound.gain.gain.value = .15; setTimeout(() => sound && (sound.gain.gain.value = 0), 180); }
    if (trail.length > 1) {
      const lo = Math.min(...trail) - 2, hi = Math.max(...trail) + 2, pts = trail.map((v, i) => `${i / 59 * 300},${78 - (v - lo) / (hi - lo) * 76}`).join(" ");
      const g = document.createElementNS("http://www.w3.org/2000/svg", "svg"), line = document.createElementNS("http://www.w3.org/2000/svg", "polyline");
      g.setAttribute("viewBox", "0 0 300 80"); g.setAttribute("preserveAspectRatio", "none"); g.setAttribute("class", "trail"); g.setAttribute("aria-hidden", "true");
      for (const [k, v] of Object.entries({ points: pts, fill: "none", stroke: "currentColor", "stroke-width": 3, "vector-effect": "non-scaling-stroke", "stroke-linejoin": "round" })) line.setAttribute(k, v);
      g.append(line); patch(graph, g);
    }
  });
  aim.close = () => el.close();
}

// ---------- the safety choice under every change ----------
function safety(d) {
  if (d.pending) return { el: h("p", { class: "soft", style: "margin-top:16px" }, "This joins the change already waiting and restarts its clock."), read: () => ({ protect: true, minutes: S.undo_minutes }) };
  const mins = pick("minutes", [2, 3, 5, 10, 15].concat(S.undo_minutes).filter((v, i, a) => a.indexOf(v) === i).sort((a, b) => a - b).map(m => [m, `${m} minutes`]), S.undo_minutes);
  const on = h("input", { type: "checkbox", checked: true, onchange: () => { mins.disabled = !on.checked; note.hidden = on.checked; } });
  const note = h("p", { class: "bad", hidden: true }, "If this change cuts the link, someone has to go to site.");
  return { el: h("div", { style: "margin-top:18px" }, h("label", { class: "switch" }, on, h("span", {}, h("b", {}, "Undo by itself unless I keep it"), h("br"), h("span", { class: "soft small" }, `The device goes back to its old settings and restarts if nobody taps Keep in time.`))), field("Time to check the link", mins, "You can add time later."), note), read: () => ({ protect: on.checked, minutes: +mins.value }) };
}

// ---------- MikroTik menus ----------
const LIVE = /^(\.id|\.nextid|dynamic|invalid|running|active|slave|inactive|static|connect|default|builtin|expired|blocked|responder|bytes|packets|actual-.*|last-.*|link-downs|(rx|tx|fp)-(byte|packet|drop|error|bits|queue|rate).*|rx-.*bytes|creation-time|next-run|run-count|interface-type|network|vrf-interface|immediate-gw|gateway-status|cache-used|status|rate|total-.*|queued-.*|dropped|expires-after|active-.*|hw-offload|nextid|default-name|ecmp|bgp|ospf|connected|synced-.*|freq-drift|system-offset)$/;
const findMenu = p => MENUS.flatMap(g => g[1]).find(m => m.p === p) || { p, l: p, show: [] };
const isYesNo = v => v === "true" || v === "false" || v === "yes" || v === "no";
function rowTitle(m, r) {
  if (m.rules) return `${r.chain || ""}: ${r.action || ""}`;
  return r.name || r.address || r["dst-address"] || r.interface || r["mac-address"] || r.identity || r.comment || r[".id"] || "Item";
}
function rowSub(m, r) {
  if (m.rules) return [r.comment, r.protocol, r["dst-port"] && `port ${r["dst-port"]}`, r["src-address"] && `from ${r["src-address"]}`, r["dst-address"] && `to ${r["dst-address"]}`, r["in-interface"] && `in ${r["in-interface"]}`, r["out-interface"] && `out ${r["out-interface"]}`, r["connection-state"], r["to-addresses"] && `to ${r["to-addresses"]} ${r["to-ports"] || ""}`].filter(Boolean).join(", ");
  const keys = m.show?.length ? m.show : Object.keys(r).filter(k => !LIVE.test(k)).slice(1, 4);
  return keys.map(k => r[k]).filter(v => v && v !== rowTitle(m, r)).join(", ");
}
async function tabMenus(page, d, query) {
  const path = query.get("path"), to = p => `#/d/${d.id}/settings?path=${encodeURIComponent(p)}`;
  if (!path) {
    page.append(...MENUS.flatMap(([g, ms]) => [h("div", { class: "group" }, h("h2", {}, g)), h("ul", { class: "list" }, ms.map(m => h("li", {}, h("a", { class: "item", href: to(m.p) }, h("span", { class: "grow" }, h("b", {}, m.l)), icon("go", 20)))))]),
      h("form", { onsubmit: e => { e.preventDefault(); const v = "/" + e.target.elements.p.value.trim().replace(/^\/|\/$/g, "").replace(/[\s/]+/g, "/"); location.hash = to(v).slice(1); } }, field("Any other menu", h("div", { class: "cmdline" }, text("p", "", { placeholder: "/routing/ospf/instance", required: true, class: "in code" }), h("button", { class: "btn" }, "Open")), "Type its RouterOS path.")));
    return;
  }
  const m = findMenu(path), box = h("div", {}, h("p", { class: "soft" }, "Loading…"));
  page.append(h("div", { class: "group" }, h("h2", {}, m.l), h("span", { class: "soft small" }, m.p)), box);
  let rows;
  const load = async () => {
    try { rows = await api(`devices/${d.id}/menu?path=${encodeURIComponent(path)}`); } catch (e) { box.replaceChildren(h("div", { class: "empty" }, h("h2", {}, "Couldn't open this menu"), h("p", {}, e.message))); return; }
    draw("");
  };
  const edit = can("tech") && !m.look;
  function draw(q) {
    if (m.log) { box.replaceChildren(h("pre", { class: "term small" }, rows.slice(-150).reverse().map(r => `${r.time}  ${r.topics}\n${r.message}\n\n`))); return; }
    const single = m.single || rows.length === 1 && !rows[0][".id"];
    const hits = rows.filter(r => Object.values(r).join(" ").toLowerCase().includes(q));
    const list = hits.length ? h("ul", { class: "list" }, hits.map(r => h("li", {}, h("button", { class: "item" + (r.disabled === "true" ? " is-off" : ""), onclick: () => editRow(d, m, r, single, edit) },
      h("span", { class: "grow" }, h("b", {}, single ? m.l : rowTitle(m, r)), h("span", { class: "soft small num" }, single ? Object.entries(r).filter(([k]) => !LIVE.test(k)).slice(0, 3).map(([k, v]) => `${k} ${v || "empty"}`).join(", ") : rowSub(m, r))),
      r.disabled === "true" ? h("span", { class: "soft small" }, "Off") : r.dynamic === "true" ? h("span", { class: "soft small" }, "Automatic") : null, icon("go", 20))))) : h("div", { class: "empty" }, h("h2", {}, rows.length ? "Nothing matches" : "Nothing here yet"));
    const old = box.querySelector(".results");
    if (old) return old.replaceChildren(list);
    box.replaceChildren(rows.length > 10 ? h("input", { class: "in", type: "search", placeholder: "Search", "aria-label": "Search this menu", style: "margin-bottom:12px", oninput: e => draw(e.target.value.toLowerCase()) }) : "", h("div", { class: "results" }, list),
      edit && !single && m.p !== "/ip/service" ? h("div", { class: "btns" }, h("button", { class: "btn main", onclick: () => addRow(d, m, rows) }, "Add")) : "");
  }
  await load();
}
const sendMenu = async (d, m, body) => { const r = await api(`devices/${d.id}/menu`, { path: m.p, ...body }); afterChange(r); await refresh(); };
function editRow(d, m, r, single, edit) {
  const auto = r.dynamic === "true", live = Object.entries(r).filter(([k]) => LIVE.test(k) && k !== ".id"), keys = Object.keys(r).filter(k => !LIVE.test(k) && k !== "disabled");
  const order = m.first || m.add || [];
  for (const k of order) if (!keys.includes(k) && (m.add || []).includes(k)) keys.push(k);
  keys.sort((a, b) => (order.indexOf(a) + 1 || 99) - (order.indexOf(b) + 1 || 99));
  if (!edit || auto) return sheet(single ? m.l : rowTitle(m, r), [auto && h("p", { class: "soft" }, "The router made this by itself, so it can't be edited."), h("div", { style: "margin-top:12px" }, facts(Object.entries(r).filter(([k]) => k !== ".id")))]);
  const mark = e => e.target.classList.toggle("changed", e.target.value !== (r[e.target.name] ?? ""));
  const inputs = keys.map(k => [k, isYesNo(r[k] ?? "") ? field(k, pick(k, [["yes", "Yes"], ["no", "No"]], r[k] === "true" || r[k] === "yes" ? "yes" : "no")) : field(k, choiceInput(k, r[k] ?? ""))]);
  const main = m.first ? inputs.filter(([k]) => m.first.includes(k)) : inputs.slice(0, 8), rest = inputs.filter(x => !main.includes(x)), safe = safety(d), other = extraPairs();
  const changed = f => {
    const out = {};
    for (const k of keys) { const v = f.namedItem(k).value, was = r[k] ?? ""; if (isYesNo(was) ? v !== (was === "true" || was === "yes" ? "yes" : "no") : v !== was) out[k] = v; }
    return Object.assign(out, other.read());
  };
  const quick = (action, label, danger) => h("button", { class: "btn" + (danger ? " danger" : ""), type: "button", onclick: () => { s.close(); const sf = safety(d);
    sheet(`${label} ${rowTitle(m, r)}?`, [h("p", { class: "soft", style: "margin-top:6px" }, rowSub(m, r)), sf.el], { danger, label, busyLabel: "Sending", submit: () => sendMenu(d, m, { action, item: r[".id"], ...sf.read() }) }); } }, label);
  const s = sheet(single ? m.l : rowTitle(m, r), h("div", { oninput: mark }, main.map(x => x[1]), rest.length || !single ? h("details", { style: "margin-top:18px" }, h("summary", {}, "More settings"), rest.map(x => x[1]), other.el) : "",
    live.length ? h("details", { style: "margin-top:12px" }, h("summary", {}, "Live values"), facts(live)) : "",
    single ? "" : h("div", { class: "btns" }, r.disabled === "true" ? quick("enable", "Turn on") : "disabled" in r ? quick("disable", "Turn off") : "", quick("remove", "Remove", true)), safe.el), {
    label: "Save", busyLabel: "Saving", submit: async f => {
      const values = changed(f); if (!Object.keys(values).length) throw new Error("Nothing has changed yet.");
      await sendMenu(d, m, { action: "set", item: single ? "" : r[".id"], values, ...safe.read() });
    } });
}
function extraPairs() {
  const box = h("div"), add = () => box.append(h("div", { class: "cmdline", style: "margin-top:10px" }, text("", "", { placeholder: "setting", "aria-label": "Setting name", class: "in k" }), text("", "", { placeholder: "value", "aria-label": "Value", class: "in v" })));
  return { el: h("div", {}, box, h("button", { class: "btn", type: "button", style: "margin-top:12px", onclick: add }, "Add another setting")), read: () => Object.fromEntries([...box.children].map(c => [c.querySelector(".k").value.trim(), c.querySelector(".v").value]).filter(([k]) => k)) };
}
function addRow(d, m, rows) {
  const keys = m.add || Object.keys(rows[0] || {}).filter(k => !LIVE.test(k) && k !== "disabled").slice(0, 6), other = extraPairs(), safe = safety(d);
  sheet(`Add to ${m.l.toLowerCase()}`, [keys.map(k => field(k, isYesNo(rows[0]?.[k] ?? "") ? pick(k, [["", "Leave as default"], ["yes", "Yes"], ["no", "No"]], "") : choiceInput(k, ""))), m.rules && rows.length ? tick("top", "Put it at the top of the list", false) : "", other.el, safe.el], {
    label: "Add", busyLabel: "Adding", submit: async f => {
      const values = Object.assign(Object.fromEntries(keys.map(k => [k, f.namedItem(k).value.trim()]).filter(([, v]) => v)), other.read());
      if (!Object.keys(values).length) throw new Error("Fill in at least one setting.");
      if (f.top?.checked) values["place-before"] = rows.find(r => r.dynamic !== "true")?.[".id"] || rows[0][".id"];
      await sendMenu(d, m, { action: "add", values, ...safe.read() });
    } });
}

// ---------- Ubiquiti settings ----------
async function tabConfig(page, d) {
  const box = h("div", {}, h("p", { class: "soft" }, "Reading the antenna's settings…")); page.append(box);
  let c; try { c = await api(`devices/${d.id}/config`); } catch (e) { box.replaceChildren(h("div", { class: "empty" }, h("h2", {}, "Couldn't read its settings"), h("p", {}, e.message), h("div", { class: "btns" }, h("button", { class: "btn main", onclick: render }, "Try again")))); return; }
  const send = async body => { const r = await api(`devices/${d.id}/config`, { base: c.digest, ...body }); afterChange(r); await refresh(); };
  const inputs = c.fields.map(f => ({ f, el: text(f.keys[0], f.value, { inputmode: f.type === "number" || f.type === "ip" ? "decimal" : null, oninput: e => e.target.classList.toggle("changed", e.target.value !== f.value) }) }));
  const groups = [...new Set(c.fields.map(f => f.group))];
  box.replaceChildren(h("form", { onsubmit: e => {
    e.preventDefault(); const diff = inputs.filter(({ f, el }) => el.value.trim() !== f.value); if (!diff.length) return toast("Nothing has changed yet.");
    const safe = safety(d), values = {}; for (const { f, el } of diff) for (const k of f.keys) values[k] = el.value.trim();
    sheet("Send these changes?", [h("div", { style: "margin-top:12px" }, facts(diff.map(({ f, el }) => [f.label, `${f.value || "empty"} to ${el.value.trim() || "empty"}`]))), h("p", { class: "soft", style: "margin-top:12px" }, "The link drops for a few seconds while the antenna applies them."), safe.el], { label: "Send", busyLabel: "Sending", submit: () => send({ values, ...safe.read() }) });
  } }, groups.map(g => h("div", { class: "panel" }, h("h2", {}, g), inputs.filter(x => x.f.group === g).map(({ f, el }) => field(f.unit ? `${f.label} (${f.unit})` : f.label, el, f.hint)))), h("button", { class: "btn main", style: "width:100%" }, "Review changes")),
  h("p", { class: "soft", style: "margin:22px 0 0" }, "Channel width, wireless mode, firmware and airView are safest on the antenna's own web page, under Status. Everything else is in the full config."),
  h("div", { class: "btns" }, h("button", { class: "btn", onclick: () => fullConfig(d, c.text, send) }, "Edit full config")));
}
function fullConfig(d, body, send, title = "Full config") {
  const area = h("textarea", { class: "in code", name: "cfg", spellcheck: "false", autocapitalize: "none", wrap: "off", style: "height:46dvh;margin-top:12px", value: body }), safe = safety(d);
  sheet(title, [h("p", { class: "soft" }, "One setting per line. The antenna doesn't check these, so change only lines you know."), area, safe.el], { label: "Send", busyLabel: "Sending", submit: () => send({ text: area.value, ...safe.read() }) });
}

// ---------- console ----------
const QUICK = { mikrotik: ["/interface print", "/ip address print", "/ip route print", "/interface wireless registration-table print", "/log print", "/ping 8.8.8.8 count=4", "/export"], airos: ["ping -c 4 8.8.8.8", "uptime", "ifconfig", "route -n", "wstalist", "mca-status", "cat /tmp/system.cfg", "dmesg | tail -30"] };
const consoles = {};
function tabConsole(page, d) {
  const hist = consoles[d.id] ||= [], term = h("pre", { class: "term code", tabindex: "0", role: "log", "aria-label": "Output" });
  const draw = () => { term.replaceChildren(...hist.length ? hist.flatMap(x => [h("span", { class: "cmd" }, `> ${x.c}\n`), `${x.o}\n\n`]) : ["Output shows here."]); term.scrollTop = term.scrollHeight; };
  const input = text("c", "", { class: "in code", placeholder: d.kind === "mikrotik" ? "/ip address print" : "ping -c 4 8.8.8.8", "aria-label": "Command", enterkeyhint: "send" }), run = h("button", { class: "btn main" }, "Run"), prot = tick("p", "Undo by itself if a command changes settings", true);
  const examples = h("div", { class: "quick", role: "group", "aria-label": "Commands to start from" }, QUICK[d.kind].map(q => h("button", { onclick: () => { input.value = q; input.focus(); } }, q)));
  page.append(term, h("form", { class: "cmdline", style: "margin-top:.9rem", onsubmit: async e => {
    e.preventDefault(); const c = input.value.trim(); if (!c) return;
    const row = { c, o: "Running…" }; hist.push(row); if (hist.length > 40) hist.shift(); draw(); input.value = "";
    try { const r = await busy(run, "…", () => api(`devices/${d.id}/console`, { command: c, protect: prot.firstChild.checked })); row.o = r.answered ? (r.output || "").trimEnd() || "Done, no output." : "The device stopped answering before it finished."; draw(); if (r.pending && (!d.pending || r.pending.deadline !== d.pending.deadline)) await refresh(); }
    catch (x) { row.o = x.message; draw(); }
  } }, input, run), prot, h("h2", { style: "margin-top:1.2rem" }, "Start from a command"), examples, h("p", { class: "soft small" }, "Runs one command at a time. Everything you run goes in the log with your name."));
  draw();
}

// ---------- backups and log ----------
async function tabBackups(page, d) {
  const box = h("div"); page.append(h("div", { class: "btns", style: "margin:0 0 16px" }, h("button", { class: "btn main", onclick: async e => { try { const r = await busy(e.currentTarget, "Backing up", () => api(`devices/${d.id}/backup`, {})); toast(r.new ? "Backed up." : "Nothing has changed since the last backup."); draw(); } catch (x) { oops(x); } } }, "Back up now")), box);
  async function draw() {
    let list; try { list = await api(`devices/${d.id}/backups`); } catch (e) { return oops(e); }
    box.replaceChildren(list.length ? h("ul", { class: "list" }, list.map(b => h("li", {}, h("button", { class: "item", onclick: () => open(b) }, h("span", { class: "grow" }, h("b", { class: "num" }, when(b.at)), h("span", { class: "soft small" }, b.reason)), icon("go", 20))))) : h("div", { class: "empty" }, h("h2", {}, "No backups yet"), h("p", {}, "FieldLink also takes one every night if the device's settings changed.")));
  }
  async function open(b) {
    let x; try { x = await api(`backups/${b.id}`); } catch (e) { return oops(e); }
    const s = sheet(when(b.at), [h("p", { class: "soft" }, "Contains passwords. Look after the file if you download it."), h("pre", { class: "term code small", style: "margin-top:12px" }, x.text)], { extra: [h("a", { class: "btn", href: `/api/backups/${b.id}/file`, download: true }, "Download"),
      x.kind === "airos" && h("button", { class: "btn main", type: "button", onclick: async () => { s.close(); try { const c = await api(`devices/${d.id}/config`); fullConfig(d, x.text, async body => { const r = await api(`devices/${d.id}/config`, { base: c.digest, ...body }); afterChange(r); await refresh(); }, "Restore this backup"); } catch (e) { oops(e); } } }, "Restore")] });
  }
  await draw();
}
function describe(r) {
  try {
    const j = JSON.parse(r.detail);
    if (j.set) return Object.entries(j.set).map(([k, v]) => k in (j.was || {}) ? `${k}: ${j.was[k] || "empty"} to ${v || "empty"}` : `${k}: ${v}`).join("\n") || (j.was ? Object.entries(j.was).slice(0, 8).map(([k, v]) => `${k}: ${v}`).join("\n") : "");
    return Object.entries(j).filter(([, v]) => v).map(([k, v]) => `${k.replace(/_/g, " ")}: ${v}`).join("\n");
  } catch { return r.detail === r.action.replace(/^Ran: /, "") ? "" : r.detail; }
}
async function logList(box, dev) {
  let last;
  const ul = h("ul", { class: "list" }), more = h("button", { class: "btn", style: "width:100%;margin-top:14px", onclick: () => load() }, "Show older");
  async function load() {
    let rows; try { rows = await api(`log?${dev ? `device=${dev}&` : ""}${last ? `before=${last}` : ""}`); } catch (e) { return oops(e); }
    ul.append(...rows.map(r => h("li", { style: "padding:12px 14px" }, h("div", { style: "display:flex;gap:12px;justify-content:space-between" }, h("b", { style: "font-weight:600;overflow-wrap:anywhere" }, r.action), h("span", { class: "soft small num", style: "white-space:nowrap" }, when(r.at))),
      h("p", { class: "soft small" }, [r.who, !dev && r.device].filter(Boolean).join(" on ")), describe(r) && h("pre", { class: "small", style: "margin-top:6px;font-family:inherit" }, describe(r)))));
    if (!last && !rows.length) box.replaceChildren(h("div", { class: "empty" }, h("h2", {}, "Nothing logged yet")));
    last = rows.at(-1)?.id; more.hidden = rows.length < 60;
  }
  box.append(ul, more); await load();
}
const tabLog = (page, d) => logList(page, d.id);

// ---------- more: admin and account ----------
function viewMore() {
  const row = (l, sub, fn) => h("li", {}, h(typeof fn === "string" ? "a" : "button", { class: "item", ...(typeof fn === "string" ? { href: fn } : { onclick: fn }) }, h("span", { class: "grow" }, h("b", {}, l), sub && h("span", { class: "soft small" }, sub)), icon("go", 20)));
  frame({ title: "More", nav: "More" },
    can("admin") && [h("div", { class: "group" }, h("h2", {}, "Devices")), h("ul", { class: "list" }, row("Saved device logins", "The usernames and passwords your antennas use", "#/more/logins"), row("Add a device", "", () => editDevice()), row("Scan a range", "Find MikroTik and Ubiquiti devices by IP", scanSheet), row("Import a list", "Paste from Excel or a CSV file", importSheet)),
      h("div", { class: "group" }, h("h2", {}, "People")), h("ul", { class: "list" }, row("Users", "Who can log in and what they may do", "#/more/users"))],
    h("div", { class: "group" }, h("h2", {}, "This phone")), h("ul", { class: "list" }, !installed && row("Put FieldLink on a phone", "Android app, or an icon on the iPhone home screen", "/install"), row("Text size, colours and contrast", "Larger text, dark mode, or high contrast for bright sun", "#/more/display")),
    h("div", { class: "group" }, h("h2", {}, S.user.username)), h("ul", { class: "list" },
      row("Change my password", "", () => sheet("Change my password", [field("Current password", text("old", "", { type: "password", autocomplete: "current-password", required: true })), field("New password", text("new", "", { type: "password", autocomplete: "new-password", required: true }), "At least 10 characters.")], { label: "Change", submit: async f => { await api("password", { old: f.old.value, new: f.new.value }); toast("Password changed."); } })),
      row("Log out", "", async () => { await api("logout", {}).catch(() => {}); S.user = null; boot(); })),
    h("p", { class: "soft small", style: "margin-top:20px" }, `FieldLink ${Link.loaded}${S.demo ? ", demo" : ""}`));
}
async function connectSheet() {
  const saved = await api("login-names").catch(e => (oops(e), null)); if (!saved) return;
  const typed = h("div", {}, field("Username", text("username", "", { autocomplete: "off" })), field("Password", text("password", "", { type: "password", autocomplete: "new-password" })));
  const login = pick("login_id", [["", "Type it in"], ...saved.map(l => [l.id, l.name])], "");
  login.addEventListener("change", () => typed.hidden = !!login.value);
  const kind = pick("kind", [["", "Work it out for me"], ["airos", "Ubiquiti airMAX (airOS)"], ["mikrotik", "MikroTik"]], "");
  sheet("Connect to an address", [field("IP address", text("address", "", { required: true, inputmode: "url", placeholder: "41.0.0.5 or 10.20.1.21" }), "Public or internal. Add :port if SSH is on another port."), field("Type", kind), saved.length ? field("Antenna's login", login) : "", typed,
    h("details", { style: "margin-top:16px" }, h("summary", {}, "Ports"), field("MikroTik API port", text("api_port", "", { inputmode: "numeric", placeholder: "8729, then 8728" })), field("Web page port", text("web_port", "", { inputmode: "numeric", placeholder: "Automatic" })),
      tick("allow_plain", "Allow unencrypted connections to a public address. Others along the way could read the device's password.", false))], {
    label: "Connect", busyLabel: "Connecting", submit: async f => {
      const id = saved.length ? +login.value : 0;
      const r = await api("connect", { address: f.address.value, kind: f.kind.value, login_id: id || null, username: id ? "" : f.username.value, password: id ? "" : f.password.value, api_port: f.api_port.value, web_port: f.web_port.value, allow_plain: f.allow_plain.checked });
      if (r.existing) toast("Already in the list, so it opened with its saved login.");
      await loadDevices(); location.hash = `/d/${r.id}`;
    } });
}
function saveSheet(d) {
  const sites = [...new Set(devices.map(x => x.site).filter(Boolean))];
  sheet("Save to the list", [field("Name", text("name", d.name, { required: true })), field("Site", text("site", "", { list: "save-sites" })), h("datalist", { id: "save-sites" }, sites.map(x => h("option", { value: x }))), h("p", { class: "soft", style: "margin-top:14px" }, "Its login is saved with it, encrypted on the server.")], {
    label: "Save", busyLabel: "Saving", submit: async f => { await api(`devices/${d.id}/save`, { name: f.name.value, site: f.site.value }); toast("Saved."); await refresh(); } });
}
function viewDisplay() {
  const choice = (key, title, options) => {
    const box = h("fieldset", { class: "pick" }), draw = () => patch(box, h("legend", {}, title), options.map(([v, l]) => h("button", { type: "button", "aria-pressed": String((Display.get()[key] || options[0][0]) === v), onclick: () => { Display.set({ [key]: v }); draw(); } }, l)));
    draw(); return box;
  };
  frame({ title: "Text and colours", back: "/more", nav: "More" }, h("p", { class: "soft" }, "Changes show straight away and are remembered on this phone. FieldLink also follows your phone's own text size."),
    choice("size", "Text size", [["normal", "Normal"], ["large", "Large"], ["largest", "Largest"]]),
    choice("theme", "Colours", [["auto", "Same as phone"], ["light", "Light"], ["dark", "Dark"]]),
    choice("contrast", "Contrast", [["normal", "Normal"], ["high", "High, for bright sun"]]),
    h("div", { class: "group" }, h("h2", {}, "How it looks")), h("div", { class: "panel" }, h("div", { class: "link" }, mast(-58), h("div", {}, h("div", { class: "dbm good" }, "-58", h("small", {}, "dBm")), h("p", {}, h("b", { class: "good" }, "Strong"), " to ", h("b", {}, "Example tower"))))),
    h("ul", { class: "list" }, [["", "Example router", "Up", "good"], ["down", "Example antenna", "Down", "bad"]].map(([m, n, t, c]) => h("li", {}, h("div", { class: "item" }, h("span", { class: "dot " + m, "aria-hidden": "true" }), h("span", { class: "grow" }, h("b", {}, n)), h("span", { class: "side " + c }, t))))));
}
async function editDevice(d, preset = {}) {
  const logins = await api("logins").catch(e => (oops(e), null)); if (!logins) return;
  if (d?.temp_until) logins.unshift({ id: d.login_id, name: "The one it was opened with" });
  if (!logins.length) { toast("Save a device login first."); location.hash = "/more/logins"; return; }
  const v = d || preset, sites = [...new Set(devices.map(x => x.site).filter(Boolean))], tls = tick("api_tls", "Encrypt the MikroTik API (api-ssl, port 8729)", !!v.api_tls), plain = tick("allow_plain", "Allow unencrypted connections here. Others along the way could read the device's password.", !!v.allow_plain);
  const kind = pick("kind", [["mikrotik", "MikroTik"], ["airos", "Ubiquiti airMAX (airOS)"]], v.kind || "mikrotik");
  const s = sheet(d ? "Edit device" : "Add a device", [field("Name", text("name", v.name || "")), field("Internal address", text("host", v.host || "", { inputmode: "decimal" }), "Used first whenever it answers."), field("Public address", text("public_host", v.public_host || ""), "Used when the internal one doesn't answer. An IP or a name. One of the two is enough."), field("Type", kind), field("Site", text("site", v.site || "", { list: "sites" })), h("datalist", { id: "sites" }, sites.map(x => h("option", { value: x }))),
    field("Login", pick("login_id", logins.map(l => [l.id, l.name]), v.login_id)), field("Site notes", h("textarea", { class: "in", name: "notes", value: v.notes || "", style: "min-height:80px" }), "Gate codes, contacts, climbing notes. Everyone who can log in sees them."),
    h("details", { style: "margin-top:16px" }, h("summary", {}, "Ports and security"), h("h3", { style: "margin-top:16px" }, "On the internal address"), field("SSH port", text("ssh_port", v.ssh_port || 22, { inputmode: "numeric" })), field("MikroTik API port", text("api_port", v.api_port || 8728, { inputmode: "numeric" })), tls, field("Web page port", text("web_port", v.web_port || "", { inputmode: "numeric", placeholder: "Automatic" })),
      h("h3", { style: "margin-top:22px" }, "On the public address"), field("SSH port", text("public_ssh_port", v.public_ssh_port || 22, { inputmode: "numeric" })), field("MikroTik API port", text("public_api_port", v.public_api_port || 8729, { inputmode: "numeric" })), field("Web page port", text("public_web_port", v.public_web_port || "", { inputmode: "numeric", placeholder: "Automatic" })),
      plain,
      d && tick("new_key", "Accept a new identity key (after a reset or swap)", false))], {
    label: "Save", busyLabel: "Saving", extra: d && h("button", { class: "btn danger", type: "button", onclick: () => { s.close(); sheet(`Remove ${d.name}?`, h("p", { style: "margin-top:8px" }, "It leaves the list and its backups are deleted. The device itself isn't touched."), { danger: true, label: "Remove", submit: async () => { await api(`devices/${d.id}`, undefined, "DELETE"); await loadDevices(); location.hash = "/"; } }); } }, "Remove"),
    submit: async f => { const r = await api("devices", { id: d?.id, name: f.name.value, host: f.host.value, public_host: f.public_host.value, public_ssh_port: f.public_ssh_port.value, public_api_port: f.public_api_port.value, public_web_port: f.public_web_port.value, allow_plain: f.allow_plain.checked, kind: f.kind.value, site: f.site.value, login_id: +f.login_id.value, notes: f.notes.value, ssh_port: f.ssh_port.value, api_port: f.api_port.value, api_tls: f.api_tls.checked, web_port: f.web_port.value, new_key: f.new_key?.checked }); toast("Saved."); await loadDevices(); if (preset.done) preset.done(); else if (location.hash === `#/d/${r.id}`) render(); else location.hash = `/d/${r.id}`; } });
  tls.firstChild.addEventListener("change", e => { const p = s.querySelector("[name=api_port]"); if (["8728", "8729"].includes(p.value)) p.value = e.target.checked ? 8729 : 8728; });
  plain.firstChild.addEventListener("change", e => { const p = s.querySelector("[name=public_api_port]"); if (["8728", "8729"].includes(p.value)) p.value = e.target.checked ? 8728 : 8729; });
}
function scanSheet() {
  const out = h("div");
  sheet("Scan a range", [field("IP range", text("range", "", { placeholder: "10.20.0.0/24", required: true }), "Up to 1024 addresses at a time."), out], { label: "Scan", busyLabel: "Scanning", submit: async f => {
    const found = await api("scan", { range: f.range.value });
    out.replaceChildren(h("p", { style: "margin:16px 0 8px;font-weight:600" }, found.length ? `Found ${found.length}` : "Nothing found. Check the range, and that the server can reach it."), found.length ? h("ul", { class: "list" }, found.map(x => { const li = h("li", {}, h("button", { class: "item", type: "button", disabled: x.known, onclick: () => editDevice(null, { host: x.host, kind: x.kind, done: () => { li.querySelector("button").disabled = true; li.querySelector(".soft").textContent = "Added"; } }) }, h("span", { class: "grow" }, h("b", { class: "num" }, x.host), h("span", { class: "soft small" }, x.known ? "Already in the list" : kindName(x.kind) + (x.kind === "mikrotik" && !x.api ? ", but its API is off" : ""))))); return li; })) : "");
    return false;
  } });
}
function importSheet() {
  const out = h("div"), area = h("textarea", { class: "in code", name: "csv", required: true, placeholder: "name,ip,type,login,site\nRidge sector,10.20.1.21,ubiquiti,Standard antennas,Ridge tower" });
  sheet("Import a list", [field("Devices, one per line", area, "First line: name, ip, public ip, type, login, site, notes. Give either address or both. Type is mikrotik or ubiquiti. Login is the name of a saved device login."), h("input", { type: "file", accept: ".csv,text/csv", "aria-label": "Choose a CSV file", style: "margin-top:12px", onchange: async e => area.value = await e.target.files[0]?.text() ?? "" }), out], { label: "Import", busyLabel: "Importing", submit: async () => {
    const r = await api("import", { csv: area.value.includes("\t") ? area.value.replace(/\t/g, ",") : area.value }); await loadDevices();
    out.replaceChildren(h("p", { style: "margin-top:14px;font-weight:600" }, `Added ${r.added}.`), r.problems.length ? h("ul", { class: "bad" }, r.problems.map(p => h("li", {}, p))) : ""); return false;
  } });
}
async function viewLogins() {
  const page = frame({ title: "Saved device logins", back: "/more", nav: "More" }), list = await api("logins");
  const edit = l => { const s = sheet(l ? "Edit login" : "Add a login", [field("Name", text("name", l?.name || "", { required: true, placeholder: "Standard antennas", autocapitalize: "sentences" })), field("Username", text("username", l?.username || "", { required: true })), field("Password", text("password", "", { type: "password", autocomplete: "new-password" }), l ? "Leave empty to keep the current one." : "")], { label: "Save", submit: async f => { await api("logins", { id: l?.id, name: f.name.value, username: f.username.value, password: f.password.value }); toast("Saved."); render(); },
    extra: l && !l.used && h("button", { class: "btn danger", type: "button", onclick: async () => { try { await api(`logins/${l.id}`, undefined, "DELETE"); s.close(); render(); } catch (e) { oops(e); } } }, "Delete") }); };
  page.append(h("p", { class: "soft", style: "margin-bottom:14px" }, "One login can serve many devices. Passwords are stored encrypted on the server."), list.length ? h("ul", { class: "list" }, list.map(l => h("li", {}, h("button", { class: "item", onclick: () => edit(l) }, h("span", { class: "grow" }, h("b", {}, l.name), h("span", { class: "soft small" }, `${l.username}, used by ${l.used} device${l.used === 1 ? "" : "s"}`)), icon("go", 20))))) : h("div", { class: "empty" }, h("h2", {}, "No logins saved"), h("p", {}, "Add the username and password your antennas use.")), h("div", { class: "btns" }, h("button", { class: "btn main", onclick: () => edit() }, "Add a login")));
}
const ROLE = { viewer: "Viewer: sees status only", tech: "Tech: can change devices", admin: "Admin: everything, including users" };
async function viewUsers() {
  const page = frame({ title: "Users", back: "/more", nav: "More" }), list = await api("users");
  const edit = u => sheet(u ? "Edit user" : "Add a user", [field("Username", text("username", u?.username || "", { required: true })), field("Role", pick("role", Object.entries(ROLE), u?.role || "tech")), field("Password", text("password", "", { type: "password", autocomplete: "new-password", required: !u }), u ? "Leave empty to keep the current one." : "At least 10 characters."), tick("active", "Can log in", u ? !!u.active : true)], { label: "Save", submit: async f => { await api("users", { id: u?.id, username: f.username.value.trim(), role: f.role.value, password: f.password.value, active: f.active.checked }); toast("Saved."); render(); } });
  page.append(h("ul", { class: "list" }, list.map(u => h("li", {}, h("button", { class: "item" + (u.active ? "" : " is-off"), onclick: () => edit(u) }, h("span", { class: "grow" }, h("b", {}, u.username), h("span", { class: "soft small" }, ROLE[u.role] + (u.active ? "" : ", switched off"))), icon("go", 20))))), h("div", { class: "btns" }, h("button", { class: "btn main", onclick: () => edit() }, "Add a user")));
}

// ---------- routing ----------
let turn = 0;
async function render() {
  const mine = ++turn; stopView?.(); stopView = null; clearInterval(waitTimer); aim.close?.(); aim.close = null;
  if (S.setup) return showSetup();
  if (!S.user) return showLogin();
  const [path, qs] = location.hash.replace(/^#/, "").split("?"), p = path.split("/").filter(Boolean), query = new URLSearchParams(qs);
  let stop;
  try {
    if (p[0] === "d") stop = await viewDevice(+p[1], p[2] || "status", query);
    else if (p[0] === "log") stop = await logList(frame({ title: "Log", nav: "Log" }));
    else if (p[0] === "more") stop = await ({ logins: viewLogins, users: viewUsers, display: viewDisplay }[p[1]] || viewMore)();
    else stop = viewDevices();
  } catch (e) { oops(e); }
  if (mine !== turn) stop?.(); else stopView = stop;
}
window.addEventListener("hashchange", () => { closeSheets(); scrollTo(0, 0); render(); });
async function boot() {
  try { S = await api("state"); Link.loaded ||= S.version; Link.newest = S.version; Link.apk = S.apk; Link.draw(); } catch (e) { $app.replaceChildren(h("div", { class: "page" }, h("div", { class: "empty" }, h("h2", {}, "No connection"), h("p", {}, e.message), h("div", { class: "btns" }, h("button", { class: "btn main", onclick: boot }, "Try again"))))); return; }
  render();
}
navigator.serviceWorker?.register("/sw.js").catch(() => {});
boot();
