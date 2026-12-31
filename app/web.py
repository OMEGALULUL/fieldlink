"""The web server: logins, the JSON API the phone app talks to, and the app's own files."""
import asyncio, csv, io, json, re, secrets, time
from pathlib import Path

from aiohttp import web

from . import VERSION, install, visitor
from .common import DeviceError, DeviceTimeout, check_password, hash_password, hide_secrets, is_public, token_hash
from .webpage import COOKIE, WebPages

STATIC = Path(__file__).parent / "static"
ROLES = ("viewer", "tech", "admin")
routes = web.RouteTableDef()
CSP = ("default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")


def fail(msg, status=400):
    return web.json_response({"error": msg}, status=status)


def allow(role):
    def wrap(fn):
        fn.role = role
        return fn
    return wrap


@web.middleware
async def gate(req, handler):
    sv = req.app["sv"]
    if visitor.unprotected(req, sv.s):
        return web.json_response({"error": visitor.UNPROTECTED}, status=403) if req.path.startswith("/api/") else web.Response(status=403, text=visitor.UNPROTECTED)
    req["user"], tok = None, req.cookies.get(COOKIE)
    if tok:
        req["session"] = token_hash(tok)
        req["user"] = sv.db.one("SELECT u.* FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token=? AND s.expires>? AND u.active=1",
                                req["session"], time.time())
    if req.path.startswith("/api/"):
        # Another site (or an antenna's page) can't add this header without the browser asking us first.
        if req.method != "GET" and req.headers.get("X-FieldLink") != "1":
            return fail("Request refused.", 403)
        need = getattr(req.match_info.handler, "role", "admin")
        if need != "anyone":
            if not req["user"]:
                return fail("Log in again.", 401)
            if ROLES.index(req["user"]["role"]) < ROLES.index(need):
                return fail("Your account isn't allowed to do that. Ask an admin.", 403)
    try:
        res = await handler(req)
    except DeviceTimeout as e:
        if req.path.startswith("/api/devices/") and req.match_info.get("id", "").isdigit():
            sv.lost(int(req.match_info["id"]))
        res = fail(str(e), 504)
    except DeviceError as e:
        res = fail(str(e), 409)
    except (json.JSONDecodeError, KeyError, TypeError, ValueError, AttributeError) as e:
        print(f"Bad request on {req.path}: {type(e).__name__}: {e}")
        res = fail("Something in that request was missing or not valid.")
    if not res.prepared:
        res.headers.update({"X-Content-Type-Options": "nosniff", "Referrer-Policy": "same-origin", "Content-Security-Policy": CSP})
        res.headers.setdefault("Cache-Control", "no-store" if req.path.startswith("/api/") else "no-cache, no-transform")
    return res


def who(req):
    return req["user"]["username"]


def dev_id(req):
    return int(req.match_info["id"])


# ---------- logging in ----------

@routes.get("/api/state")
@allow("anyone")
async def state(req):
    sv, u = req.app["sv"], req["user"]
    return web.json_response({"version": VERSION, "demo": sv.s.demo, "setup": not sv.db.one("SELECT 1 FROM users"), "undo_minutes": sv.s.undo_minutes, "apk": install.APK_VERSION,
                              "user": {"id": u["id"], "username": u["username"], "role": u["role"]} if u else None,
                              "certificate": sv.s.https and not sv.s.cert_file})


def start_session(req, user):
    sv, tok = req.app["sv"], secrets.token_urlsafe(32)
    life = sv.s.login_hours * 3600
    sv.db.run("INSERT INTO sessions(token,user_id,expires) VALUES(?,?,?)", token_hash(tok), user["id"], time.time() + life)
    res = web.json_response({"ok": True})
    res.set_cookie(COOKIE, tok, max_age=life, httponly=True, samesite="Strict", secure=sv.s.https, path="/")
    return res


def good_password(pw):
    if not isinstance(pw, str) or len(pw) < 10:
        raise DeviceError("Use a password of at least 10 characters.")
    return pw


def good_username(name):
    if not re.fullmatch(r"[\w.@-]{2,40}", str(name)):
        raise DeviceError("Usernames are 2 to 40 letters, numbers, dots or dashes, with no spaces.")
    return name


@routes.post("/api/setup")
@allow("anyone")
async def setup(req):
    sv, b = req.app["sv"], await req.json()
    if sv.db.one("SELECT 1 FROM users"):
        return fail("FieldLink is already set up.", 403)
    throttle(req, "setup")
    if not secrets.compare_digest(str(b["code"]).strip().upper().encode(), req.app["setup_code"].encode()):
        missed(req, "setup")
        return fail("That code doesn't match the one in the server window.", 403)
    name, pw = good_username(b["username"]), good_password(b["password"])
    sv.db.run("INSERT INTO users(username,password,role) VALUES(?,?,'admin')", name, hash_password(pw))
    sv.db.audit(name, "Set up FieldLink")
    return start_session(req, sv.db.one("SELECT * FROM users WHERE username=?", name))


MISSES = {}


def throttle(req, name):
    key = (visitor.address(req), name.lower())
    MISSES[key] = [t for t in MISSES.get(key, []) if t > time.time() - 300]
    if len(MISSES[key]) >= 6:
        raise DeviceError("Too many tries. Wait five minutes, then try again.")
    if len(MISSES) > 5000:
        MISSES.clear()


def missed(req, name):
    MISSES.setdefault((visitor.address(req), name.lower()), []).append(time.time())


DUMMY = hash_password("no such user")


@routes.post("/api/login")
@allow("anyone")
async def login(req):
    sv, b = req.app["sv"], await req.json()
    name = str(b["username"]).strip()
    throttle(req, name)
    u = sv.db.one("SELECT * FROM users WHERE username=?", name)
    ok = await asyncio.to_thread(check_password, str(b["password"]), u["password"] if u else DUMMY)
    if not (u and ok and u["active"]):
        missed(req, name)
        sv.db.audit(name[:40], "Login failed", detail=f"from {visitor.address(req)}")
        return fail("That username and password don't match.", 403)
    sv.db.audit(u["username"], "Logged in", detail=f"from {visitor.address(req)}")
    return start_session(req, u)


@routes.post("/api/logout")
@allow("viewer")
async def logout(req):
    req.app["pages"].release(req["session"])
    req.app["sv"].db.run("DELETE FROM sessions WHERE token=?", req["session"])
    res = web.json_response({"ok": True})
    res.del_cookie(COOKIE, path="/")
    return res


@routes.post("/api/password")
@allow("viewer")
async def change_password(req):
    sv, b = req.app["sv"], await req.json()
    throttle(req, who(req))
    if not check_password(str(b["old"]), req["user"]["password"]):
        missed(req, who(req))
        return fail("Your current password isn't right.", 403)
    sv.db.run("UPDATE users SET password=? WHERE id=?", hash_password(good_password(b["new"])), req["user"]["id"])
    sv.db.run("DELETE FROM sessions WHERE user_id=? AND token<>?", req["user"]["id"], req["session"])
    sv.db.audit(who(req), "Changed own password")
    return web.json_response({"ok": True})


# ---------- users and saved logins ----------

@routes.get("/api/users")
@allow("admin")
async def users(req):
    return web.json_response(req.app["sv"].db.all("SELECT id,username,role,active FROM users ORDER BY username"))


@routes.post("/api/users")
@allow("admin")
async def save_user(req):
    sv, b = req.app["sv"], await req.json()
    if b["role"] not in ROLES:
        raise ValueError("role")
    id, name = b.get("id"), good_username(b["username"])
    active = 1 if b.get("active", True) else 0
    if sv.db.one("SELECT 1 FROM users WHERE username=? AND id IS NOT ?", name, id):
        return fail("That username is taken.")
    if id:
        if not sv.db.one("SELECT 1 FROM users WHERE role='admin' AND active=1 AND id<>?", id) and (b["role"] != "admin" or not active):
            return fail("This is the only admin, so it has to stay one.")
        sv.db.run("UPDATE users SET username=?, role=?, active=? WHERE id=?", name, b["role"], active, id)
        if b.get("password"):
            sv.db.run("UPDATE users SET password=? WHERE id=?", hash_password(good_password(b["password"])), id)
        if b.get("password") or not active:
            sv.db.run("DELETE FROM sessions WHERE user_id=? AND token<>?", id, req["session"])
    else:
        sv.db.run("INSERT INTO users(username,password,role,active) VALUES(?,?,?,?)", name, hash_password(good_password(b.get("password"))), b["role"], active)
    sv.db.audit(who(req), f"Saved user {name}", detail=f"{b['role']}, {'active' if active else 'switched off'}")
    return web.json_response({"ok": True})


@routes.get("/api/logins")
@allow("admin")
async def logins(req):
    return web.json_response(req.app["sv"].db.all(
        "SELECT l.id,l.name,l.username,(SELECT count(*) FROM devices d WHERE d.login_id=l.id) AS used FROM logins l WHERE hidden=0 ORDER BY name"))


@routes.get("/api/login-names")
@allow("tech")
async def login_names(req):
    return web.json_response(req.app["sv"].db.all("SELECT id,name FROM logins WHERE hidden=0 ORDER BY name"))


@routes.post("/api/logins")
@allow("admin")
async def save_login(req):
    sv, b = req.app["sv"], await req.json()
    name, user, id = str(b["name"]).strip(), str(b["username"]).strip(), b.get("id")
    if not name or not user:
        return fail("A saved login needs a name and a username.")
    if sv.db.one("SELECT 1 FROM logins WHERE name=? AND id IS NOT ?", name, id):
        return fail("There is already a saved login with that name.")
    if id:
        sv.db.run("UPDATE logins SET name=?, username=? WHERE id=?", name, user, id)
        if b.get("password"):
            sv.db.run("UPDATE logins SET password=? WHERE id=?", sv.vault.lock(b["password"]), id)
        sv.forget_all()
    else:
        id = sv.db.run("INSERT INTO logins(name,username,password) VALUES(?,?,?)", name, user, sv.vault.lock(b.get("password", "")))
    sv.db.audit(who(req), f"Saved device login {name}")
    return web.json_response({"id": id})


@routes.delete("/api/logins/{id}")
@allow("admin")
async def del_login(req):
    sv = req.app["sv"]
    if sv.db.one("SELECT 1 FROM devices WHERE login_id=?", dev_id(req)):
        return fail("Devices still use this login. Move them to another one first.")
    sv.db.run("DELETE FROM logins WHERE id=?", dev_id(req))
    return web.json_response({"ok": True})


# ---------- devices ----------

@routes.get("/api/devices")
@allow("viewer")
async def devices(req):
    sv = req.app["sv"]
    waiting = {p["device_id"]: {"who": p["who"], "deadline": p["deadline"], "summary": p["summary"], "since": p["token"]} for p in sv.db.all("SELECT * FROM pending")}
    rows = sv.db.all("SELECT * FROM devices ORDER BY temp_until=0, site COLLATE NOCASE, name COLLATE NOCASE")
    out = []
    for d in rows:
        live = sv.resolve(d)
        d.pop("host_key")
        out.append({**d, "address": live["host"], "via": live["via"], "state": sv.up.get(d["id"]), "pending": waiting.get(d["id"])})
    return web.json_response({"now": time.time(), "devices": out})


def split_port(v) -> tuple[str, int]:
    """41.0.0.5:2222 means SSH port 2222. Leaves IPv6 alone."""
    host, colon, port = str(v).strip().rpartition(":")
    return (host, int(port)) if colon and ":" not in host and port.isdigit() else (str(v).strip(), 0)


def clean_address(v):
    v = str(v or "").strip()
    if v and (not re.fullmatch(r"[A-Za-z0-9.:-]{1,253}", v) or v.startswith("-")):
        raise DeviceError(f"{v} isn't an IP address or a name.")
    return v


def port_of(b, key, default, low=1):
    try:
        n = int(b.get(key) or default)
    except ValueError:
        n = -1
    if not low <= n <= 65535:
        raise DeviceError("Ports are numbers from 1 to 65535.")
    return n


def clean_device(sv, b):
    b, kind = dict(b), b["kind"]
    if kind not in ("mikrotik", "airos"):
        raise DeviceError("Pick the device's type, MikroTik or Ubiquiti.")
    host, public = clean_address(b.get("host")), clean_address(b.get("public_host"))
    if is_public(host) and not public:  # typed in the internal box, but it is an internet address
        public, host = host, ""
        b.update(public_ssh_port=b.get("ssh_port"), public_web_port=b.get("web_port"),
                 public_api_port=None if str(b.get("api_port") or 8728) == "8728" else b["api_port"])
        b.update(ssh_port=None, web_port=None, api_port=None)
    if not (host or public):
        raise DeviceError("Enter an internal address, a public address, or both.")
    if not sv.db.one("SELECT 1 FROM logins WHERE id=?", b.get("login_id")):
        raise DeviceError("Pick a saved login for this device.")
    tls, plain = 1 if b.get("api_tls") else 0, 1 if b.get("allow_plain") else 0
    return (str(b.get("name") or host or public).strip()[:80], host, kind, str(b.get("site") or "").strip()[:80], b["login_id"], port_of(b, "ssh_port", 22),
            port_of(b, "api_port", 8729 if tls else 8728), tls, port_of(b, "web_port", 0, 0), str(b.get("notes") or "")[:2000],
            public, port_of(b, "public_ssh_port", 22), port_of(b, "public_api_port", 8728 if plain else 8729), port_of(b, "public_web_port", 0, 0), plain)


COLS = "name,host,kind,site,login_id,ssh_port,api_port,api_tls,web_port,notes,public_host,public_ssh_port,public_api_port,public_web_port,allow_plain"
MARKS = ",".join("?" * len(COLS.split(",")))


def duplicate(sv, vals, id=None):
    """Several devices may share one public address behind port forwards, so the ports have to match too."""
    for col, side in (("host", ""), ("public_host", "public_")):
        v = dict(zip(COLS.split(","), vals))
        port = side + ("api_port" if v["kind"] == "mikrotik" else "ssh_port")
        if v[col] and sv.db.one(f"SELECT 1 FROM devices WHERE {col}=? AND {port}=? AND kind=? AND id IS NOT ?", v[col], v[port], v["kind"], id):
            return v[col]


@routes.post("/api/connect")
@allow("tech")
async def connect(req):
    """Log in to an address a tech typed, without it being in the list first."""
    sv, b = req.app["sv"], await req.json()
    typed, web_port = str(b["address"]).strip(), port_of(b, "web_port", 0, 0)
    if m := re.match(r"https?://([^/]+)", typed):  # pasted from a browser: that port is the web page's
        host, n = split_port(m[1])
        ssh_port, web_port = port_of(b, "ssh_port", 22), web_port or n
    else:
        host, n = split_port(typed.strip("/"))
        ssh_port = port_of({"p": n or b.get("ssh_port")}, "p", 22)
    host = clean_address(host.strip("[]"))
    if not host:
        return fail("Type the antenna's IP address.")
    if b.get("kind") not in ("", None, "mikrotik", "airos"):
        raise ValueError("kind")
    login_id, username = b.get("login_id") or None, str(b.get("username") or "").strip()
    if login_id and not sv.db.one("SELECT 1 FROM logins WHERE id=? AND hidden=0", login_id):
        return fail("That saved login is gone. Pick another.")
    if not login_id and not username:
        return fail("Type the username the antenna uses.")
    return web.json_response(await sv.quick_connect(who(req), host, b.get("kind") or "", login_id, username, str(b.get("password") or ""), ssh_port,
                                                    port_of(b, "api_port", 0, 0), web_port, bool(b.get("allow_plain"))))


@routes.post("/api/devices/{id}/save")
@allow("tech")
async def save_temp(req):
    b = await req.json()
    req.app["sv"].save_temp(dev_id(req), who(req), str(b.get("name") or ""), str(b.get("site") or ""))
    return web.json_response({"ok": True})


@routes.post("/api/devices")
@allow("admin")
async def save_device(req):
    sv, b = req.app["sv"], await req.json()
    vals, id = clean_device(sv, b), b.get("id")
    if clash := duplicate(sv, vals, id):
        return fail(f"{clash} is already in the list.")
    if id:
        if sv.pending(id):
            return fail("Keep or undo the waiting change on this device first.")
        sv.db.run(f"UPDATE devices SET temp_until=0,{','.join(c + '=?' for c in COLS.split(','))} WHERE id=?", *vals, id)
        sv.db.run("UPDATE logins SET hidden=0, name=? WHERE id=? AND hidden=1", f"{vals[0]} login {id}", vals[4])
        if b.get("new_key"):
            sv.db.run("UPDATE devices SET host_key='' WHERE id=?", id)
        sv.forget(id)
    else:
        id = sv.db.run(f"INSERT INTO devices({COLS}) VALUES({MARKS})", *vals)
    sv.via.pop(id, None)
    dev = sv.device(id)
    sv.db.audit(who(req), "Saved device", dev, {"host": dev["host"], "accepted_new_key": bool(b.get("new_key"))})
    asyncio.create_task(sv.check(dev, asyncio.Semaphore(1)))
    return web.json_response({"id": id})


@routes.delete("/api/devices/{id}")
@allow("admin")
async def del_device(req):
    sv, dev = req.app["sv"], req.app["sv"].device(dev_id(req))
    if sv.pending(dev["id"]):
        return fail("Keep or undo the waiting change on this device first.")
    sv.drop_device(dev["id"])
    sv.db.audit(who(req), "Removed device from the list", dev)
    return web.json_response({"ok": True})


@routes.post("/api/import")
@allow("admin")
async def import_devices(req):
    """CSV with a header row: name, ip, public ip, type, login, site, notes. An address may end in :port for SSH."""
    sv, text = req.app["sv"], (await req.json())["csv"].lstrip("\ufeff").strip()
    first = text.splitlines()[0] if text else ""
    added, problems = 0, []
    names = {l["name"].lower(): l["id"] for l in sv.db.all("SELECT id,name FROM logins WHERE hidden=0")}
    for n, row in enumerate(csv.DictReader(io.StringIO(text), delimiter=";" if first.count(";") > first.count(",") else ","), 2):
        r = {(k or "").strip().lower(): (v or "").strip() for k, v in row.items() if isinstance(v, str)}
        kind = r.get("type", "").lower()
        kind = "mikrotik" if kind.startswith(("mik", "router", "mt")) else "airos" if kind.startswith(("ub", "air")) else ""
        try:
            if r.get("login", "").lower() not in names:
                raise DeviceError(f"no saved login called {r.get('login') or '(empty)'}")
            (host, port), (public, public_port) = split_port(r.get("ip") or r.get("host") or ""), split_port(r.get("public ip") or "")
            vals = clean_device(sv, {"name": r.get("name"), "host": host, "ssh_port": port, "public_host": public, "public_ssh_port": public_port,
                                     "kind": kind, "site": r.get("site"), "login_id": names[r["login"].lower()], "notes": r.get("notes")})
            if clash := duplicate(sv, vals):
                raise DeviceError(f"{clash} is already in the list")
            sv.db.run(f"INSERT INTO devices({COLS}) VALUES({MARKS})", *vals)
            added += 1
        except DeviceError as e:
            problems.append(f"Line {n}: {e}")
    sv.db.audit(who(req), f"Imported {added} devices")
    asyncio.create_task(sv.check_all())
    return web.json_response({"added": added, "problems": problems[:50]})


@routes.post("/api/scan")
@allow("admin")
async def scan(req):
    return web.json_response(await req.app["sv"].scan((await req.json())["range"]))


@routes.get("/api/devices/{id}/status")
@allow("viewer")
async def status(req):
    sv, dev = req.app["sv"], req.app["sv"].device(dev_id(req))
    out = await (await sv.connect(dev["id"]))[1].status()
    sv.up[dev["id"]] = {"up": True, "ms": (sv.up.get(dev["id"]) or {}).get("ms"), "at": time.time()}
    return web.json_response(out)


@routes.get("/api/devices/{id}/links")
@allow("viewer")
async def links(req):
    sv = req.app["sv"]
    return web.json_response(await (await sv.connect(dev_id(req)))[1].links())


@routes.get("/api/devices/{id}/health")
@allow("viewer")
async def health(req):
    return web.json_response(await req.app["sv"].health(dev_id(req)))


@routes.post("/api/devices/{id}/ping")
@allow("tech")
async def ping(req):
    return web.json_response(await req.app["sv"].ping(dev_id(req), (await req.json())["address"]))


@routes.post("/api/devices/{id}/fix")
@allow("tech")
async def fix(req):
    b = await req.json()
    await req.app["sv"].fix(dev_id(req), who(req), b["what"], str(b["name"]))
    return web.json_response({"ok": True})


@routes.post("/api/devices/{id}/cable")
@allow("tech")
async def cable(req):
    return web.json_response(await req.app["sv"].cable_test(dev_id(req), who(req), str((await req.json())["name"])))


@routes.get("/api/devices/{id}/menu")
@allow("viewer")
async def menu(req):
    sv, dev = req.app["sv"], req.app["sv"].device(dev_id(req))
    if dev["kind"] != "mikrotik":
        return fail("Menus are only for MikroTik devices.")
    rows = (await (await sv.connect(dev["id"]))[1].menu(req.query["path"]))[-500:]
    return web.json_response([hide_secrets(r) for r in rows] if req["user"]["role"] == "viewer" else rows)


@routes.post("/api/devices/{id}/menu")
@allow("tech")
async def menu_write(req):
    b = await req.json()
    values = {str(k): str(v) for k, v in (b.get("values") or {}).items()}
    return web.json_response(await req.app["sv"].menu_write(dev_id(req), who(req), b["path"], b["action"], b.get("item") or "", values,
                                                            b.get("protect", True), b.get("minutes")))


@routes.get("/api/devices/{id}/config")
@allow("tech")
async def config(req):
    return web.json_response(await req.app["sv"].config(dev_id(req)))


@routes.post("/api/devices/{id}/config")
@allow("tech")
async def config_write(req):
    b = await req.json()
    values = {str(k): str(v) for k, v in (b.get("values") or {}).items()}
    return web.json_response(await req.app["sv"].config_write(dev_id(req), who(req), b["base"], values, b.get("text"), b.get("protect", True), b.get("minutes")))


@routes.post("/api/devices/{id}/console")
@allow("tech")
async def console(req):
    b = await req.json()
    return web.json_response(await req.app["sv"].console(dev_id(req), who(req), str(b["command"]), b.get("protect", True)))


@routes.post("/api/devices/{id}/{what:keep|undo|extend|reboot|backup}")
@allow("tech")
async def act(req):
    out = await getattr(req.app["sv"], req.match_info["what"])(dev_id(req), who(req))
    return web.json_response({"ok": True, "new": out})


@routes.post("/api/devices/{id}/webpage")
@allow("tech")
async def webpage(req):
    sv, dev = req.app["sv"], req.app["sv"].device(dev_id(req))
    if sv.s.demo:
        return fail("Demo devices don't have a web page of their own. Real ones open here.")
    ports, outside = sv.s.webpage_ports, visitor.through_proxy(req)
    if outside:  # a tunnel carries one port per hostname, so each page needs a hostname of its own
        ports = ports[:sv.s.tunnel_webpages]
        if not ports:
            raise DeviceError("Devices' own web pages aren't set up for the tunnel yet. An admin can add them: see step 3 of the README. Everything else works here.")
    dev, _ = await sv.connect(dev["id"])
    port = await req.app["pages"].lend(dev, req["session"], ports)
    sv.db.audit(who(req), "Opened the device's web page", dev)
    first, dot, rest = req.host.partition(".")
    return web.json_response({"port": port, "ticket": req.app["pages"].ticket(port), "url": f"https://{first}-{ports.index(port) + 1}{dot}{rest}/" if outside else None})


@routes.post("/api/devices/{id}/reveal")
@allow("tech")
async def reveal(req):
    sv, dev = req.app["sv"], req.app["sv"].device(dev_id(req))
    user, pw = sv.login(dev)
    sv.db.audit(who(req), "Viewed the device login", dev)
    return web.json_response({"username": user, "password": pw})


@routes.get("/api/devices/{id}/backups")
@allow("tech")
async def backups(req):
    return web.json_response(req.app["sv"].db.all("SELECT id,at,reason FROM backups WHERE device_id=? ORDER BY id DESC", dev_id(req)))


@routes.get("/api/backups/{id}")
@allow("tech")
async def one_backup(req):
    sv, b = req.app["sv"], req.app["sv"].db.one("SELECT * FROM backups WHERE id=?", dev_id(req))
    if not b:
        return fail("That backup is gone.", 404)
    dev = sv.device(b["device_id"])
    sv.db.audit(who(req), "Opened a backup", dev)
    return web.json_response({"at": b["at"], "text": sv.vault.unlock(b["body"]), "name": dev["name"], "kind": dev["kind"]})


@routes.get("/api/backups/{id}/file")
@allow("tech")
async def backup_file(req):
    """The same backup as a download, which works in every browser and in the phone apps."""
    sv, b = req.app["sv"], req.app["sv"].db.one("SELECT * FROM backups WHERE id=?", dev_id(req))
    if not b:
        return fail("That backup is gone.", 404)
    dev = sv.device(b["device_id"])
    name = f"{re.sub(r'[^A-Za-z0-9_-]+', '_', dev['name'])}-{time.strftime('%Y-%m-%d', time.localtime(b['at']))}.{'cfg' if dev['kind'] == 'airos' else 'rsc'}"
    sv.db.audit(who(req), "Downloaded a backup", dev)
    return web.Response(body=sv.vault.unlock(b["body"]).encode(), content_type="application/octet-stream", headers={"Content-Disposition": f'attachment; filename="{name}"'})


@routes.get("/api/log")
@allow("tech")
async def log(req):
    sv, dev, before = req.app["sv"], req.query.get("device"), int(req.query.get("before") or 2**60)
    if dev:
        return web.json_response(sv.db.all("SELECT * FROM audit WHERE device_id=? AND id<? ORDER BY id DESC LIMIT 60", int(dev), before))
    return web.json_response(sv.db.all("SELECT * FROM audit WHERE id<? ORDER BY id DESC LIMIT 60", before))


# ---------- the app itself ----------

@routes.get("/")
async def index(req):
    return web.FileResponse(STATIC / "index.html")


@routes.get("/install")
async def install_page(req):
    return web.FileResponse(STATIC / "install.html")


@routes.get("/api/install")
@allow("anyone")
async def install_info(req):
    pin = install.fingerprint(req.app["sv"].s, req)
    return web.json_response({"address": install.server_address(req), "outside": visitor.through_proxy(req), "apk": install.APK_VERSION, "certificate": bool(pin), "code": " ".join(re.findall("....", pin[:32]))})


@routes.get("/install-qr.svg")
async def install_qr(req):
    return web.Response(body=install.qr(install.server_address(req) + "/install"), content_type="image/svg+xml")


@routes.get("/fieldlink.apk")
async def android_app(req):
    body = install.apk_for(install.server_address(req), install.fingerprint(req.app["sv"].s, req))
    return web.Response(body=body, content_type="application/vnd.android.package-archive",
                        headers={"Content-Disposition": 'attachment; filename="FieldLink.apk"', "Cache-Control": "no-store"})


@routes.get("/fieldlink.mobileconfig")
async def iphone_profile(req):
    return web.Response(body=install.iphone_profile(req.app["sv"].s, install.server_address(req), req), content_type="application/x-apple-aspen-config",
                        headers={"Content-Disposition": 'attachment; filename="FieldLink.mobileconfig"', "Cache-Control": "no-store"})


@routes.get("/sw.js")
async def worker(req):
    return web.FileResponse(STATIC / "sw.js")


@routes.get("/ca.crt")
async def ca(req):
    p = req.app["sv"].s.data / "ca.crt"
    if not p.exists() or req.app["sv"].s.cert_file:
        return web.Response(status=404, text="This server doesn't use its own certificate.")
    return web.FileResponse(p, headers={"Content-Type": "application/x-x509-ca-cert", "Content-Disposition": 'attachment; filename="fieldlink-ca.crt"'})


def make_app(service, tls, setup_code):
    app = web.Application(middlewares=[gate], client_max_size=4 * 2**20)
    app["sv"], app["setup_code"], app["pages"] = service, setup_code, WebPages(service, tls)
    app.add_routes(routes)
    app.router.add_static("/static", STATIC)

    async def background(app):
        jobs = [asyncio.create_task(j()) for j in (service.poll_forever, service.tidy_forever, service.nightly_forever)]
        yield
        for j in jobs:
            j.cancel()
        await app["pages"].close()
        service.forget_all()
    app.cleanup_ctx.append(background)
    return app
