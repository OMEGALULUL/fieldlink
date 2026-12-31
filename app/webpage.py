"""Shows a device's own web page (airOS or WebFig) on a phone, by lending it one of the server's ports."""
import asyncio, re, secrets, ssl, time
from urllib.parse import urlsplit

import aiohttp
from aiohttp import web

from .common import DeviceError, is_public, token_hash
from .visitor import UNPROTECTED, unprotected

HOP = {"connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailer", "transfer-encoding", "upgrade", "content-length"}
COOKIE = "fieldlink"
IDLE = 30 * 60
TICKET = "fieldlink_ticket"


def _device_tls():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE  # antennas ship with self-made certificates
    ctx.minimum_version = ssl.TLSVersion.TLSv1
    ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
    ctx.options |= getattr(ssl, "OP_LEGACY_SERVER_CONNECT", 0x4)
    return ctx


class WebPages:
    def __init__(self, service, tls):
        self.sv, self.tls, self.leases, self.runners, self.client = service, tls, {}, {}, None

    async def close(self):
        for r in self.runners.values():
            await r.cleanup()
        if self.client:
            await self.client.close()

    async def lend(self, dev, session, ports=None) -> int:
        if self.client is None:
            self.client = aiohttp.ClientSession(
                connector=aiohttp.TCPConnector(ssl=_device_tls(), limit_per_host=4), cookie_jar=aiohttp.DummyCookieJar(),
                auto_decompress=False, timeout=aiohttp.ClientTimeout(total=300, connect=10))
        base = await self._find(dev)
        now, ports = time.time(), ports or self.sv.s.webpage_ports
        mine = [p for p, l in self.leases.items() if p in ports and l["device"] == dev["id"] and l["session"] == session]
        free = [p for p in ports if p not in self.leases] or sorted(
            (p for p, l in self.leases.items() if p in ports and now - l["used"] > IDLE), key=lambda p: self.leases[p]["used"])
        if not (mine or free):
            raise DeviceError("Every web page slot is in use. Wait for a colleague to finish, or add ports to webpage_ports in settings.ini.")
        port = (mine or free)[0]
        self.leases[port] = {"device": dev["id"], "session": session, "base": base, "used": now, "secret": self.must_encrypt(dev), "tickets": {},
                             "pass": self.leases[port]["pass"] if mine else secrets.token_urlsafe(24)}
        if port not in self.runners:
            app = web.Application(client_max_size=64 * 2**20)

            async def page(req, p=port):
                return await self.handle(req, p)
            app.router.add_route("*", "/{path:.*}", page)
            runner = web.AppRunner(app, access_log=None)
            await runner.setup()
            try:
                await web.TCPSite(runner, self.sv.s.listen, port, ssl_context=self.tls).start()
            except OSError:
                await runner.cleanup()
                self.leases.pop(port, None)
                raise DeviceError(f"Port {port} on the server is used by another program. Change webpage_ports in settings.ini.")
            self.runners[port] = runner
        return port

    def ticket(self, port) -> str:
        t, held = secrets.token_urlsafe(24), self.leases[port]["tickets"]
        held[t] = time.time() + 300  # long enough to pass a Cloudflare login on the way
        return t

    async def _find(self, dev) -> str:
        host = f"[{dev['host']}]" if ":" in dev["host"] else dev["host"]
        at = f"{host}:{dev['web_port']}" if dev["web_port"] else host
        secret = self.must_encrypt(dev)
        tries = [f"https://{at}"] + ([] if secret else [f"http://{at}"])
        for base in tries:
            try:
                async with self.client.get(base + "/", allow_redirects=False, timeout=aiohttp.ClientTimeout(total=8)):
                    return base
            except (aiohttp.ClientError, OSError, asyncio.TimeoutError):
                continue
        if secret:
            raise DeviceError("The device's web page didn't answer over https on its public address. Plain http isn't used there, because the "
                              "device's password could be read along the way. An admin can allow it under Edit device.")
        raise DeviceError("The device's web page isn't answering. It may be switched off, or on a different port (set it under Edit device).")

    @staticmethod
    def must_encrypt(dev):
        return (dev["via"] == "public" or is_public(dev["host"])) and not dev["allow_plain"]

    def release(self, session):
        for p in [p for p, l in self.leases.items() if l["session"] == session]:
            del self.leases[p]

    async def handle(self, req: web.Request, port):
        if unprotected(req, self.sv.s):
            return web.Response(status=403, text=UNPROTECTED)
        lease, tok, pass_name = self.leases.get(port), req.cookies.get(COOKIE), f"flpass{port}"
        live = lease and self.sv.db.one("SELECT 1 FROM sessions WHERE token=? AND expires>?", lease["session"], time.time())
        if live and (t := req.query.get(TICKET)):  # good once, then swapped for a cookie
            if lease["tickets"].pop(t, 0) > time.time():
                res = web.Response(status=302, headers={"Location": "/", "Cache-Control": "no-store", "Referrer-Policy": "no-referrer"})
                res.set_cookie(pass_name, lease["pass"], httponly=True, samesite="Lax", secure=req.secure, path="/")
                return res
        ok = live and ((tok and lease["session"] == token_hash(tok)) or secrets.compare_digest(req.cookies.get(pass_name, "").encode(), lease["pass"].encode()))
        if not ok or time.time() - lease["used"] > IDLE:
            return web.Response(status=403, text="This page has expired. Go back to FieldLink and open it again.")
        lease["used"], base = time.time(), lease["base"]
        prefix, own = f"fl{port}_", re.compile(rf"^https?://{re.escape(req.host)}")
        headers = [(k, v) for k, v in req.headers.items() if k.lower() not in HOP | {"host", "cookie", "origin", "referer", "cdn-loop", "forwarded"}
                   and not k.lower().startswith(("cf-", "x-forwarded-"))]  # Cloudflare's login proof is none of the antenna's business
        cookies = []
        for part in "; ".join(req.headers.getall("Cookie", [])).split(";"):
            name, eq, val = part.strip().partition("=")
            if not eq or name == COOKIE or name.startswith(("flpass", "CF_")) or (re.match(r"fl\d+_", name) and not name.startswith(prefix)):
                continue  # never hand our login, or another antenna's, to this one
            cookies.append(f"{name.removeprefix(prefix)}={val}")
        if cookies:
            headers.append(("Cookie", "; ".join(cookies)))
        for h in ("Origin", "Referer"):
            if v := req.headers.get(h):
                headers.append((h, own.sub(lambda _: base, v)))
        body = await req.read() if req.can_read_body else None
        try:
            async with self.client.request(req.method, base + req.raw_path, headers=headers, data=body, allow_redirects=False,
                                           skip_auto_headers=("User-Agent", "Accept-Encoding", "Content-Type")) as r:
                out = web.StreamResponse(status=r.status, reason=r.reason)
                for k, v in r.headers.items():
                    low = k.lower()
                    if low == "set-cookie":
                        v = prefix + "; ".join(p for p in (x.strip() for x in v.split(";"))
                                               if not p.lower().startswith("domain=") and (req.secure or p.lower() != "secure"))
                    elif low == "location":
                        u = urlsplit(v)
                        if u.hostname and u.hostname == urlsplit(base).hostname:
                            if u.scheme == "http" and lease["secret"]:
                                return web.Response(status=502, text="The device tried to switch to an unencrypted page on its public address, so FieldLink stopped.")
                            if u.scheme != urlsplit(base).scheme:
                                lease["base"] = f"{u.scheme}://{u.netloc}"
                            v = (u.path or "/") + (f"?{u.query}" if u.query else "") + (f"#{u.fragment}" if u.fragment else "")
                    elif low in HOP - {"content-length"} or low in ("strict-transport-security", "cache-control", "expires", "etag", "last-modified"):
                        continue
                    out.headers.add(k, v)
                out.headers["Cache-Control"] = "no-store, no-transform"  # Cloudflare must not rewrite it, and the same port shows other devices later
                await out.prepare(req)
                if req.method != "HEAD":
                    async for chunk in r.content.iter_chunked(65536):
                        await out.write(chunk)
                await out.write_eof()
                return out
        except (aiohttp.ClientError, OSError, asyncio.TimeoutError):
            return web.Response(status=502, text="The device's web page stopped answering. Pull down to reload.")
