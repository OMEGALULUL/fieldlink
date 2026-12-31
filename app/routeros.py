"""MikroTik driver: the RouterOS API (works on v6 and v7) plus SSH for the console and exports."""
import asyncio, hashlib, re, ssl, time

from . import diagnose
from .common import DeviceError, DeviceTimeout, is_public
from .sshlink import SSHLink

PATH_RE = re.compile(r"^(/[a-z0-9][a-z0-9-]*)+$")
KEY_RE = re.compile(r"^\.?[a-z0-9][a-z0-9.-]*$")


def quote(s: str) -> str:
    """A name as a string inside a RouterOS script."""
    return '"' + re.sub(r'([\\"$?])', r"\\\1", s) + '"'


class Trap(DeviceError):
    """RouterOS said no, and told us why."""


def encode_length(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    if n < 0x4000:
        return (n | 0x8000).to_bytes(2, "big")
    if n < 0x200000:
        return (n | 0xC00000).to_bytes(3, "big")
    if n < 0x10000000:
        return (n | 0xE0000000).to_bytes(4, "big")
    return b"\xf0" + n.to_bytes(4, "big")


async def read_length(r) -> int:
    b = (await r.readexactly(1))[0]
    for mask, val, extra in ((0x80, 0, 0), (0xC0, 0x80, 1), (0xE0, 0xC0, 2), (0xF0, 0xE0, 3)):
        if b & mask == val:
            n = b & ~mask & 0xFF
            for x in await r.readexactly(extra) if extra else b"":
                n = n << 8 | x
            return n
    return int.from_bytes(await r.readexactly(4), "big")


async def read_sentence(r) -> list[str]:
    words = []
    while n := await read_length(r):
        words.append((await r.readexactly(n)).decode("utf-8", "replace"))
    return words


def write_sentence(w, words):
    for word in words:
        b = word.encode()
        w.write(encode_length(len(b)) + b)
    w.write(b"\0")


def attributes(words) -> dict:
    out = {}
    for w in words:
        if w.startswith("="):
            k, _, v = w[1:].partition("=")
            out[k] = v
    return out


def first_number(v):
    m = re.search(r"-?\d+(\.\d+)?", str(v or ""))
    return float(m[0]) if m else None


PLAIN_REFUSED = ("This is a public address and the router's plain API isn't encrypted, so its password could be read along the way. "
                 "Switch on api-ssl on the router (/ip service set api-ssl disabled=no) and use port 8729.")


def api_tls():
    """RouterOS without a certificate offers only anonymous encryption, which OpenSSL hides unless asked."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    ctx.minimum_version, ctx.maximum_version = ssl.TLSVersion.TLSv1, ssl.TLSVersion.TLSv1_2
    ctx.set_ciphers("ALL:ADH:@SECLEVEL=0")
    return ctx


class RouterOS:
    kind = "mikrotik"

    def __init__(self, dev, username, password, on_new_key=None):
        self.host, self.port, self.tls = dev["host"], dev["api_port"], bool(dev["api_tls"])
        self.allow_plain = bool(dev.get("allow_plain"))
        self.username, self.password = username, password
        self.ssh = SSHLink(dev["host"], dev["ssh_port"], username, password, dev["host_key"], on_new_key)
        self.r = self.w = None
        self.lock, self.used, self.absent = asyncio.Lock(), 0.0, {}
        self.slow = (0, None, None)

    # ----- API plumbing -----

    async def _connect(self):
        try:
            self.r, self.w = await asyncio.wait_for(asyncio.open_connection(self.host, self.port, ssl=api_tls() if self.tls else None), 8)
        except ssl.SSLError:
            raise DeviceError(f"The router answered on port {self.port}, but not with an encrypted API. Check the API port under Edit device.")
        except (asyncio.TimeoutError, OSError):
            raise DeviceTimeout(f"No answer from {self.host} on API port {self.port}. "
                                "Check that the router is up and that IP > Services has the API switched on.")
        if not self.tls and not self.allow_plain and is_public((self.w.get_extra_info("peername") or [""])[0]):
            self._close()
            raise DeviceError(PLAIN_REFUSED)
        try:
            done = await self._raw(["/login", f"=name={self.username}", f"=password={self.password}"], 10)
            if done[1].get("ret"):  # RouterOS older than 6.43
                digest = hashlib.md5(b"\0" + self.password.encode() + bytes.fromhex(done[1]["ret"])).hexdigest()
                await self._raw(["/login", f"=name={self.username}", f"=response=00{digest}"], 10)
        except Trap:
            self._close()
            raise DeviceError("The router refused the login. Check the saved username and password, and that the user's group allows API.")

    async def _exchange(self, words):
        rows, error = [], None
        write_sentence(self.w, words)
        await self.w.drain()
        while True:
            s = await read_sentence(self.r)
            if not s:
                continue
            if s[0] == "!re":
                rows.append(attributes(s[1:]))
            elif s[0] == "!trap":
                error = error or attributes(s[1:]).get("message", "unknown error")
            elif s[0] == "!done":
                if error:
                    raise Trap(f"The router said: {error}")
                return rows, attributes(s[1:])
            elif s[0] == "!fatal":
                self._close()
                raise DeviceTimeout("The router closed the connection.")

    async def _raw(self, words, timeout):
        try:
            return await asyncio.wait_for(self._exchange(words), timeout)
        except (asyncio.TimeoutError, OSError, asyncio.IncompleteReadError):
            self._close()
            raise DeviceTimeout("The router stopped answering.")

    def _close(self):
        if self.w:
            self.w.close()
        self.r = self.w = None

    async def talk(self, command, attrs=None, queries=None, timeout=15):
        words = [command] + [f"={k}={v}" for k, v in (attrs or {}).items()] + [f"?{k}={v}" for k, v in (queries or {}).items()]
        async with self.lock:
            self.used = time.monotonic()
            fresh = self.w is None
            if fresh:
                await self._connect()
            try:
                return await self._raw(words, timeout)
            except DeviceTimeout:
                # An idle connection may simply have gone stale. Reading twice is harmless; writing twice is not.
                if fresh or not command.endswith("/print"):
                    raise
                await self._connect()
                return await self._raw(words, timeout)

    async def rows(self, path, queries=None):
        return (await self.talk(f"{path}/print", queries=queries))[0]

    async def maybe(self, path):
        """Rows of a menu that may not exist on this model or version."""
        if self.absent.get(path, 0) > time.monotonic():
            return []
        try:
            return await self.rows(path)
        except Trap:
            self.absent[path] = time.monotonic() + 600
            return []

    # ----- status -----

    async def links(self):
        out = []
        for path in ("/interface/wireless/registration-table", "/interface/wifi/registration-table",
                     "/interface/wifiwave2/registration-table"):
            for x in await self.maybe(path):
                snr, sig = first_number(x.get("signal-to-noise")), first_number(x.get("signal-strength") or x.get("signal"))
                chains = [first_number(x.get(f"signal-strength-ch{i}")) for i in range(4)]
                out.append({"name": x.get("radio-name") or x.get("comment") or x.get("mac-address", ""), "mac": x.get("mac-address", ""),
                            "interface": x.get("interface", ""), "signal": sig, "remote_signal": first_number(x.get("tx-signal-strength")),
                            "noise": sig - snr if snr is not None and sig is not None else None,
                            "quality": first_number(x.get("tx-ccq")), "tx": x.get("tx-rate", ""), "rx": x.get("rx-rate", ""),
                            "distance": f"{x['distance']} km" if x.get("distance") else "", "uptime": x.get("uptime", ""),
                            "chains": [c for c in chains if c is not None]})
        for i in await self.maybe("/interface/w60g"):
            try:
                m = (await self.talk("/interface/w60g/monitor", {"numbers": i.get("name", ""), "once": ""}))[0]
            except Trap:
                continue
            for x in m:
                if x.get("connected") in ("true", "yes"):
                    out.append({"name": x.get("remote-address", i.get("name")), "mac": x.get("remote-address", ""), "interface": i.get("name", ""),
                                "signal": first_number(x.get("rssi")), "noise": None, "quality": first_number(x.get("signal")),
                                "tx": x.get("tx-phy-rate", ""), "rx": "", "distance": x.get("distance", ""), "uptime": "", "chains": []})
        return out

    async def status(self):
        res = (await self.rows("/system/resource") or [{}])[0]
        ident = (await self.rows("/system/identity") or [{}])[0]
        radios = []
        for x in await self.maybe("/interface/wireless"):
            radios.append({"name": x.get("name", ""), "mode": x.get("mode", ""), "ssid": x.get("ssid", ""),
                           "frequency": x.get("frequency", ""), "width": x.get("channel-width", "")})
        for path in ("/interface/wifi", "/interface/wifiwave2"):
            for x in await self.maybe(path):
                radios.append({"name": x.get("name", ""), "mode": x.get("configuration.mode", ""), "ssid": x.get("configuration.ssid", ""),
                               "frequency": x.get("channel.frequency", ""), "width": x.get("channel.width", "")})
        ports = [{"name": x.get("name", ""), "up": x.get("running") == "true", "off": x.get("disabled") == "true"}
                 for x in await self.rows("/interface")]
        total, free = first_number(res.get("total-memory")), first_number(res.get("free-memory"))
        return {"name": ident.get("name", ""), "model": res.get("board-name", ""), "version": "RouterOS " + res.get("version", ""),
                "uptime": res.get("uptime", ""), "cpu": first_number(res.get("cpu-load")),
                "memory": round(100 * (total - free) / total) if total and free is not None else None,
                "radios": radios, "links": await self.links(), "ports": ports}

    # ----- troubleshooting -----

    async def _ask(self, command, attrs=None):
        """A question some models don't support: no answer is fine."""
        try:
            return (await self.talk(command, attrs))[0]
        except Trap:
            return []

    async def _slow_facts(self, drops):
        """The log and other heavy readings: once a minute, or as soon as a port drops."""
        until, was, facts = self.slow
        if time.monotonic() < until and was == drops:
            return facts
        log = [e for x in await self.maybe("/log") if (e := diagnose.event(x.get("message", ""), x.get("topics", ""), x.get("time", "")))][::-1]
        power = []
        for x in await self.maybe("/system/health"):
            pairs = [(x["name"], x.get("value", ""), x.get("type", ""))] if "value" in x else [(k, v, "") for k, v in x.items() if k in ("voltage", "temperature", "cpu-temperature")]
            power += [{"label": n.replace("-", " ").capitalize(), "value": f"{v} {u or ('V' if 'volt' in n else 'C' if 'temp' in n else '')}".strip()}
                      for n, v, u in pairs if re.search("volt|temp", n)]
        gateway = next((r["gateway"] for r in await self.rows("/ip/route", {"dst-address": "0.0.0.0/0"})
                        if r.get("active") in ("true", "yes") and re.fullmatch(r"\d+(\.\d+){3}", r.get("gateway", ""))), "")
        dropped, gone = {}, [(m[1], e["time"]) for e in log if (m := diagnose.CLIENT.search(e["text"]))]
        if gone:
            online = {x.get("name", "") for x in await self.maybe("/ppp/active")}
            known = online | {n for n, _ in gone}
            for name, at in gone:
                # A second session of joe is logged as joe-1. Only a real joe makes it that; client-0112 is a name.
                user = re.sub(r"-\d+$", "", name)
                user = user if name not in online and user in known else name
                c = dropped.setdefault(user, {"name": user, "drops": 0, "last": at, "online": user in online})
                c["drops"] += 1
        facts = {"events": log[:150], "power": power[:4], "gateway": gateway, "dropped": sorted(dropped.values(), key=lambda c: -c["drops"])[:15]}
        self.slow = (time.monotonic() + 60, drops, facts)
        return facts

    async def health(self):
        num = lambda v: int(re.sub(r"\D", "", str(v or "")) or 0)
        yes = lambda v: v in ("true", "yes")
        res, faces = (await self.rows("/system/resource") or [{}])[0], await self.rows("/interface")
        wired = [x.get("name", "") for x in faces if x.get("type") == "ether"]
        live = {x.get("name"): x for x in await self._ask("/interface/ethernet/monitor", {"numbers": ",".join(wired), "once": ""})} if wired else {}
        frames = {x.get("name"): x for x in await self._ask("/interface/ethernet/print", {"stats": ""})} if wired else {}
        ports, clients = [], []
        for x in faces:
            name, kind = x.get("name", ""), x.get("type", "")
            base = {"name": name, "up": yes(x.get("running")), "off": yes(x.get("disabled")), "drops": num(x.get("link-downs")),
                    "last_down": x.get("last-link-down-time", ""), "last_up": x.get("last-link-up-time", "")}
            if kind.endswith("-out"):
                clients.append({**base, "restart": kind == "pppoe-out"})
            elif kind in ("ether", "wlan", "wifi", "wifiwave2", "w60g", "sfp", "lte"):
                m, f = live.get(name, {}), frames.get(name, {})
                rate = re.match(r"([\d.]+)([MG])", m.get("rate", ""))
                bad = sum(num(f.get(k)) for k in ("rx-fcs-error", "rx-align-error", "rx-code-error", "tx-late-collision"))
                ports.append({**base, "wired": kind == "ether", "mbps": int(float(rate[1]) * (1000 if rate[2] == "G" else 1)) if rate else None,
                              "half": m.get("full-duplex") in ("false", "no"), "errors": bad or num(x.get("rx-error")) + num(x.get("tx-error")),
                              "packets": num(x.get("rx-packet")), "since_boot": True, "restart": kind == "ether"})
        slow = await self._slow_facts(sum(p["drops"] for p in ports + clients))
        for c in clients:
            m = (await self._ask("/interface/pppoe-client/monitor", {"numbers": c["name"], "once": ""}) or [{}])[0] if c["restart"] else {}
            c.update(state=m.get("status", ""), uptime=m.get("uptime", ""), address=m.get("local-address", ""))
        return {"uptime": diagnose.seconds(res.get("uptime")), "power": slow["power"], "gateway": slow["gateway"], "ports": ports,
                "ppp": {"clients": clients, "dropped": slow["dropped"]}, "events": slow["events"], "links": await self.links(),
                "radio": any(not p["wired"] and not p["off"] for p in ports), "log_off": False}

    async def ping(self, address):
        rows = (await self.talk("/ping", {"address": address, "count": "5"}, timeout=20))[0]
        got = [t for r in rows if "time" in r and (t := self._ms(r["time"])) is not None]
        return {"sent": max(len(rows), 1), "received": len(got), "average": round(sum(got) / len(got), 1) if got else None, "worst": max(got) if got else None}

    @staticmethod
    def _ms(text):
        parts = dict((u, float(n)) for n, u in re.findall(r"([\d.]+)(ms|us|s)", text))
        return round(parts.get("s", 0) * 1000 + parts.get("ms", 0) + parts.get("us", 0) / 1000, 1) if parts else None

    async def restart_interface(self, name):
        """Off and on again. The router does the 'on' by itself, in case the 'off' cuts us off."""
        row = next((x for x in await self.rows("/interface") if x.get("name") == name), None)
        if not row or not (row.get("type") == "ether" or row.get("type") == "pppoe-out"):
            raise DeviceError("That port or PPPoE connection is no longer on the router.")
        if row.get("disabled") in ("true", "yes"):
            raise DeviceError(f"{name} is switched off. Turn it on under Settings instead.")
        job = f"fieldlink-restart-{int(time.time() * 1000)}"
        try:
            await self.talk("/system/scheduler/add", {"name": job, "interval": "8s", "comment": "FieldLink: switches it back on, then removes itself.",
                                                      "on-event": f"/interface enable [find name={quote(name)}]\n/system scheduler remove [find name=\"{job}\"]"})
        except Trap as e:
            raise DeviceError(f"The router wouldn't plan the switch back on, so {name} was left alone ({e}).")
        if not await self.rows("/system/scheduler", {"name": job}):
            raise DeviceError(f"The router didn't plan the switch back on, so {name} was left alone.")
        try:
            await self.talk("/interface/disable", {".id": row[".id"]}, timeout=6)
        except DeviceTimeout:
            pass  # we came in through it
        self.slow = (0, None, None)

    async def drop_session(self, user):
        mine = [x for x in await self.rows("/ppp/active", {"name": user})]
        if not mine:
            raise DeviceError(f"{user} isn't connected right now.")
        for x in mine:
            await self.talk("/ppp/active/remove", {".id": x[".id"]})

    async def cable_test(self, name):
        row = next((x for x in await self.rows("/interface") if x.get("name") == name and x.get("type") == "ether"), None)
        if not row:
            raise DeviceError("That port is no longer on the router.")
        if row.get("running") in ("true", "yes"):
            raise DeviceError(f"{name} has a link. The cable test is for a port that stays down.")
        try:
            r = (await self.talk("/interface/ethernet/cable-test", {"numbers": name, "once": ""}, timeout=20))[0]
        except Trap:
            r = []
        pairs = next((x["cable-pairs"] for x in r if x.get("cable-pairs")), "")
        if not pairs:
            raise DeviceError("This model can't test cables.")
        return [{"state": s.partition(":")[0], "metres": s.partition(":")[2]} for s in pairs.split(",")]

    # ----- changing things -----

    async def menu(self, path):
        if not PATH_RE.match(path):
            raise DeviceError("That isn't a RouterOS menu path. Use the form /ip/address.")
        try:
            return await self.rows(path)
        except Trap as e:
            if "no such command" in str(e):
                raise DeviceError(f"This router doesn't have {path}. The package or RouterOS version may differ.")
            raise

    async def write(self, path, action, item="", values=None):
        if not PATH_RE.match(path) or action not in ("set", "add", "remove", "enable", "disable"):
            raise DeviceError("That change isn't valid.")
        values = values or {}
        for k, v in values.items():
            if not KEY_RE.match(k) or "\0" in str(v):
                raise DeviceError(f"{k} isn't a valid setting name.")
        attrs = dict(values)
        if item:
            attrs = {".id": item, **attrs}
        elif action in ("remove", "enable", "disable"):
            raise DeviceError("Pick an item first.")
        await self.talk(f"{path}/{action}", attrs, timeout=10)

    # ----- the safety net -----
    # The router itself holds the timer, so the undo works even if this server can't reach it any more.

    def _undo_script(self, token):
        f = f"fieldlink-{token}"
        return (f'/system backup load name="{f}" password=""\n:delay 30s\n'
                f'/system scheduler remove [find name~"^{f}"]')

    async def arm(self, token, seconds, again=False):
        name = f"fieldlink-{token}"
        old = [x for x in await self.rows("/system/scheduler") if x.get("name", "").startswith(name)] if again else []
        if again and not old:
            raise DeviceError("The router has already undone the earlier change. Reload and try again.")
        if not again:
            try:
                await self.talk("/system/backup/save", {"name": name, "dont-encrypt": "yes"}, timeout=40)
            except Trap as e:
                raise DeviceError(f"The router couldn't save a restore point ({e}). RouterOS 6.43 or newer is needed for auto-undo.")
            await self._wait_for_file(name)
        new = f"{name}-{int(time.time() * 1000)}"
        try:
            await self.talk("/system/scheduler/add", {"name": new, "interval": f"{seconds}s", "on-event": self._undo_script(token),
                                                      "comment": "FieldLink auto-undo. Removes itself."})
        except Trap as e:
            raise DeviceError(f"The router wouldn't start the undo timer ({e}). On RouterOS 7.17 or newer, device-mode may be blocking the scheduler.")
        now = await self.rows("/system/scheduler", {"name": new})
        if not now or now[0].get("disabled") == "true":
            raise DeviceError("The undo timer didn't start, so nothing was changed.")
        for x in old:
            await self.talk("/system/scheduler/remove", {".id": x[".id"]})

    async def _wait_for_file(self, name):
        for _ in range(10):
            if any(f.get("name", "").rsplit("/", 1)[-1] == name + ".backup" for f in await self.rows("/file")):
                return
            await asyncio.sleep(1)
        raise DeviceError("The restore point wasn't saved on the router, so nothing was changed. Check its free storage.")

    async def keep(self, token) -> bool:
        """Cancel the undo. False means the router had already gone back."""
        name = f"fieldlink-{token}"
        mine = [x for x in await self.rows("/system/scheduler") if x.get("name", "").startswith(name)]
        if not mine:
            return False
        for x in mine:
            await self.talk("/system/scheduler/remove", {".id": x[".id"]})
        try:
            for f in await self.rows("/file"):
                if f.get("name", "").rsplit("/", 1)[-1] == name + ".backup":
                    await self.talk("/file/remove", {".id": f[".id"]})
        except DeviceError:
            pass  # a leftover file is harmless
        return True

    async def undo(self, token):
        await self.rows("/system/identity")  # proves it's reachable; after this, silence means it is rebooting
        try:
            await self.talk("/system/backup/load", {"name": f"fieldlink-{token}", "password": ""}, timeout=10)
        except DeviceTimeout:
            pass  # expected: it reboots
        self.drop()

    async def reboot(self):
        await self.rows("/system/identity")
        try:
            await self.talk("/system/reboot", timeout=5)
        except DeviceTimeout:
            pass
        self.drop()

    # ----- console and backups -----

    async def console(self, command):
        return (await self.ssh.run(command, timeout=45))[1].replace("\r\n", "\n")

    async def backup(self):
        text = await self.console("/export show-sensitive")
        if re.search(r"^(expected|bad command|syntax error|no such)", text.strip()[:200], re.M):
            text = await self.console("/export")
        if "/" not in text:
            raise DeviceError("The router's export came back empty. The user needs SSH, read and sensitive rights.")
        return text

    def drop(self):
        self._close()
        self.ssh.drop()
