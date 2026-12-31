"""Everything the app can do to a device, independent of the web pages in front of it."""
import asyncio, ipaddress, json, re, secrets, socket, time

from . import airos, diagnose
from .airos import AirOS
from .common import DB, DeviceError, DeviceTimeout, Settings, Vault, hide_in_text, hide_secrets, is_public
from .routeros import PLAIN_REFUSED, RouterOS, api_tls

READ_ONLY = re.compile(r"^\s*(:?put\b|:?log\b|/?(interface|ip|ipv6|routing|system|tool|queue|ppp|user|file|log|certificate|export|ping)[^;{}\[\]\n]*"
                       r"\b(print|export|monitor|ping|traceroute)\b[^;{}\[\]\n]*$|/?(export|ping)\b[^;{}\[\]\n]*$)", re.I)
RISKY_SHELL = re.compile(r"system\.cfg|cfgmtd|softrestart|\b(ifconfig|iwconfig|iwpriv|route|ip|brctl|vconfig|iptables|ebtables|kill|killall|rm|mv|cp|sed)\b")


def is_risky(kind, command) -> bool:
    return not READ_ONLY.match(command) if kind == "mikrotik" else bool(RISKY_SHELL.search(command))


MINUTE = 60
DAY = 86400


class Service:
    def __init__(self, s: Settings, db: DB, vault: Vault):
        self.s, self.db, self.vault = s, db, vault
        self.drivers, self.locks, self.up, self.via = {}, {}, {}, {}
        self.factories = {"mikrotik": RouterOS, "airos": AirOS}

    # ----- lookup -----

    def device(self, id) -> dict:
        d = self.db.one("SELECT * FROM devices WHERE id=?", id)
        if not d:
            raise DeviceError("That device is no longer in the list.")
        return self.resolve(d)

    def resolve(self, d) -> dict:
        """The device as reached right now: the address and ports of whichever side answers."""
        d = {**d, "internal_host": d["host"], "via": "internal"}
        if d["public_host"] and (not d["host"] or self.via.get(d["id"]) == "public"):
            d.update(via="public", host=d["public_host"], ssh_port=d["public_ssh_port"], api_port=d["public_api_port"],
                     web_port=d["public_web_port"], api_tls=0 if d["allow_plain"] else 1)
        return d

    async def connect(self, id):
        """Device and driver, after picking the address that answers when it has two."""
        dev, seen = self.device(id), self.up.get(id)
        if dev["internal_host"] and dev["public_host"] and not (seen and seen["up"] and time.time() - seen["at"] < 2 * self.s.check_every):
            await self.check(dev, asyncio.Semaphore(1), tries=1)
            dev = self.device(id)
        if dev["temp_until"] and dev["temp_until"] < time.time() + DAY - 3600:
            self.db.run("UPDATE devices SET temp_until=? WHERE id=?", time.time() + DAY, id)
        return dev, self.driver(dev)

    def lost(self, id):
        """It stopped answering, so look again (on both addresses) before the next try."""
        d = self.db.one("SELECT host, public_host FROM devices WHERE id=?", id)
        if d and d["host"] and d["public_host"] and id in self.up:
            self.up[id] = {**self.up[id], "up": False}

    def login(self, dev) -> tuple[str, str]:
        c = self.db.one("SELECT * FROM logins WHERE id=?", dev["login_id"])
        return c["username"], self.vault.unlock(c["password"])

    def driver(self, dev):
        drv, at = self.drivers.get(dev["id"]), (dev["host"], dev["ssh_port"], dev["api_port"])
        if drv and drv.at != at:
            self.forget(dev["id"])
            drv = None
        if not drv:
            user, pw = self.login(dev)
            remember = lambda key: self.db.run("UPDATE devices SET host_key=? WHERE id=?", key, dev["id"])
            drv = self.drivers[dev["id"]] = self.factories[dev["kind"]](dev, user, pw, remember)
            drv.at = at
        return drv

    def forget(self, id):
        """Drop open connections, for when a device's address or login changed."""
        if drv := self.drivers.pop(id, None):
            drv.drop()

    def forget_all(self):
        for id in list(self.drivers):
            self.forget(id)

    def lock(self, id):
        return self.locks.setdefault(id, asyncio.Lock())

    def pending(self, id):
        return self.db.one("SELECT * FROM pending WHERE device_id=?", id)

    # ----- change, then keep or undo -----

    async def change(self, dev_id, who, summary, detail, act, protect=True, minutes=None, moves=None):
        """Run act(driver, device) with the device's own undo timer armed first."""
        async with self.lock(dev_id):
            dev, drv = await self.connect(dev_id)
            before = self.pending(dev_id)
            if before and time.time() > before["deadline"]:
                raise DeviceError("The last change ran out of time and the device is going back to its old settings. Give it two minutes.")
            token = before["token"] if before else secrets.token_hex(4)
            if protect or before:  # once armed, further changes join the same batch
                seconds = MINUTE * min(15, max(2, int(minutes or self.s.undo_minutes)))
                deadline = time.time() + seconds
                await drv.arm(token, seconds, again=bool(before))
                self.db.run("INSERT INTO pending(device_id,token,who,summary,deadline,old_host) VALUES(?,?,?,?,?,?) ON CONFLICT(device_id) "
                            "DO UPDATE SET who=excluded.who, summary=pending.summary||char(10)||excluded.summary, deadline=excluded.deadline",
                            dev_id, token, who, summary, deadline, "")
            answered, output = True, None
            try:
                output = await act(drv, dev)
            except DeviceTimeout:
                answered = False  # normal when the change moved the address or restarted the radio
            except DeviceError:
                if protect and not before:
                    try:
                        await drv.keep(token)
                        self.db.run("DELETE FROM pending WHERE device_id=?", dev_id)
                    except DeviceError:
                        pass
                raise
            if moves:
                now, p = self.db.one("SELECT host, public_host FROM devices WHERE id=?", dev_id), self.pending(dev_id)
                if p:
                    was = {**{c: now[c] for c in moves}, **self._old_addresses(p)}
                    self.db.run("UPDATE pending SET old_host=? WHERE device_id=?", json.dumps(was), dev_id)
                self._set_addresses(dev_id, moves)
            self.db.audit(who, summary, dev, detail)
            return {"answered": answered, "output": output, "pending": self.pending(dev_id)}

    async def keep(self, dev_id, who):
        async with self.lock(dev_id):
            (dev, drv), p = await self.connect(dev_id), self.pending(dev_id)
            if not p:
                raise DeviceError("There is nothing waiting to be kept on this device.")
            try:
                kept = await drv.keep(p["token"])
            except DeviceTimeout:
                raise DeviceTimeout("The device isn't answering, so the change can't be kept yet. If it stays unreachable it will undo itself.")
            self.db.run("DELETE FROM pending WHERE device_id=?", dev_id)
            if not kept:
                self._went_back(dev, p)
                raise DeviceError("Too late: the device had already gone back to its old settings.")
            self.db.audit(who, "Kept changes", dev, p["summary"])

    async def extend(self, dev_id, who):
        """More time to look around before answering."""
        async with self.lock(dev_id):
            (dev, drv), p = await self.connect(dev_id), self.pending(dev_id)
            if not p:
                raise DeviceError("There is nothing waiting on this device.")
            seconds = MINUTE * self.s.undo_minutes
            deadline = time.time() + seconds
            await drv.arm(p["token"], seconds, again=True)
            self.db.run("UPDATE pending SET deadline=? WHERE device_id=?", deadline, dev_id)
            self.db.audit(who, f"Took {self.s.undo_minutes} more minutes to decide", dev)

    async def undo(self, dev_id, who):
        async with self.lock(dev_id):
            (dev, drv), p = await self.connect(dev_id), self.pending(dev_id)
            if not p:
                raise DeviceError("There is nothing to undo on this device.")
            try:
                await drv.undo(p["token"])
            except DeviceTimeout:
                raise DeviceTimeout("The device isn't answering right now. Try again in a moment, or leave it: it undoes itself when the clock runs out.")
            self.db.run("DELETE FROM pending WHERE device_id=?", dev_id)
            self._went_back(dev, p, who)

    def _went_back(self, dev, p, who="Auto-undo"):
        self._set_addresses(dev["id"], self._old_addresses(p))
        self.db.audit(who, "Changes undone", dev, p["summary"])

    @staticmethod
    def _old_addresses(p) -> dict:
        try:
            return json.loads(p["old_host"] or "{}")
        except ValueError:
            return {"host": p["old_host"]}  # written by version 1.0

    def _set_addresses(self, id, values):
        for col in ("host", "public_host"):
            if col in values:
                self.db.run(f"UPDATE devices SET {col}=? WHERE id=?", values[col], id)
        self.forget(id)

    @staticmethod
    def _moves(dev, old, new) -> dict:
        """Which of the device's saved addresses follow when it changes its own IP from old to new."""
        return {c: new for c, v in (("host", dev["internal_host"]), ("public_host", dev["public_host"])) if old and v == old and new != old}

    # ----- MikroTik menus -----

    async def menu_write(self, dev_id, who, path, action, item, values, protect, minutes):
        dev, drv = await self.connect(dev_id)
        if dev["kind"] != "mikrotik":
            raise DeviceError("Menus are only for MikroTik devices.")
        old, moves = {}, {}
        if item:
            old = next((r for r in await drv.menu(path) if r.get(".id") == item), None)
            if old is None:
                raise DeviceError("That item is no longer on the router. Reload the list.")
        if path == "/ip/address" and action == "set" and "address" in values:
            moves = self._moves(dev, old.get("address", "").split("/")[0], values["address"].split("/")[0])
            try:
                [ipaddress.IPv4Address(ip) for ip in moves.values()]
            except ValueError:
                raise DeviceError("That isn't a valid IP address.")
        verb = {"set": "Changed", "add": "Added to", "remove": "Removed from", "enable": "Enabled in", "disable": "Disabled in"}.get(action, action)
        name = old.get("name") or old.get("address") or old.get("comment") or ""
        detail = {"menu": path, "item": name or item, "set": hide_secrets(values),
                  "was": hide_secrets({k: old[k] for k in values if k in old} if action != "remove" else
                                      {k: v for k, v in old.items() if k != ".id"})}
        return await self.change(dev_id, who, f"{verb} {path}{' ' + name if name else ''}", detail,
                                 lambda drv, _: drv.write(path, action, item, values), protect, minutes, moves)

    # ----- airOS config -----

    async def config(self, dev_id):
        dev = self.device(dev_id)
        if dev["kind"] != "airos":
            raise DeviceError("The config editor is only for Ubiquiti devices.")
        async with self.lock(dev_id):
            text = await (await self.connect(dev_id))[1].read_config()
        return {"text": text, "digest": airos.digest(text), "fields": airos.fields(airos.parse_cfg(text))}

    async def config_write(self, dev_id, who, base, values, text, protect, minutes):
        dev, now = self.device(dev_id), await self.config(dev_id)
        if now["digest"] != base:
            raise DeviceError("The config changed on the antenna while you were editing. Reload it and make your change again.")
        cfg = airos.parse_cfg(now["text"])
        if text is None:
            airos.check_values(cfg, values)
            text = airos.edit_cfg(now["text"], values)
        else:
            text = text.replace("\r\n", "\n").strip() + "\n"
            if len(airos.parse_cfg(text)) < len(cfg) / 2 or "netconf.status" in cfg and "netconf.status" not in airos.parse_cfg(text):
                raise DeviceError("More than half of the config is missing from the editor, so it wasn't sent.")
        diff = airos.cfg_changes(now["text"], text)
        if not diff:
            raise DeviceError("Nothing is different from what the antenna already has.")
        moves = {}
        for k, v in diff.items():
            if re.fullmatch(r"netconf\.\d+\.ip", k) and v != "(removed)":
                moves.update(self._moves(dev, cfg.get(k), v))
        self.store_backup(dev, now["text"], "Before a change")
        keys = ", ".join(list(diff)[:3]) + (f" and {len(diff) - 3} more" if len(diff) > 3 else "")
        detail = {"set": hide_secrets(diff), "was": hide_secrets({k: cfg.get(k, "(not set)") for k in diff})}
        return await self.change(dev_id, who, f"Changed {keys}", detail, lambda drv, _: drv.apply(text), protect, minutes, moves)

    # ----- console, reboot, backups -----

    async def console(self, dev_id, who, command, protect):
        dev, command = self.device(dev_id), command.strip()
        if not command:
            raise DeviceError("Type a command first.")
        if self.pending(dev_id) and re.search(r"\b(reboot|shutdown)\b", command):
            raise DeviceError("Keep or undo the waiting change before rebooting.")
        shown = hide_in_text(command)
        if is_risky(dev["kind"], command) and (protect or self.pending(dev_id)):
            return await self.change(dev_id, who, f"Ran: {shown[:120]}", shown, lambda drv, _: drv.console(command))
        self.db.audit(who, f"Ran: {shown[:120]}", dev, shown)
        async with self.lock(dev_id):
            return {"answered": True, "output": await (await self.connect(dev_id))[1].console(command), "pending": self.pending(dev_id)}

    async def reboot(self, dev_id, who):
        if self.pending(dev_id):
            raise DeviceError("Keep or undo the waiting change before rebooting.")
        dev = self.device(dev_id)
        async with self.lock(dev_id):
            await (await self.connect(dev_id))[1].reboot()
        self.db.audit(who, "Rebooted", dev)

    def store_backup(self, dev, text, reason) -> bool:
        # RouterOS exports start with a date line that would make every backup look new.
        d = airos.digest(re.sub(r"\A#[^\n]*\n", "", text))
        last = self.db.one("SELECT digest FROM backups WHERE device_id=? ORDER BY id DESC LIMIT 1", dev["id"])
        if last and last["digest"] == d:
            return False
        self.db.run("INSERT INTO backups(device_id,at,reason,body,digest) VALUES(?,?,?,?,?)", dev["id"], time.time(), reason, self.vault.lock(text), d)
        self.db.run("DELETE FROM backups WHERE device_id=? AND id NOT IN (SELECT id FROM backups WHERE device_id=? ORDER BY id DESC LIMIT 30)", dev["id"], dev["id"])
        return True

    async def backup(self, dev_id, who, reason="Taken by hand") -> bool:
        dev = self.device(dev_id)
        async with self.lock(dev_id):
            text = await (await self.connect(dev_id))[1].backup()
        new = self.store_backup(dev, text, reason)
        if who:
            self.db.audit(who, "Took a backup" if new else "Took a backup (no difference from the last one)", dev)
        return new

    # ----- troubleshooting -----

    async def health(self, dev_id):
        dev, drv = await self.connect(dev_id)
        try:
            h, now = await drv.health(), time.time()
        except DeviceTimeout as e:
            self.lost(dev_id)
            return self.unreachable(dev, str(e))
        gaps = self.db.all("SELECT since, until FROM outages WHERE device_id=? AND since>? ORDER BY since DESC LIMIT 30", dev_id, now - 7 * DAY)
        together = 0
        if gaps and dev["site"]:
            together = self.db.one("SELECT count(DISTINCT o.device_id) n FROM outages o JOIN devices d ON d.id=o.device_id "
                                   "WHERE d.site=? AND o.device_id<>? AND abs(o.since-?)<150", dev["site"], dev_id, gaps[0]["since"])["n"]
        return {**h, "reachable": True, "now": now, "outages": gaps, "together": together, "findings": diagnose.findings(h, gaps, now, together)}

    def unreachable(self, dev, why):
        """The device can't tell us anything, but our own history and its neighbours can."""
        now = time.time()
        gaps = self.db.all("SELECT since, until FROM outages WHERE device_id=? AND since>? ORDER BY since DESC LIMIT 30", dev["id"], now - 7 * DAY)
        near = [d for d in self.db.all("SELECT id, name FROM devices WHERE site=? AND site<>'' AND id<>?", dev["site"], dev["id"]) if self.up.get(d["id"])]
        down = [d["name"] for d in near if not self.up[d["id"]]["up"]]
        if near and len(down) == len(near):
            title, advice = f"Everything at {dev['site']} is down", "Look at the site's power first, then at the backhaul that feeds it."
        elif len(down) > 1 or (down and len(near) < 4):
            title, advice = f"{len(down)} other{'s' if len(down) > 1 else ''} at {dev['site']} {'are' if len(down) > 1 else 'is'} down too", "Look for what they share: a switch, a PoE supply or the link that feeds them. Down: " + ", ".join(down[:6]) + "."
        elif near:
            title, advice = f"The rest of {dev['site']} is up", "So it is this device: check its PoE injector, its cable and its own wireless link."
        else:
            title, advice = "Check power first", "Is the PoE injector's light on? Then check the cable and the wireless link that feeds it."
        return {"reachable": False, "error": why, "now": now, "outages": gaps, "findings": [{"level": "bad" if down else "fair", "title": title, "advice": advice}]}

    async def ping(self, dev_id, address):
        address = str(address).strip()
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.:-]{0,252}", address):
            raise DeviceError("Type an IP address or a name to ping.")
        return await (await self.connect(dev_id))[1].ping(address)

    async def fix(self, dev_id, who, what, name):
        """Small, self-healing actions. Only MikroTik can plan its own way back."""
        dev, drv = await self.connect(dev_id)
        if dev["kind"] != "mikrotik":
            raise DeviceError("A Ubiquiti can't restart one port or PPPoE on its own safely. Restart the antenna instead.")
        async with self.lock(dev_id):
            await {"interface": drv.restart_interface, "session": drv.drop_session}[what](name)
        self.db.audit(who, f"Restarted {name}" if what == "interface" else f"Disconnected PPP user {name}", dev)

    async def cable_test(self, dev_id, who, name):
        dev, drv = await self.connect(dev_id)
        if dev["kind"] != "mikrotik":
            raise DeviceError("The cable test is only on MikroTik.")
        out = await drv.cable_test(name)
        self.db.audit(who, f"Tested the cable on {name}", dev, ", ".join(f"{p['state']} {p['metres']}".strip() for p in out))
        return out

    # ----- background work -----

    @staticmethod
    def endpoints(d):
        """Addresses to try, internal first. Takes a row straight from the database."""
        mk = d["kind"] == "mikrotik"
        out = [("internal", d["host"], d["api_port"] if mk else d["ssh_port"])] if d["host"] else []
        return out + ([("public", d["public_host"], d["public_api_port"] if mk else d["public_ssh_port"])] if d["public_host"] else [])

    async def check(self, dev, limit, tries=2):
        id, d = dev["id"], self.db.one("SELECT * FROM devices WHERE id=?", dev["id"])
        if not d:
            return
        async with limit:
            for _ in range(tries):
                for via, host, port in self.endpoints(d):
                    start = time.monotonic()
                    if await opens(host, port, 4):
                        self.up[id] = {"up": True, "ms": round(1000 * (time.monotonic() - start)), "at": time.time()}
                        if self.via.get(id) != via and not (self.lock(id).locked() and tries > 1):
                            self.via[id] = via  # but never switch sides under a change that is being sent
                        if tries > 1:
                            self.note_contact(id, True)
                        return
        self.up[id] = {"up": False, "ms": None, "at": self.up.get(id, {}).get("at")}
        if tries > 1:
            self.note_contact(id, False)

    def note_contact(self, id, up):
        """Keep our own history of drops: a device forgets its log when it loses power."""
        gap = self.db.one("SELECT id FROM outages WHERE device_id=? AND until IS NULL", id)
        if up and gap:
            self.db.run("UPDATE outages SET until=? WHERE id=?", time.time(), gap["id"])
        elif not up and not gap and self.db.one("SELECT 1 FROM devices WHERE id=?", id):
            self.db.run("INSERT INTO outages(device_id,since) VALUES(?,?)", id, time.time())

    async def check_all(self):
        limit = asyncio.Semaphore(50)
        await asyncio.gather(*(self.check(d, limit) for d in self.db.all("SELECT * FROM devices")), return_exceptions=True)

    async def poll_forever(self):
        while True:
            await self.check_all()
            await asyncio.sleep(self.s.check_every)

    async def tidy_once(self):
        for p in self.db.all("SELECT * FROM pending WHERE deadline < ?", time.time() - 5):
            if self.lock(p["device_id"]).locked():
                continue
            self.db.run("DELETE FROM pending WHERE device_id=?", p["device_id"])
            self._went_back(self.device(p["device_id"]), p)
        for id, drv in list(self.drivers.items()):
            idle = time.monotonic() - max(drv.used, drv.ssh.used)
            if idle > 90 and not self.lock(id).locked():
                self.forget(id)
        self.db.run("DELETE FROM sessions WHERE expires < ?", time.time())
        self.db.run("DELETE FROM outages WHERE since < ?", time.time() - 60 * DAY)
        for d in self.db.all("SELECT id FROM devices WHERE temp_until>0 AND temp_until<? AND id NOT IN (SELECT device_id FROM pending)", time.time()):
            self.drop_device(d["id"])

    async def tidy_forever(self):
        while True:
            try:
                await self.tidy_once()
            except Exception as e:
                print("Tidy-up problem:", e)
            await asyncio.sleep(5)

    async def nightly_forever(self):
        if self.s.nightly_backup_hour is None:
            return
        while True:
            now = time.localtime()
            wait = ((self.s.nightly_backup_hour - now.tm_hour) % 24) * 3600 - now.tm_min * 60 - now.tm_sec
            await asyncio.sleep(wait if wait > 0 else wait + 86400)
            limit, failed = asyncio.Semaphore(4), []

            async def one(d):
                async with limit:
                    try:
                        await self.backup(d["id"], "", "Nightly")
                    except Exception:
                        failed.append(d["name"])
            devs = self.db.all("SELECT * FROM devices WHERE temp_until=0")
            await asyncio.gather(*(one(d) for d in devs))
            self.db.audit("Nightly backup", f"Backed up {len(devs) - len(failed)} of {len(devs)} devices",
                          detail="Couldn't reach: " + ", ".join(failed) if failed else "")
            await asyncio.sleep(60)

    # ----- finding devices -----

    async def scan(self, cidr):
        try:
            net = ipaddress.IPv4Network(cidr.strip(), strict=False)
        except ValueError:
            raise DeviceError("Enter a range like 10.20.0.0/24.")
        if net.num_addresses > 1024:
            raise DeviceError("That range is too big. Scan 1024 addresses (/22) or fewer at a time.")
        have, limit = {h for d in self.db.all("SELECT host, public_host FROM devices") for h in d.values() if h}, asyncio.Semaphore(100)

        async def probe(ip):
            async with limit:
                banner = await ssh_banner(ip, 22, 1.5)
                api = "dropbear" not in banner and (await opens(ip, 8728, 1.5) or await opens(ip, 8729, 1.5))
                kind = "mikrotik" if api or "ROSSSH" in banner else "airos" if "dropbear" in banner else ""
                return {"host": ip, "kind": kind, "api": api, "known": ip in have} if kind else None
        found = await asyncio.gather(*(probe(str(ip)) for ip in (net.hosts() if net.prefixlen < 31 else net)))
        return [f for f in found if f]

    # ----- connecting to an address someone typed -----

    async def detect(self, host, kind, ssh_port, api_port, public, allow_plain) -> dict:
        """What is at this address, and how to talk to it safely."""
        banner = await ssh_banner(host, ssh_port, 6)
        if not kind:
            if "dropbear" in banner:
                kind = "airos"
            elif "ROSSSH" in banner or any(await asyncio.gather(*(opens(host, p, 5) for p in {api_port or 8729, 8728, 8291}))):
                kind = "mikrotik"
            elif banner:
                raise DeviceError("Something answered, but it doesn't look like a MikroTik or Ubiquiti. If you know what it is, pick the type yourself.")
            else:
                raise DeviceTimeout(f"Nothing answered at {host}. Check the address and that the device is on. "
                                    + ("On a public address, its firewall must also let your office in (SSH, or api-ssl for a MikroTik)." if public else ""))
        if kind == "airos":
            if not banner:
                raise DeviceTimeout(f"Nothing answered on SSH port {ssh_port}. Switch on SSH under Services on the antenna's web page"
                                    + (", and let your office's address through to it." if public else "."))
            return {"kind": kind, "api_port": 8729 if public else 8728, "api_tls": 0}
        for port in [api_port] if api_port else [8729, 8728]:
            if (api_port or port == 8729) and await opens(host, port, 6, tls=True):
                return {"kind": kind, "api_port": port, "api_tls": 1}
            if (api_port or port == 8728) and await opens(host, port, 5):
                if public and not allow_plain:
                    raise DeviceError(PLAIN_REFUSED)
                return {"kind": kind, "api_port": port, "api_tls": 0}
        raise DeviceTimeout("The MikroTik's API isn't answering. On the router, switch on api-ssl (/ip service set api-ssl disabled=no)"
                            + (" and let your office's address through its firewall on port 8729." if public else "."))

    async def quick_connect(self, who, host, kind="", login_id=None, username="", password="", ssh_port=22, api_port=0, web_port=0, allow_plain=False):
        same = self.db.one("SELECT id FROM devices WHERE (host=? AND ssh_port=?) OR (public_host=? AND public_ssh_port=?) ORDER BY temp_until LIMIT 1",
                           host, ssh_port, host, ssh_port)
        if same:
            return {"id": same["id"], "existing": True}
        public = await leads_outside(host)
        found = await self.detect(host, kind, ssh_port, api_port, public, allow_plain)
        if not login_id:
            login_id = self.db.run("INSERT INTO logins(name,username,password,hidden) VALUES(?,?,?,1)",
                                   f"Typed for {host} ({secrets.token_hex(3)})", username, self.vault.lock(password))
        side = "public_" if public else ""
        id = self.db.run(f"INSERT INTO devices(name,host,public_host,kind,login_id,{side}ssh_port,{side}api_port,{side}web_port,api_tls,allow_plain,temp_until) "
                         "VALUES(?,?,?,?,?,?,?,?,?,?,?)", host, "" if public else host, host if public else "", found["kind"], login_id,
                         ssh_port, found["api_port"], web_port, 0 if public else found["api_tls"], 1 if public and allow_plain and not found["api_tls"] else 0, time.time() + DAY)
        try:
            dev, drv = await self.connect(id)
            name = (await drv.status()).get("name") or host
        except Exception:
            self.drop_device(id)
            raise
        self.db.run("UPDATE devices SET name=? WHERE id=?", name[:80], id)
        self.up[id] = {"up": True, "ms": None, "at": time.time()}
        self.db.audit(who, "Connected by address", self.device(id), {"address": host})
        return {"id": id, "existing": False}

    def save_temp(self, id, who, name, site):
        dev = self.device(id)
        if not dev["temp_until"]:
            raise DeviceError("This device is already in the list.")
        name = name.strip()[:80] or dev["host"]
        self.db.run("UPDATE devices SET temp_until=0, name=?, site=? WHERE id=?", name, site.strip()[:80], id)
        label = f"{name} login"
        if self.db.one("SELECT 1 FROM logins WHERE name=? AND id<>?", label, dev["login_id"]):
            label += f" {id}"
        self.db.run("UPDATE logins SET hidden=0, name=? WHERE id=? AND hidden=1", label, dev["login_id"])
        self.db.audit(who, "Saved device", self.device(id), {"address": dev["host"]})

    def drop_device(self, id):
        self.forget(id)
        self.db.run("DELETE FROM devices WHERE id=?", id)
        self.db.run("DELETE FROM logins WHERE hidden=1 AND id NOT IN (SELECT login_id FROM devices)")
        for memory in (self.up, self.via, self.locks):
            memory.pop(id, None)


# ---------- looking at an address without logging in ----------

async def opens(host, port, wait, tls=False) -> bool:
    try:
        _, w = await asyncio.wait_for(asyncio.open_connection(host, port, ssl=api_tls() if tls else None), wait)
        w.close()
        return True
    except (OSError, asyncio.TimeoutError):
        return False


async def ssh_banner(host, port, wait) -> str:
    try:
        r, w = await asyncio.wait_for(asyncio.open_connection(host, port), wait)
        try:
            return (await asyncio.wait_for(r.readline(), wait)).decode("latin1").strip()
        finally:
            w.close()
    except (OSError, asyncio.TimeoutError, ValueError):
        return ""


async def leads_outside(host) -> bool:
    try:
        found = await asyncio.get_running_loop().getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except OSError:
        raise DeviceError(f"There is no address called {host}. Check the spelling.")
    return any(is_public(f[4][0]) for f in found)
