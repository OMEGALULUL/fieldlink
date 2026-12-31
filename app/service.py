"""Everything the app can do to a device, independent of the web pages in front of it."""
import asyncio, ipaddress, re, secrets, time

from . import airos
from .airos import AirOS
from .common import DB, DeviceError, DeviceTimeout, Settings, Vault, hide_in_text, hide_secrets
from .routeros import RouterOS

READ_ONLY = re.compile(r"^\s*(:?put\b|:?log\b|/?(interface|ip|ipv6|routing|system|tool|queue|ppp|user|file|log|certificate|export|ping)[^;{}\[\]\n]*"
                       r"\b(print|export|monitor|ping|traceroute)\b[^;{}\[\]\n]*$|/?(export|ping)\b[^;{}\[\]\n]*$)", re.I)
RISKY_SHELL = re.compile(r"system\.cfg|cfgmtd|softrestart|\b(ifconfig|iwconfig|iwpriv|route|ip|brctl|vconfig|iptables|ebtables|kill|killall|rm|mv|cp|sed)\b")


def is_risky(kind, command) -> bool:
    return not READ_ONLY.match(command) if kind == "mikrotik" else bool(RISKY_SHELL.search(command))


MINUTE = 60


class Service:
    def __init__(self, s: Settings, db: DB, vault: Vault):
        self.s, self.db, self.vault = s, db, vault
        self.drivers, self.locks, self.up = {}, {}, {}
        self.factories = {"mikrotik": RouterOS, "airos": AirOS}

    # ----- lookup -----

    def device(self, id) -> dict:
        d = self.db.one("SELECT * FROM devices WHERE id=?", id)
        if not d:
            raise DeviceError("That device is no longer in the list.")
        return d

    def login(self, dev) -> tuple[str, str]:
        c = self.db.one("SELECT * FROM logins WHERE id=?", dev["login_id"])
        return c["username"], self.vault.unlock(c["password"])

    def driver(self, dev):
        drv = self.drivers.get(dev["id"])
        if not drv:
            user, pw = self.login(dev)
            remember = lambda key: self.db.run("UPDATE devices SET host_key=? WHERE id=?", key, dev["id"])
            drv = self.drivers[dev["id"]] = self.factories[dev["kind"]](dev, user, pw, remember)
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

    async def change(self, dev_id, who, summary, detail, act, protect=True, minutes=None, new_host=""):
        """Run act(driver, device) with the device's own undo timer armed first."""
        async with self.lock(dev_id):
            dev = self.device(dev_id)
            drv = self.driver(dev)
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
            if new_host and new_host != dev["host"]:
                self.db.run("UPDATE pending SET old_host=? WHERE device_id=? AND old_host=''", dev["host"], dev_id)
                self.db.run("UPDATE devices SET host=? WHERE id=?", new_host, dev_id)
                self.forget(dev_id)
            self.db.audit(who, summary, dev, detail)
            return {"answered": answered, "output": output, "pending": self.pending(dev_id)}

    async def keep(self, dev_id, who):
        async with self.lock(dev_id):
            dev, p = self.device(dev_id), self.pending(dev_id)
            if not p:
                raise DeviceError("There is nothing waiting to be kept on this device.")
            try:
                kept = await self.driver(dev).keep(p["token"])
            except DeviceTimeout:
                raise DeviceTimeout("The device isn't answering, so the change can't be kept yet. If it stays unreachable it will undo itself.")
            self.db.run("DELETE FROM pending WHERE device_id=?", dev_id)
            if not kept:
                self._went_back(dev, p)
                raise DeviceError("Too late: the device had already gone back to its old settings.")
            self.db.audit(who, "Kept changes", dev, p["summary"])

    async def undo(self, dev_id, who):
        async with self.lock(dev_id):
            dev, p = self.device(dev_id), self.pending(dev_id)
            if not p:
                raise DeviceError("There is nothing to undo on this device.")
            try:
                await self.driver(dev).undo(p["token"])
            except DeviceTimeout:
                raise DeviceTimeout("The device isn't answering right now. Try again in a moment, or leave it: it undoes itself when the clock runs out.")
            self.db.run("DELETE FROM pending WHERE device_id=?", dev_id)
            self._went_back(dev, p, who)

    def _went_back(self, dev, p, who="Auto-undo"):
        if p["old_host"]:
            self.db.run("UPDATE devices SET host=? WHERE id=?", p["old_host"], dev["id"])
        self.forget(dev["id"])
        self.db.audit(who, "Changes undone", dev, p["summary"])

    # ----- MikroTik menus -----

    async def menu_write(self, dev_id, who, path, action, item, values, protect, minutes):
        dev = self.device(dev_id)
        if dev["kind"] != "mikrotik":
            raise DeviceError("Menus are only for MikroTik devices.")
        old, new_host = {}, ""
        if item:
            old = next((r for r in await self.driver(dev).menu(path) if r.get(".id") == item), None)
            if old is None:
                raise DeviceError("That item is no longer on the router. Reload the list.")
        if path == "/ip/address" and action == "set" and old.get("address", "").split("/")[0] == dev["host"] and "address" in values:
            new_host = values["address"].split("/")[0]
            try:
                ipaddress.IPv4Address(new_host)
            except ValueError:
                raise DeviceError("That isn't a valid IP address.")
        verb = {"set": "Changed", "add": "Added to", "remove": "Removed from", "enable": "Enabled in", "disable": "Disabled in"}.get(action, action)
        name = old.get("name") or old.get("address") or old.get("comment") or ""
        detail = {"menu": path, "item": name or item, "set": hide_secrets(values),
                  "was": hide_secrets({k: old[k] for k in values if k in old} if action != "remove" else
                                      {k: v for k, v in old.items() if k != ".id"})}
        return await self.change(dev_id, who, f"{verb} {path}{' ' + name if name else ''}", detail,
                                 lambda drv, _: drv.write(path, action, item, values), protect, minutes, new_host)

    # ----- airOS config -----

    async def config(self, dev_id):
        dev = self.device(dev_id)
        if dev["kind"] != "airos":
            raise DeviceError("The config editor is only for Ubiquiti devices.")
        async with self.lock(dev_id):
            text = await self.driver(dev).read_config()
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
        new_host = next((v for k, v in diff.items() if re.fullmatch(r"netconf\.\d+\.ip", k) and cfg.get(k) == dev["host"] and v != "(removed)"), "")
        self.store_backup(dev, now["text"], "Before a change")
        keys = ", ".join(list(diff)[:3]) + (f" and {len(diff) - 3} more" if len(diff) > 3 else "")
        detail = {"set": hide_secrets(diff), "was": hide_secrets({k: cfg.get(k, "(not set)") for k in diff})}
        return await self.change(dev_id, who, f"Changed {keys}", detail, lambda drv, _: drv.apply(text), protect, minutes, new_host)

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
            return {"answered": True, "output": await self.driver(dev).console(command), "pending": self.pending(dev_id)}

    async def reboot(self, dev_id, who):
        if self.pending(dev_id):
            raise DeviceError("Keep or undo the waiting change before rebooting.")
        dev = self.device(dev_id)
        async with self.lock(dev_id):
            await self.driver(dev).reboot()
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
            text = await self.driver(dev).backup()
        new = self.store_backup(dev, text, reason)
        if who:
            self.db.audit(who, "Took a backup" if new else "Took a backup (no difference from the last one)", dev)
        return new

    # ----- background work -----

    async def check(self, dev, limit):
        port = dev["api_port"] if dev["kind"] == "mikrotik" else dev["ssh_port"]
        async with limit:
            start = time.monotonic()
            for attempt in range(2):
                try:
                    _, w = await asyncio.wait_for(asyncio.open_connection(dev["host"], port), 4)
                    w.close()
                    self.up[dev["id"]] = {"up": True, "ms": round(1000 * (time.monotonic() - start)), "at": time.time()}
                    return
                except (OSError, asyncio.TimeoutError):
                    start = time.monotonic()
            seen = self.up.get(dev["id"], {})
            self.up[dev["id"]] = {"up": False, "ms": None, "at": seen.get("at")}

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
            devs = self.db.all("SELECT * FROM devices")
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
        have, limit = {d["host"] for d in self.db.all("SELECT host FROM devices")}, asyncio.Semaphore(100)

        async def probe(ip):
            async with limit:
                banner, api = "", False
                try:
                    r, w = await asyncio.wait_for(asyncio.open_connection(ip, 22), 1.5)
                    try:
                        banner = (await asyncio.wait_for(r.readline(), 2)).decode("latin1").strip()
                    finally:
                        w.close()
                except (OSError, asyncio.TimeoutError, ValueError):
                    pass
                if "dropbear" not in banner:
                    try:
                        _, w = await asyncio.wait_for(asyncio.open_connection(ip, 8728), 1.5)
                        w.close()
                        api = True
                    except (OSError, asyncio.TimeoutError):
                        pass
                kind = "mikrotik" if api or "ROSSSH" in banner else "airos" if "dropbear" in banner else ""
                return {"host": ip, "kind": kind, "api": api, "known": ip in have} if kind else None
        found = await asyncio.gather(*(probe(str(ip)) for ip in (net.hosts() if net.prefixlen < 31 else net)))
        return [f for f in found if f]
