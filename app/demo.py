"""Pretend antennas for --demo. The router model is also what the tests run behind a real API socket."""
import asyncio, copy, random, re, time

from .airos import AirOS, digest, duration, parse_cfg
from .common import DeviceTimeout, hash_password
from .routeros import RouterOS, Trap


class RouterModel:
    """Just enough RouterOS: tables, settings, backups, a scheduler that really fires, and reboots."""
    SINGLE = {"/system/resource", "/system/identity", "/ip/dns", "/system/ntp/client", "/system/routerboard"}

    def __init__(self, tables, boot=6):
        self.t, self.files, self.boot, self.down_until, self.jobs, self.n, self.reboots = tables, {}, boot, 0, {}, 100, 0
        for path, rows in self.t.items():
            if path not in self.SINGLE:
                for r in rows:
                    r.setdefault(".id", self.next_id())
        self.t.setdefault("/system/scheduler", [])
        self.t.setdefault("/file", [])

    def next_id(self):
        self.n += 1
        return f"*{self.n:X}"

    @property
    def down(self):
        return time.time() < self.down_until

    def reboot(self):
        self.reboots += 1
        self.down_until = time.time() + self.boot

    def load(self, name):
        if name not in self.files:
            raise Trap("The router said: no such file")
        keep = self.t["/file"]
        self.t = copy.deepcopy(self.files[name])
        self.t["/file"] = keep
        for j in self.jobs.values():
            j.cancel()
        self.jobs = {}
        self.reboot()

    async def _fire(self, row, secs):
        await asyncio.sleep(secs)
        self.jobs.pop(row[".id"], None)
        if m := re.search(r'backup load name="([^"]+)"', row["on-event"]):
            self.load(m[1])

    async def call(self, command, attrs, queries=None):
        if self.down:
            raise DeviceTimeout("The router stopped answering.")
        path, _, verb = command.rpartition("/")
        if command == "/system/backup/save":
            self.files[attrs["name"]] = copy.deepcopy(self.t)
            self.t["/file"].append({".id": self.next_id(), "name": attrs["name"] + ".backup", "type": "backup"})
            return []
        if command == "/system/backup/load":
            self.load(attrs["name"])
            raise DeviceTimeout("The router stopped answering.")
        if command == "/system/reboot":
            self.reboot()
            raise DeviceTimeout("The router stopped answering.")
        if path not in self.t:
            raise Trap("The router said: no such command prefix")
        rows = self.t[path]
        if verb == "print":
            for r in rows:
                if path == "/interface/wireless/registration-table":
                    r["signal-strength"] = f"{r['_s'] + random.choice([-1, 0, 0, 0, 1])}dBm@6Mbps"
            out = [{k: v for k, v in r.items() if not k.startswith("_")} for r in rows]
            return [r for r in out if all(r.get(k) == v for k, v in (queries or {}).items())]
        if verb == "add":
            row = {".id": self.next_id(), "disabled": "false", **attrs}
            rows.append(row)
            if path == "/system/scheduler":
                self.jobs[row[".id"]] = asyncio.create_task(self._fire(row, int(attrs["interval"].rstrip("s"))))
            return []
        if path in self.SINGLE:
            rows[0].update(attrs)
            return []
        row = next((r for r in rows if r[".id"] == attrs.get(".id")), None)
        if row is None:
            raise Trap("The router said: no such item")
        if verb == "set":
            new = {k: v for k, v in attrs.items() if k != ".id"}
            if path == "/ip/address" and "address" in new and not re.fullmatch(r"\d+(\.\d+){3}(/\d+)?", new["address"]):
                raise Trap("The router said: value of address expects ip address")
            row.update({k: {"yes": "true", "no": "false"}.get(v, v) for k, v in new.items()})
        elif verb == "remove":
            rows.remove(row)
            if job := self.jobs.pop(row[".id"], None):
                job.cancel()
        elif verb in ("enable", "disable"):
            row["disabled"] = "true" if verb == "disable" else "false"
        else:
            raise Trap("The router said: no such command")
        return []


def router(name, model, version, ip, peers, role="ap-bridge", ssid="Demo-Backhaul", freq="5745"):
    return {
        "/system/resource": [{"board-name": model, "version": version, "uptime": "3w2d14h", "cpu-load": "11", "total-memory": "134217728", "free-memory": "88080384"}],
        "/system/identity": [{"name": name}],
        "/ip/dns": [{"servers": "10.20.0.1", "allow-remote-requests": "false", "cache-size": "2048"}],
        "/interface": [{"name": "ether1", "type": "ether", "running": "true", "disabled": "false", "mtu": "1500", "comment": "To switch"},
                       {"name": "ether2", "type": "ether", "running": "false", "disabled": "false", "mtu": "1500"},
                       {"name": "wlan1", "type": "wlan", "running": "true", "disabled": "false", "mtu": "1500"},
                       {"name": "bridge1", "type": "bridge", "running": "true", "disabled": "false", "mtu": "1500"}],
        "/interface/wireless": [{"name": "wlan1", "mode": role, "ssid": ssid, "frequency": freq, "band": "5ghz-n/ac", "channel-width": "20/40mhz-Ce",
                                 "tx-power-mode": "default", "security-profile": "backhaul", "hide-ssid": "false", "disabled": "false", "running": "true"}],
        "/interface/wireless/registration-table": [{"radio-name": n, "interface": "wlan1", "mac-address": m, "_s": s, "signal-strength": f"{s}dBm@6Mbps",
                                                    "signal-strength-ch0": str(s - 2), "signal-strength-ch1": str(s - 4), "tx-signal-strength": str(s - 1),
                                                    "signal-to-noise": str(s + 104), "tx-ccq": str(q), "tx-rate": "270Mbps-40MHz/2S/SGI", "rx-rate": "243Mbps-40MHz/2S",
                                                    "distance": d, "uptime": "4d11h"} for n, m, s, q, d in peers],
        "/interface/wireless/security-profiles": [{"name": "backhaul", "mode": "dynamic-keys", "authentication-types": "wpa2-psk", "wpa2-pre-shared-key": "demo-key-only"}],
        "/interface/bridge": [{"name": "bridge1", "protocol-mode": "rstp", "disabled": "false", "running": "true"}],
        "/interface/bridge/port": [{"interface": "ether1", "bridge": "bridge1", "disabled": "false"}, {"interface": "wlan1", "bridge": "bridge1", "disabled": "false"}],
        "/interface/vlan": [{"name": "vlan-clients", "vlan-id": "200", "interface": "bridge1", "disabled": "false", "running": "true"}],
        "/ip/address": [{"address": f"{ip}/24", "network": ip.rsplit(".", 1)[0] + ".0", "interface": "bridge1", "disabled": "false", "dynamic": "false", "comment": "Management"},
                        {"address": "172.16.40.1/22", "network": "172.16.40.0", "interface": "vlan-clients", "disabled": "false", "dynamic": "false"}],
        "/ip/route": [{"dst-address": "0.0.0.0/0", "gateway": ip.rsplit(".", 1)[0] + ".1", "distance": "1", "active": "true", "disabled": "false", "static": "true"}],
        "/ip/firewall/filter": [{"chain": "input", "action": "accept", "connection-state": "established,related", "disabled": "false", "comment": "Established"},
                                {"chain": "input", "action": "accept", "src-address": "10.20.0.0/16", "disabled": "false", "comment": "Management"},
                                {"chain": "input", "action": "drop", "in-interface": "vlan-clients", "disabled": "false", "comment": "Clients to router"}],
        "/ip/firewall/nat": [{"chain": "srcnat", "action": "masquerade", "out-interface": "bridge1", "disabled": "false"}],
        "/ppp/secret": [{"name": "client-0112", "password": "demo-only", "service": "pppoe", "profile": "10M", "disabled": "false"}],
        "/ppp/active": [], "/ip/dhcp-server/lease": [], "/ip/arp": [], "/queue/simple": [{"name": "client-0112", "target": "172.16.40.12/32", "max-limit": "10M/10M", "disabled": "false"}],
        "/log": [{"time": "13:02:11", "topics": "wireless,info", "message": f"{peers[0][1]}@wlan1: connected, signal strength {peers[0][2]}"}],
    }


class DemoRouter(RouterOS):
    model = None

    async def talk(self, command, attrs=None, queries=None, timeout=15):
        await asyncio.sleep(random.uniform(.05, .2))
        self.used = time.monotonic()
        return await self.model.call(command, attrs or {}, queries), {}

    async def console(self, command):
        if self.model.down:
            raise DeviceTimeout("The device stopped answering.")
        c = command.strip().lstrip("/")
        if c.startswith("export"):
            t = self.model.t
            return f"# demo export\n/system identity\nset name=\"{t['/system/identity'][0]['name']}\"\n/ip address\n" + "".join(
                f"add address={a['address']} interface={a['interface']}\n" for a in t["/ip/address"])
        if c.startswith("ping"):
            return "  SEQ HOST            SIZE TTL TIME\n" + "".join(f"    {i} {c.split()[1].removeprefix('address='):<15}   56  64 {random.randint(1, 6)}ms\n" for i in range(4)) + "    sent=4 received=4 packet-loss=0%"
        path, _, verb = ("/" + re.sub(r"\s+", "/", c)).rpartition("/")
        if verb == "print" and path in self.model.t:
            return "\n".join(f"{i:>2}  " + " ".join(f"{k}={v}" for k, v in r.items() if k != ".id") for i, r in enumerate(await self.rows(path)))
        return "Demo device: only print, export and ping work here."

    def drop(self):
        pass


class AirModel:
    def __init__(self, cfg, platform, version, signal, quality, distance, ap, peers=()):
        self.cfg, self.platform, self.version, self.signal, self.quality = cfg, platform, version, signal, quality
        self.distance, self.ap, self.peers, self.saved, self.job, self.down_until = distance, ap, peers, {}, None, 0

    @property
    def down(self):
        return time.time() < self.down_until


class DemoAirOS(AirOS):
    model = None

    def _alive(self):
        self.ssh.used = time.monotonic()
        if self.model.down:
            raise DeviceTimeout("The connection to the device dropped.")

    async def _probe(self, full):
        await asyncio.sleep(random.uniform(.05, .2))
        self._alive()
        m, c = self.model, parse_cfg(self.model.cfg)
        jig = lambda s: s + random.choice([-1, 0, 0, 1])
        info = {"deviceName": c["resolv.host.1.name"], "platform": m.platform, "firmwareVersion": m.version, "wlanOpmode": "ap" if m.ap else "sta",
                "freq": c["radio.1.freq"], "essid": c["wireless.1.ssid"], "uptime": "1043220", "lanSpeed": "100Mbps-Full", "distance": str(m.distance)}
        sta = [{"name": n, "mac": mac, "signal": jig(s), "noisefloor": -97, "ccq": q, "tx": 130, "rx": 117, "distance": d, "uptime": 402110}
               for n, mac, s, q, d in m.peers]
        if not m.ap:
            info.update(signal=str(jig(m.signal)), noise="-96", ccq=str(m.quality * 10), wlanTxRate="130", wlanRxRate="104", apMac="02:15:6D:4A:10:01")
        return info, sta, ["", "", m.version, "", "", "MemTotal: 62000 kB\nMemFree: 27000 kB"]

    async def read_config(self):
        self._alive()
        return self.model.cfg

    async def arm(self, token, seconds, again=False):
        self._alive()
        m = self.model
        if not again:
            m.saved[token] = m.cfg
        if m.job:
            m.job.cancel()

        async def fire():
            await asyncio.sleep(seconds)
            m.job = None
            self._back(token)
        m.job = asyncio.create_task(fire())

    def _back(self, token):
        self.model.cfg, self.model.down_until = self.model.saved.pop(token), time.time() + 8

    async def apply(self, text):
        self._alive()
        self.model.cfg, self.model.down_until = text, time.time() + 3

    async def keep(self, token):
        self._alive()
        if not self.model.job:
            return False
        self.model.job.cancel()
        self.model.job = None
        self.model.saved.pop(token, None)
        return True

    async def undo(self, token):
        self._alive()
        if self.model.job:
            self.model.job.cancel()
            self.model.job = None
            self._back(token)

    async def reboot(self):
        self._alive()
        self.model.down_until = time.time() + 8

    async def console(self, command):
        self._alive()
        if command.startswith("ping"):
            return f"PING {command.split()[-1]}: 56 data bytes\n" + "".join(f"64 bytes: seq={i} ttl=64 time={random.uniform(1, 5):.1f} ms\n" for i in range(4))
        if "system.cfg" in command:
            return self.model.cfg
        if command == "uptime":
            return f" up {duration(1043220)}, load average: 0.08, 0.05, 0.01"
        return "Demo device: only ping, uptime and cat /tmp/system.cfg work here."

    def drop(self):
        pass


def aircfg(name, ssid, ip, freq, power, mode, width="40"):
    psk = ("aaa.1.ssid={0}\naaa.1.wpa.psk=demo-key-only" if mode == "master" else
           "wpasupplicant.profile.1.network.1.ssid={0}\nwpasupplicant.profile.1.network.1.psk=demo-key-only").format(ssid)
    return f"""{psk}
netconf.1.devname=eth0
netconf.1.ip=0.0.0.0
netconf.2.devname=ath0
netconf.2.ip=0.0.0.0
netconf.3.devname=br0
netconf.3.ip={ip}
netconf.3.netmask=255.255.255.0
netconf.status=enabled
radio.1.chanbw={width}
radio.1.countrycode=710
radio.1.devname=ath0
radio.1.freq={freq}
radio.1.mode={mode}
radio.1.txpower={power}
resolv.host.1.name={name}
resolv.nameserver.1.ip=10.20.0.1
resolv.nameserver.2.ip=
route.1.gateway={ip.rsplit('.', 1)[0]}.1
sshd.status=enabled
wireless.1.ap=
wireless.1.devname=ath0
wireless.1.ssid={ssid}
"""


def install(sv):
    db, v = sv.db, sv.vault
    db.run("INSERT INTO users(username,password,role) VALUES('demo',?,'admin')", hash_password("demo-password"))
    login = db.run("INSERT INTO logins(name,username,password) VALUES('Standard antennas','demo',?)", v.lock("demo-only"))
    models = {}

    def add(name, host, kind, site, model, notes=""):
        id = db.run("INSERT INTO devices(name,host,kind,site,login_id,notes) VALUES(?,?,?,?,?,?)", name, host, kind, site, login, notes)
        models[id] = model
    P = lambda *a: a

    def pretend(dev):
        """Whatever address is typed in the demo turns into a pretend antenna."""
        if dev["kind"] == "airos":
            return AirModel(aircfg(f"Antenna at {dev['host']}", "Demo-North", dev["host"] if dev["host"][:1].isdigit() else "10.20.9.77", "0", "21", "managed"),
                            "Demo dish M5", "v6.3.11", -67, 90, 4100, False)
        return RouterModel(router(f"Router at {dev['host']}", "Demo router 5-port", "7.16.2 (stable)", "10.20.9.78", [P("Ridge sector", "02:0C:42:11:40:02", -64, 91, "6")]))
    add("Ridge backhaul", "10.20.1.10", "mikrotik", "Ridge tower", RouterModel(router(
        "Ridge backhaul", "Demo 5 GHz AC", "7.16.2 (stable)", "10.20.1.10", [P("Silo backhaul", "02:0C:42:11:20:0A", -58, 94, "12")])))
    add("Ridge sector north", "10.20.1.21", "airos", "Ridge tower", AirModel(
        aircfg("Ridge sector north", "Demo-North", "10.20.1.21", "5805", "24", "master"), "Demo sector M5", "v6.3.11", 0, 0, 0, True,
        [P("Farm 12", "02:15:6D:4A:22:01", -61, 97, 3400), P("Farm 9 dam wall", "02:15:6D:4A:22:07", -74, 71, 8100), P("School", "02:15:6D:4A:22:0C", -66, 92, 5200)]),
        "Climb with two people. Gate code is with dispatch.")
    add("Ridge router", "10.20.1.1", "mikrotik", "Ridge tower", RouterModel(router(
        "Ridge router", "Demo router 5-port", "6.49.17 (long-term)", "10.20.1.1", [P("Office link", "02:0C:42:11:30:02", -63, 88, "21")], "station-bridge", "Demo-Core", "5180")))
    add("Silo backhaul", "10.20.2.10", "mikrotik", "Grain silo", RouterModel(router(
        "Silo backhaul", "Demo 5 GHz AC", "7.16.2 (stable)", "10.20.2.10", [P("Ridge backhaul", "02:0C:42:11:20:01", -59, 93, "12")], "station-bridge")))
    add("Silo sector", "10.20.2.21", "airos", "Grain silo", AirModel(
        aircfg("Silo sector", "Demo-Silo", "10.20.2.21", "5745", "22", "master"), "Demo prism AC", "v8.7.11", 0, 0, 0, True,
        [P("Workshop", "02:15:6D:4A:31:05", -69, 84, 1900)]))
    add("Farm 9 dam wall", "10.20.9.12", "airos", "Clients", AirModel(
        aircfg("Farm 9 dam wall", "Demo-North", "10.20.9.12", "0", "23", "managed"), "Demo dish M5", "v6.3.11", -74, 71, 8100, False))
    away = AirModel(aircfg("Quarry office", "Demo-North", "203.0.113.40", "0", "23", "managed"), "Demo dish AC", "v8.7.11", -63, 95, 2700, False)
    add("Quarry office", "", "airos", "Clients", away)
    db.run("UPDATE devices SET public_host='203.0.113.40' WHERE name='Quarry office'")
    down = AirModel(aircfg("School", "Demo-North", "10.20.9.31", "0", "23", "managed"), "Demo dish M5", "v6.3.11", -66, 92, 5200, False)
    down.down_until = time.time() + 10**9
    add("School", "10.20.9.31", "airos", "Clients", down)

    def make(cls):
        def f(dev, *a):
            d = cls(dev, *a)
            d.model = models.get(dev["id"])
            if d.model is None:
                d.model = models[dev["id"]] = pretend(dev)
            return d
        return f

    async def detect(host, kind, ssh_port, api_port, public, allow_plain):
        await asyncio.sleep(.8)
        return {"kind": kind or ("mikrotik" if host[-1:] in "13579" else "airos"), "api_port": 8729, "api_tls": 1}

    async def check(dev, limit, tries=2):
        m = models.get(dev["id"])
        ok = not (m and m.down)
        sv.up[dev["id"]] = {"up": ok, "ms": random.randint(2, 19) if ok else None, "at": time.time() if ok else time.time() - 7400}
    sv.factories = {"mikrotik": make(DemoRouter), "airos": make(DemoAirOS)}
    sv.check, sv.detect, sv.s.check_every = check, detect, 5
