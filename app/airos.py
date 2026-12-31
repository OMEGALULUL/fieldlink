"""Ubiquiti airMAX driver: airOS 6 (M series) and airOS 8 (AC series) over SSH."""
import hashlib, ipaddress, json, re, time

from . import diagnose
from .common import DeviceError
from .sshlink import SSHLink

CFG = "/tmp/system.cfg"
APPLY = "/usr/etc/rc.d/rc.softrestart"
SAVE = "{ cfgmtd -w -p /etc/ || cfgmtd -f /tmp/system.cfg -w; }"


def parse_cfg(text) -> dict:
    out = {}
    for line in text.splitlines():
        k, eq, v = line.partition("=")
        if eq and k.strip() and not k.startswith("#"):
            out[k.strip()] = v
    return out


def edit_cfg(text, values: dict) -> str:
    left, out = dict(values), []
    for line in text.splitlines():
        k = line.partition("=")[0].strip()
        out.append(f"{k}={left.pop(k)}" if k in left else line)
    out += [f"{k}={v}" for k, v in left.items()]
    return "\n".join(out) + "\n"


def digest(text) -> str:
    return hashlib.sha256(text.replace("\r\n", "\n").strip().encode()).hexdigest()


def cfg_changes(old, new) -> dict:
    a, b = parse_cfg(old), parse_cfg(new)
    return {k: b.get(k, "(removed)") for k in {**a, **b} if a.get(k) != b.get(k)}


def fields(cfg: dict) -> list[dict]:
    """The settings techs change most, taken from whatever this antenna's config really contains."""
    out = []

    def add(group, label, keys, kind="text", hint="", unit=""):
        keys = [k for k in keys if k in cfg]
        if keys:
            out.append({"group": group, "label": label, "keys": keys, "value": cfg[keys[0]], "type": kind, "hint": hint, "unit": unit})

    ap = any(cfg.get(f"radio.1.mode", "").lower().startswith(m) for m in ("master", "ap"))
    add("Wireless", "Network name (SSID)", ["wireless.1.ssid", "aaa.1.ssid", "wpasupplicant.profile.1.network.1.ssid"])
    add("Wireless", "Wireless password", ["aaa.1.wpa.psk", "wpasupplicant.profile.1.network.1.psk"], "secret")
    add("Wireless", "Frequency", ["radio.1.freq"], "number",
        "0 means automatic." if ap else "A station follows its access point, so change this on the access point side.", "MHz")
    add("Wireless", "Transmit power", ["radio.1.txpower"], "number", "Stay within the legal limit for your band and antenna.", "dBm")
    add("Wireless", "Lock to access point MAC", ["wireless.1.ap"])
    for n in range(1, 13):
        if cfg.get(f"netconf.{n}.ip") not in (None, "", "0.0.0.0"):
            dev = cfg.get(f"netconf.{n}.devname", f"interface {n}")
            hint = "FieldLink follows the antenna to its new address."
            add("Network", f"IP address on {dev}", [f"netconf.{n}.ip"], "ip", hint)
            add("Network", f"Netmask on {dev}", [f"netconf.{n}.netmask"], "ip")
    add("Network", "Gateway", ["route.1.gateway"], "ip")
    add("Network", "DNS server 1", ["resolv.nameserver.1.ip"], "ip")
    add("Network", "DNS server 2", ["resolv.nameserver.2.ip"], "ip")
    add("Network", "PPPoE username", ["ppp.1.name"])
    add("Network", "PPPoE password", ["ppp.1.password"], "secret")
    add("Device", "Device name", ["resolv.host.1.name"])
    return out


def check_values(cfg, values):
    known = {k: f for f in fields(cfg) for k in f["keys"]}
    for k, v in values.items():
        f = known.get(k)
        if not f:
            raise DeviceError(f"{k} can only be changed in the full config.")
        if re.search(r"[\r\n\0]", v):
            raise DeviceError(f"{f['label']} can't contain line breaks.")
        if f["type"] == "ip" and v:
            try:
                ipaddress.IPv4Address(v)
            except ValueError:
                raise DeviceError(f"{f['label']}: {v} isn't a valid address.")
        if f["type"] == "number" and not re.fullmatch(r"-?\d{1,5}", v):
            raise DeviceError(f"{f['label']} must be a whole number.")
        if f["label"] == "Wireless password" and v and not 8 <= len(v) <= 64:
            raise DeviceError("The wireless password must be 8 to 63 characters.")


def num(v):
    try:
        return float(v)
    except (TypeError, ValueError):
        return None


def duration(sec):
    sec = int(num(sec) or 0)
    d, h, m = sec // 86400, sec % 86400 // 3600, sec % 3600 // 60
    return f"{d}d {h}h" if d else f"{h}h {m}m" if h else f"{m}m"


def read_health(text, info, cfg, links) -> dict:
    """Makes sense of what _health_text collected. Older firmware leaves some of it out."""
    part = (text.split("@@@") + [""] * 6)[:6]
    net = {}
    for line in part[1].splitlines():
        name, colon, rest = line.partition(":")
        n = rest.split()
        if colon and len(n) >= 12:
            net[name.strip()] = {"packets": int(n[1]), "errors": int(n[2]) + int(n[10])}
    line_state = {f[0]: f for f in (l.strip().split("|") for l in part[2].splitlines()) if len(f) == 5}
    log_lines = [l for l in part[4].strip().splitlines() if l.strip()]
    events = []
    for l in reversed(log_lines or part[5].strip().splitlines()):
        m = re.match(r"([A-Z][a-z]{2}\s+\d+ [\d:]{8})\s+(?:\S+\s+(?=\S+: ))?(.*)", l)  # "Dec 31 08:12:33 host process: text"
        if e := diagnose.event(m[2] if m else l.strip(), "", m[1] if m else ""):
            events.append(e)
    lan = info.get("lanSpeed", "")
    ports = []
    for name in sorted(net):
        if not re.fullmatch(r"eth\d+|ath\d+|ra\d+", name):
            continue
        wired, state = name.startswith("eth"), line_state.get(name, [name, "", "", "", ""])
        gone = [e for e in events if e["kind"] == "port" and re.search(rf"\b{name}\b.*(link down|down|no carrier)", e["text"], re.I)]
        speed = int(num(state[2]) or 0) or (int(m[1]) if wired and name == "eth0" and (m := re.match(r"(\d+)", lan)) else 0)
        ports.append({"name": name, "wired": wired, "up": state[1] == "1" if state[1] else bool(speed), "off": False, "restart": False,
                      "mbps": speed if wired and speed > 0 else None, "half": wired and "half" in (state[3] or lan).lower(),
                      "drops": int(state[4]) // 2 if state[4].isdigit() else len(gone), "since_boot": state[4].isdigit(),
                      "last_down": gone[0]["time"] if gone else "", "last_up": "", **net[name]})
    clients = []
    if cfg.get("ppp.status") == "enabled" or "ppp0" in net or cfg.get("ppp.1.status") == "enabled":
        gone, addr = [e for e in events if e["kind"] == "ppp" and diagnose.PPP_DROP.search(e["text"])], re.search(r"inet addr:([\d.]+)", part[3])
        clients.append({"name": "PPPoE", "up": "ppp0" in net and bool(addr), "off": False, "drops": len(gone), "last_down": gone[0]["time"] if gone else "",
                        "last_up": "", "restart": False, "state": "", "uptime": "", "address": addr[1] if addr else ""})
    up = part[0].split()
    return {"uptime": int(num(up[0]) or 0) if up else 0, "power": [], "gateway": cfg.get("route.1.gateway", ""), "ports": ports,
            "ppp": {"clients": clients, "dropped": []}, "events": events[:150], "links": links, "radio": True, "log_off": not log_lines}


class AirOS:
    kind = "airos"

    def __init__(self, dev, username, password, on_new_key=None):
        self.ssh = SSHLink(dev["host"], dev["ssh_port"], username, password, dev["host_key"], on_new_key)

    @property
    def used(self):
        return self.ssh.used

    # ----- status -----

    async def _probe(self, full):
        cmd = "mca-status 2>/dev/null || ubntbox mca-status 2>/dev/null; echo; echo @@@; wstalist 2>/dev/null || ubntbox wstalist 2>/dev/null"
        if full:
            cmd += "; echo; echo @@@; cat /etc/version; echo @@@; cat /etc/board.info 2>/dev/null; echo @@@; cat /proc/loadavg; echo @@@; cat /proc/meminfo"
        parts = (await self.ssh.run(cmd, timeout=15))[1].split("@@@")
        parts += [""] * (6 - len(parts))
        info = {}
        for i, line in enumerate(parts[0].strip().splitlines()):
            for piece in (line.split(",") if i == 0 else [line]):
                k, eq, v = piece.partition("=")
                if eq:
                    info[k.strip()] = v.strip()
        try:
            sta = json.loads(parts[1].strip() or "[]")
            sta = sta if isinstance(sta, list) else []
        except ValueError:
            sta = []
        return info, sta, parts

    def _links(self, info, sta):
        out = []
        for s in sta:
            remote = s.get("remote") if isinstance(s.get("remote"), dict) else {}
            chains = [num(c) for c in (s.get("chainrssi") or []) if num(c)]
            sig = num(s.get("signal"))
            quality = num(s.get("ccq"))
            out.append({"name": s.get("name") or remote.get("hostname") or s.get("mac", ""), "mac": s.get("mac", ""), "interface": s.get("lastip", ""),
                        "signal": sig, "remote_signal": num(remote.get("signal")), "noise": num(s.get("noisefloor")),
                        "quality": quality / 10 if quality and quality > 100 else quality,
                        "tx": f"{s['tx']} Mbps" if num(s.get("tx")) else "", "rx": f"{s['rx']} Mbps" if num(s.get("rx")) else "",
                        "distance": f"{num(s['distance']) / 1000:.1f} km" if num(s.get("distance")) else "",
                        "uptime": duration(s.get("uptime")), "chains": chains if all(c < 0 for c in chains) else []})
        if not out and num(info.get("signal")):
            ccq = num(info.get("ccq"))
            out.append({"name": info.get("apMac") or info.get("essid", ""), "mac": info.get("apMac", ""), "interface": "",
                        "signal": num(info["signal"]), "noise": num(info.get("noise")),
                        "quality": ccq / 10 if ccq and ccq > 100 else ccq,
                        "tx": f"{info['wlanTxRate']} Mbps" if num(info.get("wlanTxRate")) else "",
                        "rx": f"{info['wlanRxRate']} Mbps" if num(info.get("wlanRxRate")) else "",
                        "distance": f"{num(info['distance']) / 1000:.1f} km" if num(info.get("distance")) else "", "uptime": "", "chains": []})
        return out

    async def links(self):
        info, sta, _ = await self._probe(False)
        return self._links(info, sta)

    async def status(self):
        info, sta, p = await self._probe(True)
        cfg = parse_cfg(await self.read_config())
        board, mem = parse_cfg(p[3]), {m[1]: int(m[2]) for m in re.finditer(r"(\w+):\s+(\d+)", p[5])}
        mode = info.get("wlanOpmode", "")
        lan = info.get("lanSpeed", "")
        return {"name": info.get("deviceName") or cfg.get("resolv.host.1.name", ""), "model": info.get("platform") or board.get("board.name", ""),
                "version": "airOS " + (p[2].strip() or info.get("firmwareVersion", "")), "uptime": duration(info.get("uptime")) if info.get("uptime") else "",
                "cpu": None, "memory": round(100 * (mem["MemTotal"] - mem.get("MemFree", 0)) / mem["MemTotal"]) if mem.get("MemTotal") else None,
                "radios": [{"name": cfg.get("radio.1.devname", "wireless"), "mode": {"sta": "station", "ap": "access point"}.get(mode, mode),
                            "ssid": info.get("essid") or cfg.get("wireless.1.ssid", ""), "frequency": info.get("freq") or cfg.get("radio.1.freq", ""),
                            "width": info.get("chanbw") or cfg.get("radio.1.chanbw", "")}],
                "links": self._links(info, sta),
                "ports": [{"name": f"LAN {lan}".strip(), "up": "unplug" not in lan.lower() and lan not in ("", "0"), "off": False}] if lan else []}

    # ----- troubleshooting -----

    async def _health_text(self):
        return (await self.ssh.run(
            "cat /proc/uptime; echo @@@; cat /proc/net/dev; echo @@@; for d in /sys/class/net/*; do echo \"${d##*/}|$(cat $d/carrier 2>/dev/null)|"
            "$(cat $d/speed 2>/dev/null)|$(cat $d/duplex 2>/dev/null)|$(cat $d/carrier_changes 2>/dev/null)\"; done; echo @@@; "
            "ifconfig ppp0 2>/dev/null; echo @@@; tail -n 400 /var/log/messages 2>/dev/null || logread 2>/dev/null; echo @@@; dmesg 2>/dev/null | tail -n 80", timeout=20))[1]

    async def health(self):
        info, sta, _ = await self._probe(False)
        cfg = parse_cfg(await self.read_config())
        return read_health(await self._health_text(), info, cfg, self._links(info, sta))

    async def ping(self, address):
        text = (await self.ssh.run(f"ping -c 5 -w 12 {address}", timeout=25))[1]  # the address was checked before it got here
        m, t = re.search(r"(\d+) packets transmitted, (\d+)", text), re.search(r"= [\d.]+/([\d.]+)/([\d.]+)", text)
        if not m:
            raise DeviceError(f"The antenna couldn't ping {address}: {text.strip()[:120] or 'no answer'}")
        return {"sent": int(m[1]), "received": int(m[2]), "average": num(t[1]) if t else None, "worst": num(t[2]) if t else None}

    # ----- config -----

    async def read_config(self):
        code, text = await self.ssh.run(f"cat {CFG}")
        if code or "=" not in text:
            raise DeviceError("The antenna's config couldn't be read. Is this an airMAX (airOS) device?")
        return text

    async def upload(self, path, text):
        await self.ssh.run(f"cat > {path}", stdin=text)
        if (await self.ssh.run(f"cat {path}"))[1] != text:
            raise DeviceError("The new config didn't arrive intact, so nothing was changed. Try again.")

    # ----- the safety net -----
    # A timer on the antenna puts the old config back and reboots unless "Keep" arrives first.
    # Moving the marker file is atomic, so keep and undo can never both win.

    def _restore(self, token):
        return f"cp /tmp/fl-{token}.old {CFG} && {SAVE}; reboot"

    async def arm(self, token, seconds, again=False):
        if (await self.ssh.run(f"[ -f {APPLY} ]"))[0]:
            raise DeviceError("This firmware can't apply settings without a reboot, so auto-undo won't work here. Turn it off to continue.")
        if again and (await self.ssh.run(f"ls /tmp/fl-{token}.wait.*"))[0]:
            raise DeviceError("The antenna has already undone the earlier change. Reload and try again.")
        old, mark = f"/tmp/fl-{token}.old", f"/tmp/fl-{token}.wait.{int(time.time() * 1000)}"
        first = "" if again else f"cp {CFG} {old} && "
        cmd = (f"O=$(ls /tmp/fl-{token}.wait.* 2>/dev/null); {first}[ -s {old} ] && touch {mark} && "
               f"{{ (trap '' HUP; sleep {int(seconds)}; mv {mark} /tmp/fl-{token}.undone 2>/dev/null && {{ {self._restore(token)}; }}) "
               f"</dev/null >/dev/null 2>&1 & }} && [ -f {mark} ] && {{ [ -z \"$O\" ] || rm -f $O; }} && echo ARMED")
        _, out = await self.ssh.run(cmd)
        if "ARMED" not in out:
            raise DeviceError("The undo timer didn't start, so nothing was changed.")

    async def apply(self, text):
        """Put a new config live. The link may drop while it takes effect."""
        await self.upload("/tmp/fl-new.cfg", text)
        code, out = await self.ssh.run(f"cp {CFG} /tmp/fl-prev.cfg && cp /tmp/fl-new.cfg {CFG} && {SAVE} && echo SAVED || "
                                       f"{{ cp /tmp/fl-prev.cfg {CFG}; echo FAILED; }}", timeout=40)
        if "SAVED" not in out:
            raise DeviceError("The antenna couldn't save the new config, so nothing was changed.")
        await self.ssh.run(f"rm -f /tmp/fl-new.cfg /tmp/fl-prev.cfg; (trap '' HUP; sleep 1; if [ -f {APPLY} ]; then {APPLY} save; else reboot; fi) "
                           "</dev/null >/dev/null 2>&1 &")
        self.drop()

    async def keep(self, token) -> bool:
        _, out = await self.ssh.run(f"K=; for M in /tmp/fl-{token}.wait.*; do [ -f $M ] && mv $M /tmp/fl-{token}.kept && K=1; done; "
                                    f"[ -n \"$K\" ] && rm -f /tmp/fl-{token}.* && echo KEPT")
        return "KEPT" in out

    async def undo(self, token):
        _, out = await self.ssh.run(f"for M in /tmp/fl-{token}.wait.*; do [ -f $M ] && mv $M /tmp/fl-{token}.undone && echo UNDOING && "
                                    f"{{ (trap '' HUP; sleep 1; {self._restore(token)}) </dev/null >/dev/null 2>&1 & }}; done; :")
        self.drop()
        if "UNDOING" not in out:
            raise DeviceError("The antenna had already gone back to its old settings, or the change was kept.")

    async def reboot(self):
        await self.ssh.run("(trap '' HUP; sleep 1; reboot) </dev/null >/dev/null 2>&1 &")
        self.drop()

    async def console(self, command):
        return (await self.ssh.run(command, timeout=45))[1]

    async def backup(self):
        return await self.read_config()

    def drop(self):
        self.ssh.drop()
