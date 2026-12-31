"""Turns raw device readings into events and plain advice. No network here, so it is easy to test."""
import re

KINDS = (  # first match wins
    ("power", re.compile(r"without proper shutdown|router rebooted|rebooted|voltage|power (cut|fail|loss)|syslogd started|watchdog", re.I)),
    ("ppp", re.compile(r"\bppp|pppoe|pppd|\bLCP\b|\bCHAP\b|\bPAP\b|l2tp|sstp|pptp", re.I)),
    ("port", re.compile(r"\b(eth|ether|sfp|lan)[\w.-]*\b.*\b(link|carrier|up|down)\b", re.I)),
    ("wireless", re.compile(r"\bwlan|\bwifi|\bath\d|\bra\d|wireless|hostapd|wpa_supplicant|w60g|associat|deauth", re.I)),
    ("port", re.compile(r"loop.*(detect|protect)|^interface\b.*\blink (up|down)", re.I)),
)
BAD = re.compile(r"link down|\bdown\b|disconnect|disassoc|deauth|terminat|hangup|lost|fail|reject|time ?out|timed out|no response|not responding|"
                 r"without proper shutdown|loop|logged out|excessive|extensive", re.I)
PPP_DROP = re.compile(r": disconnected|connection terminated|modem hangup", re.I)
PPP_AUTH = re.compile(r"auth\w* (fail|reject)|fail\w* to auth|authentication failed|wrong password|user .* (not found|unknown)|bad (username|password)|CHAP .*fail|PAP .*fail", re.I)
CLIENT = re.compile(r"<(?:pppoe|l2tp|pptp|sstp|ovpn)-(.+?)>: disconnected", re.I)


def event(text, topics="", time=""):
    """One log line as an event, or None when it says nothing about drops."""
    about = f"{topics} {text}"
    kind = next((k for k, rx in KINDS if rx.search(about)), None)
    return {"time": time, "kind": kind, "bad": bool(BAD.search(text)), "text": text[:300]} if kind else None


def seconds(text) -> int:
    """RouterOS durations such as 3w2d14h5m3s."""
    unit = {"w": 604800, "d": 86400, "h": 3600, "m": 60, "s": 1}
    return sum(int(n) * unit[u] for n, u in re.findall(r"(\d+)([wdhms])(?!s)", str(text or "")))


def ago(sec) -> str:
    sec = int(sec)
    for size, name in ((86400, "day"), (3600, "hour"), (60, "minute")):
        if sec >= size:
            n = sec // size
            return f"{n} {name}{'s' if n > 1 else ''}"
    return "less than a minute"


def times(n) -> str:
    return "once" if n == 1 else "twice" if n == 2 else f"{n} times"


def findings(h, outages=(), now=0.0, together=0) -> list[dict]:
    """What a senior tech would point at first. Worst first."""
    out, events = [], h["events"]
    add = lambda level, title, advice: out.append({"level": level, "title": title, "advice": advice})
    up_for = h["uptime"]

    # power and restarts
    last_boot = next((e["text"].lower() for e in events if re.search("reboot|shutdown", e["text"], re.I) and e["kind"] == "power"), "")
    lost_power = "without proper shutdown" in last_boot
    if lost_power:
        add("bad" if up_for < 86400 else "fair", f"It lost power {ago(up_for)} ago", "The last restart wasn't a clean one. Check the PoE injector, the plug and the site's power or battery.")
    elif up_for and up_for < 3600:
        add("fair", f"It restarted {ago(up_for)} ago", "If nobody restarted it, suspect power: check the PoE injector, the cable and the site's supply.")

    # cable
    for p in h["ports"]:
        if p["off"] or not p["wired"]:
            continue
        if p["up"] and p["mbps"] and (p["mbps"] <= 10 or p["half"]):
            add("bad", f"{p['name']} only links at {p['mbps']} Mbps{' half duplex' if p['half'] else ''}", "Almost always a damaged cable, a bad crimp or water in a plug. Remake both ends, then try another cable.")
        per_day = p["drops"] / max(up_for / 86400, 1) if p["drops"] else 0
        if p["drops"] and p["drops"] >= 3 and per_day >= 1:
            last = f" Last drop: {p['last_down']}." if p["last_down"] else ""
            add("bad" if per_day >= 10 else "fair", f"{p['name']} dropped {times(p['drops'])}{' since the restart' if p['since_boot'] else ' in the log'}",
                f"Check the cable, the crimps and the PoE. A device being unplugged or restarted at the other end counts too.{last}")
        if p["errors"] and p["errors"] >= 100 and p["errors"] > (p["packets"] or 0) / 10000:
            add("fair", f"{p['name']} is receiving damaged data ({p['errors']} errors)", "Points to the cable, interference along its route, or a plug. Watch if the number climbs while you move the cable.")

    # PPP
    for c in h["ppp"]["clients"]:
        mine = [e["text"] for e in events if e["kind"] == "ppp" and (c["name"] in e["text"] or c["name"] == "PPPoE")]
        if c["off"]:
            continue
        if not c["up"]:
            if any(PPP_AUTH.search(t) for t in mine[:12]):
                add("bad", f"{c['name']} is refused: wrong username or password", "Check the PPPoE username and password here, and that the account is active on the PPPoE server.")
            else:
                add("bad", f"{c['name']} isn't connected", "If the wireless link is fine, the PPPoE server isn't answering. Check the path to it, then try Reconnect.")
        if c["drops"] and c["drops"] >= 3:
            add("fair", f"{c['name']} dropped {times(c['drops'])}", "Compare the times below with the wireless and ethernet drops. If they match, fix that link first.")
    noisy = [c for c in h["ppp"]["dropped"] if c["drops"] >= 5]
    if noisy:
        add("fair", f"{len(noisy)} PPP client{'s keep' if len(noisy) > 1 else ' keeps'} dropping", "Most drops: " + ", ".join(f"{c['name']} ({c['drops']})" for c in noisy[:4]) + ". Check those clients' signal and cable.")

    # wireless
    if h["radio"] and not h["links"]:
        add("bad", "No wireless link", "Check that the other side is on, then its network name, password and frequency. If those match, re-aim.")
    for l in h["links"][:40]:
        s, name = l["signal"], l["name"] or "The link"
        if s is None:
            continue
        if s < -75:
            add("bad" if s < -80 else "fair", f"{name} is weak at {s:.0f} dBm", "Re-aim the antenna, and look for trees or buildings in the path. Rain makes a weak link drop.")
        elif s > -35:
            add("fair", f"{name} is too strong at {s:.0f} dBm", "Lower the transmit power. Too much signal distorts and slows the link.")
        elif l["quality"] is not None and 0 < l["quality"] < 60:
            add("fair", f"{name} has good signal but poor quality ({l['quality']:.0f}%)", "That is usually interference. Scan for a cleaner frequency.")
        c = l["chains"]
        if len(c) > 1 and max(c) - min(c) >= 10:
            add("fair", f"{name}: one polarity is {max(c) - min(c):.0f} dB weaker", "Check for water or a loose connector on one chain, and that both antennas stand the same way up.")
    air = sum(1 for e in events if e["kind"] == "wireless" and e["bad"])
    if air >= 5:
        add("fair", f"Wireless clients or the link dropped {times(air)} in the log", "See the times below. Many at once points to this side; the same one each time points to that client.")

    # contact with the office
    day = [o for o in outages if (o["until"] or now) > now - 86400]
    if len(day) >= 2:
        add("fair", f"The office lost contact {times(len(day))} in 24 hours",
            "Other devices at this site dropped at the same time, so look at the site's power or backhaul first." if together else
            "Only this device dropped, so look at the device, its cable and its own link.")

    order = {"bad": 0, "fair": 1}
    out.sort(key=lambda f: order[f["level"]])
    if not out:
        note = " Its own log starts again at every restart, so older drops won't show there." if up_for and up_for < 172800 else ""
        out = [{"level": "good", "title": "Nothing stands out", "advice": "Ports, PPP, signal and uptime look normal right now." + note}]
    return out[:12]
