#!/usr/bin/env python3
"""Opens FieldLink to phones on any network, through a Cloudflare tunnel with an email login in front.

    sudo python3 setup-cloudflare.py

Run it on the FieldLink server. It makes a tunnel of its own, so tunnels that already run here aren't touched.
The email login is made first, so the address is never open. Running it again repairs or updates what it made.

It needs a Cloudflare API token (My Profile > API Tokens > Create Token > Custom token) with:
    Account  Cloudflare Tunnel                                       Edit
    Account  Access: Apps and Policies                               Edit
    Account  Access: Organizations, Identity Providers, and Groups   Edit
    Zone     DNS                                                     Edit
    Zone     Zone                                                    Read
"""
import getpass, json, os, pwd, re, shutil, ssl, subprocess, sys, time, urllib.error, urllib.request
from pathlib import Path

API = os.environ.get("CF_API", "https://api.cloudflare.com/client/v4")
ROOT = Path(os.environ.get("FL_ROOT", "/"))  # only the tests change this
SETTINGS, UNIT = ROOT / "opt/fieldlink/settings.ini", ROOT / "etc/systemd/system/fieldlink-tunnel.service"
CONF = ROOT / "etc/fieldlink-tunnel"
NAME, PAGES = "fieldlink", 3
made_dns = []


class Stop(Exception):
    pass


def call(method, path, body=None, missing_ok=False):
    req = urllib.request.Request(API + path, method=method, data=None if body is None else json.dumps(body).encode(),
                                 headers={"Authorization": "Bearer " + call.token, "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=40) as r:
            out = json.load(r)
    except urllib.error.HTTPError as e:
        try:
            out = json.load(e)
        except ValueError:
            out = {}
        if e.code == 404 and missing_ok:
            return None
        why = "; ".join(f"{x.get('message')} ({x.get('code')})" for x in out.get("errors") or []) or f"answer {e.code}"
        hint = "\nThe token is missing a permission, or isn't for this domain. The list is at the top of this script." if e.code in (401, 403) else ""
        raise Stop(f"Cloudflare refused {method} {re.sub('[0-9a-f]{32}', '...', path)}: {why}{hint}")
    except (urllib.error.URLError, TimeoutError) as e:
        raise Stop(f"Cloudflare can't be reached: {getattr(e, 'reason', e)}")
    if not out.get("success", True):
        raise Stop("Cloudflare said: " + json.dumps(out.get("errors")))
    return out.get("result")


def everything(path):
    """All pages of a list."""
    out, page = [], 1
    while True:
        got = call("GET", f"{path}{'&' if '?' in path else '?'}per_page=50&page={page}") or []
        out += got
        if len(got) < 50:
            return out
        page += 1


def ask(text, default=""):
    return input(f"{text}{f' [{default}]' if default else ''}: ").strip() or default


def read_token():
    home = Path(pwd.getpwnam(os.environ["SUDO_USER"]).pw_dir) if os.environ.get("SUDO_USER") else Path.home()
    for f in (home / ".cf-fieldlink", Path.home() / ".cf-fieldlink"):
        if f.exists() and f.read_text().strip():
            print(f"Using the token in {f}")
            return f.read_text().strip(), f
    return getpass.getpass("Paste the Cloudflare API token (nothing shows): ").strip(), None


def check_fieldlink():
    loose = ssl.create_default_context()
    loose.check_hostname, loose.verify_mode = False, ssl.CERT_NONE  # its own certificate, on this same machine
    port = re.search(r"^port\s*=\s*(\d+)", SETTINGS.read_text(), re.M) if SETTINGS.exists() else None
    if not port:
        raise Stop("FieldLink isn't installed in /opt/fieldlink on this computer. Run this on the FieldLink server.")
    way = "http" if re.search(r"^https\s*=\s*(no|off|false|0)", SETTINGS.read_text(), re.M | re.I) else "https"
    try:
        with urllib.request.urlopen(f"{way}://127.0.0.1:{port[1]}/api/state", timeout=10, **({"context": loose} if way == "https" else {})) as r:
            version = json.load(r)["version"]
    except (OSError, ValueError, KeyError) as e:
        raise Stop(f"FieldLink isn't answering on port {port[1]} ({e}). Check: systemctl status fieldlink")
    if tuple(int(n) for n in version.split(".")[:2]) < (1, 5):
        raise Stop(f"This server runs FieldLink {version}. The tunnel needs 1.5.0 or newer. Run deploy.sh first.")
    pages = re.search(r"^webpage_ports\s*=\s*(\d+)", SETTINGS.read_text(), re.M)
    return version, way, int(port[1]), int(pages[1]) if pages else 8801


def set_settings():
    """Same file, same order; only these two lines. True when something changed."""
    old = new = SETTINGS.read_text()
    for key, value in (("tunnel_webpages", str(PAGES)), ("tunnel_needs_access", "yes")):
        new = re.sub(rf"^{key}\s*=.*\n?", "", new, flags=re.M)
        new = re.sub(r"^(\[fieldlink\][^\n]*\n)", rf"\g<1>{key} = {value}\n", new, count=1, flags=re.M)
    same = lambda t: {k: v for k, v in re.findall(r"^(tunnel_\w+)\s*=\s*(\S+)", t, re.M)}
    if same(old) == same(new):
        return False
    SETTINGS.write_text(new)
    return True


def protect(account, hosts, emails):
    team = (call("GET", f"/accounts/{account}/access/organizations", missing_ok=True) or {}).get("auth_domain", "")
    if not team:
        raise Stop("Cloudflare Zero Trust isn't set up on this account yet. Open one.dash.cloudflare.com once, pick a team name and the free plan, then run this again.")
    idps = everything(f"/accounts/{account}/access/identity_providers")
    pin = next((i for i in idps if i["type"] == "onetimepin"), None) or call(
        "POST", f"/accounts/{account}/access/identity_providers", {"name": "One-time PIN", "type": "onetimepin", "config": {}})
    body = {"name": "FieldLink", "type": "self_hosted", "domain": hosts[0], "destinations": [{"type": "public", "uri": h} for h in hosts],
            "session_duration": "168h", "allowed_idps": [pin["id"]], "app_launcher_visible": False,
            "policies": [{"name": "FieldLink techs", "decision": "allow", "precedence": 1, "include": [{"email": {"email": e}} for e in emails]}]}
    covers = lambda a: {a.get("domain")} | set(a.get("self_hosted_domains") or []) | {d.get("uri") for d in a.get("destinations") or []}
    mine = [a for a in everything(f"/accounts/{account}/access/apps") if a.get("type") == "self_hosted" and covers(a) & set(hosts)]
    other = [a["name"] for a in mine if a.get("name") != "FieldLink"]
    if other:
        raise Stop(f"The Access application \"{other[0]}\" already covers one of these addresses. Remove that address from it, then run this again.")
    if mine:
        app = call("PUT", f"/accounts/{account}/access/apps/{mine[0]['id']}", body)
        for extra in mine[1:]:
            call("DELETE", f"/accounts/{account}/access/apps/{extra['id']}")
    else:
        app = call("POST", f"/accounts/{account}/access/apps", body)
    # Believe what Cloudflare stored, not what was sent.
    app = call("GET", f"/accounts/{account}/access/apps/{app['id']}")
    missing = set(hosts) - covers(app)
    if missing:
        raise Stop("Cloudflare saved the login without these addresses: " + ", ".join(sorted(missing)))
    allowed = {i.get("email", {}).get("email", "").lower() for p in app.get("policies") or [] if p.get("decision") == "allow" for i in p.get("include") or []}
    if any(p.get("decision") in ("bypass", "non_identity") for p in app.get("policies") or []) or allowed != {e.lower() for e in emails}:
        raise Stop("The list of people who may log in isn't what was asked for. Check the FieldLink application under Access > Applications.")
    return team, app["aud"]


def make_tunnel(account, hosts, services, team, aud):
    found = [t for t in everything(f"/accounts/{account}/cfd_tunnel?is_deleted=false&name={NAME}") if t["name"] == NAME]
    tunnel = found[0] if found else call("POST", f"/accounts/{account}/cfd_tunnel", {"name": NAME, "config_src": "cloudflare"})
    origin = {"noTLSVerify": True, "access": {"required": True, "teamName": team.split(".")[0], "audTag": [aud]}}
    rules = [{"hostname": h, "service": s, "originRequest": origin} for h, s in zip(hosts, services)]
    call("PUT", f"/accounts/{account}/cfd_tunnel/{tunnel['id']}/configurations", {"config": {"ingress": rules + [{"service": "http_status:404"}]}})
    return tunnel["id"], call("GET", f"/accounts/{account}/cfd_tunnel/{tunnel['id']}/token")


def start_service(token):
    program = shutil.which("cloudflared")
    CONF.mkdir(parents=True, exist_ok=True)
    os.chmod(CONF, 0o700)
    secret = CONF / "token.env"
    with os.fdopen(os.open(secret, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
        f.write(f"TUNNEL_TOKEN={token}\n")
    (CONF / "config.yml").write_text("# Kept apart from other tunnels on this server. The routes live in Cloudflare.\nno-autoupdate: true\n")
    UNIT.parent.mkdir(parents=True, exist_ok=True)
    UNIT.write_text(f"""[Unit]
Description=Cloudflare tunnel for FieldLink
After=network-online.target fieldlink.service
Wants=network-online.target
[Service]
EnvironmentFile={secret}
ExecStart={program} tunnel --config {CONF / 'config.yml'} --no-autoupdate run
Restart=always
RestartSec=5
NoNewPrivileges=yes
ProtectHome=yes
PrivateTmp=yes
[Install]
WantedBy=multi-user.target
""")
    for c in (["daemon-reload"], ["enable", "--quiet", "fieldlink-tunnel"], ["restart", "fieldlink-tunnel"]):
        subprocess.run(["systemctl", *c], check=True)


def wait_for_tunnel(account, tunnel):
    for _ in range(30):
        if (call("GET", f"/accounts/{account}/cfd_tunnel/{tunnel}") or {}).get("status") == "healthy":
            return
        time.sleep(2)
    raise Stop("The tunnel didn't connect. See why with: journalctl -u fieldlink-tunnel -n 30")


def point_dns(zone, hosts, tunnel):
    target, plan = f"{tunnel}.cfargotunnel.com", []
    for h in hosts:  # look at all of them before changing any
        have = call("GET", f"/zones/{zone}/dns_records?name={h}") or []
        foreign = [r for r in have if not (r["type"] == "CNAME" and r["content"].endswith(".cfargotunnel.com"))]
        if foreign:
            raise Stop(f"{h} already has a {foreign[0]['type']} record for something else. Remove it in Cloudflare DNS first, if it isn't needed.")
        plan.append((h, have[0] if have else None))
    for h, have in plan:
        body = {"type": "CNAME", "name": h, "content": target, "proxied": True, "ttl": 1, "comment": "FieldLink"}
        if not have:
            made_dns.append((zone, call("POST", f"/zones/{zone}/dns_records", body)["id"], h))
        elif have["content"] != target or not have.get("proxied"):
            call("PATCH", f"/zones/{zone}/dns_records/{have['id']}", body)


def front_door(host):
    """Where an outsider without a login ends up. Asks a public name server, because the office one may still remember 'no such name'."""
    out = subprocess.run([*os.environ.get("CF_CURL", "curl --doh-url https://1.1.1.1/dns-query").split(), "-sS", "-o", "/dev/null", "-m", "15",
                          "-w", "%{http_code} %{redirect_url}", f"https://{host}/"], capture_output=True, text=True)
    return out.stdout.strip() or out.stderr.strip()


def guarded(answer):
    return bool(re.match(r"30\d https://[\w.-]+\.cloudflareaccess\.com/", answer))


def main():
    if os.geteuid():
        raise Stop("Run it with sudo:  sudo python3 setup-cloudflare.py")
    if not shutil.which("cloudflared"):
        raise Stop("cloudflared isn't installed on this server.")
    version, way, port, first = check_fieldlink()
    print(f"FieldLink {version} is running.\n")
    call.token, token_file = read_token()
    if not call.token:
        raise Stop("No token given.")
    domain = ask("Domain", "skybre.co.za").lower()
    zone = next(iter(call("GET", f"/zones?name={domain}") or []), None)
    if not zone:
        raise Stop(f"This token can't see {domain}. Check its Zone Resources.")
    account = zone["account"]["id"]
    hosts = [f"{NAME}.{domain}"] + [f"{NAME}-{n}.{domain}" for n in range(1, PAGES + 1)]
    emails = list(dict.fromkeys(e for e in re.split(r"[\s,;]+", ask("Emails that may log in, with commas between").lower()) if e))
    wrong = [e for e in emails if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[a-z]{2,}", e)]
    if wrong or not emails:
        raise Stop(f"Not an email address: {', '.join(wrong) or '(nothing typed)'}")
    services = [f"{way}://127.0.0.1:{port}"] + [f"{way}://127.0.0.1:{first + n}" for n in range(PAGES)]
    print("\nThis will make:")
    for h, s in zip(hosts, services):
        print(f"  https://{h}  ->  {s}")
    print("  Only these people can get in, with a code sent by email:\n    " + "\n    ".join(emails))
    if ask("\nGo ahead? (yes/no)", "yes").lower() not in ("y", "yes"):
        raise Stop("Nothing was changed.")

    if set_settings():
        subprocess.run(["systemctl", "restart", "fieldlink"], check=True)
    print("\n1. Email login in front of the addresses...", end=" ", flush=True)
    team, aud = protect(account, hosts, emails)
    print("done")
    print("2. Tunnel...", end=" ", flush=True)
    tunnel, token = make_tunnel(account, hosts, services, team, aud)
    start_service(token)
    wait_for_tunnel(account, tunnel)
    print("connected")
    print("3. Addresses...", end=" ", flush=True)
    point_dns(zone["id"], hosts, tunnel)
    print("done")
    print("4. Checking from outside (can take a minute or two)...", flush=True)
    left, answers = list(hosts), {}
    for _ in range(int(os.environ.get("CF_TRIES", "30"))):
        answers.update({h: front_door(h) for h in left})
        left = [h for h in left if not guarded(answers[h])]
        if not left:
            break
        time.sleep(float(os.environ.get("CF_WAIT", "5")))
    for h in hosts:
        print(f"   {'ok  ' if h not in left else 'NOT '} {h}{'' if h not in left else '  ' + answers[h]}")
    opened = [h for h in left if re.match(r"[2-5]\d\d\b", answers[h])]  # it answers, but not with the login
    if opened:
        raise Stop("These answered without asking for a login: " + ", ".join(opened))
    made_dns.clear()
    if left:
        print("\nThe addresses without 'ok' don't answer yet. New names can take a few minutes. Run this again to check.")
    other = front_door(f"opencode.{domain}")
    if re.match(r"[2-5]\d\d\b", other) and not guarded(other):
        print(f"\nWARNING: opencode.{domain} answers without a Cloudflare login. It can control this server, so protect it the same way.")
    if token_file:
        token_file.unlink()
        print(f"\nDeleted {token_file}. Delete the token in Cloudflare too: My Profile > API Tokens.")
    print(f"\nOn each phone, open:  https://{hosts[0]}/install")


if __name__ == "__main__":
    try:
        main()
    except (Stop, subprocess.CalledProcessError, KeyboardInterrupt, EOFError) as e:
        for zone, id, host in made_dns:  # never leave an address up that isn't known to be protected
            try:
                call("DELETE", f"/zones/{zone}/dns_records/{id}")
                print(f"\nTook {host} away again.", end="")
            except Stop:
                print(f"\nCouldn't remove {host}. Delete it in Cloudflare DNS yourself.", end="")
        sys.exit(f"\n\nSTOPPED: {e or 'cancelled'}")
