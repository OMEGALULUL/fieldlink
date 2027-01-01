"""setup-cloudflare.py against a stand-in for Cloudflare's API that is strict about order and shape."""
import json, os, re, subprocess, sys, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

SCRIPT = Path(__file__).parent.parent / "setup-cloudflare.py"
HOSTS = ["fieldlink.example.co.za"] + [f"fieldlink-{n}.example.co.za" for n in (1, 2, 3)]
A, Z = "a" * 32, "b" * 32
pytestmark = pytest.mark.skipif(os.name != "posix" or os.geteuid() != 0, reason="the script runs as root")


class Cloud:
    def __init__(self):
        self.apps, self.idps, self.dns, self.tunnels, self.log = {}, [], {}, {}, []
        self.team, self.n, self.break_on, self.unprotected, self.version = "acme.cloudflareaccess.com", 0, None, set(), "1.6.0"

    def covered(self, host):
        return any(d["uri"] == host for a in self.apps.values() for d in a["destinations"])

    def handle(self, method, path, body, auth):
        path, _, query = path.partition("?")
        if path == "/api/state":
            return 200, {"version": self.version}, True
        self.log.append(f"{method} {path}")
        if auth != "Bearer good-token":
            return 403, None, False
        if self.break_on and re.search(self.break_on, f"{method} {path}"):
            return 400, None, False
        q = dict(p.split("=", 1) for p in query.split("&") if p)
        self.n += 1
        new = f"{self.n:032x}"
        acc = f"/accounts/{A}"
        if path == "/zones":
            return 200, [{"id": Z, "account": {"id": A}}] if q["name"] == "example.co.za" else [], False
        if path == acc + "/access/organizations":
            return (200, {"auth_domain": self.team}, False) if self.team else (404, None, False)
        if path == acc + "/access/identity_providers":
            if method == "POST":
                assert body == {"name": "One-time PIN", "type": "onetimepin", "config": {}}
                self.idps.append({"id": new, **body})
                return 200, self.idps[-1], False
            return 200, self.idps, False
        if m := re.fullmatch(acc + r"/access/apps(?:/(\w+))?", path):
            if method in ("POST", "PUT"):
                assert body["type"] == "self_hosted" and body["domain"] in [d["uri"] for d in body["destinations"]] and body["allowed_idps"] == [self.idps[0]["id"]]
                id = m[1] or new
                self.apps[id] = {"id": id, "aud": "aud-" + id, **body}
                return 200, self.apps[id], False
            if method == "DELETE":
                return 200, self.apps.pop(m[1]), False
            return 200, self.apps[m[1]] if m[1] else list(self.apps.values()), False
        if m := re.fullmatch(acc + r"/cfd_tunnel(?:/(\w+))?(/configurations|/token)?", path):
            if method == "POST":
                assert body == {"name": "fieldlink", "config_src": "cloudflare"}
                self.tunnels[new] = {"id": new, "name": "fieldlink", "status": "healthy"}
                return 200, self.tunnels[new], False
            if m[2] == "/configurations":
                assert method == "PUT" and "service" in body["config"]["ingress"][-1] and "hostname" not in body["config"]["ingress"][-1]
                self.tunnels[m[1]]["ingress"] = body["config"]["ingress"]
                return 200, {}, False
            if m[2] == "/token":
                return 200, "secret-tunnel-token", False
            return 200, self.tunnels[m[1]] if m[1] else list(self.tunnels.values()), False
        if m := re.fullmatch(f"/zones/{Z}/dns_records(?:/(\\w+))?", path):
            if method == "GET":
                return 200, [r for r in self.dns.values() if r["name"] == q["name"]], False
            if method == "DELETE":
                return 200, self.dns.pop(m[1]), False
            assert self.covered(body["name"]), "an address went up before its login"
            assert body["proxied"] is True and body["type"] == "CNAME"
            id = m[1] or new
            self.dns[id] = {"id": id, **body}
            return 200, self.dns[id], False
        return 404, None, False


@pytest.fixture
def cloud(tmp_path):
    c = Cloud()

    class H(BaseHTTPRequestHandler):
        def go(self):
            raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
            try:
                code, result, bare = c.handle(self.command, self.path, json.loads(raw) if raw else None, self.headers.get("Authorization"))
            except AssertionError as e:
                code, result, bare = 400, None, False
                c.log.append(f"WRONG {e}")
            out = result if bare else {"success": code == 200, "result": result, "errors": [] if code == 200 else [{"code": 1000 + code, "message": "no good"}]}
            self.send_response(code); self.end_headers(); self.wfile.write(json.dumps(out).encode())
        do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = go

        def log_message(self, *a): pass
    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    c.port, c.root = srv.server_address[1], tmp_path / "root"
    (c.root / "opt/fieldlink").mkdir(parents=True)
    c.settings = c.root / "opt/fieldlink/settings.ini"
    c.settings.write_text(f"; notes\n[fieldlink]\nport = {c.port}\nhttps = no\nwebpage_ports = 8801-8810\ntunnel_webpages = 0\nextra_names =\n")
    b = tmp_path / "bin"; b.mkdir()
    (b / "systemctl").write_text(f"#!/bin/sh\necho \"$*\" >> {tmp_path}/systemctl.log\n")
    (b / "cloudflared").write_text("#!/bin/sh\n")
    # an outsider: no name yet, or the login page, or (when unprotected) the site itself
    (b / "front").write_text(f"""#!{sys.executable}
import json, sys
s = json.load(open("{tmp_path}/seen.json")); h = sys.argv[-1].split("/")[2]
print(s.get(h, "000 "), end="")
""")
    for f in b.iterdir():
        f.chmod(0o755)

    def seen():
        s = {r["name"]: "200 " if r["name"] in c.unprotected else "302 https://acme.cloudflareaccess.com/cdn-cgi/access/login/x" for r in c.dns.values()}
        s["opencode.example.co.za"] = c.opencode
        (tmp_path / "seen.json").write_text(json.dumps(s))
    c.opencode = "200 "
    plain = c.handle

    def watched(*a):
        out = plain(*a)
        seen()
        return out
    c.handle = watched
    seen()

    def run(answers="example.co.za\nme@example.com, Tech@Example.com\nyes\n", token="good-token"):
        home = tmp_path / "home"; home.mkdir(exist_ok=True)
        (home / ".cf-fieldlink").write_text(token + "\n")
        env = {**{k: v for k, v in os.environ.items() if k != "SUDO_USER" and "proxy" not in k.lower()}, "HOME": str(home), "PATH": f"{b}:{os.environ['PATH']}", "FL_ROOT": str(c.root),
               "CF_API": f"http://127.0.0.1:{c.port}", "CF_CURL": str(b / "front"), "CF_TRIES": "2", "CF_WAIT": "0"}
        r = subprocess.run([sys.executable, str(SCRIPT)], input=answers, capture_output=True, text=True, env=env, timeout=60)
        c.kept_token = (home / ".cf-fieldlink").exists()
        assert not [l for l in c.log if l.startswith("WRONG")], c.log
        return r.returncode, r.stdout + r.stderr
    c.run, c.tmp = run, tmp_path
    yield c
    srv.shutdown()


def test_sets_everything_up(cloud):
    code, said = cloud.run()
    assert code == 0, said
    app, tunnel = list(cloud.apps.values())[0], list(cloud.tunnels.values())[0]
    assert [d["uri"] for d in app["destinations"]] == HOSTS
    assert app["policies"][0]["decision"] == "allow" and app["policies"][0]["include"] == [{"email": {"email": e}} for e in ("me@example.com", "tech@example.com")]
    assert [r.get("hostname") for r in tunnel["ingress"]] == HOSTS + [None]
    assert [r["service"] for r in tunnel["ingress"]] == [f"http://127.0.0.1:{cloud.port}", "http://127.0.0.1:8801", "http://127.0.0.1:8802", "http://127.0.0.1:8803", "http_status:404"]
    assert all(r["originRequest"]["access"] == {"required": True, "teamName": "acme", "audTag": [app["aud"]]} for r in tunnel["ingress"][:-1])
    assert {r["name"]: r["content"] for r in cloud.dns.values()} == {h: f"{tunnel['id']}.cfargotunnel.com" for h in HOSTS}
    first = lambda what: next(i for i, l in enumerate(cloud.log) if re.match(what, l))
    assert first("POST .*/access/apps") < first("POST .*/cfd_tunnel") < first("POST .*/dns_records")
    text = cloud.settings.read_text()
    assert text.count("tunnel_webpages") == 1 and "tunnel_webpages = 3\n" in text and "tunnel_needs_access = yes\n" in text and "; notes\n" in text and "extra_names =\n" in text
    secret = cloud.root / "etc/fieldlink-tunnel/token.env"
    assert secret.read_text() == "TUNNEL_TOKEN=secret-tunnel-token\n" and oct(secret.stat().st_mode)[-3:] == "600"
    unit = (cloud.root / "etc/systemd/system/fieldlink-tunnel.service").read_text()
    assert "secret-tunnel-token" not in unit + said and "good-token" not in said and not cloud.kept_token
    assert "cloudflared.service" not in (cloud.tmp / "systemctl.log").read_text()
    assert "https://fieldlink.example.co.za/install" in said and "WARNING: opencode.example.co.za" in said
    # again: nothing doubled, and someone taken off the list is off
    cloud.opencode = "302 https://acme.cloudflareaccess.com/cdn-cgi/access/login/x"
    code, said = cloud.run("example.co.za\nme@example.com\nyes\n")
    assert code == 0 and len(cloud.apps) == 1 and len(cloud.tunnels) == 1 and len(cloud.dns) == 4 and "WARNING" not in said, said
    assert len(list(cloud.apps.values())[0]["policies"][0]["include"]) == 1
    assert (cloud.tmp / "systemctl.log").read_text().count("restart fieldlink\n") == 1, "settings were already right"


def test_takes_the_addresses_away_when_one_is_open(cloud):
    cloud.unprotected = {"fieldlink-2.example.co.za"}
    code, said = cloud.run()
    assert code != 0 and "without asking for a login: fieldlink-2.example.co.za" in said and not cloud.dns and cloud.kept_token, said


@pytest.mark.parametrize("breaks, words", [("POST .*/access/apps", "refused POST"), ("PUT .*/configurations", "refused PUT"), ("POST .*/dns_records", "refused POST")])
def test_a_refusal_leaves_no_address_up(cloud, breaks, words):
    cloud.break_on = breaks
    code, said = cloud.run()
    assert code != 0 and words in said and "no good (1400)" in said and not cloud.dns and "Traceback" not in said, said


def test_stops_before_changing_anything(cloud):
    for answers, token, words in (("example.co.za\nme@example.com\nno\n", "good-token", "Nothing was changed"), ("example.co.za\nnot-an-email\n", "good-token", "Not an email"),
                                  ("other.co.za\n", "good-token", "can't see other.co.za"), ("example.co.za\n", "bad", "missing a permission")):
        code, said = cloud.run(answers, token)
        assert code != 0 and words in said and "Traceback" not in said, said
    cloud.version = "1.4.0"
    assert "needs 1.5.0" in cloud.run()[1]
    cloud.version, cloud.team = "1.6.0", ""
    assert "isn't set up on this account" in cloud.run()[1]
    assert not cloud.apps and not cloud.tunnels and not cloud.dns


def test_leaves_other_peoples_things_alone(cloud):
    cloud.dns["x"] = {"id": "x", "type": "A", "name": "fieldlink-1.example.co.za", "content": "1.2.3.4", "proxied": True}
    code, said = cloud.run()
    assert code != 0 and "already has a A record" in said.replace("an A", "a A") and list(cloud.dns) == ["x"], said
    cloud.dns.clear()
    cloud.apps = {"o": {"id": "o", "name": "Old thing", "type": "self_hosted", "aud": "z", "domain": HOSTS[0], "destinations": [{"type": "public", "uri": HOSTS[0]}], "policies": []}}
    code, said = cloud.run()
    assert code != 0 and "Old thing" in said and list(cloud.apps) == ["o"] and not cloud.dns, said
