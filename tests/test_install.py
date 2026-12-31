"""The phone installs: the APK the server hands out, the iPhone profile and the page around them."""
import asyncio, plistlib, shutil, ssl, struct, subprocess
from pathlib import Path

import aiohttp, pytest
from aiohttp import web

from app import install
from app.common import hash_password
from app.demo import RouterModel
from app.tls import make_context
from app.web import make_app
from tests.sims import RouterWire
from tests.test_fieldlink import add, make, run, tables

JAVA = Path(__file__).parent.parent / "android/src/app/fieldlink/office"
MAIN = """package app.fieldlink.office;
public class Try { public static void main(String[] a) throws Exception {
  if (a[0].equals("ours")) { System.out.println(Hosts.ours(a[1], a[2])); return; }
  if (a[0].equals("read")) { ApkConfig c = ApkConfig.read(a[1]); System.out.println(c == null ? "none" : c.address + " " + c.pin); return; }
  java.net.HttpURLConnection c = (java.net.HttpURLConnection) new java.net.URL(a[1]).openConnection(java.net.Proxy.NO_PROXY); Pin.apply(c, a[2]);
  try { System.out.println(c.getResponseCode()); } catch (javax.net.ssl.SSLException e) { System.out.println("refused"); } } }"""


def quiet(*cmd):
    r = subprocess.run(cmd, capture_output=True, text=True)
    return r.returncode, r.stdout.strip()


@pytest.fixture(scope="module")
def java(tmp_path_factory):
    if not shutil.which("javac"):
        pytest.skip("needs a JDK")
    d = tmp_path_factory.mktemp("java")
    (d / "Try.java").write_text(MAIN)
    assert quiet("javac", "-d", str(d), str(JAVA / "ApkConfig.java"), str(JAVA / "Pin.java"), str(JAVA / "Hosts.java"), str(d / "Try.java"))[0] == 0
    return lambda *a: quiet("java", "-cp", str(d), "app.fieldlink.office.Try", *a)[1]


def test_apk_carries_the_address_and_stays_signed(tmp_path, java):
    for address, pin in (("https://10.20.0.5:8450", "ab" * 32), ("https://fieldlink.office.example", ""), ("https://" + "x" * 5000, "cd" * 32)):
        out = tmp_path / "out.apk"
        out.write_bytes(install.apk_for(address, pin))
        assert java("read", str(out)) == f"{address} {pin}".strip()
        directory = struct.unpack_from("<I", out.read_bytes(), len(out.read_bytes()) - 6)[0]
        assert (struct.unpack_from("<Q", out.read_bytes(), directory - 24)[0] + 8) % 4096 == 0
        if shutil.which("apksigner"):
            code, said = quiet("apksigner", "verify", "--min-sdk-version", "24", "--verbose", "--print-certs", str(out))
            assert code == 0 and "v2 scheme (APK Signature Scheme v2): true" in said and "v3 scheme (APK Signature Scheme v3): true" in said, said
    assert java("read", str(install.APK)) == "none"
    # and the check really checks: touch the program itself and Android would refuse it
    if shutil.which("apksigner"):
        bad = bytearray(install.apk_for("https://a", ""))
        bad[2000] ^= 1
        (tmp_path / "bad.apk").write_bytes(bad)
        assert quiet("apksigner", "verify", "--min-sdk-version", "24", str(tmp_path / "bad.apk"))[0] != 0


def test_app_trusts_only_this_server(tmp_path, java):
    async def go():
        sv = make(tmp_path)
        sv.s.https = True
        r = web.AppRunner(make_app(sv, None, "X")); await r.setup()
        site = web.TCPSite(r, "127.0.0.1", 0, ssl_context=make_context(sv.s)); await site.start()
        url = f"https://127.0.0.1:{site._server.sockets[0].getsockname()[1]}/api/install"
        pin = install.fingerprint(sv.s)
        ask = lambda p: asyncio.to_thread(java, "get", url, p)
        assert len(pin) == 64 and await ask(pin) == "200" and await ask("00" * 32) == "refused" and await ask("") == "refused"
        await r.cleanup()
    run(go())


def test_app_knows_which_hosts_are_ours(java):
    ours = lambda server, host: java("ours", server, host) == "true"
    me = "fieldlink.office.co.za"
    assert ours(me, me) and ours(me, "FieldLink-3.office.co.za") and ours("10.0.0.5", "10.0.0.5")
    for other in ("office.co.za", "fieldlink-x.office.co.za", "fieldlink-1.evil.co.za", "evil.fieldlink-1.office.co.za", "fieldlink-1office.co.za", "fieldlink-.office.co.za", "xfieldlink-1.office.co.za"):
        assert not ours(me, other), other
    assert not ours("10.0.0.5", "10-1.0.0.5")


CF = {"Host": "fieldlink.office.co.za", "Cf-Ray": "8f1", "Cf-Connecting-Ip": "105.1.2.3", "X-Forwarded-Proto": "https"}
IN = {**CF, "Cf-Access-Jwt-Assertion": "proof"}


def test_through_a_cloudflare_tunnel(tmp_path):
    async def go():
        sv = make(tmp_path)
        sv.s.https, sv.s.webpage_ports, sv.s.tunnel_webpages = True, [18821, 18822], 1
        for name in ("tom", "sam"):
            sv.db.run("INSERT INTO users(username,password,role) VALUES(?,?,'tech')", name, hash_password("long-password"))
        port = (await RouterWire(RouterModel(tables())).start()).port
        one, two = add(sv, "mikrotik", port), sv.db.run("INSERT INTO devices(name,host,kind,login_id,api_port) VALUES('b','127.0.0.2','mikrotik',1,?)", port)
        tls = make_context(sv.s)
        r = web.AppRunner(make_app(sv, tls, "X")); await r.setup(); site = web.TCPSite(r, "127.0.0.1", 0, ssl_context=tls); await site.start()
        base = f"https://127.0.0.1:{site._server.sockets[0].getsockname()[1]}"
        got = []

        async def page(req):
            got.append(dict(req.headers))
            return web.Response(text="antenna")
        dapp = web.Application(); dapp.router.add_route("*", "/{p:.*}", page); dr = web.AppRunner(dapp); await dr.setup()
        ds = web.TCPSite(dr, "127.0.0.1", 0); await ds.start(); at = ds._server.sockets[0].getsockname()[1]
        sv.db.run("UPDATE devices SET web_port=?, host='127.0.0.1' WHERE id=?", at, one)
        conn = lambda: aiohttp.ClientSession(connector=aiohttp.TCPConnector(ssl=False), cookie_jar=aiohttp.DummyCookieJar())
        async with conn() as c:
            # without Access in front, nothing opens, not even the login page or the app download
            for path in ("/", "/install", "/api/state", "/fieldlink.apk", "/static/app.js"):
                assert (await c.get(base + path, headers=CF)).status == 403, path
            assert (await c.get(base + "/", headers=IN)).status == 200 and (await c.get(base + "/")).status == 200
            # the phone apps get the public name and trust its real certificate
            info = await (await c.get(base + "/api/install", headers=IN)).json()
            assert info == {"address": "https://fieldlink.office.co.za", "outside": True, "certificate": False, "code": "", "apk": install.APK_VERSION}
            assert b"https://fieldlink.office.co.za\n" in await (await c.get(base + "/fieldlink.apk", headers=IN)).read()
            prof = plistlib.loads(await (await c.get(base + "/fieldlink.mobileconfig", headers=IN)).read())
            assert [p["PayloadType"] for p in prof["PayloadContent"]] == ["com.apple.webClip.managed"]
            assert (await (await c.get(base + "/api/install")).json())["certificate"], "at the office nothing changes"
            # the log and the lockout go by the visitor, not by the tunnel
            H = {"X-FieldLink": "1"}
            login = lambda pw, ip="105.1.2.3": c.post(base + "/api/login", json={"username": "tom", "password": pw}, headers={**IN, **H, "Cf-Connecting-Ip": ip})
            for _ in range(7):
                last = await login("wrong", "41.9.9.9")
            assert last.status == 409
            ok = await login("long-password")
            assert ok.status == 200 and sv.db.one("SELECT detail FROM audit WHERE action='Logged in'")["detail"] == "from 105.1.2.3"
            me = {**IN, **H, "Cookie": ok.headers["Set-Cookie"].split(";")[0]}
            # a device's own page gets a hostname of its own, and only as many as the tunnel has
            lent = await (await c.post(base + f"/api/devices/{one}/webpage", json={}, headers=me)).json()
            assert lent["url"] == "https://fieldlink-1.office.co.za/" and lent["port"] == 18821
            own, page1 = "https://127.0.0.1:18821", {**IN, "Host": "fieldlink-1.office.co.za"}
            assert (await c.get(own + "/", headers={**page1, "Cookie": "CF_Authorization=abc"})).status == 403
            step = await c.get(f"{own}/?fieldlink_ticket={lent['ticket']}", headers=page1, allow_redirects=False)
            cookie = step.headers["Set-Cookie"].split(";")[0]
            assert "SameSite=Lax" in step.headers["Set-Cookie"] and "HttpOnly" in step.headers["Set-Cookie"] and "Secure" in step.headers["Set-Cookie"]
            res = await c.post(own + "/save", data=b"x", headers={**page1, "Cookie": f"{cookie}; CF_Authorization=abc; fl18821_SID=7", "Origin": "https://fieldlink-1.office.co.za", "Referer": "https://fieldlink-1.office.co.za/a"})
            assert await res.text() == "antenna"
            seen = got[-1]
            assert seen["Cookie"] == "SID=7" and seen["Origin"] == f"http://127.0.0.1:{at}" and seen["Referer"] == f"http://127.0.0.1:{at}/a", seen
            assert not [k for k in seen if k.lower().startswith(("cf-", "x-forwarded"))] and "proof" not in str(seen) and "abc" not in str(seen)
            assert (await c.get(own + "/", headers={**page1, "Cookie": cookie, "Cf-Access-Jwt-Assertion": ""})).status == 403
            assert (await c.get(own + "/", headers={**{k: v for k, v in page1.items() if "Jwt" not in k}, "Cookie": cookie})).status == 403
            sam = await c.post(base + "/api/login", json={"username": "sam", "password": "long-password"}, headers={**IN, **H})
            sv.db.run("UPDATE devices SET web_port=?, host='127.0.0.1', api_port=api_port WHERE id=?", at, two)
            full = await c.post(base + f"/api/devices/{two}/webpage", json={}, headers={**IN, **H, "Cookie": sam.headers["Set-Cookie"].split(";")[0]})
            assert full.status == 409 and "in use" in (await full.json())["error"]
            sv.s.tunnel_webpages = 0
            none = await c.post(base + f"/api/devices/{one}/webpage", json={}, headers=me)
            assert none.status == 409 and "tunnel" in (await none.json())["error"]
        await r.cleanup(); await dr.cleanup()
    run(go())


def test_install_page_and_downloads(tmp_path):
    async def go():
        sv = make(tmp_path)
        sv.s.webpage_ports = [18811]
        sv.db.run("INSERT INTO users(username,password,role) VALUES('tom',?,'tech')", hash_password("long-password"))
        id = add(sv, "mikrotik", (await RouterWire(RouterModel(tables())).start()).port)
        sv.store_backup(sv.device(id), "# x\n/ip address\n", "test")
        make_context(sv.s)  # http here, so no certificate yet
        r = web.AppRunner(make_app(sv, None, "X")); await r.setup(); site = web.TCPSite(r, "127.0.0.1", 0); await site.start()
        port = site._server.sockets[0].getsockname()[1]
        base = f"http://127.0.0.1:{port}"
        async with aiohttp.ClientSession(cookie_jar=aiohttp.CookieJar(unsafe=True)) as c, aiohttp.ClientSession(cookie_jar=aiohttp.CookieJar(unsafe=True)) as other:
            assert (await c.get(base + "/install")).status == 200
            info = await (await c.get(base + "/api/install", headers={"Host": "10.9.8.7:8450"})).json()
            assert info == {"address": "http://10.9.8.7:8450", "certificate": False, "code": "", "outside": False, "apk": install.APK_VERSION}
            # "this computer" means nothing to a phone, and a tunnel adds the s
            assert "127.0.0.1" not in (await (await c.get(base + "/api/install")).json())["address"]
            assert (await (await c.get(base + "/api/install", headers={"Host": "links.example.com", "X-Forwarded-Proto": "https"})).json())["address"] == "https://links.example.com"
            assert "<" not in (await (await c.get(base + "/api/install", headers={"Host": 'a"<b>'})).json())["address"]
            apk = await c.get(base + "/fieldlink.apk", headers={"Host": "10.9.8.7:8450"})
            assert apk.headers["Content-Type"] == "application/vnd.android.package-archive" and b"http://10.9.8.7:8450\n" in await apk.read()
            assert (await c.get(base + "/install-qr.svg")).headers["Content-Type"].startswith("image/svg")
            # backups as real downloads, for techs only
            assert (await c.get(base + "/api/backups/1/file")).status == 401
            await c.post(base + "/api/login", json={"username": "tom", "password": "long-password"}, headers={"X-FieldLink": "1"})
            f = await c.get(base + "/api/backups/1/file")
            assert await f.text() == "# x\n/ip address\n" and "attachment" in f.headers["Content-Disposition"] and ".rsc" in f.headers["Content-Disposition"]
            # a device's own page opened from an iPhone home screen app: no login cookie there, only the ticket
            got = []

            async def page(req):
                got.append(dict(req.headers))
                return web.Response(text="antenna")
            dapp = web.Application(); dapp.router.add_route("*", "/{p:.*}", page); dr = web.AppRunner(dapp); await dr.setup()
            ds = web.TCPSite(dr, "127.0.0.1", 0); await ds.start()
            sv.db.run("UPDATE devices SET web_port=?", ds._server.sockets[0].getsockname()[1])
            lent = await (await c.post(base + f"/api/devices/{id}/webpage", json={}, headers={"X-FieldLink": "1"})).json()
            own, t = f"http://127.0.0.1:{lent['port']}", lent["ticket"]
            assert (await other.get(own + "/")).status == 403 and (await other.get(own + "/?fieldlink_ticket=wrong")).status == 403
            assert await (await other.get(f"{own}/?fieldlink_ticket={t}")).text() == "antenna"
            assert await (await other.get(own + "/more")).text() == "antenna"
            assert not any("flpass" in str(h) or t in str(h) for h in got), "neither may reach the device"
            async with aiohttp.ClientSession() as third:
                assert (await third.get(f"{own}/?fieldlink_ticket={t}")).status == 403, "a ticket works once"
            await c.post(base + "/api/logout", json={}, headers={"X-FieldLink": "1"})
            assert (await other.get(own + "/")).status == 403
            await dr.cleanup()
        await r.cleanup()
    run(go())


def test_iphone_profile(tmp_path):
    sv = make(tmp_path)
    one = plistlib.loads(install.iphone_profile(sv.s, "https://links.example.com"))
    assert [p["PayloadType"] for p in one["PayloadContent"]] == ["com.apple.webClip.managed"] and one["PayloadContent"][0]["URL"] == "https://links.example.com/"
    sv.s.https = True
    make_context(sv.s)
    two = plistlib.loads(install.iphone_profile(sv.s, "https://10.0.0.5:8450"))
    icon, ca = two["PayloadContent"]
    assert icon["FullScreen"] and icon["Icon"][:4] == b"\x89PNG" and ca["PayloadType"] == "com.apple.security.root"
    from cryptography import x509
    assert x509.load_der_x509_certificate(ca["PayloadContent"]).extensions.get_extension_for_class(x509.BasicConstraints).value.ca
    assert two == plistlib.loads(install.iphone_profile(sv.s, "https://10.0.0.5:8450")), "installing again replaces, not duplicates"


def test_app_version_is_the_same_everywhere():
    """Phones are told to update by comparing these, so they must not drift apart."""
    import re
    manifest = (Path(__file__).parent.parent / "android/AndroidManifest.xml").read_text()
    assert int(re.search(r'versionCode="(\d+)"', manifest)[1]) == install.APK_VERSION
    if shutil.which("aapt"):
        assert f"versionCode='{install.APK_VERSION}'" in quiet("aapt", "dump", "badging", str(install.APK))[1], "rebuild it with android/build.sh"
