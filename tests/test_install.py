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
    assert quiet("javac", "-d", str(d), str(JAVA / "ApkConfig.java"), str(JAVA / "Pin.java"), str(d / "Try.java"))[0] == 0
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
            assert info == {"address": "http://10.9.8.7:8450", "certificate": False, "code": ""}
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
