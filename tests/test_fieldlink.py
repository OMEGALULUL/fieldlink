"""python -m pytest tests"""
import asyncio, shutil, sys, time
from pathlib import Path

import aiohttp, pytest
from aiohttp import web

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from app import service as service_mod
from app.airos import edit_cfg, parse_cfg
from app.common import DB, DeviceError, Settings, Vault, hash_password, hide_in_text
from app.demo import RouterModel, aircfg, router
from app.routeros import encode_length, read_length
from app.service import Service, is_risky
from app.tls import make_context
from app.web import make_app
from tests.sims import AirBox, RouterWire

SHELLS = [("sh",)] + ([("busybox", "ash")] if shutil.which("busybox") else [])


@pytest.fixture(autouse=True)
def fast(monkeypatch):
    monkeypatch.setattr(service_mod, "MINUTE", 1)  # "2 minutes" takes 2 seconds here


def make(tmp_path):
    s = Settings(data=tmp_path / "data", https=False)
    sv = Service(s, DB(s.data / "f.db"), Vault(s.data / "secret.key"))
    for name, user in (("mt", "admin"), ("ub", "ubnt")):
        sv.db.run("INSERT INTO logins(name,username,password) VALUES(?,?,?)", name, user, sv.vault.lock("pw"))
    return sv


def add(sv, kind, port, host="127.0.0.1"):
    return sv.db.run("INSERT INTO devices(name,host,kind,login_id,ssh_port,api_port) VALUES(?,?,?,?,?,?)", kind, host, kind, 1 if kind == "mikrotik" else 2, port, port)


def tables():
    return router("R1", "Board", "7.16", "127.0.0.1", [("Far", "02:00:00:00:00:01", -58, 94, "12")])


async def until(fn, secs=8):
    end = time.time() + secs
    while time.time() < end:
        if fn():
            return True
        await asyncio.sleep(.05)
    return False


def run(coro):
    return asyncio.run(coro)


def test_length_encoding():
    async def go():
        for n in (0, 1, 127, 128, 16383, 16384, 2097151, 2097152, 268435455, 268435456):
            r = asyncio.StreamReader()
            r.feed_data(encode_length(n))
            assert await read_length(r) == n
    run(go())


@pytest.mark.parametrize("old", [False, True])
def test_router_status_and_login(tmp_path, old):
    async def go():
        sv, w = make(tmp_path), await RouterWire(RouterModel(tables()), old_login=old).start()
        st = await sv.driver(sv.device(add(sv, "mikrotik", w.port))).status()
        assert st["name"] == "R1" and -61 <= st["links"][0]["signal"] <= -55 and st["links"][0]["noise"] is not None
        w.pw = "different"
        sv.forget_all()
        with pytest.raises(DeviceError, match="refused the login"):
            await sv.driver(sv.device(1)).status()
    run(go())


def test_router_keep(tmp_path):
    async def go():
        sv, m = make(tmp_path), RouterModel(tables(), boot=.3)
        id = add(sv, "mikrotik", (await RouterWire(m).start()).port)
        item = m.t["/interface/wireless"][0][".id"]
        r = await sv.menu_write(id, "sam", "/interface/wireless", "set", item, {"frequency": "5800"}, True, 2)
        assert r["pending"] and len(m.t["/system/scheduler"]) == 1
        r2 = await sv.menu_write(id, "sam", "/interface/wireless", "set", item, {"ssid": "New"}, True, 3)
        assert r2["pending"]["token"] == r["pending"]["token"] and len(m.t["/system/scheduler"]) == 1, "second change joins the first"
        await sv.keep(id, "sam")
        await asyncio.sleep(3.3)
        assert m.reboots == 0 and m.t["/interface/wireless"][0]["frequency"] == "5800" and not m.t["/system/scheduler"] and not m.t["/file"]
        log = sv.db.all("SELECT * FROM audit")
        assert '"was": {"frequency": "5745"}' in log[0]["detail"]
    run(go())


def test_router_undoes_itself_and_address_follows(tmp_path):
    async def go():
        sv, m = make(tmp_path), RouterModel(tables(), boot=.3)
        id = add(sv, "mikrotik", (await RouterWire(m).start()).port)
        addr = m.t["/ip/address"][0][".id"]
        r = await sv.menu_write(id, "sam", "/ip/address", "set", addr, {"address": "127.0.0.9/24"}, True, 2)
        assert sv.device(id)["host"] == "127.0.0.9" and r["pending"]["old_host"] == "127.0.0.1"
        assert await until(lambda: m.reboots == 1)
        assert m.t["/ip/address"][0]["address"] == "127.0.0.1/24"
        await asyncio.sleep(.1)
        sv.db.run("UPDATE pending SET deadline=?", time.time() - 6)
        await sv.tidy_once()
        assert sv.device(id)["host"] == "127.0.0.1" and not sv.pending(id)
    run(go())


def test_router_refused_change_leaves_no_timer(tmp_path):
    async def go():
        sv, m = make(tmp_path), RouterModel(tables(), boot=.3)
        id = add(sv, "mikrotik", (await RouterWire(m).start()).port)
        with pytest.raises(DeviceError, match="expects ip address"):
            await sv.menu_write(id, "sam", "/ip/address", "set", m.t["/ip/address"][1][".id"], {"address": "nonsense"}, True, 2)
        assert not m.t["/system/scheduler"] and not sv.pending(id)
        await sv.menu_write(id, "sam", "/ip/address", "add", "", {"address": "10.1.1.1/24", "interface": "ether1"}, True, 2)
        await sv.undo(id, "sam")
        assert await until(lambda: m.reboots == 1) and len(m.t["/ip/address"]) == 2
    run(go())


@pytest.mark.parametrize("shell", SHELLS, ids=lambda s: s[0])
def test_airos_keep_undo_and_timeout(tmp_path, shell):
    async def go():
        sv, first = make(tmp_path), aircfg("Farm 9", "Test", "10.9.9.9", "5805", "20", "managed")
        box = await AirBox(tmp_path / "box", first, shell).start()
        id = add(sv, "airos", box.port)
        st = await sv.driver(sv.device(id)).status()
        assert st["links"][0]["signal"] == -61 and st["links"][0]["quality"] == 99.1 and st["name"] == "Farm 9" and st["memory"]
        assert sv.device(id)["host_key"].startswith("SHA256:")

        async def change(v, minutes=2):
            return await sv.config_write(id, "sam", (await sv.config(id))["digest"], {"radio.1.txpower": v}, None, True, minutes)
        # keep
        await change("17")
        assert parse_cfg(box.cfg())["radio.1.txpower"] == "17" and box.cfg() == box.cfg("flash.cfg")
        assert await until(lambda: box.lines("restarts") == ["save"])
        await change("18", 3)
        await sv.keep(id, "sam")
        await asyncio.sleep(3.4)
        assert not box.lines("reboots") and parse_cfg(box.cfg())["radio.1.txpower"] == "18" and not list((box.root / "tmp").glob("fl-*"))
        # nobody answers: goes back to before the FIRST change of the batch
        await change("5")
        await change("6")
        assert await until(lambda: box.lines("reboots") == ["x"])
        assert parse_cfg(box.cfg())["radio.1.txpower"] == "18" and parse_cfg(box.cfg("flash.cfg"))["radio.1.txpower"] == "18"
        with pytest.raises(DeviceError):
            await sv.keep(id, "sam")
        assert not sv.pending(id)
        # undo by hand
        await change("7", 5)
        await sv.undo(id, "sam")
        assert await until(lambda: len(box.lines("reboots")) == 2)
        assert parse_cfg(box.cfg())["radio.1.txpower"] == "18"
        await asyncio.sleep(5)
        assert len(box.lines("reboots")) == 2, "the timer must not fire after a manual undo"
    run(go())


def test_airos_guards(tmp_path):
    async def go():
        sv = make(tmp_path)
        box = await AirBox(tmp_path / "box", aircfg("A", "Test", "127.0.0.1", "5805", "20", "managed")).start()
        id = add(sv, "airos", box.port)
        c = await sv.config(id)
        for bad in ({"netconf.3.ip": "300.1.1.1"}, {"wireless.1.ssid": "x\nusers.1.name=evil"}, {"users.1.name": "x"}, {"radio.1.txpower": "20; reboot"}):
            with pytest.raises(DeviceError):
                await sv.config_write(id, "sam", c["digest"], bad, None, True, 2)
        with pytest.raises(DeviceError, match="changed on the antenna"):
            await sv.config_write(id, "sam", "stale", {"radio.1.txpower": "1"}, None, True, 2)
        with pytest.raises(DeviceError, match="More than half"):
            await sv.config_write(id, "sam", c["digest"], {}, "a=1\n", True, 2)
        ssid = "It's $HOME `x` \"q\""
        await sv.config_write(id, "sam", c["digest"], {"wireless.1.ssid": ssid, "netconf.3.ip": "127.0.0.2"}, None, True, 5)
        assert parse_cfg(box.cfg())["wireless.1.ssid"] == ssid and sv.device(id)["host"] == "127.0.0.2"
        with pytest.raises(DeviceError, match="before rebooting"):
            await sv.reboot(id, "sam")
        # firmware that can't apply live: refuse, change nothing
        sv.db.run("DELETE FROM pending"); sv.db.run("UPDATE devices SET host='127.0.0.1'"); sv.forget_all()
        (box.root / "usr/etc/rc.d/rc.softrestart").unlink()
        before = box.cfg()
        with pytest.raises(DeviceError, match="auto-undo won't work"):
            await sv.config_write(id, "sam", (await sv.config(id))["digest"], {"radio.1.txpower": "3"}, None, True, 2)
        assert box.cfg() == before and not sv.pending(id)
    run(go())


def test_changed_identity_is_refused_before_password(tmp_path):
    async def go():
        sv = make(tmp_path)
        box = await AirBox(tmp_path / "box", aircfg("A", "T", "10.1.1.1", "0", "20", "managed")).start()
        id = add(sv, "airos", box.port)
        await sv.config(id)
        fake = await AirBox(tmp_path / "fake", "a=b\n").start()
        sv.db.run("UPDATE devices SET ssh_port=?", fake.port)
        sv.forget_all()
        with pytest.raises(DeviceError, match="identity key has changed"):
            await sv.config(id)
    run(go())


def test_text_helpers():
    assert edit_cfg("a=1\nb=2\n", {"b": "3", "c": "4"}) == "a=1\nb=3\nc=4\n"
    assert "hunter2" not in hide_in_text('/ppp secret add name=x password=hunter2 profile=a') and "profile=a" in hide_in_text("password=x profile=a")
    for c in ("/ip address print", "/interface wireless registration-table print", "/export", "/ping 8.8.8.8 count=4"):
        assert not is_risky("mikrotik", c), c
    for c in ("/ip address remove 0", "/ip address print; /ip address remove 0", "/ip address set [find] disabled=yes", "/ip address\nremove 0", "/system reboot", "/ip address remove [print]"):
        assert is_risky("mikrotik", c), c
    assert is_risky("airos", "ifconfig ath0 down") and not is_risky("airos", "uptime")


def test_api_roles_and_webpage(tmp_path):
    async def go():
        sv = make(tmp_path)
        sv.s.port, sv.s.listen, sv.s.webpage_ports = 0, "127.0.0.1", [18801, 18802]
        for name, role in (("ann", "admin"), ("tom", "tech"), ("vic", "viewer")):
            sv.db.run("INSERT INTO users(username,password,role) VALUES(?,?,?)", name, hash_password("long-password"), role)
        m = RouterModel(tables())
        id = add(sv, "mikrotik", (await RouterWire(m).start()).port)
        seen = []

        async def page(req):
            seen.append((dict(req.headers), await req.read()))
            if req.path == "/go":
                return web.Response(status=302, headers={"Location": f"http://127.0.0.1:{dev_port}/there?x=1"})
            r = web.Response(text="<b>antenna</b>")
            r.set_cookie("AIROS_SESSIONID", "abc", secure=True)
            return r
        dapp = web.Application(); dapp.router.add_route("*", "/{p:.*}", page)
        dr = web.AppRunner(dapp); await dr.setup(); ds = web.TCPSite(dr, "127.0.0.1", 0); await ds.start()
        dev_port = ds._server.sockets[0].getsockname()[1]
        sv.db.run("UPDATE devices SET web_port=?", dev_port)

        r = web.AppRunner(make_app(sv, None, "ABC123")); await r.setup(); site = web.TCPSite(r, "127.0.0.1", 0); await site.start()
        base = f"http://127.0.0.1:{site._server.sockets[0].getsockname()[1]}"
        H = {"X-FieldLink": "1"}

        def client():
            return aiohttp.ClientSession(cookie_jar=aiohttp.CookieJar(unsafe=True))

        async def login(c, u, pw="long-password"):
            return (await c.post(base + "/api/login", json={"username": u, "password": pw}, headers=H)).status
        async with client() as anon, client() as tom, client() as vic, client() as ann:
            assert (await anon.get(base + "/api/devices")).status == 401
            assert (await anon.post(base + "/api/setup", json={"code": "ABC123", "username": "evil", "password": "long-password"}, headers=H)).status == 403
            assert (await anon.get(base + "/")).status == 200
            assert (await tom.post(base + "/api/login", json={"username": "tom", "password": "long-password"})).status == 403, "needs our header"
            assert [await login(tom, "tom"), await login(vic, "vic"), await login(ann, "ann")] == [200] * 3
            rows = await (await vic.get(base + f"/api/devices/{id}/menu?path=/ppp/secret")).json()
            assert rows[0]["password"] == "•••"
            for path in ("menu", "console", "config", "reboot", "keep", "reveal", "webpage"):
                assert (await vic.post(base + f"/api/devices/{id}/{path}", json={}, headers=H)).status == 403, path
            assert (await tom.get(base + "/api/users")).status == 403 and (await tom.post(base + "/api/devices", json={}, headers=H)).status == 403
            assert "password" not in str(await (await ann.get(base + "/api/logins")).json())
            r1 = await ann.post(base + "/api/import", json={"csv": "name,ip,type,login,site\nA,10.0.0.1,ubiquiti,ub,S\nB,10.0.0.2,mikrotik,nope,S\n"}, headers=H)
            got = await r1.json(); assert got["added"] == 1 and len(got["problems"]) == 1
            # the antenna's own page
            port = (await (await tom.post(base + f"/api/devices/{id}/webpage", json={}, headers=H)).json())["port"]
            own = f"http://127.0.0.1:{port}"
            res = await tom.get(own + "/index.cgi"); assert await res.text() == "<b>antenna</b>"
            assert f"fl{port}_AIROS_SESSIONID=abc" in res.headers["Set-Cookie"] and "ecure" not in res.headers["Set-Cookie"]
            res = await tom.post(own + "/save", data=b"x=1", headers={"Referer": own + "/a", "Origin": own})
            hd, body = seen[-1]
            assert body == b"x=1" and hd["Referer"] == f"http://127.0.0.1:{dev_port}/a" and hd["Cookie"] == "AIROS_SESSIONID=abc", hd
            assert not any("fieldlink=" in str(x) for x in seen), "our login cookie must never reach a device"
            res = await tom.get(own + "/go", allow_redirects=False); assert res.headers["Location"] == "/there?x=1"
            assert (await ann.get(own + "/")).status == 403 and (await anon.get(own + "/")).status == 403
            await tom.post(base + "/api/logout", json={}, headers=H)
            assert (await tom.get(own + "/")).status == 403
            codes = [await login(anon, "ann", "wrong") for _ in range(8)]
            assert codes[:6] == [403] * 6 and codes[-1] == 409
        await r.cleanup(); await dr.cleanup()
    run(go())


def test_certificate_is_trusted_through_ca(tmp_path):
    import ssl
    async def go():
        s = Settings(data=tmp_path, extra_names=["10.10.0.1", "fieldlink.lan"])
        srv = await asyncio.start_server(lambda r, w: w.close(), "127.0.0.1", 0, ssl=make_context(s))
        ctx = ssl.create_default_context(cafile=tmp_path / "ca.crt")
        for name in ("127.0.0.1", "10.10.0.1", "fieldlink.lan"):
            _, w = await asyncio.open_connection("127.0.0.1", srv.sockets[0].getsockname()[1], ssl=ctx, server_hostname=name)
            w.close()
        a = (tmp_path / "server.crt").read_bytes()
        make_context(s); assert (tmp_path / "server.crt").read_bytes() == a
        s.extra_names.append("new.lan"); make_context(s); assert (tmp_path / "server.crt").read_bytes() != a
    run(go())
