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
        await asyncio.sleep(1)
        await sv.extend(id, "sam")
        assert len(m.t["/system/scheduler"]) == 1 and len(m.jobs) == 1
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
        assert sv.device(id)["host"] == "127.0.0.9" and r["pending"]["old_host"] == '{"host": "127.0.0.1"}'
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
        # keep, after asking for more time
        await change("17")
        await asyncio.sleep(1.2)
        await sv.extend(id, "sam")
        await asyncio.sleep(1.4)
        assert not box.lines("reboots") and sv.pending(id)["deadline"] > time.time() + 1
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
            assert (await vic.post(base + "/api/connect", json={"address": "1.2.3.4"}, headers=H)).status == 403
            for bad in ({"address": "a b"}, {"address": ""}, {"address": "10.0.0.1", "username": ""}, {"address": "10.0.0.1", "username": "x", "api_port": 99999}):
                assert (await tom.post(base + "/api/connect", json=bad, headers=H)).status in (400, 409), bad
            r2 = await ann.post(base + "/api/devices", json={"name": "P", "host": "41.0.0.5", "ssh_port": 2222, "kind": "airos", "login_id": 2}, headers=H)
            new, listed = (await r2.json())["id"], (await (await ann.get(base + "/api/devices")).json())["devices"]
            p = next(x for x in listed if x["id"] == new)
            assert (p["host"], p["public_host"], p["public_ssh_port"], p["via"], p["address"]) == ("", "41.0.0.5", 2222, "public", "41.0.0.5") and "host_key" not in p
            assert (await ann.post(base + "/api/devices", json={"name": "Q", "public_host": "41.0.0.5", "public_ssh_port": 2223, "kind": "airos", "login_id": 2}, headers=H)).status == 200
            assert (await ann.post(base + "/api/devices", json={"name": "Q", "public_host": "41.0.0.5", "public_ssh_port": 2223, "kind": "airos", "login_id": 2}, headers=H)).status == 400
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


def anonymous_tls():
    """What a RouterOS api-ssl service without a certificate offers."""
    import ssl
    from cryptography.hazmat.primitives.asymmetric import dh
    from cryptography.hazmat.primitives.serialization import Encoding, ParameterFormat
    import tempfile
    with tempfile.NamedTemporaryFile() as f:
        f.write(dh.generate_parameters(2, 1024).parameter_bytes(Encoding.PEM, ParameterFormat.PKCS3)); f.flush()
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.maximum_version = ssl.TLSVersion.TLSv1_2
        ctx.set_ciphers("ADH:@SECLEVEL=0")
        ctx.load_dh_params(f.name)
    return ctx


def pretend_loopback_is_internet(monkeypatch):
    from app import routeros, web as web_mod, webpage
    for mod in (service_mod, routeros, web_mod, webpage):
        monkeypatch.setattr(mod, "is_public", lambda h: h == "127.0.0.1")


def test_connect_by_public_address(tmp_path, monkeypatch):
    pretend_loopback_is_internet(monkeypatch)

    async def go():
        sv = make(tmp_path)
        logins = lambda: sv.db.one("SELECT count(*) n FROM logins")["n"]
        # MikroTik, encrypted without a certificate
        m = RouterModel(tables(), boot=.3)
        w = await RouterWire(m).start(anonymous_tls())
        r = await sv.quick_connect("tom", "127.0.0.1", "mikrotik", None, "admin", "pw", ssh_port=1, api_port=w.port)
        d = sv.device(r["id"])
        assert (d["via"], d["internal_host"], d["public_host"], d["api_tls"], d["name"]) == ("public", "", "127.0.0.1", 1, "R1") and d["temp_until"]
        await sv.menu_write(r["id"], "tom", "/interface/wireless", "set", m.t["/interface/wireless"][0][".id"], {"ssid": "Far"}, True, 5)
        await sv.keep(r["id"], "tom")
        assert m.t["/interface/wireless"][0]["ssid"] == "Far"
        # MikroTik offering only the plain API: refused before any password leaves, unless allowed
        plain = await RouterWire(RouterModel(tables())).start()
        with pytest.raises(DeviceError, match="isn't encrypted"):
            await sv.quick_connect("tom", "127.0.0.1", "mikrotik", None, "admin", "pw", ssh_port=2, api_port=plain.port)
        assert plain.logins == 0
        ok = await sv.quick_connect("tom", "127.0.0.1", "mikrotik", None, "admin", "pw", ssh_port=2, api_port=plain.port, allow_plain=True)
        assert sv.device(ok["id"])["allow_plain"] and plain.logins == 1
        sv.db.run("UPDATE devices SET allow_plain=0, host=public_host, public_host='', api_port=public_api_port WHERE id=?", ok["id"]); sv.forget_all()
        with pytest.raises(DeviceError, match="isn't encrypted"):  # same rule when it was saved as an internal address
            await sv.driver(sv.device(ok["id"])).status()
        # Ubiquiti, recognised by itself
        box = await AirBox(tmp_path / "box", aircfg("Farm 9", "Test", "10.9.9.9", "5805", "20", "managed")).start(version="dropbear_2019.78")
        before = logins()
        with pytest.raises(DeviceError, match="refused the login"):
            await sv.quick_connect("tom", "127.0.0.1", "", None, "ubnt", "wrong", ssh_port=box.port)
        assert logins() == before and not sv.db.one("SELECT 1 FROM devices WHERE public_ssh_port=?", box.port), "a failed try leaves nothing behind"
        u = await sv.quick_connect("tom", "127.0.0.1", "", None, "ubnt", "pw", ssh_port=box.port)
        d = sv.device(u["id"])
        assert d["kind"] == "airos" and d["name"] == "Farm 9" and d["ssh_port"] == box.port
        await sv.config_write(u["id"], "tom", (await sv.config(u["id"]))["digest"], {"radio.1.txpower": "11"}, None, True, 5)
        await sv.keep(u["id"], "tom")
        assert parse_cfg(box.cfg("flash.cfg"))["radio.1.txpower"] == "11"
        again = await sv.quick_connect("sam", "127.0.0.1", "", None, "x", "y", ssh_port=box.port)
        assert again == {"id": u["id"], "existing": True}
        # saved ones stay, the rest go after a day together with the typed login
        sv.save_temp(u["id"], "tom", "Farm 9 dish", "Clients")
        assert sv.db.one("SELECT hidden FROM logins WHERE id=?", d["login_id"])["hidden"] == 0
        sv.db.run("UPDATE devices SET temp_until=1 WHERE temp_until>0")
        await sv.tidy_once()
        assert [x["name"] for x in sv.db.all("SELECT name FROM devices")] == ["Farm 9 dish"] and logins() == before - 1
        with pytest.raises(DeviceError, match="Nothing answer"):
            await sv.quick_connect("tom", "127.0.0.1", "", None, "a", "b", ssh_port=1, api_port=1)
    run(go())


def test_falls_back_to_the_other_address(tmp_path, monkeypatch):
    pretend_loopback_is_internet(monkeypatch)

    async def go():
        sv = make(tmp_path)
        box = await AirBox(tmp_path / "box", aircfg("Farm 9", "Test", "127.0.0.9", "5805", "20", "managed")).start()
        id = sv.db.run("INSERT INTO devices(name,host,ssh_port,public_host,public_ssh_port,kind,login_id) VALUES('F','127.0.0.9',?,'127.0.0.1',?,'airos',2)", box.port, box.port)
        assert sv.device(id)["via"] == "internal"
        dev, drv = await sv.connect(id)  # nothing listens on .9
        assert dev["via"] == "public" and (await drv.status())["name"] == "Farm 9"
        # changing the antenna's own (internal) IP while connected through the public one
        await sv.config_write(id, "tom", (await sv.config(id))["digest"], {"netconf.3.ip": "127.0.0.8"}, None, True, 5)
        assert (sv.device(id)["internal_host"], sv.device(id)["public_host"]) == ("127.0.0.8", "127.0.0.1")
        await sv.undo(id, "tom")
        assert sv.device(id)["internal_host"] == "127.0.0.9"
    run(go())


def trouble_tables():
    t = tables()
    t["/interface"] += [{"name": "ether3", "type": "ether", "running": "true", "disabled": "false", "link-downs": "46", "last-link-down-time": "2026-12-31 08:52:10", "rx-packet": "1000", "rx-error": "318", "_rate": "10Mbps"},
                        {"name": 'pppoe "main"', "type": "pppoe-out", "running": "true", "disabled": "false", "link-downs": "4"},
                        {"name": "<pppoe-joe>", "type": "pppoe-in", "running": "true", "disabled": "false"}]
    t["/system/resource"][0]["uptime"] = "3h5m"
    t["/ppp/active"] = [{"name": "joe", "address": "10.0.0.2"}]
    t["/log"] = [{"time": "05:58:02", "topics": "system,error,critical", "message": "router was rebooted without proper shutdown"},
                 {"time": "06:00:00", "topics": "system,info,account", "message": "user admin logged in from 10.0.0.1 via winbox"},
                 *[{"time": f"07:0{n}:00", "topics": "pppoe,ppp,info", "message": "<pppoe-joe>: disconnected"} for n in range(5)],
                 {"time": "07:05:00", "topics": "pppoe,ppp,info", "message": "<pppoe-joe-1>: disconnected"},
                 {"time": "07:05:30", "topics": "pppoe,ppp,info", "message": "<pppoe-client-0112>: disconnected"},
                 {"time": "08:52:10", "topics": "interface,info", "message": "WAN link down"}]
    return t


def test_router_troubleshooting(tmp_path):
    async def go():
        sv, m = make(tmp_path), RouterModel(trouble_tables(), boot=.3)
        id = add(sv, "mikrotik", (await RouterWire(m).start()).port)
        h = await sv.health(id)
        ports = {p["name"]: p for p in h["ports"]}
        assert h["uptime"] == 11100 and ports["ether3"]["drops"] == 46 and ports["ether3"]["mbps"] == 10 and not ports["ether2"]["up"] and "<pppoe-joe>" not in ports
        assert [(c["name"], c["drops"], c["up"]) for c in h["ppp"]["clients"]] == [('pppoe "main"', 4, True)]
        assert h["ppp"]["dropped"] == [{"name": "joe", "drops": 6, "last": "07:05:00", "online": True}, {"name": "client-0112", "drops": 1, "last": "07:05:30", "online": False}]
        assert [e["kind"] for e in h["events"]] == ["port"] + ["ppp"] * 7 + ["power"] and h["gateway"] == "127.0.0.1"
        titles = [f["title"] for f in h["findings"]]
        for t in ("It lost power 3 hours ago", "ether3 only links at 10 Mbps", "ether3 dropped 46 times since the restart", "ether3 is receiving damaged data (318 errors)", "1 PPP client keeps dropping"):
            assert t in titles, (t, titles)
        r = await sv.ping(id, "8.8.8.8")
        assert r["received"] == 5 and 2 <= r["average"] <= 10 and (await sv.ping(id, "10.0.0.99"))["received"] == 0
        for bad in ("8.8.8.8; reboot", "-f", "$(reboot)", "a b", ""):
            with pytest.raises(DeviceError):
                await sv.ping(id, bad)
        # restarting a port: the way back on is planned on the router before it goes off
        order = []
        real = m.call
        async def spy(command, attrs, queries=None):
            if command.split("/")[-1] in ("add", "disable"):
                order.append(command)
                if command.endswith("add"):
                    assert attrs["interval"] == "8s"
                    attrs = {**attrs, "interval": "1s"}
            return await real(command, attrs, queries)
        m.call = spy
        await sv.fix(id, "tom", "interface", "ether3")
        e3 = next(x for x in m.t["/interface"] if x["name"] == "ether3")
        assert order == ["/system/scheduler/add", "/interface/disable"] and e3["disabled"] == "true"
        assert await until(lambda: next(x for x in m.t["/interface"] if x["name"] == "ether3")["disabled"] == "false") and not m.t["/system/scheduler"]
        await sv.fix(id, "tom", "interface", 'pppoe "main"')
        assert r'find name="pppoe \"main\""' in m.t["/system/scheduler"][0]["on-event"]
        # no planner, no switching off
        async def no_scheduler(command, attrs, queries=None):
            if command.startswith("/system/scheduler/add"):
                from app.routeros import Trap
                raise Trap("The router said: not allowed by device-mode")
            return await real(command, attrs, queries)
        m.call = no_scheduler
        with pytest.raises(DeviceError, match="left alone"):
            await sv.fix(id, "tom", "interface", "ether3")
        assert next(x for x in m.t["/interface"] if x["name"] == "ether3")["disabled"] == "false"
        with pytest.raises(DeviceError, match="no longer"):
            await sv.fix(id, "tom", "interface", "bridge1")
        m.call = real
        await sv.fix(id, "tom", "session", "joe")
        assert not m.t["/ppp/active"]
        with pytest.raises(DeviceError, match="has a link"):
            await sv.cable_test(id, "tom", "ether1")
        assert (await sv.cable_test(id, "tom", "ether2"))[2] == {"state": "open", "metres": "14"}
    run(go())


def test_airos_troubleshooting(tmp_path):
    async def go():
        sv = make(tmp_path)
        box = AirBox(tmp_path / "box", aircfg("Farm 9", "Test", "10.9.9.9", "5805", "20", "managed") + "ppp.status=enabled\n")
        for d in ("proc/net", "sys/class/net/eth0", "sys/class/net/ath0", "var/log"):
            (box.root / d).mkdir(parents=True)
        put = lambda p, t: (box.root / p).write_text(t)
        put("proc/uptime", "900.55 100.0\n")
        put("proc/net/dev", "Inter-|   Receive                                                |  Transmit\n face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n"
            "    lo:  100 1 0 0 0 0 0 0 100 1 0 0 0 0 0 0\n  eth0:81231144 50000 250 0 0 0 0 0 912213 431233 7 0 0 0 0 0\n  ath0: 71 41 0 0 0 0 0 0 71 33 0 0 0 0 0 0\n")
        put("sys/class/net/eth0/carrier", "1\n"); put("sys/class/net/eth0/speed", "10\n"); put("sys/class/net/eth0/duplex", "half\n"); put("sys/class/net/ath0/carrier", "1\n")
        put("var/log/messages", "Dec 31 07:14:58 pppd[412]: No response to 4 echo-requests\nDec 31 07:14:58 pppd[412]: Connection terminated.\nDec 31 07:20:01 pppd[412]: CHAP authentication failed\n"
            "Dec 31 08:31:09 kernel: eth0: link down\nDec 31 08:31:11 kernel: eth0: link up (100Mbps/Full duplex)\nDec 31 08:31:12 dropbear[99]: Child connection from 10.0.0.1\n")
        box.script("bin/ifconfig", ""); box.script("bin/ping", "printf 'PING\\n5 packets transmitted, 4 packets received, 20%% packet loss\\nround-trip min/avg/max = 1.1/2.5/9.0 ms\\n'; exit 0")
        id = add(sv, "airos", (await box.start()).port)
        h = await sv.health(id)
        eth = next(p for p in h["ports"] if p["name"] == "eth0")
        assert h["uptime"] == 900 and (eth["mbps"], eth["half"], eth["errors"], eth["drops"], eth["last_down"], eth["up"]) == (10, True, 257, 1, "Dec 31 08:31:09", True), eth
        assert [p["name"] for p in h["ports"]] == ["ath0", "eth0"] and not h["log_off"]
        c = h["ppp"]["clients"][0]
        assert not c["up"] and c["drops"] == 1 and len(h["events"]) == 5 and h["events"][0]["time"] == "Dec 31 08:31:11"
        titles = [f["title"] for f in h["findings"]]
        for t in ("It restarted 15 minutes ago", "eth0 only links at 10 Mbps half duplex", "PPPoE is refused: wrong username or password"):
            assert t in titles, (t, titles)
        assert await sv.ping(id, "8.8.8.8") == {"sent": 5, "received": 4, "average": 2.5, "worst": 9.0}
        with pytest.raises(DeviceError, match="Restart the antenna"):
            await sv.fix(id, "tom", "interface", "eth0")
        # firmware with none of the extras still gives an answer
        from app.airos import read_health
        bare = read_health("", {"lanSpeed": "100Mbps-Full"}, {}, [])
        assert bare["ports"] == [] and bare["log_off"] and bare["uptime"] == 0
    run(go())


def test_findings():
    from app.diagnose import event, findings
    ok_port = {"name": "ether1", "wired": True, "up": True, "off": False, "mbps": 1000, "half": False, "drops": 1, "last_down": "", "errors": 3, "packets": 10**7, "since_boot": True}
    link = {"name": "AP", "signal": -60, "quality": 95, "chains": [-62, -63]}
    base = lambda **k: {"uptime": 10 * 86400, "ports": [ok_port], "ppp": {"clients": [], "dropped": []}, "events": [], "links": [link], "radio": True, **k}
    titles = lambda h, *a: [f["title"] for f in findings(h, *a)]
    assert titles(base()) == ["Nothing stands out"]
    assert "weak at -83" in titles(base(links=[{**link, "signal": -83}]))[0]
    assert "poor quality" in titles(base(links=[{**link, "quality": 40}]))[0]
    assert "one polarity is 14 dB weaker" in titles(base(links=[{**link, "chains": [-60, -74]}]))[0]
    assert titles(base(links=[])) == ["No wireless link"] and titles(base(links=[], radio=False)) == ["Nothing stands out"]
    client = {"name": "pppoe-out1", "up": False, "off": False, "drops": 0}
    ev = lambda t: event(t, "pppoe,ppp,info")
    assert titles(base(ppp={"clients": [client], "dropped": []}, events=[ev("pppoe-out1: authentication failed")])) == ["pppoe-out1 is refused: wrong username or password"]
    assert titles(base(ppp={"clients": [client], "dropped": []}, events=[ev("<pppoe-bob>: user bob authentication failed")])) == ["pppoe-out1 isn't connected"]
    gaps = [{"since": 1000.0, "until": 1100.0}, {"since": 2000.0, "until": None}]
    assert "this site dropped at the same time" in findings(base(), gaps, 3000.0, 2)[0]["advice"] and "Only this device" in findings(base(), gaps, 3000.0, 0)[0]["advice"]
    # a clean restart after an old power loss isn't called a power loss
    boots = [event("router rebooted by admin", "system,info"), event("router was rebooted without proper shutdown", "system,error")]
    assert titles(base(uptime=600, events=boots)) == ["It restarted 10 minutes ago"]
    assert event("user admin logged in from 10.0.0.1 via winbox", "system,info,account") is None


def test_contact_history(tmp_path):
    async def go():
        sv, w = make(tmp_path), await RouterWire(RouterModel(tables())).start()
        id, lim = add(sv, "mikrotik", w.port), asyncio.Semaphore(1)
        rows = lambda: sv.db.all("SELECT * FROM outages")
        await sv.check(sv.device(id), lim)
        assert rows() == []
        w.server.close()
        await sv.check(sv.device(id), lim); await sv.check(sv.device(id), lim)
        assert len(rows()) == 1 and rows()[0]["until"] is None
        # down: our own history and the neighbours still say something
        sv.db.run("UPDATE devices SET site='Ridge'"); sv.forget_all()
        assert (await sv.health(id))["findings"][0]["title"] == "Check power first"
        for n in range(3):
            sv.up[sv.db.run("INSERT INTO devices(name,host,kind,login_id,site) VALUES(?,?,'airos',2,'Ridge')", f"n{n}", f"10.0.0.{n}")] = {"up": True, "at": 0}
        h = await sv.health(id)
        assert not h["reachable"] and h["findings"][0]["title"] == "The rest of Ridge is up" and h["outages"][0]["until"] is None
        sv.up[2]["up"] = sv.up[3]["up"] = False
        assert (await sv.health(id))["findings"][0]["title"] == "2 others at Ridge are down too"
        sv.up[4]["up"] = False
        assert (await sv.health(id))["findings"][0]["title"] == "Everything at Ridge is down"
        w2 = await RouterWire(RouterModel(tables())).start()
        sv.db.run("UPDATE devices SET api_port=? WHERE id=?", w2.port, id)
        await sv.check(sv.device(id), lim)
        assert len(rows()) == 1 and rows()[0]["until"]
        h = await sv.health(id)
        assert len(h["outages"]) == 1
    run(go())


def test_old_database_is_upgraded(tmp_path):
    import sqlite3
    c = sqlite3.connect(tmp_path / "f.db")
    c.executescript("""CREATE TABLE logins(id INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL, username TEXT NOT NULL, password TEXT NOT NULL);
        CREATE TABLE devices(id INTEGER PRIMARY KEY, name TEXT NOT NULL, host TEXT NOT NULL, kind TEXT NOT NULL, site TEXT NOT NULL DEFAULT '', login_id INTEGER NOT NULL REFERENCES logins(id),
        ssh_port INTEGER NOT NULL DEFAULT 22, api_port INTEGER NOT NULL DEFAULT 8728, api_tls INTEGER NOT NULL DEFAULT 0, web_port INTEGER NOT NULL DEFAULT 0, notes TEXT NOT NULL DEFAULT '', host_key TEXT NOT NULL DEFAULT '');
        INSERT INTO logins VALUES(1,'a','b','c'); INSERT INTO devices(name,host,kind,login_id) VALUES('Old','10.0.0.1','airos',1);""")
    c.commit(); c.close()
    for _ in range(2):
        d = DB(tmp_path / "f.db").one("SELECT * FROM devices")
        assert d["name"] == "Old" and d["public_host"] == "" and d["public_api_port"] == 8729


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
