"""Stand-ins for real antennas that speak the real protocols, for the tests."""
import asyncio, hashlib, os, shutil
from pathlib import Path

import asyncssh

from app.common import DeviceTimeout
from app.routeros import Trap, attributes, read_sentence, write_sentence


class RouterWire:
    """A RouterOS API socket in front of the demo router model."""

    def __init__(self, model, user="admin", pw="pw", old_login=False):
        self.model, self.user, self.pw, self.old, self.logins = model, user, pw, old_login, 0

    async def start(self, tls=None):
        self.server = await asyncio.start_server(self.serve, "127.0.0.1", 0, ssl=tls)
        self.port = self.server.sockets[0].getsockname()[1]
        return self

    async def serve(self, r, w):
        ok, chal = False, os.urandom(16)
        try:
            while True:
                s = await read_sentence(r)
                a, q = attributes(s[1:]), dict(x[1:].split("=", 1) for x in s[1:] if x.startswith("?"))
                if self.model.down:
                    break
                if s[0] == "/login":
                    self.logins += 1
                    if self.old and "response" not in a:
                        write_sentence(w, ["!done", "=ret=" + chal.hex()])
                        continue
                    good = a.get("response") == "00" + hashlib.md5(b"\0" + self.pw.encode() + chal).hexdigest() if self.old else a.get("password") == self.pw
                    ok = good and a["name"] == self.user
                    if not ok:
                        write_sentence(w, ["!trap", "=message=invalid user name or password (6)"])
                    write_sentence(w, ["!done"])
                    continue
                if not ok:
                    write_sentence(w, ["!fatal", "not logged in"])
                    break
                try:
                    for row in await self.model.call(s[0], a, q):
                        write_sentence(w, ["!re"] + [f"={k}={v}" for k, v in row.items()])
                except Trap as e:
                    write_sentence(w, ["!trap", "=message=" + str(e).removeprefix("The router said: ")])
                except DeviceTimeout:
                    break
                write_sentence(w, ["!done"])
                await w.drain()
        except (asyncio.IncompleteReadError, ConnectionError):
            pass
        finally:
            w.close()


class AirBox:
    """An SSH server with only the old crypto airOS 6 has. Commands run in a real shell, inside a sandbox folder."""

    def __init__(self, root: Path, cfg, shell=("sh",), user="ubnt", pw="pw"):
        self.root, self.shell, self.user, self.pw = root, shell, user, pw
        for d in ("tmp", "etc", "bin", "usr/etc/rc.d"):
            (root / d).mkdir(parents=True, exist_ok=True)
        (root / "tmp/system.cfg").write_text(cfg)
        (root / "flash.cfg").write_text(cfg)
        (root / "etc/version").write_text("XW.v6.3.11\n")
        self.script("bin/cfgmtd", f"cp {root}/tmp/system.cfg {root}/flash.cfg")
        self.script("bin/reboot", f"rm -f {root}/tmp/fl-*; cp {root}/flash.cfg {root}/tmp/system.cfg; echo x >> {root}/reboots")
        self.script("usr/etc/rc.d/rc.softrestart", f"echo $1 >> {root}/restarts")
        self.script("bin/mca-status", "printf 'deviceName=Farm 9,deviceId=1,firmwareVersion=XW.v6.3.11,platform=NanoBeam M5,deviceIp=1.2.3.4\\r\\nwlanOpmode=sta\\nsignal=-61\\nnoise=-96\\nccq=991\\nfreq=5805\\nessid=Test\\nwlanTxRate=130.0\\nwlanRxRate=117.0\\ndistance=3400\\nuptime=93700\\nlanSpeed=100Mbps-Full\\n'")
        self.script("bin/wstalist", "echo '[]'")

    def script(self, name, body):
        p = self.root / name
        p.write_text("#!/bin/sh\n" + body + "\n")
        p.chmod(0o755)

    def lines(self, name):
        p = self.root / name
        return p.read_text().split() if p.exists() else []

    def cfg(self, where="tmp/system.cfg"):
        return (self.root / where).read_text()

    async def start(self, key=None, version="dropbear_2012.55"):
        box = self

        class Srv(asyncssh.SSHServer):
            def password_auth_supported(self): return True
            def validate_password(self, u, p): return (u, p) == (box.user, box.pw)

        async def run(proc):
            cmd = proc.command
            for d in ("/tmp/", "/usr/etc/", "/etc/", *(d for d in ("/proc/", "/sys/", "/var/log/") if (box.root / d.strip("/")).exists())):
                cmd = cmd.replace(" " + d, f" {box.root}{d}")
            cmd = cmd.replace("=/tmp/", f"={box.root}/tmp/")
            env = {"PATH": f"{box.root}/bin:{os.environ['PATH']}"}
            p = await asyncio.create_subprocess_exec(*box.shell, "-c", cmd, stdin=-1, stdout=-1, stderr=-1, env=env)
            out, err = await p.communicate((await proc.stdin.read()).encode())
            proc.stdout.write(out.decode())
            proc.stderr.write(err.decode())
            proc.exit(p.returncode)
        self.key = key or asyncssh.generate_private_key("ssh-rsa", key_size=2048)
        self.server = await asyncssh.listen("127.0.0.1", 0, server_factory=Srv, server_host_keys=[self.key], process_factory=run, server_version=version,
                                            kex_algs=["diffie-hellman-group1-sha1"], encryption_algs=["aes128-cbc"], mac_algs=["hmac-sha1"], signature_algs=["ssh-rsa"])
        self.port = self.server.sockets[0].getsockname()[1]
        return self
