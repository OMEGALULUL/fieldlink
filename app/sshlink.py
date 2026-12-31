"""One reusable SSH connection to a device, including the old crypto antennas still use."""
import asyncio, time

import asyncssh

from .common import DeviceError, DeviceTimeout

HOST_KEYS = ["ssh-ed25519", "ecdsa-sha2-nistp256", "rsa-sha2-256", "rsa-sha2-512", "ssh-rsa", "ssh-dss"]


class _Client(asyncssh.SSHClient):
    def __init__(self, link):
        self.link = link

    def validate_host_public_key(self, host, addr, port, key):
        # Trust the first key seen, then insist on the same one, before any password is sent.
        self.link.seen_key = key.get_fingerprint()
        return not self.link.known_key or self.link.known_key == self.link.seen_key


class SSHLink:
    def __init__(self, host, port, username, password, known_key="", on_new_key=None):
        self.host, self.port, self.username, self.password = host, port, username, password
        self.known_key, self.on_new_key, self.seen_key = known_key, on_new_key, ""
        self.conn, self.lock, self.used = None, asyncio.Lock(), 0.0

    async def _connect(self):
        self.seen_key = ""
        try:
            self.conn = await asyncio.wait_for(asyncssh.connect(
                self.host, self.port, username=self.username, password=self.password,
                client_factory=lambda: _Client(self), known_hosts=([], [], []), client_keys=None, agent_path=None, config=None,
                server_host_key_algs=HOST_KEYS, preferred_auth="password,keyboard-interactive",
                kex_algs="+diffie-hellman-group14-sha1,diffie-hellman-group-exchange-sha1,diffie-hellman-group1-sha1",
                encryption_algs="+aes256-cbc,aes192-cbc,aes128-cbc,3des-cbc", mac_algs="+hmac-sha1,hmac-md5"), 12)
        except asyncssh.PermissionDenied:
            raise DeviceError("The device refused the login. Check the saved username and password.")
        except asyncssh.HostKeyNotVerifiable:
            if self.known_key and self.seen_key and self.known_key != self.seen_key:
                raise DeviceError("This device's identity key has changed. That is normal after a factory reset or a swap; "
                                  "otherwise something else may be answering on its address. An admin can accept the new key under Edit device.")
            raise DeviceError("The device's identity key couldn't be checked.")
        except (asyncio.TimeoutError, OSError):
            raise DeviceTimeout(f"No answer from {self.host} on SSH port {self.port}.")
        except asyncssh.Error as e:
            raise DeviceError(f"SSH didn't start: {e.reason}")
        if not self.known_key and self.seen_key:
            self.known_key = self.seen_key
            if self.on_new_key:
                self.on_new_key(self.seen_key)

    async def run(self, command, stdin=None, timeout=20) -> tuple[int, str]:
        """Run one command. Returns (exit code, everything it printed)."""
        async with self.lock:
            if self.conn is None or self.conn.is_closed():
                await self._connect()
            self.used = time.monotonic()
            try:
                kw = {"input": stdin} if stdin is not None else {"stdin": asyncssh.DEVNULL}
                r = await asyncio.wait_for(self.conn.run(
                    command, stderr=asyncssh.STDOUT, encoding="utf-8", errors="replace", check=False, **kw), timeout)
                return (r.exit_status if r.exit_status is not None else -1), r.stdout or ""
            except asyncio.TimeoutError:
                self.drop()
                raise DeviceTimeout("The device stopped answering before the command finished.")
            except (asyncssh.Error, OSError):
                self.drop()
                raise DeviceTimeout("The connection to the device dropped.")

    def drop(self):
        if self.conn:
            self.conn.abort()
        self.conn = None
