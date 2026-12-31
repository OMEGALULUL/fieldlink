"""Settings, storage, passwords and encryption."""
import base64, configparser, hashlib, hmac, ipaddress, json, os, re, secrets, sqlite3, threading, time
from dataclasses import dataclass, field
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken

ROOT = Path(__file__).resolve().parent.parent
SECRET_RE = re.compile(r"pass(word|phrase)?|secret|psk|(^|[-.])key($|[-.])|pre-shared|private-key|wep", re.I)


class DeviceError(Exception):
    """Something a tech should be told about, in plain words."""


class DeviceTimeout(DeviceError):
    """The device stopped answering. The command may or may not have run."""


@dataclass
class Settings:
    listen: str = "0.0.0.0"
    port: int = 8450
    https: bool = True
    extra_names: list = field(default_factory=list)
    cert_file: str = ""
    key_file: str = ""
    webpage_ports: list = field(default_factory=lambda: list(range(8801, 8811)))
    undo_minutes: int = 3
    check_every: int = 60
    nightly_backup_hour: int | None = 2
    login_hours: int = 12
    tunnel_webpages: int = 0
    tunnel_needs_access: bool = True
    data: Path = ROOT / "data"
    demo: bool = False

    @classmethod
    def load(cls, path: Path):
        s = cls()
        cp = configparser.ConfigParser(interpolation=None)
        cp.read(path, encoding="utf-8-sig")
        if not cp.has_section("fieldlink"):
            return s
        g = lambda k, d="": cp.get("fieldlink", k, fallback=d).strip()
        s.listen = g("listen") or s.listen
        s.port = int(g("port") or s.port)
        s.https = (g("https") or "yes").lower() in ("yes", "true", "1", "on")
        s.extra_names = [n.strip() for n in g("extra_names").split(",") if n.strip()]
        s.cert_file, s.key_file = g("cert_file"), g("key_file")
        lo, _, hi = (g("webpage_ports") or "8801-8810").partition("-")
        s.webpage_ports = list(range(int(lo), int(hi or lo) + 1))
        s.undo_minutes = min(15, max(2, int(g("undo_minutes") or 3)))
        s.check_every = max(15, int(g("check_every") or 60))
        hour = g("nightly_backup_hour")
        s.nightly_backup_hour = int(hour) % 24 if hour else None
        s.tunnel_webpages = max(0, min(len(s.webpage_ports), int(g("tunnel_webpages") or 0)))
        s.tunnel_needs_access = (g("tunnel_needs_access") or "yes").lower() not in ("no", "false", "0", "off")
        s.login_hours = max(1, int(g("login_hours") or 12))
        return s


def is_public(host: str) -> bool:
    """True for an address out on the internet. Names (DNS) are judged once connected, by the address they lead to."""
    try:
        return ipaddress.ip_address(host).is_global
    except ValueError:
        return False


# ---------- secrets ----------

def private_file(path: Path, data: bytes):
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)


class Vault:
    """Encrypts device passwords and backups with a key kept beside the database."""

    def __init__(self, path: Path, may_create: bool = True):
        if not path.exists():
            if not may_create:
                raise SystemExit(
                    f"{path} is missing, but the database already exists.\n"
                    "Device passwords can't be read without that file. Restore it from your copy of the data folder.")
            private_file(path, Fernet.generate_key())
        self.f = Fernet(path.read_bytes().strip())

    def lock(self, text: str) -> str:
        return self.f.encrypt((text or "").encode()).decode()

    def unlock(self, token: str) -> str:
        try:
            return self.f.decrypt(token.encode()).decode()
        except InvalidToken:
            raise DeviceError("The stored password can't be decrypted. The secret.key file has changed; enter the login again.")


def hash_password(pw: str) -> str:
    salt = secrets.token_bytes(16)
    h = hashlib.scrypt(pw.encode(), salt=salt, n=2**14, r=8, p=1)
    return base64.b64encode(salt).decode() + "$" + base64.b64encode(h).decode()


def check_password(pw: str, stored: str) -> bool:
    salt, _, h = stored.partition("$")
    got = hashlib.scrypt(pw.encode(), salt=base64.b64decode(salt), n=2**14, r=8, p=1)
    return hmac.compare_digest(got, base64.b64decode(h))


def token_hash(tok: str) -> str:
    return hashlib.sha256(tok.encode()).hexdigest()


def hide_secrets(values: dict) -> dict:
    return {k: ("•••" if v and SECRET_RE.search(k) else v) for k, v in values.items()}


def hide_in_text(text: str) -> str:
    """Blank out passwords typed in a console command before it goes in the log."""
    return re.sub(r"(?i)([\w.-]*(?:password|passphrase|secret|psk|pre-shared-key|private-key)[\w.-]*\s*=\s*)(\"[^\"]*\"|\S+)",
                  r"\1•••", text)


# ---------- database ----------

SCHEMA = """
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, username TEXT UNIQUE COLLATE NOCASE NOT NULL,
  password TEXT NOT NULL, role TEXT NOT NULL, active INTEGER NOT NULL DEFAULT 1);
CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, expires REAL NOT NULL);
CREATE TABLE IF NOT EXISTS logins(id INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL, username TEXT NOT NULL, password TEXT NOT NULL,
  hidden INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS devices(id INTEGER PRIMARY KEY, name TEXT NOT NULL, host TEXT NOT NULL, kind TEXT NOT NULL,
  site TEXT NOT NULL DEFAULT '', login_id INTEGER NOT NULL REFERENCES logins(id), ssh_port INTEGER NOT NULL DEFAULT 22,
  api_port INTEGER NOT NULL DEFAULT 8728, api_tls INTEGER NOT NULL DEFAULT 0, web_port INTEGER NOT NULL DEFAULT 0,
  notes TEXT NOT NULL DEFAULT '', host_key TEXT NOT NULL DEFAULT '',
  public_host TEXT NOT NULL DEFAULT '', public_ssh_port INTEGER NOT NULL DEFAULT 22, public_api_port INTEGER NOT NULL DEFAULT 8729,
  public_web_port INTEGER NOT NULL DEFAULT 0, allow_plain INTEGER NOT NULL DEFAULT 0, temp_until REAL NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS pending(device_id INTEGER PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
  token TEXT NOT NULL, who TEXT NOT NULL, summary TEXT NOT NULL, deadline REAL NOT NULL, old_host TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS backups(id INTEGER PRIMARY KEY, device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  at REAL NOT NULL, reason TEXT NOT NULL, body TEXT NOT NULL, digest TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY, at REAL NOT NULL, who TEXT NOT NULL, device_id INTEGER, device TEXT NOT NULL DEFAULT '',
  action TEXT NOT NULL, detail TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS outages(id INTEGER PRIMARY KEY, device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  since REAL NOT NULL, until REAL);
CREATE INDEX IF NOT EXISTS outages_dev ON outages(device_id, since);
CREATE INDEX IF NOT EXISTS audit_dev ON audit(device_id, id);
CREATE INDEX IF NOT EXISTS backups_dev ON backups(device_id, id);
"""


class DB:
    def __init__(self, path: Path):
        path.parent.mkdir(parents=True, exist_ok=True)
        self.c = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self.c.row_factory = sqlite3.Row
        self.lock = threading.Lock()
        self.c.execute("PRAGMA journal_mode=WAL")
        self.c.execute("PRAGMA foreign_keys=ON")
        self.c.executescript(SCHEMA)
        # Databases made by an older version get the columns added since.
        for table, cols in {"logins": {"hidden": "INTEGER NOT NULL DEFAULT 0"},
                            "devices": {"public_host": "TEXT NOT NULL DEFAULT ''", "public_ssh_port": "INTEGER NOT NULL DEFAULT 22",
                                        "public_api_port": "INTEGER NOT NULL DEFAULT 8729", "public_web_port": "INTEGER NOT NULL DEFAULT 0",
                                        "allow_plain": "INTEGER NOT NULL DEFAULT 0", "temp_until": "REAL NOT NULL DEFAULT 0"}}.items():
            have = {r[1] for r in self.c.execute(f"PRAGMA table_info({table})")}
            for col, kind in cols.items():
                if col not in have:
                    self.c.execute(f"ALTER TABLE {table} ADD COLUMN {col} {kind}")

    def all(self, sql, *a) -> list[dict]:
        with self.lock:
            return [dict(r) for r in self.c.execute(sql, a).fetchall()]

    def one(self, sql, *a) -> dict | None:
        rows = self.all(sql, *a)
        return rows[0] if rows else None

    def run(self, sql, *a) -> int:
        with self.lock:
            return self.c.execute(sql, a).lastrowid

    def audit(self, who, action, device=None, detail=""):
        if not isinstance(detail, str):
            detail = json.dumps(detail, ensure_ascii=False)
        self.run("INSERT INTO audit(at,who,device_id,device,action,detail) VALUES(?,?,?,?,?,?)", time.time(), who,
                 device["id"] if device else None, device["name"] if device else "", action, detail[:4000])
