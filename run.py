"""Start FieldLink.   python run.py          the real thing
                      python run.py --demo   try it with pretend antennas"""
import argparse, os, secrets, socket, sys, tempfile
from pathlib import Path

if sys.version_info < (3, 10):
    sys.exit("FieldLink needs Python 3.10 or newer.")

from aiohttp import web

from app.common import DB, ROOT, Settings, Vault, hash_password
from app.service import Service
from app.tls import local_addresses, make_context
from app.web import make_app


def main():
    ap = argparse.ArgumentParser(description="FieldLink office server")
    ap.add_argument("--demo", action="store_true", help="pretend antennas, nothing real is touched")
    ap.add_argument("--port", type=int)
    ap.add_argument("--http", action="store_true", help="plain http for this run")
    ap.add_argument("--reset-password", metavar="USERNAME", help="set a new password for a user, then exit")
    a = ap.parse_args()

    s = Settings.load(ROOT / "settings.ini")
    s.demo = a.demo
    if a.demo:
        s.data = Path(tempfile.mkdtemp(prefix="fieldlink-demo-"))
    if a.port:
        s.port = a.port
    if a.http:
        s.https = False
    if os.name == "posix":
        os.umask(0o077)

    db_file = s.data / "fieldlink.db"
    vault = Vault(s.data / "secret.key", may_create=not db_file.exists())
    db = DB(db_file)

    if a.reset_password:
        import getpass
        u = db.one("SELECT * FROM users WHERE username=?", a.reset_password)
        if not u:
            sys.exit("No user with that name.")
        pw = getpass.getpass("New password (10 characters or more): ")
        if len(pw) < 10:
            sys.exit("Too short. Nothing changed.")
        db.run("UPDATE users SET password=?, active=1 WHERE id=?", hash_password(pw), u["id"])
        db.run("DELETE FROM sessions WHERE user_id=?", u["id"])
        db.audit("server console", f"Reset password for {u['username']}")
        sys.exit("Password changed.")

    service = Service(s, db, vault)
    if a.demo:
        from app.demo import install
        install(service)
    tls = make_context(s)
    code = secrets.token_hex(3).upper()

    way = "https" if s.https else "http"
    print("\n  FieldLink is running. Open one of these on a phone or PC on this network:\n")
    for ip in [i for i in local_addresses() if not i.startswith("127.")] or [socket.gethostname()]:
        print(f"      {way}://{ip}:{s.port}")
    print("\n  To put it on a phone, open the same address with /install at the end.")
    if a.demo:
        print("\n  DEMO: pretend antennas. Log in as demo / demo-password. Everything is forgotten when you stop it.")
    elif not db.one("SELECT 1 FROM users"):
        print(f"\n  First start. Your setup code is:  {code}\n  Type it on the first screen to create the admin account.")
    print("\n  Press Ctrl+C to stop.\n", flush=True)
    try:
        web.run_app(make_app(service, tls, code), host=s.listen, port=s.port, ssl_context=tls, print=None, access_log=None)
    except OSError as e:
        sys.exit(f"Port {s.port} couldn't be opened ({e}). Another program may be using it; change port in settings.ini.")


if __name__ == "__main__":
    main()
