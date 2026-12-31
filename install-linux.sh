#!/usr/bin/env bash
# Installs or updates FieldLink in /opt/fieldlink and starts it with the server.  sudo bash install-linux.sh
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "Run it with sudo."; exit 1; }
SRC="$(cd "$(dirname "$0")" && pwd)"; DST=/opt/fieldlink
command -v apt-get >/dev/null && { apt-get update -qq; apt-get install -y -qq python3 python3-venv >/dev/null; }
python3 -c 'import sys; sys.exit(sys.version_info < (3,11))' || { echo "Python 3.11 or newer is needed (Debian 12, Ubuntu 24.04 or later)."; exit 1; }
id fieldlink >/dev/null 2>&1 || useradd --system --home "$DST" --shell /usr/sbin/nologin fieldlink
mkdir -p "$DST"
if [ "$SRC" != "$DST" ]; then
  rm -rf "$DST/app"; cp -r "$SRC/app" "$SRC/run.py" "$SRC/requirements.txt" "$SRC/README.md" "$DST/"
  [ -f "$DST/settings.ini" ] || cp "$SRC/settings.ini" "$DST/"
fi
[ -x "$DST/.venv/bin/python" ] || python3 -m venv "$DST/.venv"
"$DST/.venv/bin/pip" install --quiet --disable-pip-version-check -r "$DST/requirements.txt"
chown -R root:root "$DST"; chmod -R go-w "$DST"; install -d -o fieldlink -g fieldlink -m 700 "$DST/data"; chown -R fieldlink:fieldlink "$DST/data"
cat > /etc/systemd/system/fieldlink.service <<'U'
[Unit]
Description=FieldLink antenna support server
After=network-online.target
Wants=network-online.target
[Service]
User=fieldlink
WorkingDirectory=/opt/fieldlink
Environment=PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
ExecStart=/opt/fieldlink/.venv/bin/python run.py
Restart=always
RestartSec=5
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
ReadWritePaths=/opt/fieldlink/data
[Install]
WantedBy=multi-user.target
U
systemctl daemon-reload; systemctl enable --quiet fieldlink; systemctl restart fieldlink; sleep 4
journalctl -u fieldlink -n 14 --no-pager -o cat
