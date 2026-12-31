#!/usr/bin/env bash
# Sends a version from this folder to the office server and installs it. Users, devices and settings stay.
#   bash deploy.sh servers@skybre           the latest commit
#   bash deploy.sh servers@skybre v1.0.0    go back to an older version
set -euo pipefail
cd "$(dirname "$0")"
TARGET=${1:?Say which server, for example: bash deploy.sh servers@skybre}
VERSION=${2:-HEAD}
git rev-parse -q --verify "$VERSION^{commit}" >/dev/null || { echo "There is no version called $VERSION. These exist:"; git tag; exit 1; }
[ "$VERSION" != HEAD ] || git diff --quiet HEAD || echo "Note: changes you haven't committed are not sent."
echo "Sending $(git describe --tags --always "$VERSION") to $TARGET"
git archive --prefix=fieldlink/ "$VERSION" | ssh "$TARGET" 'rm -rf ~/fieldlink-install/fieldlink && mkdir -p ~/fieldlink-install && tar -x -C ~/fieldlink-install'
ssh -t "$TARGET" 'sudo bash ~/fieldlink-install/fieldlink/install-linux.sh'
