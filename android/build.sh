#!/usr/bin/env bash
# Builds the Android app into app/fieldlink.apk. Only needed after changing something in this folder:
# the app shows the server's own pages, so ordinary FieldLink updates don't need a new one.
#
#   sudo apt install aapt apksigner zipalign dalvik-exchange android-sdk-platform-23 default-jdk-headless
#   bash android/build.sh /path/to/fieldlink-android-signing-key.jks
#
# Always sign with the same key. Phones refuse an update signed with another one. Raise versionCode in
# AndroidManifest.xml for every new build.
set -euo pipefail
cd "$(dirname "$0")"
KEY=${1:?Give the signing key file}
JAR=${ANDROID_JAR:-/usr/lib/android-sdk/platforms/android-23/android.jar}
[ -f "$KEY" ] || { echo "No key at $KEY"; exit 1; }
OUT=$(mktemp -d); trap 'rm -rf "$OUT"' EXIT
mkdir -p "$OUT/gen" "$OUT/classes"
aapt package -f -m -J "$OUT/gen" -M AndroidManifest.xml -S res -I "$JAR" -F "$OUT/app.apk"
javac -nowarn -Xlint:-options -source 8 -target 8 -bootclasspath "$JAR" -d "$OUT/classes" $(find src "$OUT/gen" -name '*.java')
dalvik-exchange --dex --min-sdk-version=24 --output="$OUT/classes.dex" "$OUT/classes"
(cd "$OUT" && aapt add app.apk classes.dex >/dev/null)
zipalign -f 4 "$OUT/app.apk" "$OUT/aligned.apk"
apksigner sign --ks "$KEY" --ks-pass "pass:${FIELDLINK_KEY_PASS:-fieldlink}" --min-sdk-version 24 --v1-signing-enabled false --v2-signing-enabled true --v3-signing-enabled true --out ../app/fieldlink.apk "$OUT/aligned.apk"
rm -f ../app/fieldlink.apk.idsig
apksigner verify --min-sdk-version 24 --verbose ../app/fieldlink.apk | grep -E "Verifies|scheme"
ls -l ../app/fieldlink.apk
