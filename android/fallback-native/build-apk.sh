#!/usr/bin/env bash
# Manual offline APK build (Gradle cannot reach network from this VM).
# Produces the real release-signed phone APK: shared app/src in a WebView
# shell + native Drive OAuth. Never bundle real client data here.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
APP_ANDROID="$(dirname "$HERE")"
HOUSING="$(cd "$APP_ANDROID/../.." && pwd)"
export JAVA_HOME="${JAVA_HOME:-$HOUSING/toolchain/jdk}"
export PATH="$JAVA_HOME/bin:$PATH"
export ANDROID_HOME="${ANDROID_HOME:-$HOUSING/toolchain/android-sdk}"
BT="${BUILD_TOOLS:-$ANDROID_HOME/build-tools/35.0.0}"
ANDROID_JAR="${ANDROID_JAR:-$ANDROID_HOME/platforms/android-35/android.jar}"
KEYSTORE="${KEYSTORE_PATH:-$HOUSING/android-signing/housing-release.keystore}"
PWFILE="$HOUSING/android-signing/keystore-passwords.txt"
OUT="${OUT_APK:-$APP_ANDROID/housing-phone.apk}"
WORK="$(mktemp -d /tmp/housing-apk.XXXXXX)"
trap 'rm -rf "$WORK"' EXIT

# Read signing passwords from the chmod-600 file into env (never echoed).
KS_STORE_PW="${KS_STORE_PW:-$(grep '^store_password=' "$PWFILE" | cut -d= -f2-)}"
KS_KEY_PW="${KS_KEY_PW:-$(grep '^key_password=' "$PWFILE" | cut -d= -f2-)}"
export KS_STORE_PW KS_KEY_PW

mkdir -p "$WORK/assets/www" "$WORK/classes" "$WORK/dex" "$WORK/gen"
# Real shared app (app/src) + full-logo icons; never real client data.
SRC="$APP_ANDROID/../src"
cp "$SRC/index.html" "$WORK/assets/www/index.html"
for d in ui storage sync drive; do cp -r "$SRC/$d" "$WORK/assets/www/$d"; done
mkdir -p "$WORK/assets/www/icons"
PWA="$APP_ANDROID/../pwa"; [ -d "$PWA/icons" ] || PWA="$APP_ANDROID/../app"
cp "$PWA/icons/"*.png "$WORK/assets/www/icons/"
cp "$PWA/manifest.webmanifest" "$WORK/assets/www/" 2>/dev/null || true

"$BT/aapt2" compile --dir "$HERE/res" -o "$WORK/res.zip"
"$BT/aapt2" link -o "$WORK/unsigned.apk" \
  -I "$ANDROID_JAR" \
  --manifest "$HERE/AndroidManifest.xml" \
  -A "$WORK/assets" \
  --java "$WORK/gen" \
  "$WORK/res.zip"

"$JAVA_HOME/bin/javac" -source 17 -target 17 \
  -classpath "$ANDROID_JAR" -d "$WORK/classes" \
  "$HERE/src/com/ahmed/housing/MainActivity.java"

"$BT/d8" --lib "$ANDROID_JAR" --min-api 23 --output "$WORK/dex" \
  $(find "$WORK/classes" -name '*.class')

cp "$WORK/unsigned.apk" "$WORK/with-dex.apk"
(cd "$WORK/dex" && zip -q "$WORK/with-dex.apk" classes.dex)

"$BT/zipalign" -f 4 "$WORK/with-dex.apk" "$WORK/aligned.apk"
"$BT/apksigner" sign \
  --ks "$KEYSTORE" --ks-key-alias housing-release \
  --ks-pass env:KS_STORE_PW --key-pass env:KS_KEY_PW \
  --out "$OUT" "$WORK/aligned.apk"

"$BT/apksigner" verify --verbose --print-certs "$OUT"
ls -lh "$OUT"
echo "APK: $OUT"
