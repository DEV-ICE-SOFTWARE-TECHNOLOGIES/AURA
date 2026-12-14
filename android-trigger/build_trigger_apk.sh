#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
SDK="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-/usr/local/lib/android/sdk}}"
ANDROID_JAR="$(ls -1 "$SDK"/platforms/android-*/android.jar | sort -V | tail -n 1)"
BUILD_TOOLS_DIR="$(ls -1d "$SDK"/build-tools/* | sort -V | tail -n 1)"

AAPT2_BIN="$BUILD_TOOLS_DIR/aapt2"
D8_BIN="$BUILD_TOOLS_DIR/d8"
ZIPALIGN_BIN="$BUILD_TOOLS_DIR/zipalign"
APKSIGNER_BIN="$BUILD_TOOLS_DIR/apksigner"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

# 1. Compile Android resources
mkdir -p "$TMP_DIR/res_compiled" "$TMP_DIR/gen" "$TMP_DIR/classes" "$TMP_DIR/dex"
"$AAPT2_BIN" compile --dir "$ROOT_DIR/android-trigger/res" -o "$TMP_DIR/res_compiled/"
"$AAPT2_BIN" link \
  -I "$ANDROID_JAR" \
  --manifest "$ROOT_DIR/android-trigger/AndroidManifest.xml" \
  --java "$TMP_DIR/gen" \
  -o "$TMP_DIR/unsigned_base.apk" \
  "$TMP_DIR"/res_compiled/*.flat

# 2. Compile LaunchActivity.java -> classes.dex
javac --release 11 -cp "$ANDROID_JAR" -d "$TMP_DIR/classes" \
  "$ROOT_DIR/android-trigger/src/dev/ice/aura/trigger/LaunchActivity.java" \
  "$TMP_DIR/gen/dev/ice/aura/trigger/R.java"

"$D8_BIN" --min-api 29 --lib "$ANDROID_JAR" --output "$TMP_DIR/dex" \
  $(find "$TMP_DIR/classes" -name '*.class')

# 3. Package classes.dex + align + sign
cp "$TMP_DIR/unsigned_base.apk" "$TMP_DIR/unaligned.apk"
(cd "$TMP_DIR/dex" && zip -q -j "$TMP_DIR/unaligned.apk" classes.dex)
"$ZIPALIGN_BIN" -f -p 4 "$TMP_DIR/unaligned.apk" "$TMP_DIR/aligned.apk"

KEYSTORE="${AURA_TRIGGER_KEYSTORE:-$TMP_DIR/aura-trigger.jks}"
KEY_PASS="${AURA_TRIGGER_KEYSTORE_PASS:-aura_trigger_ephemeral}"
KEY_ALIAS="${AURA_TRIGGER_KEY_ALIAS:-aura_trigger}"

if [ ! -f "$KEYSTORE" ]; then
  keytool -genkeypair -noprompt \
    -keystore "$KEYSTORE" \
    -storepass "$KEY_PASS" \
    -keypass "$KEY_PASS" \
    -alias "$KEY_ALIAS" \
    -keyalg RSA -keysize 2048 -validity 10000 \
    -dname "CN=AURA Trigger, O=DEV-ICE SOFTWARE TECHNOLOGIES, C=DE"
fi

OUT_APK="$ROOT_DIR/packaging/flashable-zip/aura-assets/AuraTrigger/AuraTrigger.apk"
mkdir -p "$(dirname "$OUT_APK")"

"$APKSIGNER_BIN" sign \
  --ks "$KEYSTORE" \
  --ks-pass "pass:$KEY_PASS" \
  --ks-key-alias "$KEY_ALIAS" \
  --key-pass "pass:$KEY_PASS" \
  --v1-signing-enabled true \
  --v2-signing-enabled true \
  --out "$OUT_APK" \
  "$TMP_DIR/aligned.apk"

CERT_SHA256="$("$APKSIGNER_BIN" verify --print-certs "$OUT_APK" | awk '/certificate SHA-256 digest:/ {print $NF; exit}')"
printf '%s\n' "$CERT_SHA256" > "$ROOT_DIR/packaging/flashable-zip/aura-assets/AuraTrigger/trigger.cert.sha256"
ls -lh "$OUT_APK"
echo "AuraTrigger cert SHA-256: $CERT_SHA256"
