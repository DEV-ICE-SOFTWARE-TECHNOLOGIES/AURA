#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/../.." && pwd)"
SDK="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-/usr/local/lib/android/sdk}}"
ANDROID_JAR="$(ls -1 "$SDK"/platforms/android-*/android.jar | sort -V | tail -n 1)"
BUILD_TOOLS_DIR="$(ls -1d "$SDK"/build-tools/* | sort -V | tail -n 1)"

AAPT2_BIN="$BUILD_TOOLS_DIR/aapt2"
D8_BIN="$BUILD_TOOLS_DIR/d8"
ZIPALIGN_BIN="$BUILD_TOOLS_DIR/zipalign"
APKSIGNER_BIN="$BUILD_TOOLS_DIR/apksigner"

WORKSPACE_VERSION="$(awk '/^\[workspace\.package\]/{f=1;next}/^\[/{f=0}f && /^version *=/{gsub(/"/,"",$3);print $3;exit}' "$ROOT_DIR/Cargo.toml")"
VERSION_NAME="${AURA_RELEASE_TAG:-${WORKSPACE_VERSION:-0.1.0}}"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

# 1. Compile Android resources (neutral Zero-UI template stub)
mkdir -p "$TMP_DIR/res_compiled" "$TMP_DIR/classes" "$TMP_DIR/dex"
"$AAPT2_BIN" compile --dir "$ROOT_DIR/ANDROID/trigger/res" -o "$TMP_DIR/res_compiled/"
"$AAPT2_BIN" link \
  -I "$ANDROID_JAR" \
  --manifest "$ROOT_DIR/ANDROID/trigger/AndroidManifest.xml" \
  --version-name "$VERSION_NAME" \
  -o "$TMP_DIR/unsigned_base.apk" \
  "$TMP_DIR"/res_compiled/*.flat

# 2. Compile neutral absolute Activity a.a.A -> classes.dex
javac --release 11 -cp "$ANDROID_JAR" -d "$TMP_DIR/classes" \
  "$ROOT_DIR/ANDROID/trigger/src/a/a/A.java"

"$D8_BIN" --min-api 29 --lib "$ANDROID_JAR" --output "$TMP_DIR/dex" \
  $(find "$TMP_DIR/classes" -name '*.class')

# 3. Package classes.dex + align + sign template stub
cp "$TMP_DIR/unsigned_base.apk" "$TMP_DIR/unaligned.apk"
(cd "$TMP_DIR/dex" && zip -q -j "$TMP_DIR/unaligned.apk" classes.dex)
"$ZIPALIGN_BIN" -f -p 4 "$TMP_DIR/unaligned.apk" "$TMP_DIR/aligned.apk"

KEY_PASS="${AURA_TRIGGER_KEYSTORE_PASS:-aura_trigger_ephemeral}"
KEY_ALIAS="${AURA_TRIGGER_KEY_ALIAS:-aura_trigger}"
REQUIRE_PERSISTENT="${AURA_REQUIRE_PERSISTENT_KEYSTORE:-0}"

if [ -n "${AURA_TRIGGER_KEYSTORE_B64:-}" ]; then
  KEYSTORE="$TMP_DIR/release-trigger.jks"
  printf '%s' "$AURA_TRIGGER_KEYSTORE_B64" | base64 -d > "$KEYSTORE"
  chmod 600 "$KEYSTORE"
  KEYSTORE_MODE="persistent-secret"
elif [ -n "${AURA_TRIGGER_KEYSTORE:-}" ]; then
  KEYSTORE="$AURA_TRIGGER_KEYSTORE"
  KEYSTORE_MODE="persistent-file"
  if [ ! -f "$KEYSTORE" ] && [ "$REQUIRE_PERSISTENT" = "1" ]; then
    echo "ERROR: AURA_TRIGGER_KEYSTORE='$KEYSTORE' not found and AURA_REQUIRE_PERSISTENT_KEYSTORE=1" >&2
    exit 1
  fi
elif [ "$REQUIRE_PERSISTENT" = "1" ]; then
  echo "ERROR: Persistent AuraTrigger keystore required; configure AURA_TRIGGER_KEYSTORE_B64 or AURA_TRIGGER_KEYSTORE" >&2
  exit 1
elif [ "${CI:-false}" = "true" ]; then
  KEYSTORE="$TMP_DIR/aura-trigger.jks"
  KEYSTORE_MODE="ephemeral-ci"
else
  mkdir -p "$ROOT_DIR/.aura-local"
  chmod 700 "$ROOT_DIR/.aura-local"
  KEYSTORE="$ROOT_DIR/.aura-local/aura-trigger.jks"
  KEYSTORE_MODE="local-persistent"
fi

if [ ! -f "$KEYSTORE" ]; then
  keytool -genkeypair -noprompt \
    -keystore "$KEYSTORE" \
    -storepass "$KEY_PASS" \
    -keypass "$KEY_PASS" \
    -alias "$KEY_ALIAS" \
    -keyalg EC -groupname secp256r1 -validity 10000 \
    -dname "CN=AURA Trigger, O=DEV-ICE SOFTWARE TECHNOLOGIES, C=DE"
  chmod 600 "$KEYSTORE"
fi

OUT_APK="$ROOT_DIR/PACKAGING/flashable-zip/aura-assets/AuraTrigger/AuraTrigger.apk"
mkdir -p "$(dirname "$OUT_APK")"

"$APKSIGNER_BIN" sign \
  --ks "$KEYSTORE" \
  --ks-pass "pass:$KEY_PASS" \
  --ks-key-alias "$KEY_ALIAS" \
  --key-pass "pass:$KEY_PASS" \
  --v1-signing-enabled false \
  --v2-signing-enabled true \
  --out "$OUT_APK" \
  "$TMP_DIR/aligned.apk"

CERT_SHA256="$("$APKSIGNER_BIN" verify --print-certs "$OUT_APK" | awk '/certificate SHA-256 digest:/ {print tolower($NF); exit}')"
if ! printf '%s' "$CERT_SHA256" | grep -Eq '^[0-9a-f]{64}$'; then
  echo "ERROR: Invalid AuraTrigger cert SHA-256 digest: '$CERT_SHA256'" >&2
  exit 1
fi
printf '%s\n' "$CERT_SHA256" > "$ROOT_DIR/PACKAGING/flashable-zip/aura-assets/AuraTrigger/trigger.cert.sha256"
ls -lh "$OUT_APK"
echo "AuraTrigger versionName: $VERSION_NAME"
echo "AuraTrigger keystore mode: $KEYSTORE_MODE"
echo "AuraTrigger cert SHA-256: $CERT_SHA256"
