#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
SDK="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-/usr/local/lib/android/sdk}}"
ANDROID_JAR="$(ls -1 "$SDK"/platforms/android-*/android.jar | sort -V | tail -n 1)"
D8_BIN="$(ls -1 "$SDK"/build-tools/*/d8 | sort -V | tail -n 1)"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

javac --release 11 -cp "$ANDROID_JAR" -d "$TMP_DIR" \
  "$ROOT_DIR/android-bridge/src/dev/ice/aura/AuraBridge.java"

mkdir -p "$ROOT_DIR/crates/aura-platform/assets"
"$D8_BIN" --min-api 29 --lib "$ANDROID_JAR" --output "$TMP_DIR" \
  "$TMP_DIR/dev/ice/aura/AuraBridge.class"

cp "$TMP_DIR/classes.dex" "$ROOT_DIR/crates/aura-platform/assets/aura_bridge.dex"
ls -lh "$ROOT_DIR/crates/aura-platform/assets/aura_bridge.dex"
