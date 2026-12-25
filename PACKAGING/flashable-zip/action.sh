#!/system/bin/sh
# AURA Unified Runtime — One-Tap Action Launcher (Magisk / KernelSU / KernelSU-Next / SukiSU / APatch)
# Prefers module-free `/data/adb/aura/bin/aura` and launches the 120Hz IBM Carbon Touch GUI.

MODDIR="${0%/*}"
AURA_BIN="/data/adb/aura/bin/aura"
[ -x "$AURA_BIN" ] || AURA_BIN="$MODDIR/system/bin/aura"
[ -x "$AURA_BIN" ] || AURA_BIN="/system/bin/aura"

mkdir -p /data/adb/aura/work 2>/dev/null || true
RUN_BIN="/data/adb/aura/work/aura_action_bin"
if [ ! -d /data/adb/aura/work ]; then
  RUN_BIN="/data/local/tmp/aura_action_bin"
fi
cp -f "$AURA_BIN" "$RUN_BIN"
chmod 0755 "$RUN_BIN"

echo "- Launching AURA 120Hz IBM Carbon Touch GUI..."
echo "  (Use Exit -> Exit AURA to return cleanly)"

(
  unset LD_PRELOAD LD_LIBRARY_PATH CLASSPATH ASH_STANDALONE
  export PATH="/system/bin:/system/xbin:/vendor/bin:/data/adb/ksu/bin:/data/adb/magisk:/data/adb/ap/bin:$PATH"
  export ANDROID_ROOT="${ANDROID_ROOT:-/system}"
  export ANDROID_DATA="${ANDROID_DATA:-/data}"
  export AURA_MODULE_SOURCE="$MODDIR"
  exec "$RUN_BIN" run --backend android
)
RC=$?
rm -f "$RUN_BIN"
echo "- AURA exited (code $RC)."
exit 0
