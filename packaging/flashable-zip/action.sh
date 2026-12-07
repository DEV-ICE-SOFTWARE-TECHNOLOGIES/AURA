#!/system/bin/sh
# AURA Universal Runtime — One-Tap Action Launcher (Magisk 28+ / KernelSU / APatch)

MODDIR="${0%/*}"
AURA_BIN="$MODDIR/system/bin/aura"
[ -x "$AURA_BIN" ] || AURA_BIN="/system/bin/aura"

RUN_BIN="/data/local/tmp/aura_action_bin"
cp -f "$AURA_BIN" "$RUN_BIN"
chmod 0755 "$RUN_BIN"

echo "- Launching AURA 120Hz IBM Carbon Touch GUI..."
echo "  (Use Exit -> Exit AURA to return cleanly)"

(
  unset LD_PRELOAD LD_LIBRARY_PATH CLASSPATH ASH_STANDALONE
  export PATH="/system/bin:/system/xbin:/vendor/bin:$PATH"
  export ANDROID_ROOT="${ANDROID_ROOT:-/system}"
  export ANDROID_DATA="${ANDROID_DATA:-/data}"
  exec "$RUN_BIN" run --theme g100 --backend android
)
RC=$?
rm -f "$RUN_BIN"
echo "- AURA exited (code $RC)."
exit 0
