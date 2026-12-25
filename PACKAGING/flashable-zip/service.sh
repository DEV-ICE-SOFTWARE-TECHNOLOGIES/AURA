#!/system/bin/sh
# AURA Daemon Launcher & Self-Heal Hook (fallback module service.sh when System-App mode is active)
# Prefers the module-free runtime binary at `/data/adb/aura/bin/aura`.

MODDIR="${0%/*}"
AURA_BIN="/data/adb/aura/bin/aura"
[ -x "$AURA_BIN" ] || AURA_BIN="$MODDIR/system/bin/aura"
[ -x "$AURA_BIN" ] || AURA_BIN="/system/bin/aura"

mkdir -p /data/adb/aura 2>/dev/null || true
chmod 0700 /data/adb/aura 2>/dev/null || true

if [ -x "$AURA_BIN" ]; then
  (
    unset LD_PRELOAD LD_LIBRARY_PATH CLASSPATH ASH_STANDALONE
    export PATH="/system/bin:/system/xbin:/vendor/bin:/data/adb/ksu/bin:/data/adb/magisk:/data/adb/ap/bin:$PATH"
    export ANDROID_ROOT="${ANDROID_ROOT:-/system}"
    export ANDROID_DATA="${ANDROID_DATA:-/data}"
    export AURA_MODULE_SOURCE="$MODDIR"
    exec "$AURA_BIN" daemon start --socket /data/adb/aura/aurad.sock
  ) >> /data/adb/aura/aurad.log 2>&1 &

  (
    TRIES=0
    while [ "$TRIES" -lt 90 ]; do
      if [ "$(getprop sys.boot_completed 2>/dev/null)" = "1" ]; then
        "$AURA_BIN" boot-guard mark-booted >/dev/null 2>&1 || true
        rm -f /data/adb/aura/safe_mode.active 2>/dev/null || true
        "$AURA_BIN" trigger ensure >/dev/null 2>&1 || true
        break
      fi
      TRIES=$((TRIES + 1))
      sleep 2
    done
  ) &
fi

exit 0
