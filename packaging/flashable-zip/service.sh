#!/system/bin/sh
# AURA Daemon Launcher — starts `aurad` as uid=0 and resets boot-guard once boot completes.

MODDIR="${0%/*}"
AURA_BIN="$MODDIR/system/bin/aura"
[ -x "$AURA_BIN" ] || AURA_BIN="/system/bin/aura"

mkdir -p /data/adb/aura 2>/dev/null || true
chmod 0750 /data/adb/aura 2>/dev/null || true
rm -f /data/adb/aura/aurad.sock 2>/dev/null || true

if [ -f "$MODDIR/system/app/AuraTrigger/trigger.cert.sha256" ]; then
  cp -f "$MODDIR/system/app/AuraTrigger/trigger.cert.sha256" /data/adb/aura/trigger.cert.sha256
  chmod 0600 /data/adb/aura/trigger.cert.sha256 2>/dev/null || true
fi

if [ -x "$AURA_BIN" ]; then
  (
    unset LD_PRELOAD LD_LIBRARY_PATH CLASSPATH ASH_STANDALONE
    export PATH="/system/bin:/system/xbin:/vendor/bin:$PATH"
    export ANDROID_ROOT="${ANDROID_ROOT:-/system}"
    export ANDROID_DATA="${ANDROID_DATA:-/data}"
    exec "$AURA_BIN" daemon --socket /data/adb/aura/aurad.sock
  ) >> /data/adb/aura/aurad.log 2>&1 &

  (
    TRIES=0
    while [ "$TRIES" -lt 90 ]; do
      if [ "$(getprop sys.boot_completed 2>/dev/null)" = "1" ]; then
        "$AURA_BIN" root boot-guard boot-completed >/dev/null 2>&1 || true
        rm -f /data/adb/aura/safe_mode.active 2>/dev/null || true
        if ! pm path dev.ice.aura.trigger >/dev/null 2>&1 && [ -f "$MODDIR/system/app/AuraTrigger/AuraTrigger.apk" ]; then
          cp -f "$MODDIR/system/app/AuraTrigger/AuraTrigger.apk" /data/local/tmp/AuraTrigger.apk 2>/dev/null || true
          chmod 0644 /data/local/tmp/AuraTrigger.apk 2>/dev/null || true
          pm install -r /data/local/tmp/AuraTrigger.apk >/dev/null 2>&1 || true
          rm -f /data/local/tmp/AuraTrigger.apk 2>/dev/null || true
        fi
        break
      fi
      TRIES=$((TRIES + 1))
      sleep 2
    done
  ) &
fi

exit 0
