#!/system/bin/sh
# AURA Daemon Launcher — starts `aurad` as uid=0 and resets boot-guard once boot completes.
# Only installs AuraTrigger Launcher Icon or removes legacy root managers if `sole_manager` is explicitly enabled.

MODDIR="${0%/*}"
AURA_BIN="$MODDIR/system/bin/aura"
[ -x "$AURA_BIN" ] || AURA_BIN="/system/bin/aura"

mkdir -p /data/adb/aura 2>/dev/null || true
chmod 0750 /data/adb/aura 2>/dev/null || true
rm -f /data/adb/aura/aurad.sock 2>/dev/null || true

for CERT_CAND in "$MODDIR/aura-assets/AuraTrigger/trigger.cert.sha256" "$MODDIR/system/app/AuraTrigger/trigger.cert.sha256"; do
  if [ -f "$CERT_CAND" ]; then
    cp -f "$CERT_CAND" /data/adb/aura/trigger.cert.sha256
    chmod 0600 /data/adb/aura/trigger.cert.sha256 2>/dev/null || true
    break
  fi
done

if [ -x "$AURA_BIN" ]; then
  (
    unset LD_PRELOAD LD_LIBRARY_PATH CLASSPATH ASH_STANDALONE
    export PATH="/system/bin:/system/xbin:/vendor/bin:/data/adb/ksu/bin:/data/adb/magisk:/data/adb/ap/bin:$PATH"
    export ANDROID_ROOT="${ANDROID_ROOT:-/system}"
    export ANDROID_DATA="${ANDROID_DATA:-/data}"
    export AURA_MODULE_SOURCE="$MODDIR"
    exec "$AURA_BIN" daemon --socket /data/adb/aura/aurad.sock
  ) >> /data/adb/aura/aurad.log 2>&1 &

  (
    TRIES=0
    while [ "$TRIES" -lt 90 ]; do
      if [ "$(getprop sys.boot_completed 2>/dev/null)" = "1" ]; then
        "$AURA_BIN" root boot-guard boot-completed >/dev/null 2>&1 || true
        rm -f /data/adb/aura/safe_mode.active 2>/dev/null || true

        if grep -q '"sole_manager"[[:space:]]*:[[:space:]]*true' /data/adb/aura/state.json 2>/dev/null; then
          if ! pm path dev.ice.aura.trigger >/dev/null 2>&1; then
            TRIGGER_APK="$MODDIR/system/app/AuraTrigger/AuraTrigger.apk"
            [ -f "$TRIGGER_APK" ] || TRIGGER_APK="$MODDIR/aura-assets/AuraTrigger/AuraTrigger.apk"
            if [ -f "$TRIGGER_APK" ]; then
              cp -f "$TRIGGER_APK" /data/local/tmp/AuraTrigger.apk 2>/dev/null || true
              chmod 0644 /data/local/tmp/AuraTrigger.apk 2>/dev/null || true
              pm install -r /data/local/tmp/AuraTrigger.apk >/dev/null 2>&1 || true
              rm -f /data/local/tmp/AuraTrigger.apk 2>/dev/null || true
            fi
          fi
          if "$AURA_BIN" root legacy 2>/dev/null | grep -q '"package_name"'; then
            "$AURA_BIN" takeover --source "$MODDIR" --replace-legacy-managers >/dev/null 2>&1 || true
          fi
        fi
        break
      fi
      TRIES=$((TRIES + 1))
      sleep 2
    done
  ) &
fi

exit 0
