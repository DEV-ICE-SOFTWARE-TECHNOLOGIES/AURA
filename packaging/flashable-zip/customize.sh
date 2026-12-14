#!/system/bin/sh
# AURA Unified Root Manager & Runtime — Dual-Mode Installer Hook
# Delegates booted installations/updates to `aura takeover --source "$MODPATH"`.

ui_print "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
ui_print "  DEV-ICE AURA — Unified Root Manager"
ui_print "  IBM Design Language · Pure Rust ARM64"
ui_print "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"

AURA_BIN="$MODPATH/system/bin/aura"
if [ ! -f "$AURA_BIN" ]; then
  abort "! Missing ARM64 binary: $AURA_BIN"
fi

chmod 0755 "$AURA_BIN"
chmod 0755 "$MODPATH/service.sh" "$MODPATH/post-fs-data.sh" "$MODPATH/action.sh" 2>/dev/null || true

# Clean installer metadata before staging
rm -rf "$MODPATH/META-INF" 2>/dev/null || true
set_perm_recursive "$MODPATH" 0 0 0755 0644
chmod 0755 "$MODPATH/system/bin/aura" "$MODPATH/service.sh" "$MODPATH/post-fs-data.sh" "$MODPATH/action.sh" 2>/dev/null || true

if [ "$BOOTMODE" = "true" ] && [ -d /data/adb ]; then
  WORK_DIR="/data/adb/aura/work"
  mkdir -p "$WORK_DIR" 2>/dev/null || WORK_DIR="/data/local/tmp"
  RUN_BIN="$WORK_DIR/aura_takeover_bin"
  cp -f "$AURA_BIN" "$RUN_BIN"
  chmod 0755 "$RUN_BIN"

  LOG_FILE="$WORK_DIR/aura_takeover_install.log"
  ui_print "- Installing AURA Runtime & Companion (existing root manager preserved)..."

  PIN_ARG=""
  if [ -f "$MODPATH/system/app/AuraTrigger/trigger.cert.sha256" ]; then
    PIN_HEX="$(tr -d ' \t\r\n' < "$MODPATH/system/app/AuraTrigger/trigger.cert.sha256")"
    if [ -n "$PIN_HEX" ]; then
      PIN_ARG="$PIN_HEX"
    fi
  fi

  (
    unset LD_PRELOAD LD_LIBRARY_PATH CLASSPATH ASH_STANDALONE
    export PATH="/system/bin:/system/xbin:/vendor/bin:$PATH"
    export ANDROID_ROOT="${ANDROID_ROOT:-/system}"
    export ANDROID_DATA="${ANDROID_DATA:-/data}"
    if [ -n "$PIN_ARG" ]; then
      exec "$RUN_BIN" takeover --source "$MODPATH" --trigger-cert-sha256 "$PIN_ARG"
    else
      exec "$RUN_BIN" takeover --source "$MODPATH"
    fi
  ) >"$LOG_FILE" 2>&1
  TAKEOVER_RC=$?

  if [ -s "$LOG_FILE" ]; then
    while IFS= read -r line; do
      ui_print "  $line"
    done < "$LOG_FILE"
  fi
  rm -f "$RUN_BIN"

  if [ "$TAKEOVER_RC" -ne 0 ]; then
    ui_print "! AURA staging check exited with code $TAKEOVER_RC."
    ui_print "- Existing root manager & modules were preserved."
  else
    ui_print "- AURA runtime & 4-gate self-test passed."
  fi

  # Install AuraTrigger companion APK cleanly so AURA appears in Launcher immediately
  TRIGGER_SRC="/data/adb/modules/aura/system/app/AuraTrigger/AuraTrigger.apk"
  [ -f "$TRIGGER_SRC" ] || TRIGGER_SRC="$MODPATH/system/app/AuraTrigger/AuraTrigger.apk"
  if [ -f "$TRIGGER_SRC" ]; then
    cp -f "$TRIGGER_SRC" /data/local/tmp/AuraTrigger.apk 2>/dev/null || true
    chmod 0644 /data/local/tmp/AuraTrigger.apk 2>/dev/null || true
    if pm install -r /data/local/tmp/AuraTrigger.apk >/dev/null 2>&1; then
      ui_print "- Installed AURA Launcher companion (dev.ice.aura.trigger)"
    fi
    rm -f /data/local/tmp/AuraTrigger.apk 2>/dev/null || true
  fi
fi

ui_print "- Installed canonical module: /data/adb/modules/aura"
ui_print "- Installed CLI: /system/bin/aura + Zero-UI AuraTrigger"
