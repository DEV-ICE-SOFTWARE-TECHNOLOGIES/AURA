#!/system/bin/sh
# AURA Unified Runtime — Module-Free Kiosk Setup Companion Installer
#
# Uses SKIPUNZIP=1 so Magisk / KernelSU / APatch NEVER blanket-unpack
# aura-assets/kmi-pool/* from AURA-VXXXXXX.zip. Launches the 4-Step Kiosk Setup
# Wizard (`aura setup`), installs AURA cleanly into `/data/adb/aura/` (with
# service.d / late-load.d hooks), and marks `$MODPATH/remove` for traceless
# self-deletion of the temporary module UNLESS the user explicitly opted into
# the expert "System-App Overlay" toggle.

SKIPUNZIP=1

ui_print "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
ui_print "  DEV-ICE AURA — Kiosk Setup Wizard"
ui_print "  Module-Free Runtime · Pure Rust ARM64"
ui_print "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"

# Lazily extract ONLY the minimal runtime files (NEVER aura-assets/kmi-pool/*)
unzip -o "$ZIPFILE" module.prop system/bin/aura -d "$MODPATH" >/dev/null 2>&1 \
  || abort "! Failed to extract AURA runtime binary from $ZIPFILE"
unzip -o "$ZIPFILE" 'aura-assets/*' -x 'aura-assets/kmi-pool/*' -d "$MODPATH" >/dev/null 2>&1 || true
unzip -o "$ZIPFILE" service.sh post-fs-data.sh action.sh sepolicy.rule -d "$MODPATH" >/dev/null 2>&1 || true

AURA_BIN="$MODPATH/system/bin/aura"
if [ ! -f "$AURA_BIN" ]; then
  abort "! Missing ARM64 binary: $AURA_BIN"
fi
chmod 0755 "$AURA_BIN"

# Persist KMI pool manifest and aura-init shim atomically if bundled
mkdir -p /data/adb/aura /data/adb/aura/bin 2>/dev/null || true
chmod 0700 /data/adb/aura /data/adb/aura/bin 2>/dev/null || true
if [ -f "$MODPATH/aura-assets/kmi-pool-manifest.json" ]; then
  if cp -f "$MODPATH/aura-assets/kmi-pool-manifest.json" /data/adb/aura/kmi-pool-manifest.json.tmp 2>/dev/null \
     && chmod 0600 /data/adb/aura/kmi-pool-manifest.json.tmp 2>/dev/null; then
    mv -f /data/adb/aura/kmi-pool-manifest.json.tmp /data/adb/aura/kmi-pool-manifest.json 2>/dev/null || rm -f /data/adb/aura/kmi-pool-manifest.json.tmp
  else
    rm -f /data/adb/aura/kmi-pool-manifest.json.tmp
  fi
fi
if [ -f "$MODPATH/aura-assets/aura-init" ]; then
  if cp -f "$MODPATH/aura-assets/aura-init" /data/adb/aura/bin/aura-init.tmp 2>/dev/null \
     && chmod 0755 /data/adb/aura/bin/aura-init.tmp 2>/dev/null; then
    mv -f /data/adb/aura/bin/aura-init.tmp /data/adb/aura/bin/aura-init 2>/dev/null || rm -f /data/adb/aura/bin/aura-init.tmp
  else
    rm -f /data/adb/aura/bin/aura-init.tmp
  fi
fi

# Launch interactive 4-Step Kiosk Setup Wizard (unless Recovery already ran it)
if [ "${AURA_GUI_DONE:-0}" != "1" ]; then
  WORK_DIR="/data/adb/aura/work"
  mkdir -p "$WORK_DIR" 2>/dev/null || WORK_DIR="/data/local/tmp"
  [ -d "$WORK_DIR" ] || WORK_DIR="/tmp"
  RUN_BIN="$WORK_DIR/aura_setup_bin"
  cp -f "$AURA_BIN" "$RUN_BIN"
  chmod 0755 "$RUN_BIN"

  ui_print "- Launching AURA 4-Step Kiosk Setup Wizard..."
  LOG_FILE="$WORK_DIR/aura_setup_gui.log"
  (
    unset LD_PRELOAD LD_LIBRARY_PATH CLASSPATH ASH_STANDALONE
    export PATH="/system/bin:/system/xbin:/vendor/bin:/data/adb/ksu/bin:/data/adb/magisk:/data/adb/ap/bin:$PATH"
    export ANDROID_ROOT="${ANDROID_ROOT:-/system}"
    export ANDROID_DATA="${ANDROID_DATA:-/data}"
    export AURA_SETUP_ZIP="$ZIPFILE"
    export AURA_MODULE_SOURCE="$MODPATH"
    if [ "$BOOTMODE" = "true" ]; then
      exec "$RUN_BIN" setup --backend android --zip "$ZIPFILE"
    else
      exec "$RUN_BIN" setup --backend recovery --zip "$ZIPFILE"
    fi
  ) >"$LOG_FILE" 2>&1
  AURA_RC=$?

  if [ -s "$LOG_FILE" ]; then
    while IFS= read -r line; do
      ui_print "  $line"
    done < "$LOG_FILE"
  fi
  rm -f "$RUN_BIN"

  if [ "$AURA_RC" -ne 0 ]; then
    ui_print "! AURA Setup Wizard exited with code $AURA_RC (see $LOG_FILE)"
  else
    ui_print "- AURA Setup Wizard completed cleanly."
  fi
fi

# Check whether the user explicitly enabled the expert System-App Overlay toggle.
# Default is FALSE (module-free runtime in /data/adb/aura/ + traceless self-deletion).
SYSTEM_APP_OPT=0
if grep -q '"system_app"[[:space:]]*:[[:space:]]*true' /data/adb/aura/trigger.json 2>/dev/null; then
  SYSTEM_APP_OPT=1
fi

rm -rf "$MODPATH/META-INF" 2>/dev/null || true

if [ "$SYSTEM_APP_OPT" = "1" ]; then
  ui_print "- Expert System-App Overlay enabled: preserving minimal trigger overlay module."
  mkdir -p "$MODPATH/system/app/AuraTrigger"
  if [ -f /data/adb/aura/trigger-repacked.apk ]; then
    cp -f /data/adb/aura/trigger-repacked.apk "$MODPATH/system/app/AuraTrigger/AuraTrigger.apk"
  elif [ -f "$MODPATH/aura-assets/AuraTrigger/AuraTrigger.apk" ]; then
    cp -f "$MODPATH/aura-assets/AuraTrigger/AuraTrigger.apk" "$MODPATH/system/app/AuraTrigger/AuraTrigger.apk"
  fi
  set_perm_recursive "$MODPATH" 0 0 0755 0644
  chmod 0755 "$MODPATH/system/bin/aura" "$MODPATH/service.sh" "$MODPATH/post-fs-data.sh" "$MODPATH/action.sh" 2>/dev/null || true
else
  # Module-free runtime: clean temporary module payload and mark for traceless self-deletion.
  rm -rf "$MODPATH/system" "$MODPATH/aura-assets" "$MODPATH/service.sh" "$MODPATH/post-fs-data.sh" "$MODPATH/action.sh" 2>/dev/null || true
  touch "$MODPATH/remove"
  if [ -d /data/adb/modules/aura ]; then
    touch /data/adb/modules/aura/remove 2>/dev/null || true
  fi
  ui_print "- Module-free runtime active at /data/adb/aura/ (0700)."
  ui_print "- Temporary installer module marked for traceless self-removal (\$MODPATH/remove)."
fi
