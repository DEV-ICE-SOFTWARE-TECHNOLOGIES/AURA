#!/system/bin/sh
# AURA Unified Root Manager & Runtime — Interactive Companion Installer
# Launches AURA Touch GUI normally inside Magisk / KernelSU / KernelSU-Next / SukiSU / APatch
# without removing existing root managers or placing a Launcher icon unless explicitly triggered in the Root tab.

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

# Persist trigger cert pin for aurad without installing AuraTrigger APK
mkdir -p /data/adb/aura 2>/dev/null || true
chmod 0750 /data/adb/aura 2>/dev/null || true
for CERT_CAND in "$MODPATH/aura-assets/AuraTrigger/trigger.cert.sha256" "$MODPATH/system/app/AuraTrigger/trigger.cert.sha256"; do
  if [ -f "$CERT_CAND" ]; then
    cp -f "$CERT_CAND" /data/adb/aura/trigger.cert.sha256 2>/dev/null || true
    chmod 0600 /data/adb/aura/trigger.cert.sha256 2>/dev/null || true
    break
  fi
done

# Launch interactive AURA Touch GUI (unless Recovery update-binary already ran it)
if [ "$AURA_GUI_DONE" != "1" ]; then
  WORK_DIR="/data/adb/aura/work"
  mkdir -p "$WORK_DIR" 2>/dev/null || WORK_DIR="/data/local/tmp"
  [ -d "$WORK_DIR" ] || WORK_DIR="/tmp"
  RUN_BIN="$WORK_DIR/aura_installer_bin"
  cp -f "$AURA_BIN" "$RUN_BIN"
  chmod 0755 "$RUN_BIN"

  ui_print "- Launching AURA Touch GUI..."
  ui_print "  (Existing root manager preserved; use Root tab to replace managers or flash root)"

  LOG_FILE="$WORK_DIR/aura_install_gui.log"
  (
    unset LD_PRELOAD LD_LIBRARY_PATH CLASSPATH ASH_STANDALONE
    export PATH="/system/bin:/system/xbin:/vendor/bin:/data/adb/ksu/bin:/data/adb/magisk:/data/adb/ap/bin:$PATH"
    export ANDROID_ROOT="${ANDROID_ROOT:-/system}"
    export ANDROID_DATA="${ANDROID_DATA:-/data}"
    export AURA_MODULE_SOURCE="$MODPATH"
    if [ "$BOOTMODE" = "true" ]; then
      exec "$RUN_BIN" run --theme g100 --backend android
    else
      exec "$RUN_BIN" run --theme g100 --backend recovery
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
    ui_print "! AURA GUI exited with code $AURA_RC (see $LOG_FILE)"
  else
    ui_print "- AURA Touch GUI session completed cleanly."
  fi
fi

# Only keep /system/app/AuraTrigger overlay if the user explicitly activated Sole-Manager mode inside the GUI
if grep -q '"sole_manager"[[:space:]]*:[[:space:]]*true' /data/adb/aura/state.json 2>/dev/null \
   && [ -f /data/adb/modules/aura/system/app/AuraTrigger/AuraTrigger.apk ]; then
  mkdir -p "$MODPATH/system/app/AuraTrigger"
  cp -f /data/adb/modules/aura/system/app/AuraTrigger/AuraTrigger.apk "$MODPATH/system/app/AuraTrigger/AuraTrigger.apk"
else
  rm -rf "$MODPATH/system/app/AuraTrigger" 2>/dev/null || true
fi

# Clean installer metadata before staging
rm -rf "$MODPATH/META-INF" 2>/dev/null || true
set_perm_recursive "$MODPATH" 0 0 0755 0644
chmod 0755 "$MODPATH/system/bin/aura" "$MODPATH/service.sh" "$MODPATH/post-fs-data.sh" "$MODPATH/action.sh" 2>/dev/null || true

ui_print "- Installed module: /data/adb/modules/aura"
ui_print "- Installed CLI: /system/bin/aura"
ui_print "- Tip: Tap Action in your root manager anytime to open AURA!"
