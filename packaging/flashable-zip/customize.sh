#!/system/bin/sh
# AURA Universal Runtime — Magisk / KernelSU / APatch Interactive Touch GUI Installer
# Runs inside Magisk/KSU/APatch module_installer.sh (`BOOTMODE=true`) or Recovery (`BOOTMODE=false`).

ui_print "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
ui_print "  DEV-ICE AURA — Universal Runtime"
ui_print "  IBM Design Language · Pure Rust ARM64"
ui_print "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"

AURA_BIN="$MODPATH/system/bin/aura"
if [ ! -f "$AURA_BIN" ]; then
  abort "! Missing ARM64 binary: $AURA_BIN"
fi

chmod 0755 "$AURA_BIN"
chmod 0755 "$MODPATH/action.sh" 2>/dev/null || true

# Skip launching a second GUI instance if update-binary already ran it in Recovery
if [ "$AURA_GUI_DONE" != "1" ]; then
  # Stage executable binary to an exec-guaranteed path (safe on all Android 10-17 mounts)
  RUN_BIN="/data/local/tmp/aura_installer_bin"
  mkdir -p /data/local/tmp 2>/dev/null || RUN_BIN="/tmp/aura_installer_bin"
  cp -f "$AURA_BIN" "$RUN_BIN"
  chmod 0755 "$RUN_BIN"

  ui_print "- Launching AURA Touch GUI..."
  ui_print "  (Tap Exit -> Exit AURA when done to finish installation)"

  # Clean environment so Magisk BusyBox / LD_PRELOAD never interferes with ART app_process64
  LOG_FILE="/data/local/tmp/aura_magisk_install.log"
  [ -d /data/local/tmp ] || LOG_FILE="/tmp/aura_magisk_install.log"

  (
    unset LD_PRELOAD LD_LIBRARY_PATH CLASSPATH ASH_STANDALONE
    export PATH="/system/bin:/system/xbin:/vendor/bin:$PATH"
    export ANDROID_ROOT="${ANDROID_ROOT:-/system}"
    export ANDROID_DATA="${ANDROID_DATA:-/data}"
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
    ui_print "! AURA exited with code $AURA_RC (check $LOG_FILE)"
  else
    ui_print "- AURA Touch GUI session completed cleanly."
  fi
fi

# Clean installer metadata from module directory
rm -rf "$MODPATH/META-INF" 2>/dev/null || true
set_perm_recursive "$MODPATH" 0 0 0755 0644
chmod 0755 "$MODPATH/system/bin/aura" "$MODPATH/action.sh" 2>/dev/null || true

ui_print "- Installed CLI: /system/bin/aura"
ui_print "- Tip: Tap the Action button in Magisk/KSU/APatch anytime to open AURA!"
