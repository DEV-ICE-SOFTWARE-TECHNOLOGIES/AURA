#!/system/bin/sh
# AURA Bootloop-Guard — runs early during post-fs-data
# Increments attempt counter; restores latest snapshot and activates safe mode after 3 failed boots.

MODDIR="${0%/*}"
AURA_BIN="$MODDIR/system/bin/aura"
[ -x "$AURA_BIN" ] || AURA_BIN="/system/bin/aura"

mkdir -p /data/adb/aura 2>/dev/null || true
chmod 0750 /data/adb/aura 2>/dev/null || true

if [ -x "$AURA_BIN" ]; then
  GUARD_OUT="$("$AURA_BIN" root boot-guard record-attempt 2>/dev/null || true)"
  case "$GUARD_OUT" in
    *SAFE_MODE=1*)
      "$AURA_BIN" root snapshots restore latest >/data/adb/aura/safe_mode.log 2>&1 || true
      printf 'safe_mode=1\n' > /data/adb/aura/safe_mode.active
      chmod 0600 /data/adb/aura/safe_mode.active 2>/dev/null || true
      ;;
  esac
fi

exit 0
