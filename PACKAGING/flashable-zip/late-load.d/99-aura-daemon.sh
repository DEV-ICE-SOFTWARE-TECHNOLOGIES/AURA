#!/system/bin/sh
# AURA Temporary-Root Late-Load Bootstrap (KernelSU late-load.d hook)
# Strictly POSIX sh. Prefers module-free `/data/adb/aura/bin/aura`, starts `aurad`
# idempotently after `ksud late-load`, and ensures the randomized Stealth-Trigger APK
# via `aura trigger ensure` without aborting daemon startup on HyperOS restrictions.

AURAD_DIR="/data/adb/aura"
AURA_BIN="$AURAD_DIR/bin/aura"
[ -x "$AURA_BIN" ] || AURA_BIN="/data/adb/modules/aura/system/bin/aura"
[ -x "$AURA_BIN" ] || AURA_BIN="/system/bin/aura"
AURAD_SOCK="$AURAD_DIR/aurad.sock"

mkdir -p "$AURAD_DIR" 2>/dev/null || true
chmod 0700 "$AURAD_DIR" 2>/dev/null || true

# Record tmpfs late-load marker (0600 root:root) for spoof-resistant session detection
: > /dev/.aura_late_load 2>/dev/null || true
chmod 0600 /dev/.aura_late_load 2>/dev/null || true

export KSU_LATE_LOAD=1
export AURA_ENTRY_STAGE="late-load"

# Start aurad idempotently via `daemon start --entry-stage late-load`
if [ -x "$AURA_BIN" ]; then
  (
    unset LD_PRELOAD LD_LIBRARY_PATH CLASSPATH ASH_STANDALONE
    export PATH="/system/bin:/system/xbin:/vendor/bin:/data/adb/ksu/bin:/data/adb/magisk:/data/adb/ap/bin:$PATH"
    export ANDROID_ROOT="${ANDROID_ROOT:-/system}"
    export ANDROID_DATA="${ANDROID_DATA:-/data}"
    export KSU_LATE_LOAD=1
    export AURA_ENTRY_STAGE="late-load"
    exec "$AURA_BIN" daemon start --entry-stage late-load --socket "$AURAD_SOCK"
  ) >> "$AURAD_DIR/aurad.log" 2>&1 &

  # Best-effort self-heal for randomized Stealth-Trigger APK (never blocks daemon)
  (
    "$AURA_BIN" trigger ensure >> "$AURAD_DIR/provision.log" 2>&1 || true
  ) &
fi

exit 0
