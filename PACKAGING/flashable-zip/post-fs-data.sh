#!/system/bin/sh
# AURA Bootloop-Guard & Early Daemon Bootstrap — runs during post-fs-data
# Prefers module-free `/data/adb/aura/bin/aura`.

MODDIR="${0%/*}"
AURA_BIN="/data/adb/aura/bin/aura"
[ -x "$AURA_BIN" ] || AURA_BIN="$MODDIR/system/bin/aura"
[ -x "$AURA_BIN" ] || AURA_BIN="/system/bin/aura"

mkdir -p /data/adb/aura 2>/dev/null || true
chmod 0700 /data/adb/aura 2>/dev/null || true

# Record tmpfs post-fs-data marker (0600 root:root) to distinguish persistent root from late-load
: > /dev/.aura_post_fs_data 2>/dev/null || true
chmod 0600 /dev/.aura_post_fs_data 2>/dev/null || true

for SECRET_FILE in /data/adb/aura/su.key /data/adb/aura/grants.toml /data/adb/aura/grants.sig /data/adb/aura/vault-keys.enc /data/adb/aura/apatch.key /data/adb/aura/webui.token /data/adb/aura/seamless.key /data/adb/aura/trigger.json /data/adb/aura/trigger.cert.sha256 /data/adb/aura/firewall.nft /data/adb/aura/firewall.ipt /data/adb/aura/options.toml /data/adb/aura/options.toml.bak /data/adb/aura/cloud-auth.toml /data/adb/aura/backup-state.json; do
  [ -f "$SECRET_FILE" ] && chmod 0600 "$SECRET_FILE" 2>/dev/null || true
done

if [ -f /aura_bootstrap.toml ] && [ ! -f /data/adb/aura/first_boot_provision.done ]; then
  cp -f /aura_bootstrap.toml /data/adb/aura/first_boot_provision.toml 2>/dev/null || true
  chmod 0600 /data/adb/aura/first_boot_provision.toml 2>/dev/null || true
fi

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

# AURA Sentinel Second-0 Early-Boot Firewall (0% Android VPN slot usage)
if [ -f /data/adb/aura/firewall.nft ] && [ ! -L /data/adb/aura/firewall.nft ] && command -v nft >/dev/null 2>&1; then
  nft -f /data/adb/aura/firewall.nft >/data/adb/aura/firewall.log 2>&1 || true
elif [ -f /data/adb/aura/firewall.ipt ] && [ ! -L /data/adb/aura/firewall.ipt ] && command -v sh >/dev/null 2>&1; then
  sh /data/adb/aura/firewall.ipt >/data/adb/aura/firewall.log 2>&1 || true
fi

exit 0
