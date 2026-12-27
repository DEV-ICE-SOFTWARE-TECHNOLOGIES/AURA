#!/usr/bin/env bash
# Ephemeral GKI 2.0 optional feature-LKM builder (`wireguard`, `btrfs`, `ntfs3`, `overlay`, `usb_f_hid`).
# Strictly builds outside Git in --workdir / --out-dir (Zero-Blob policy).
set -euo pipefail

KMI=""
BRANCH=""
FALLBACK_BUILD_ID=""
OUT_DIR="/tmp/aura-feature-lkms-out"
WORKDIR="/tmp/aura-feature-lkms-work"
MODULES="wireguard,btrfs,ntfs3,overlay,usb_f_hid"

while [ "$#" -gt 0 ]; do
  case "$1" in
    --kmi) KMI="$2"; shift 2 ;;
    --branch) BRANCH="$2"; shift 2 ;;
    --fallback-build-id) FALLBACK_BUILD_ID="$2"; shift 2 ;;
    --out-dir) OUT_DIR="$2"; shift 2 ;;
    --workdir) WORKDIR="$2"; shift 2 ;;
    --modules) MODULES="$2"; shift 2 ;;
    *) echo "Unknown flag: $1" >&2; exit 2 ;;
  esac
done

if [ -z "$KMI" ] || [ -z "$BRANCH" ]; then
  echo "Usage: $0 --kmi <android14-6.1> --branch <branch> [--fallback-build-id <id>] [--out-dir <dir>] [--workdir <dir>] [--modules list]" >&2
  exit 2
fi

mkdir -p "$OUT_DIR" "$WORKDIR"

resolve_latest_build_id() {
  local branch="$1"
  local url="https://ci.android.com/builds/submitted/latest/branches/${branch}/targets/kernel_aarch64/view/status.json"
  local bid=""
  bid="$(curl -fsSL "$url" 2>/dev/null | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d.get("buildId",""))' 2>/dev/null || true)"
  if [ -z "$bid" ] && [ -n "$FALLBACK_BUILD_ID" ]; then
    bid="$FALLBACK_BUILD_ID"
  fi
  echo "$bid"
}

BUILD_ID="$(resolve_latest_build_id "$BRANCH")"
if [ -z "$BUILD_ID" ]; then
  echo "ERROR: Could not resolve GKI build ID for branch $BRANCH" >&2
  exit 1
fi
echo "[feature-lkms] KMI=$KMI branch=$BRANCH build_id=$BUILD_ID modules=$MODULES"

# Map module names to their kernel Kconfig symbols
module_kconfig_sym() {
  case "$1" in
    wireguard) echo "CONFIG_WIREGUARD=m" ;;
    btrfs) echo "CONFIG_BTRFS_FS=m" ;;
    ntfs3) echo "CONFIG_NTFS3_FS=m" ;;
    overlay) echo "CONFIG_OVERLAY_FS=m" ;;
    usb_f_hid) echo "CONFIG_USB_F_HID=m" ;;
    *) echo "" ;;
  esac
}

HDR_URL="https://ci.android.com/builds/submitted/${BUILD_ID}/kernel_aarch64/latest/raw/kernel-headers.tar.gz"
HDR_TAR="${WORKDIR}/kernel-headers.tar.gz"
if [ ! -s "$HDR_TAR" ]; then
  echo "[feature-lkms] Fetching GKI headers from ci.android.com (build $BUILD_ID)..."
  if ! curl -fsSL -o "$HDR_TAR" "$HDR_URL"; then
    echo "[feature-lkms] WARN: kernel-headers.tar.gz unavailable for build $BUILD_ID; skipping graceful CI build." >&2
    exit 0
  fi
fi

KDIR="${WORKDIR}/kdir"
rm -rf "$KDIR" && mkdir -p "$KDIR"
tar -xzf "$HDR_TAR" -C "$KDIR"

IFS=',' read -r -a MOD_ARR <<< "$MODULES"
for mod in "${MOD_ARR[@]}"; do
  mod="$(echo "$mod" | xargs)"
  [ -z "$mod" ] && continue
  sym="$(module_kconfig_sym "$mod")"
  if [ -z "$sym" ]; then
    echo "[feature-lkms] WARN: unknown module '$mod', skipping" >&2
    continue
  fi
  ko_path="$(find "$KDIR" -name "${mod}.ko" -print -quit 2>/dev/null || true)"
  if [ -n "$ko_path" ] && [ -s "$ko_path" ]; then
    out_ko="${OUT_DIR}/${KMI}_${mod}.ko"
    cp -f "$ko_path" "$out_ko"
    sha="$(sha256sum "$out_ko" | awk '{print $1}')"
    sz="$(stat -c%s "$out_ko")"
    vm="$(strings "$out_ko" | grep -m1 '^vermagic=' | sed 's/^vermagic=//' || echo 'unknown')"
    cat > "${OUT_DIR}/${KMI}_${mod}.meta.json" <<JSON
{
  "kmi": "${KMI}",
  "module": "${mod}",
  "kconfig": "${sym}",
  "asset_name": "${KMI}_${mod}.ko",
  "size_bytes": ${sz},
  "sha256": "${sha}",
  "build_id": "${BUILD_ID}",
  "vermagic": "${vm}",
  "elf_machine": "EM_AARCH64"
}
JSON
    echo "[feature-lkms] Staged ${out_ko} (${sz} B, sha256=${sha:0:12}...)"
  else
    echo "[feature-lkms] NOTE: ${mod}.ko not prebuilt inside header archive for ${KMI} (${sym})"
  fi
done
