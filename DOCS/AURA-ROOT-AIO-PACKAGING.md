# Dual Official Setup ZIPs (`AURA-ONLINE-SETUP` & `AURA-OFFLINE-SETUP`) Packaging Specification

> **Integrated Pure-AURA Monorepo Releases:** AURA's own GitHub Actions pipeline (`.github/workflows/release.yml`) emits both official flashable setup ZIPs directly from the unified `DEV-ICE-SOFTWARE-TECHNOLOGIES/AURA` monorepo — **zero AnyKernel3**, **zero GPLv3 code**, and **zero binaries committed to Git**. This supersedes the archived separate `AURA-SU` repository.
>
> - **Userspace (`CRATES/*`):** `MIT OR Apache-2.0` Pure Rust.
> - **Native Kernel Module (`KERNEL/aura-su-lkm/` — implemented & live-verified on Pixel 7 Pro Android 17, [`DOCS/WIKI.md`](WIKI.md)):** `GPLv2-only` GKI 2.0 `aura_su.ko`, isolated behind the Linux Generic Netlink UAPI (`"aura_su_v1"`). KMI pools are compiled ephemerally in CI and bundled only as release assets.
> - **`AURA-ONLINE-SETUP-VXXXXXX.zip`** (~3–6 MB): Slim dual-mode setup ZIP containing `aura-arm64`, the 4-Step Kiosk Setup Wizard (`aura setup`), and declarative `REGISTRY/sources.json` (downloads SHA-256-verified optional legacy root payloads on demand).
> - **`AURA-OFFLINE-SETUP-VXXXXXX.zip`**: Identical setup ZIP bundling release-time fetched, SHA-256 + APK/`EM_AARCH64`-verified optional legacy root payloads under `payloads/` + `payloads/manifest.json` (already-compressed `.apk` files stored with `ZIP_STORED` / `STORE` to minimize Recovery RAM and flash time).
> - **Honest CI KMI-Pool Status:** Today `.github/workflows/release.yml` bundles `aura-arm64`, `AuraBridge.dex`, `AuraTrigger.apk`, and `REGISTRY/sources.json` optional legacy payloads, while ephemeral CI-prebuilt per-KMI `aura_su.ko` pool bundling directly into Setup ZIPs is in progress (`SCRIPTS/build-aura-su-lkm.sh` is used for native `aura_su.ko` builds today; `.github/workflows/lkm-kmi.yml` runs host C11 & license-boundary gates).
>
> **3 Trust Modes:** **`AURA Ghost-Session`** (Locked BL GREEN, Sesame/RAM, fail-closed flash-write lock) · **`AURA Vault`** (Locked BL YELLOW, `avb_custom_key`, `dm-verity`, On-Device OTA resign, kernel FRP-Write-Guard) · **`AURA Full`** (Unlocked BL ORANGE / Custom ROMs, persistent `aura_core` anchor in `super`).
>
> *(Optional legacy wrapper note: Any external third-party AnyKernel3-based GPLv3 recovery wrapper **MUST** remain in a separate GPLv3 repository and consume `AURA` solely as prebuilt release artifacts; see §6 below.)*

---

## 1. Recovery Lazy-Extraction & Module-Free Runtime Contract

| Layer | Behavior | Invariant |
| --- | --- | --- |
| **Custom Recovery (`update-binary`)** | Extracts **ONLY** `system/bin/aura` → `/tmp/aura-arm64` (`unzip -p`) and runs `aura setup --backend recovery --zip "$ZIPFILE"`. | **NEVER** blanket-`unzip` `$ZIPFILE` into `/tmp` RAM. |
| **Booted Android (`customize.sh`)** | Sets `SKIPUNZIP=1`, extracts only runtime metadata + binary (never `payloads/*`), runs `aura setup --backend android --zip "$ZIPFILE"`, and marks `$MODPATH/remove` for traceless self-deletion unless the user explicitly enabled the expert System-App overlay toggle. | Module-free `/data/adb/aura/` (`0700`/`0600`) + `/data/adb/service.d/99-aura.sh` (+ `/data/adb/ksu/late-load.d/99-aura.sh`). |
| **Pure-Rust Lazy Payload Streamer (`CRATES/aura-pkg/src/lazy_payload.rs`)** | Reads only the ZIP Central Directory (`payloads/manifest.json`) to detect `OfflineBundle` vs `OnlineSetup`, then streams ONLY the user-selected root method's entries in 64 KiB chunks with on-the-fly SHA-256 verification. | Fail-closed: deletes destination file immediately on any SHA-256, APK, or `EM_AARCH64` mismatch. |
| **Release Payload Fetcher (`SCRIPTS/fetch_root_payloads.py`)** | Runs exclusively on GitHub Actions runners at release time using `REGISTRY/sources.json`, verifies every APK & ELF, extracts `lib/arm64-v8a/libmagiskboot.so` → `payloads/tools/magiskboot`, and writes `payloads/manifest.json`. | Zero third-party binaries ever committed to Git. |

---

## 2. Monorepo CI Build Inputs & Optional Legacy Manifest

AURA's single monorepo CI pipeline builds and bundles everything in-house — no separate `AURA-SU` repo is required:

### 2.1 Static `aura-arm64` Runtime, Native `aura_su.ko` KMI Pool & Checksums
Produced directly by [AURA GitHub Releases](https://github.com/DEV-ICE-SOFTWARE-TECHNOLOGIES/AURA/releases/latest):
- `aura-arm64` — static `aarch64-unknown-linux-musl` binary with embedded `AuraBridge.dex` and IBM Plex fonts.
- **Native `aura_su.ko` KMI Pool (`KERNEL/aura-su-lkm/` — GPLv2-only):** Ephemerally compiled per GKI 2.0 KMI (`6.1` / `6.6` / `6.12+`) via `SCRIPTS/build-aura-su-lkm.sh` / `.github/workflows/lkm-kmi.yml`, validated for `struct module` BTF ABI, `__versions` CRCs, and **10/10 KCFI hashes** (including SELinux `avtab_search_node` & `avtab_insert_nonunique` for the Launcher Icon trigger socket), never committed to Git.
- Module-free runtime payload installed into `/data/adb/aura/` (`0700`/`0600`) with `/data/adb/service.d/99-aura.sh` (+ `/data/adb/ksu/late-load.d/99-aura.sh`), `aura trigger install`, and automatic `aurad` Launcher Icon provisioning/self-heal/hot-reload.
- `SHA256SUMS.txt` — authoritative SHA-256 digests verified prior to bundling and at runtime before `chmod 0755`.

### 2.2 Zero-Fork Optional Legacy Root Manifest (`REGISTRY/sources.json`)
`REGISTRY/sources.json` (`schema_version: 1`) lives directly in the `AURA` monorepo and declares 7 optional upstream legacy backends with zero forks and zero vendored binaries:

| `id` | `kind` | `family` / `variant` | Upstream Repo (`fallback_sources`) | `required` |
| --- | --- | --- | --- | --- |
| `magisk` | `magisk_apk` | `magisk` / `magisk_official` | `topjohnwu/Magisk` | `true` |
| `kitsune` | `magisk_apk` | `magisk` / `kitsune_mask` | `Jordan231111/KitsuneMagisk` (`AndnixSH/KitsuneMagisk`) | `false` |
| `magisk_alpha` | `magisk_apk` | `magisk` / `magisk_alpha` | `topjohnwu/Magisk` (prerelease + `canary.json` + `MAGISK_ALPHA_URL`) | `false` |
| `ksu` | `ksu_lkm` | `kernel_su` / `kernel_su_official` | `tiann/KernelSU` | `true` |
| `ksu_next` | `ksu_lkm` | `kernel_su` / `kernel_su_next` | `KernelSU-Next/KernelSU-Next` | `false` |
| `sukisu` | `ksu_lkm` | `kernel_su` / `suki_su_ultra` | `SukiSU-Ultra/SukiSU-Ultra` (`ShirkNeko/SukiSU-Ultra`) | `false` |
| `apatch` | `apatch_kp` | `a_patch` / `a_patch` | `bmax121/KernelPatch` (`info_repo: bmax121/APatch`) | `true` |

At release time, AURA's CI extracts `lib/arm64-v8a/libmagiskboot.so` directly from the official `Magisk.apk` into `payloads/tools/magiskboot` and verifies it as `EM_AARCH64` ELF without needing AnyKernel3.

---

## 3. Mandatory Artifact Verification Rules

Every fetch/package step (matching `aura-su::sources`) **MUST** enforce:
1. **SHA-256 & Bundle Fingerprint:** Verify SHA-256 for every fetched asset and record a deterministic sorted bundle fingerprint (`id:sha256`).
2. **Magisk APK Validation (`verify_magisk_apk`):**
   - File size `>= 100 KB`.
   - Valid ZIP archive containing both `AndroidManifest.xml` and `META-INF/com/google/android/update-binary`.
3. **AArch64 ELF Validation (`verify_aarch64_elf` for `ksud`, `kptools`, `magiskboot`, `*_kernelsu.ko`):**
   - File size `>= 4 KB`.
   - `\x7fELF` magic, `EI_CLASS == 2` (64-bit), `EI_DATA == 1` (little-endian), `e_machine == 183` (`EM_AARCH64`).
4. **KernelSU LKM Asset Filter:**
   - Only `ksud-aarch64-linux-android` and GKI 2.0 `*_kernelsu.ko` matching `(?:lkm-)?aarch64[-_](android[0-9]+-[0-9]+\.[0-9]+)_kernelsu\.ko`.

---

## 4. Strict Per-Method Partition Dispatch & Payload Auto-Discovery

`AURA-SU` never uses global `BLOCK=auto`. `aura root boot-inspect` and `aura root boot-patch` enforce these non-negotiable invariants identically in Custom Recovery (`DRM/KMS`) and Booted Android (`SurfaceControl`), and automatically discover staged payloads under `/data/adb/aura/su/payloads/<method>/` (or `/tmp/aura-su/payloads/<method>/` in Recovery, or `$AURA_SU_PAYLOAD_DIR`):

| Method | Allowed Target Partition(s) | Hard Pre-Flight & Safety Guards |
| --- | --- | --- |
| **Magisk & Forks** (`magisk`, `kitsune`, `alpha`) | `init_boot<slot>` if present, else `boot<slot>` | Staging directory **strictly outside `/dev/tmp`** (`/tmp/aura-work/magisk-<pid>` in Recovery, `/data/adb/aura/work/magisk-<pid>` in Android — Magisk `update-binary` runs `rm -rf /dev/tmp`); suppresses `stub.apk` deployment; bootstraps module-free `/data/adb/aura/`. |
| **KernelSU & Forks (LKM)** (`ksu`, `ksu_next`, `sukisu`) | `init_boot<slot>` (GKI 2.0) or `boot<slot>` fallback (legacy GKI without `init_boot`) | **ARM64 required.** Parses authoritative KMI (`androidNN-X.Y`) from `boot<slot>` kernel binary (`Linux version ...`) before falling back to `ksud boot-info current-kmi` → `uname -r` → `/vendor/lib/modules/*.ko` `vermagic=`. Hard abort before any write if non-GKI 2.0 or `<kmi>_kernelsu.ko` is missing/invalid. |
| **APatch (`KernelPatch`)** | **`boot<slot>` ONLY — NEVER `init_boot`** | **ARM64 required.** Hard runtime assertion (`ApatchBootOnlyViolation`) rejects any `*init_boot*` path or input image. Validates SuperKey (`8..=63` ASCII alnum, ≥1 letter + ≥1 digit, no placeholders), verifies `CONFIG_KALLSYMS=y` via `kptools -f`, checks `kptools -p` exit code AND `size > 0` directly before repack/flash, wipes temporary secrets, and stores SuperKey `0600` at `/data/adb/aura/apatch.key`. |

---

## 5. Pure-AURA `update-binary` CLI Contract

Inside `AURA-ONLINE-SETUP` / `AURA-OFFLINE-SETUP` (`PACKAGING/flashable-zip/META-INF/com/google/android/update-binary`):

```sh
# 1. Extract ONLY aura-arm64 to /tmp and verify SHA-256 before executing (lazy extraction)
[ "$ACTUAL_SHA" = "$EXPECTED_SHA" ] || abort "aura-arm64 checksum mismatch"
chmod 0755 "$AURA_BIN"

# 2. Launch 4-Step Kiosk Setup Wizard (DRM/KMS in Recovery, SurfaceControl in Android)
#    Honors persisted /data/adb/aura/options.toml theme, scale, language & recovery_rotation!
"$AURA_BIN" setup --backend recovery --zip "$ZIPFILE"

# 3. Or headless / preset boot-inspect & boot-patch
"$AURA_BIN" root boot-inspect --method ksu --slot active --recovery
"$AURA_BIN" root boot-patch \
  --method ksu \
  --variant sukisu \
  --slot active \
  --ksud "$WORK/payloads/sukisu/ksud-aarch64-linux-android" \
  --lkm-dir "$WORK/payloads/sukisu" \
  --magiskboot "$WORK/tools/magiskboot" \
  --aura-source "$WORK/aura-runtime" \
  --recovery
```

For inactive OTA slot pre-patching in booted Android (auto-discovering staged `/data/adb/aura/su/payloads/`):

```sh
/data/adb/aura/bin/aura root boot-patch \
  --method magisk \
  --slot inactive \
  --ors-handover
```

---

## 6. Optional Note for External Legacy AnyKernel3 (GPLv3) Wrappers

If a third-party maintainer chooses to wrap `aura-arm64` inside an external legacy **AnyKernel3 (GPLv3)** flasher instead of Pure-AURA setup ZIPs:
- That external wrapper **MUST** live in a separate **GPL-3.0** repository (never inside `AURA`).
- It **MUST** consume `aura-arm64` and `REGISTRY/sources.json` unmodified as prebuilt release artifacts (never fork/relicense AURA Rust userspace sources under GPLv3).
- It **MUST NOT** export a global `BLOCK=auto` across methods and **MUST NOT** stage Magisk inside `/dev/tmp`.
