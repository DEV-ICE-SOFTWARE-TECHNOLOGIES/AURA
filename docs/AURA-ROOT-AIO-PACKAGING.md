# `AURA-ROOT-AIO` — External GPLv3 Recovery Packaging & License Boundary Specification

> **License Boundary Notice:** The `DEV-ICE-SOFTWARE-TECHNOLOGIES/AURA` repository is strictly dual-licensed under **MIT OR Apache-2.0**.
> Any AnyKernel3-based Recovery All-in-One flashable ZIP (`AURA-Root-AIO`) **MUST** live in a separate **GPLv3** packaging repository and consume `AURA` solely as prebuilt release artifacts (`aura-arm64`) and declarative JSON metadata (`registry/sources.json`).

---

## 1. Why This Separation Exists

| Repository | License | Contains | Must NEVER Contain |
| --- | --- | --- | --- |
| **`DEV-ICE-SOFTWARE-TECHNOLOGIES/AURA`** | **MIT OR Apache-2.0** | Clean-room Rust crates (`aura-core`, `aura-root`, `aura-pkg`, `aura-platform`, `aura-cli`, `aura-wasm`), `android-bridge/` (`AuraBridge.dex`), `android-trigger/` (`AuraTrigger.apk`), `packaging/flashable-zip/`, `registry/sources.json`, `docs/` | Any GPLv3 AnyKernel3 shell scripts (`anykernel.sh`, `ak3-core.sh`), vendored third-party `.apk`s, `.ko` modules, `magiskboot`, or `kptools` binaries |
| **`AURA-Root-AIO`** *(external)* | **GPLv3** | AnyKernel3 recovery harness (`META-INF/.../update-binary`, `anykernel.sh`, `tools/`), fetch scripts consuming `registry/sources.json`, and release bundler | Modified/forked copies of AURA Rust source under incompatible licenses |

This boundary guarantees:
1. Downstream Rust embedders and Android ROM/module authors can reuse `AURA` freely under **MIT OR Apache-2.0**.
2. Users who want an AnyKernel3-driven Recovery AIO flasher can assemble one cleanly under **GPLv3** using official signed/hashed `AURA` releases.

---

## 2. Consumed Upstream Artifacts from `AURA`

An external `AURA-Root-AIO` build pipeline fetches two categories of inputs from `DEV-ICE-SOFTWARE-TECHNOLOGIES/AURA`:

### 2.1 Static `aura-arm64` Runtime & Checksums
From [AURA GitHub Releases](https://github.com/DEV-ICE-SOFTWARE-TECHNOLOGIES/AURA/releases/latest):
- `aura-arm64` — static `aarch64-unknown-linux-musl` binary with embedded `AuraBridge.dex` and IBM Plex fonts.
- `AURA-Universal-Installer-arm64.zip` — canonical `/data/adb/modules/aura/` payload (`module.prop`, `service.sh`, `post-fs-data.sh`, `action.sh`, `AuraTrigger.apk`).
- `SHA256SUMS.txt` — authoritative SHA-256 digests verified prior to bundling.

### 2.2 Zero-Fork Upstream Root Manifest (`registry/sources.json`)
Fetch `registry/sources.json` (`schema_version: 1`) from `AURA` (`main` or release tag). It declares 7 upstream root methods with zero forks and zero vendored binaries:

| `id` | `kind` | `family` / `variant` | Upstream Repo (`fallback_sources`) | `required` |
| --- | --- | --- | --- | --- |
| `magisk` | `magisk_apk` | `magisk` / `magisk_official` | `topjohnwu/Magisk` | `true` |
| `kitsune` | `magisk_apk` | `magisk` / `kitsune_mask` | `Jordan231111/KitsuneMagisk` (`AndnixSH/KitsuneMagisk`) | `false` |
| `magisk_alpha` | `magisk_apk` | `magisk` / `magisk_alpha` | `topjohnwu/Magisk` (prerelease + `canary.json` + `MAGISK_ALPHA_URL`) | `false` |
| `ksu` | `ksu_lkm` | `kernel_su` / `kernel_su_official` | `tiann/KernelSU` | `true` |
| `ksu_next` | `ksu_lkm` | `kernel_su` / `kernel_su_next` | `KernelSU-Next/KernelSU-Next` | `false` |
| `sukisu` | `ksu_lkm` | `kernel_su` / `suki_su_ultra` | `SukiSU-Ultra/SukiSU-Ultra` (`ShirkNeko/SukiSU-Ultra`) | `false` |
| `apatch` | `apatch_kp` | `a_patch` / `a_patch` | `bmax121/KernelPatch` (`info_repo: bmax121/APatch`) | `true` |

---

## 3. Mandatory Artifact Verification Rules

Every external fetch/package step (matching `aura-root::sources`) **MUST** enforce:
1. **SHA-256 & Bundle Fingerprint:** Verify SHA-256 for every fetched asset and record a deterministic sorted bundle fingerprint (`id:sha256`).
2. **Magisk APK Validation (`verify_magisk_apk`):**
   - File size `>= 100 KB`.
   - Valid ZIP archive containing both `AndroidManifest.xml` and `META-INF/com/google/android/update-binary`.
3. **AArch64 ELF Validation (`verify_aarch64_elf` for `ksud`, `kptools`, `*_kernelsu.ko`):**
   - File size `>= 4 KB`.
   - `\x7fELF` magic, `EI_CLASS == 2` (64-bit), `EI_DATA == 1` (little-endian), `e_machine == 183` (`EM_AARCH64`).
4. **KernelSU LKM Asset Filter:**
   - Only `ksud-aarch64-linux-android` and GKI 2.0 `*_kernelsu.ko` matching `(?:lkm-)?aarch64[-_](android[0-9]+-[0-9]+\.[0-9]+)_kernelsu\.ko`.

---

## 4. Strict Per-Method Partition Dispatch (No Global `BLOCK=auto`)

When `AURA-Root-AIO`'s `anykernel.sh` delegates to `aura-arm64`, **NEVER** set a global `BLOCK=auto` across methods. `aura root boot-inspect` and `aura root boot-patch` enforce these non-negotiable invariants identically in Custom Recovery (`DRM/KMS`) and Booted Android (`SurfaceControl`):

| Method | Allowed Target Partition(s) | Hard Pre-Flight & Safety Guards |
| --- | --- | --- |
| **Magisk & Forks** (`magisk`, `kitsune`, `alpha`) | `init_boot<slot>` if present, else `boot<slot>` | Staging directory **strictly outside `/dev/tmp`** (`/tmp/aura-work/magisk-<pid>` in Recovery, `/data/adb/aura/work/magisk-<pid>` in Android — Magisk `update-binary` runs `rm -rf /dev/tmp`); suppresses `stub.apk` deployment; embeds `/data/adb/modules/aura/`. |
| **KernelSU & Forks (LKM)** (`ksu`, `ksu_next`, `sukisu`) | `init_boot<slot>` (GKI 2.0) or `boot<slot>` fallback (legacy GKI without `init_boot`) | **ARM64 required.** Parses authoritative KMI (`androidNN-X.Y`) from `boot<slot>` kernel binary (`Linux version ...`) before falling back to `ksud boot-info current-kmi` → `uname -r` → `/vendor/lib/modules/*.ko` `vermagic=`. Hard abort before any write if non-GKI 2.0 or `<kmi>_kernelsu.ko` is missing/invalid. |
| **APatch (`KernelPatch`)** | **`boot<slot>` ONLY — NEVER `init_boot`** | **ARM64 required.** Hard runtime assertion (`ApatchBootOnlyViolation`) rejects any `*init_boot*` path or input image. Validates SuperKey (`8..=63` ASCII alnum, ≥1 letter + ≥1 digit, no placeholders), verifies `CONFIG_KALLSYMS=y` via `kptools -f`, checks `kptools -p` exit code AND `size > 0` directly before repack/flash, wipes temporary secrets, and stores SuperKey `0600` at `/data/adb/aura/apatch.key`. |

Additional shared guarantees:
- **Explicit Slot & Block Lookup:** Slot precedence `ro.boot.slot_suffix` → `/proc/cmdline` (`androidboot.slot_suffix=` / `androidboot.slot=`) → `ro.boot.slot` (`normal` → A-only `""`). Block devices are resolved strictly under `/dev/block/by-name/`, `/dev/block/bootdevice/by-name/`, `/dev/block/platform/*/by-name/`, and `/dev/block/platform/*/*/by-name/`.
- **Size Bounds Gate:** `0 < patched_size <= partition_size` is checked before every write.
- **A/B Inactive Slot (Post-OTA):** `--slot inactive` resolves `_a` ↔ `_b` and patches the inactive slot without modifying the currently booted slot.
- **`openrecoveryscript` Handover:** `--ors-handover` stages the verified image and emits a deterministic `openrecoveryscript` (`/cache/recovery/openrecoveryscript`) when direct block writes are denied in booted Android.

---

## 5. `anykernel.sh` CLI Integration Contract

Inside an external GPLv3 `AURA-Root-AIO` AnyKernel3 package:

```sh
# 1. Verify aura-arm64 SHA-256 before executing
echo "$EXPECTED_AURA_SHA256  $TMP/aura-arm64" | sha256sum -c - || abort "aura-arm64 checksum mismatch"
chmod 0755 "$TMP/aura-arm64"

# 2. Launch interactive AURA Recovery DRM/KMS Touch GUI (optional interactive mode)
"$TMP/aura-arm64" run --theme g100 --backend recovery

# 3. Inspect target partition & authoritative KMI for the chosen method
"$TMP/aura-arm64" root boot-inspect --method ksu --slot active --recovery

# 4. Execute strict per-method boot patch + embed /data/adb/modules/aura/
"$TMP/aura-arm64" root boot-patch \
  --method ksu \
  --variant sukisu \
  --slot active \
  --ksud "$TMP/tools/ksud" \
  --lkm-dir "$TMP/lkm" \
  --magiskboot "$TMP/tools/magiskboot" \
  --aura-source "$TMP/aura-module" \
  --recovery
```

For APatch (`boot`-ONLY):

```sh
"$TMP/aura-arm64" root boot-patch \
  --method apatch \
  --slot active \
  --kptools "$TMP/tools/kptools" \
  --kpimg "$TMP/tools/kpimg" \
  --magiskboot "$TMP/tools/magiskboot" \
  --superkey "$USER_SUPERKEY" \
  --aura-source "$TMP/aura-module" \
  --recovery
```

For inactive OTA slot pre-patching in booted Android (with `openrecoveryscript` handover fallback):

```sh
/data/adb/modules/aura/system/bin/aura root boot-patch \
  --method magisk \
  --slot inactive \
  --magisk-apk "$WORK/Magisk.apk" \
  --magiskboot "$WORK/magiskboot" \
  --ors-handover
```

---

## 6. Release Compliance Checklist for `AURA-Root-AIO` Maintainers

- [ ] Repository carries a `GPL-3.0` `LICENSE` file matching AnyKernel3.
- [ ] `aura-arm64` and `registry/sources.json` are fetched dynamically in CI or release builds (never forked/modified Rust sources).
- [ ] `SHA256SUMS.txt` from `AURA` is checked before packaging `aura-arm64`.
- [ ] No `BLOCK=auto` global override is exported into `anykernel.sh`.
- [ ] Magisk staging never touches `/dev/tmp`.
- [ ] Upstream credits & links to `DEV-ICE-SOFTWARE-TECHNOLOGIES/AURA` (MIT OR Apache-2.0), AnyKernel3 (GPLv3), and upstream root projects from `sources.json` are clearly attributed.
