# `AURA-SU` & Universal Root AIO Packaging Specification

> **Official Pure-AURA Universal Root AIO:** [`DEV-ICE-SOFTWARE-TECHNOLOGIES/AURA-SU`](https://github.com/DEV-ICE-SOFTWARE-TECHNOLOGIES/AURA-SU) is the official Pure-AURA All-in-One flashable ZIP, strictly dual-licensed under **MIT OR Apache-2.0** — **zero AnyKernel3**, **zero GPLv3 code**, and **zero binaries committed to Git**, with automated upstream releases.
>
> *(Optional legacy wrapper note: Any external third-party AnyKernel3-based GPLv3 recovery wrapper **MUST** remain in a separate GPLv3 repository and consume `AURA` solely as prebuilt release artifacts; see §6 below.)*

---

## 1. Pure-AURA `AURA-SU` Architecture (Variant 1B)

| Repository | License | Contains | Must NEVER Contain |
| --- | --- | --- | --- |
| **`DEV-ICE-SOFTWARE-TECHNOLOGIES/AURA`** | **MIT OR Apache-2.0** | Clean-room Rust crates (`aura-core`, `aura-root`, `aura-pkg`, `aura-platform`, `aura-cli`, `aura-wasm`), `android-bridge/`, `android-trigger/`, `packaging/flashable-zip/`, `registry/sources.json`, `docs/` | Any GPLv3 AnyKernel3 shell scripts (`anykernel.sh`, `ak3-core.sh`) or vendored third-party `.apk`s, `.ko` modules, `magiskboot`, or `kptools` binaries |
| **`DEV-ICE-SOFTWARE-TECHNOLOGIES/AURA-SU`** *(official)* | **MIT OR Apache-2.0** | Pure-AURA dual-mode bootstrap (`zip-template/META-INF/com/google/android/update-binary`, `customize.sh`), stdlib-only Python auto-release scripts (`build.py`, `scripts/fetch_assets.py`, `scripts/check_updates.py`, `scripts/generate_changelog.py`), and CI audit suite (`tests/test_suite.py`) | Any AnyKernel3 scripts, GPLv3 code, ANI/AROMA code, or committed binaries |

---

## 2. Consumed Upstream Artifacts from `AURA`

`AURA-SU`'s automated CI pipeline fetches two categories of inputs from `DEV-ICE-SOFTWARE-TECHNOLOGIES/AURA`:

### 2.1 Static `aura-arm64` Runtime, Module Zip & Checksums
From [AURA GitHub Releases](https://github.com/DEV-ICE-SOFTWARE-TECHNOLOGIES/AURA/releases/latest):
- `aura-arm64` — static `aarch64-unknown-linux-musl` binary with embedded `AuraBridge.dex` and IBM Plex fonts.
- `AURA-Universal-Installer-arm64.zip` — canonical `/data/adb/modules/aura/` payload (`module.prop`, `service.sh`, `post-fs-data.sh`, `action.sh`, `AuraTrigger.apk`).
- `SHA256SUMS.txt` — authoritative SHA-256 digests verified prior to bundling (`aura-arm64` is also re-verified at runtime inside `update-binary` before `chmod 0755`).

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

At build time, `AURA-SU` extracts `lib/arm64-v8a/libmagiskboot.so` directly from the official `Magisk.apk` into `tools/magiskboot` and verifies it as `EM_AARCH64` ELF without needing AnyKernel3.

---

## 3. Mandatory Artifact Verification Rules

Every fetch/package step (matching `aura-root::sources`) **MUST** enforce:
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
| **Magisk & Forks** (`magisk`, `kitsune`, `alpha`) | `init_boot<slot>` if present, else `boot<slot>` | Staging directory **strictly outside `/dev/tmp`** (`/tmp/aura-work/magisk-<pid>` in Recovery, `/data/adb/aura/work/magisk-<pid>` in Android — Magisk `update-binary` runs `rm -rf /dev/tmp`); suppresses `stub.apk` deployment; embeds `/data/adb/modules/aura/`. |
| **KernelSU & Forks (LKM)** (`ksu`, `ksu_next`, `sukisu`) | `init_boot<slot>` (GKI 2.0) or `boot<slot>` fallback (legacy GKI without `init_boot`) | **ARM64 required.** Parses authoritative KMI (`androidNN-X.Y`) from `boot<slot>` kernel binary (`Linux version ...`) before falling back to `ksud boot-info current-kmi` → `uname -r` → `/vendor/lib/modules/*.ko` `vermagic=`. Hard abort before any write if non-GKI 2.0 or `<kmi>_kernelsu.ko` is missing/invalid. |
| **APatch (`KernelPatch`)** | **`boot<slot>` ONLY — NEVER `init_boot`** | **ARM64 required.** Hard runtime assertion (`ApatchBootOnlyViolation`) rejects any `*init_boot*` path or input image. Validates SuperKey (`8..=63` ASCII alnum, ≥1 letter + ≥1 digit, no placeholders), verifies `CONFIG_KALLSYMS=y` via `kptools -f`, checks `kptools -p` exit code AND `size > 0` directly before repack/flash, wipes temporary secrets, and stores SuperKey `0600` at `/data/adb/aura/apatch.key`. |

---

## 5. Pure-AURA `update-binary` CLI Contract

Inside `AURA-SU` (`zip-template/META-INF/com/google/android/update-binary`):

```sh
# 1. Verify aura-arm64 SHA-256 against aura-su.manifest.json before executing
[ "$ACTUAL_SHA" = "$EXPECTED_SHA" ] || abort "aura-arm64 checksum mismatch"
chmod 0755 "$AURA_BIN"

# 2. Interactive AURA Touch GUI (DRM/KMS in Recovery, SurfaceControl in Android)
"$AURA_BIN" run --theme g100 --backend recovery

# 3. Or headless / preset boot-inspect & boot-patch
"$AURA_BIN" root boot-inspect --method ksu --slot active --recovery
"$AURA_BIN" root boot-patch \
  --method ksu \
  --variant sukisu \
  --slot active \
  --ksud "$WORK/payloads/sukisu/ksud-aarch64-linux-android" \
  --lkm-dir "$WORK/payloads/sukisu" \
  --magiskboot "$WORK/tools/magiskboot" \
  --aura-source "$WORK/aura-module" \
  --recovery
```

For inactive OTA slot pre-patching in booted Android (auto-discovering staged `/data/adb/aura/su/payloads/`):

```sh
/data/adb/modules/aura/system/bin/aura root boot-patch \
  --method magisk \
  --slot inactive \
  --ors-handover
```

---

## 6. Optional Note for External Legacy AnyKernel3 (GPLv3) Wrappers

If a third-party maintainer chooses to wrap `aura-arm64` inside an external legacy **AnyKernel3 (GPLv3)** flasher instead of Pure-AURA `AURA-SU`:
- That external wrapper **MUST** live in a separate **GPL-3.0** repository (never inside `AURA` or `AURA-SU`).
- It **MUST** consume `aura-arm64` and `registry/sources.json` unmodified as prebuilt release artifacts (never fork/relicense AURA Rust sources under GPLv3).
- It **MUST NOT** export a global `BLOCK=auto` across methods and **MUST NOT** stage Magisk inside `/dev/tmp`.
