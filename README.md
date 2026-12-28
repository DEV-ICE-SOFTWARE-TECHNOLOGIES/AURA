# AURA — Native Zero-Touch Root (`AURA-SU`), Systemless Modules 2.0 & KMI-Safe Tuning

<p>
  <a href="https://github.com/DEV-ICE-SOFTWARE-TECHNOLOGIES/AURA/actions/workflows/lkm-kmi.yml"><img src="https://img.shields.io/github/actions/workflow/status/DEV-ICE-SOFTWARE-TECHNOLOGIES/AURA/lkm-kmi.yml?branch=main&amp;style=flat-square&amp;label=AURA-SU%20LKM&amp;labelColor=161616" alt="AURA-SU LKM (GKI 2.0)" /></a>
  <a href="https://github.com/DEV-ICE-SOFTWARE-TECHNOLOGIES/AURA/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/DEV-ICE-SOFTWARE-TECHNOLOGIES/AURA/ci.yml?branch=main&amp;style=flat-square&amp;label=Rust%20CI&amp;labelColor=161616" alt="AURA Rust CI" /></a>
  <a href="https://github.com/DEV-ICE-SOFTWARE-TECHNOLOGIES/AURA/actions/workflows/security.yml"><img src="https://img.shields.io/github/actions/workflow/status/DEV-ICE-SOFTWARE-TECHNOLOGIES/AURA/security.yml?branch=main&amp;style=flat-square&amp;label=RustSec%20Audit&amp;labelColor=161616" alt="RustSec Security Audit" /></a>
  <a href="https://github.com/DEV-ICE-SOFTWARE-TECHNOLOGIES/AURA/security/code-scanning"><img src="https://img.shields.io/github/actions/workflow/status/DEV-ICE-SOFTWARE-TECHNOLOGIES/AURA/github-code-scanning/codeql/badge.svg" alt="CodeQL SAST" /></a>
  <a href="https://github.com/DEV-ICE-SOFTWARE-TECHNOLOGIES/AURA/releases"><img src="https://img.shields.io/github/v/release/DEV-ICE-SOFTWARE-TECHNOLOGIES/AURA?style=flat-square&amp;label=Release&amp;color=0f62fe&amp;labelColor=161616" alt="Latest Release" /></a>
  <a href="Cargo.toml"><img src="https://img.shields.io/badge/Pure%20Rust-Zero%20C%20Legacy-0f62fe?style=flat-square&amp;labelColor=161616" alt="Pure Rust, Zero C Legacy" /></a>
  <a href="CRATES/aura-wasm/Cargo.toml"><img src="https://img.shields.io/badge/WASM%20Imports-0%20JS%20Shims-24a148?style=flat-square&amp;labelColor=161616" alt="WASM Zero JS Imports" /></a>
  <a href="SECURITY.md"><img src="https://img.shields.io/badge/Security-SECURITY.md-24a148?style=flat-square&amp;labelColor=161616" alt="Security Policy" /></a>
  <a href="LICENSE-MIT"><img src="https://img.shields.io/badge/License-MIT%20%2F%20Apache--2.0-0f62fe?style=flat-square&amp;labelColor=161616" alt="Dual License MIT / Apache-2.0" /></a>
</p>

> **AURA-SU** replaces fragile root-hiding stacks and custom kernel forks with a clean-room **Pure-Rust** daemon (`aurad`) and one minimal GKI 2.0 kernel module (**`aura_su.ko`**) over Generic Netlink **`"aura_su_v1"`**. Your stock GKI kernel stays untouched, global SELinux stays **`Enforcing`**, there is **no global `/system/bin/su` on disk**, and AURA opens from a randomized **Zero-UI Launcher Icon** into a 120 Hz IBM Carbon v11 UI.
>
> *14 Pure-Rust crates (`CRATES/*`, **MIT OR Apache-2.0**) + isolated `KERNEL/aura-su-lkm/` (**GPLv2-only**) · Supersedes the archived separate `AURA-SU` repository · Includes `AURA Vault` (`CRATES/aura-avb`, AVB Yellow), `Ghost-Session`, `AURA Tune` Stages 1 & 2, 120-FPS triple-buffered DRM Recovery, live `/dev/ptmx` Terminal / Linux / VFS / Desk / Ghost / Sentinel / Blackbox backends, and zero-blob `AURA GApps` anti-bootloop gates.*

---

## Why AURA-SU Is Revolutionary

| Area | Traditional Root (Magisk / KSU + Hiding Stack) | AURA-SU (Zero-Touch Architecture) |
| --- | --- | --- |
| **`su` binary** | Global `/system/bin/su` or mount tricks | **Zero `/system/bin/su` on disk.** Kernel exposes `su` strictly per Ed25519-granted UID; ungranted apps see nothing. |
| **Stealth / Hiding** | 5–10 module stack (Zygisk, Shamiko, NoHello, Treat Wheel) | **Zero Zygote injection** and zero hiding-module stack. |
| **SELinux & Kernel API** | Weakened SELinux or `/dev` / `/proc` nodes | **Global SELinux stays `Enforcing`.** Zero `/dev`/`/proc` UAPI files — Generic Netlink `"aura_su_v1"` with **Ed25519 handshake + process pinning**. |
| **Manager App** | Heavy APK + hardcoded `throne_uid` | **Zero-UI Randomized Launcher Icon.** Repacked & ECDSA-P256 V2-signed on-device to random package + random abstract socket (`OpenGui`-only). |
| **Kernel Tuning** | Custom kernel forks breaking GKI & monthly OTAs | **AURA Tune (Stage 1).** KMI-safe ZSTD-ZRAM, MGLRU, TCP BBR, I/O & EAS/`uclamp` on untouched stock GKI kernels. |
| **Code & Supply Chain** | Legacy C/C++ + vendored binaries | **100% Pure Rust userspace** (`MIT OR Apache-2.0`) + isolated `aura_su.ko` (`GPLv2-only`). Zero binaries committed in Git. |

---

## Live-Verified on Pixel 7 Pro (Stock Android 17)

Tested end-to-end on `cheetah` (`CP4A.261205.008.B2`, kernel `6.1.172-android14-11-g685790ab5382-ab16614533`, slot `_b`, commit `4906b10`):

| Check | Live Result |
| --- | --- |
| **Global SELinux** | **`Enforcing`** *(only type `su` in `policydb->permissive_map` + scoped `52 domain(s)` trigger/system policy)* |
| **Kernel Module & ABI** | **`aura_su ... Live`** · `struct module ABI: 0x440 == 0x440` · `53/53` CRCs · **`10/10` KCFI** |
| **Daemon & UAPI** | **`u:r:su:s0 root [aurad-uapi-ok] aura`** · Generic Netlink `"aura_su_v1"` Ed25519-authenticated |
| **Zero-Touch `su` Shim** | `su -v` → **`27.0:AURA-SU`**, `su -c "id"` → **`uid=0(root) ... u:r:su:s0`**, disk `/system/bin/su` **absent** |
| **Classic Root App (`org.adaway` 6.1.4)** | **Before grant:** blocked (*zero elevation*) · **After Ed25519 grant:** `pre-exec elevated uid=10309 exec=/product/bin/su` |
| **Randomized Launcher Icon → 120 Hz UI** | `com.sutvuebg.msdnrt/a.a.A` (`@h8sx7dqbjexj`) → tap launches **`1080×2340 @ 120Hz`**, **`88.9 FPS avg`**, `1.0 KB/frame`, **0 `connectto` denials** |
| **AURA Tune (Stage 1)** | **`21 / 21`** real Android 17 `/sys`, `/proc`, `/dev/cpuctl` nodes matched (`skipped_missing: []`) |

---

## Install AURA-SU

### Option 1 — Native GKI 2.0 `init_boot.img` + Fastboot *(Live Today)*
```bash
# 1. Build ephemeral aura_su.ko outside the repo (checks struct module ABI, CRCs & 10/10 KCFI)
bash SCRIPTS/build-aura-su-lkm.sh \
  --build-id <ab_build_id> --kmi android14-6.1 --uname <full_uname_r> \
  --config config.gz --out /tmp/aura_su.ko --boot-img stock_boot.img

# 2. Patch stock init_boot.img in Pure Rust (AVB0/AVBf footer, zero avbtool) & flash inactive slot
aura root patch-init-boot \
  --input stock_init_boot.img --output out_init_boot.img \
  --lkm /tmp/aura_su.ko --init aura-init \
  --pubkey <64hex> --kmi android14-6.1 --slot _b --trust-mode aura_full
fastboot flash init_boot_b out_init_boot.img && fastboot reboot

# 3. Sign & push per-UID grants (Zero-Touch: ungranted apps see NO root)
aura root sign-grants --key su.key --input grants.toml --output grants.sig
adb push grants.toml /data/local/tmp/aura_grants.toml
adb push grants.sig  /data/local/tmp/aura_grants.sig

# 4. Install or verify the Zero-UI randomized AURA Launcher Icon (auto-provisioned if staged)
su -c "/data/adb/aura/bin/aura trigger install --template /data/local/tmp/AuraTrigger.apk"
```

Verify & roll back at any time:
```bash
su -v                                            # -> 27.0:AURA-SU
su -c "id"                                       # -> uid=0(root) context=u:r:su:s0
su -c "ls -la /system/bin/su"                    # -> No such file or directory
su -c "/data/adb/aura/bin/aura root uapi-status" # -> connected: true, authenticated: true

# Instant 1-line stock rollback
adb reboot bootloader && fastboot flash init_boot_b stock_init_boot.img && fastboot reboot
```

### Option 2 — Self-Contained Release ZIP or Web Installer *(100% Offline, Zero Internet Required)*
Download the single self-contained **`AURA-VXXXXXX.zip`** from [GitHub Releases](https://github.com/DEV-ICE-SOFTWARE-TECHNOLOGIES/AURA/releases/latest) — it bundles **`aura-arm64`**, **`AuraBridge.dex`**, **`AuraTrigger.apk`**, **`aura-init`**, and all CI-built GKI 2.0 **`aura_su.ko`** KMI pools (`android14-6.1`, `android15-6.6`, `android16-6.12`) with lazy single-KMI extraction, so **no internet connection is ever required**. Or push it directly via the **[Web Installer](https://dev-ice-software-technologies.github.io/AURA/webflash.html)** in Chrome/Edge.

> **Using Magisk, KernelSU, SukiSU or APatch already?** AURA installs exclusively native **`AURA-SU`** and no longer bundles third-party root installers. You can still select **Keep Current Root** to run AURA as your Root Manager and test the full suite before switching to `AURA-SU`.

Resolve & patch directly from the single release ZIP:
```bash
aura root patch-init-boot \
  --input stock_init_boot.img --output out_init_boot.img \
  --init aura-init --pubkey <64hex> \
  --kmi-manifest kmi-pool-manifest.json --boot stock_boot.img \
  --pool-zip AURA-VXXXXXX.zip --slot _b --trust-mode aura_full

# Multi-module EROFS Schema v3 stress test (dry-run or live sandbox on device)
aura su stress-test --dry-run --json

# Universal AURA Recovery: Stock-Recovery-Hijack (vendor_boot v4, recovery.img, boot.img) & DLKM dry-run
aura recovery inspect stock_vendor_boot.img
aura recovery convert stock_vendor_boot.img --mode auto --split-stage --out aura-recovery.img
aura recovery probe-dlkm --dry-run --device cheetah
aura su stress-test --live-sandbox --slot _b --json

# AURA Tune status & per-app auto-switch via aurad
aura tune status
aura tune auto-switch on
aura tune app-profile com.miHoYo.GenshinImpact gaming
```

---

## Status Matrix: Live Today vs. Roadmap

| Component | Status | Notes |
| --- | --- | --- |
| **Native `aura_su.ko` + `"aura_su_v1"` UAPI** | **LIVE VERIFIED** | Ed25519 challenge-verify, pinning, global `Enforcing`, per-UID `su` shim, `10/10` KCFI |
| **Randomized Launcher Icon & 120 Hz UI** | **LIVE VERIFIED** | Pure-Rust V2 signer, auto-provision/hot-reload, `AuraBridge.dex` (`88.9 FPS`) & DRM/KMS (`~70 FPS`) |
| **Pure-Rust `init_boot` Patcher & Companion Root Adapters** | **LIVE VERIFIED** | LZ4-legacy/frame/gzip, CPIO `rdev`, `AVB0`/`AVBf` footer (zero `avbtool`); manages existing Magisk/KSU/APatch installs (AURA installs only `AURA-SU`) |
| **Systemless Modules 2.0 (`Schema v3`)** | **VERIFIED & HARDENED** | 4 visibility scopes, scope-aware & parent-whiteout conflict detection, atomic RCU transaction rollback, `aura su stress-test --dry-run\|--live-sandbox` |
| **AURA Tune — Stage 1 (KMI-Safe Runtime)** | **LIVE VERIFIED** | Zero custom kernel forks; ZSTD-ZRAM, MGLRU, TCP BBR, I/O, EAS/`uclamp` (`21/21` Android 17 nodes), 120 Hz UI & low-power Per-App Auto-Switch (`tune-profiles.toml`) |
| **AURA Tune — Stage 2 (DTBO OPP) & Feature LKMs** | **PLANNED (P3)** | Safety gates (`WritePermit`), `device-quirks.toml` & FDT header verifier exist; binary OPP rewriter & feature-LKM CI builds pending |
| **Trust Modes (1 / 2 / 3)** | **MODE 3 LIVE · 1 & 2 IMPLEMENTED** | Mode 3 (`AURA Full`) live today; Mode 1 (`Ghost-Session`) & Mode 2 (`AURA Vault`: `CRATES/aura-avb`, guided 5-step In-App Wizard with mandatory unlocked dry-run + stock backup, automatic `SITE/webflash.html` WebUSB ADB ↔ WebFastboot Auto-Sync handoff, `AURAVLT1`-only backup/re-import, `flags = 0`) implemented & unit-verified (Pixel 7 Pro dry-run ready) |
| **CI Prebuilt `aura_su.ko` KMI Pool & Patcher Coupling** | **LIVE IN CI (P1)** | `.github/workflows/lkm-kmi.yml` builds ephemeral `android14-6.1` / `android15-6.6` / `android16-6.12` pools with `kmi-pool-manifest.json` + lazy Setup-ZIP extraction + `init_boot` resolver |
| **120 Hz Grant & AURA Tune UI (`Root` Sub-Tabs)** | **IMPLEMENTED (P2)** | Direct `Controls \| Grants \| AURA Tune` Carbon sub-bar via `aurad` IPC, physical `Volume Up` Hardware-Gate for `ROLE_FULL_ROOT`, `0`-import WASM simulator demos |
| **Workstation Tools (`Terminal`, `Linux`, `Files`, `Desk`, `Ghost`, `Sentinel`, `DNA`, `Medic`, `Blackbox`)** | **PREVIEW (P5)** | Core Rust crates & UI previews exist (default tucked under `More` via `WorkspaceProfile::RootEssentials`); several CLI subcommands use mock/default state |
| **BYO `AttestationProvider` (`dev-attestation-hook`)** | **OFF BY DEFAULT** | Trait + 5 guardrails only; zero keyboxes, download links, or fetchers anywhere in repo or Hub |

---

## Workspace & License Boundary

| Crate / Directory | Responsibility | License |
| --- | --- | --- |
| `CRATES/aura-su` | Native `"aura_su_v1"` UAPI client, Ed25519 auth/grants, `aura-init`, Pure-Rust `boot_img_core` (`AVB0`/`AVBf`), `install_trigger_from_template`, optional disabled `attestation.rs`, legacy adapters | `MIT OR Apache-2.0` |
| `CRATES/aura-tune` | KMI-safe Stage 1 runtime tuning (`21/21` nodes live) & Stage 2 Pure-Rust DTBO safety gates / FDT header verifier | `MIT OR Apache-2.0` |
| `CRATES/aura-pkg` | Pure-Rust ZIP engine, Schema v2/v3 EROFS modules, V2 APK stealth signer, `ruzstd >= 0.9.1` chunk extractor | `MIT OR Apache-2.0` |
| `CRATES/aura-core` | OS-free IBM Carbon v11 UI (12 routes, default `RootEssentials` puts extras under `More`), 4 themes, EN/DE i18n, Trust Bar, `wasm32`-ready | `MIT OR Apache-2.0` |
| `CRATES/aura-platform` | Android `AuraBridge.dex` (with `/data/adb/aura/AuraBridge.dex` fallback), Recovery DRM/KMS, `evdev`, audio/haptics | `MIT OR Apache-2.0` |
| `CRATES/aura-cli` | Static ARM64 binary (`aura`), single-instance `aurad` (auto-trigger/hot-reload), multi-call `su` shim | `MIT OR Apache-2.0` |
| `CRATES/aura-{super,recovery,files,term,linux,webui,wasm}` | `super`/`aura_core`, donor recovery, 5-world VFS + Cloud Backup, Terminal, Linux, localhost WebUI, 0-import WASM | `MIT OR Apache-2.0` |
| `KERNEL/aura-su-lkm/` | Minimal ARM64 GKI 2.0 LKM (`aura_su.ko`): `"aura_su_v1"` Netlink, Ed25519 pinning, scoped `u:r:su:s0` + trigger socket SELinux policy, Zero-Touch hooks, RCU VFS, FRP-Write-Guard. **Zero `.ko` in Git.** | **`GPL-2.0-only`** |
| `ANDROID/bridge/` & `ANDROID/trigger/` | Minimal `AuraBridge.dex` (`0x01..0x0C` HWUI DisplayList) & frozen Zero-UI `a.a.A` launcher stub | `MIT OR Apache-2.0` |
| `PACKAGING/`, `SCRIPTS/`, `REGISTRY/`, `SITE/` | Single self-contained `AURA-VXXXXXX.zip` packaging, `build-aura-su-lkm.sh`, Online Hub registry, GitHub Pages portal | `MIT OR Apache-2.0` |

---

## Development & Verification Gates

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
make -C KERNEL/aura-su-lkm test
bash -n SCRIPTS/build-aura-su-lkm.sh
cargo build --release -p aura-wasm --target wasm32-unknown-unknown
cargo check --target aarch64-unknown-linux-musl -p aura-cli -p aura-su -p aura-tune
```

---

## Documentation & Portal

- **Developer & Power-User Wiki (Full Technical Reference):** [DOCS/WIKI.md](DOCS/WIKI.md) · https://dev-ice-software-technologies.github.io/AURA/wiki.html
- **Setup ZIP Packaging Spec:** [DOCS/AURA-ROOT-AIO-PACKAGING.md](DOCS/AURA-ROOT-AIO-PACKAGING.md)
- **Live Browser Simulator (Zero-Import WASM):** https://dev-ice-software-technologies.github.io/AURA/simulator.html
- **Web Installer (WebUSB ADB & WebFastboot):** https://dev-ice-software-technologies.github.io/AURA/webflash.html
- **Security Policy:** [SECURITY.md](SECURITY.md) · **Changelog:** [CHANGELOG.md](CHANGELOG.md)
- **DIOS (AURA OS) Convergence:** https://github.com/DEV-ICE-SOFTWARE-TECHNOLOGIES/DIOS

---

## License

All Pure-Rust userspace crates (`CRATES/*`) are dual-licensed under **MIT** ([LICENSE-MIT](LICENSE-MIT)) or **Apache-2.0** ([LICENSE-APACHE](LICENSE-APACHE)). The isolated GKI 2.0 kernel module (`KERNEL/aura-su-lkm/`) is strictly **GPLv2-only** behind the Linux Generic Netlink UAPI (`"aura_su_v1"`).
