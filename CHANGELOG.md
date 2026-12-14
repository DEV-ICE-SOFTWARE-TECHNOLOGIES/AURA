# Changelog

All notable changes in **DEV-ICE AURA (All-in-One Universal Runtime for Android)** are documented per release below, following the `VYYMMXX` (Year · Month · Release) versioning scheme.

---

## [V261214] — 2026-12-14

### Changes
- chore(release): name auto-release ZIP asset AURA-VYYMMXX.zip (`d23967f`)

---

## [V261213] — 2026-12-14

### Changes
- fix(ui): place Online Hub at top (collapsed), Local Packages expanded, Templates collapsed at bottom (`f426182`)

---

## [V261212] — 2026-12-14

### Changes
- feat(ui): add IBM Carbon collapsible Installer accordions, move Templates to bottom, and add AURA-SU Recovery guidance (`05d5d86`)

---

## [V261211] — 2026-12-14

### Changes
- fix(ui,takeover): use red 'Yes, Exit' button in SU Manager dialog and exit cleanly after takeover (`2f678a5`)

---

## [V261210] — 2026-12-14

### Changes
- fix(ui,root): gate Root tab behind SU manager dialog, show Recovery notice, and allow screensaver over modals (`3b002cc`)

---

## [V261209] — 2026-12-14

### Changes
- fix(installer,takeover): launch GUI normally in root apps and defer launcher icon + manager replacement to Root tab (`5a8f97c`)

---

## [V261208] — 2026-12-14

### Changes
- fix(takeover): make legacy root manager removal opt-in and install AuraTrigger APK for launcher visibility (`812dadb`)

---

## [V261207] — 2026-12-14

### Changes
- feat(aura-su): integrate Pure-AURA AURA-SU payload discovery, Online Hub entry & docs (`3beebe2`)

---

## [V261206] — 2026-12-14

### Unified Root Engine, `aurad` Zero-Trust IPC, `Root` Tab & Native Boot-Patcher Pipeline
- **Pure-Rust Unified Root Engine (`crates/aura-root`, `crates/aura-core/src/settings.rs`):**
  - Added capability-driven `SettingSchema` (`ExecutionContext`, `RootFamily`, `RootVariant`, `RootCapabilities`, `SettingControl`, `SettingValue`) and backend adapters for **Magisk / Kitsune Mask / Alpha**, **KernelSU / KSU-Next / SukiSU-Ultra (+ SUSFS probing)**, **APatch (SuperKey / KPM / Exclude)**, and **Recovery Offline (`BOOTMODE ONLY` gating)**.
  - Added Zero-Fork upstream manifest (`registry/sources.json`) with SHA-256, bundle fingerprint, Magisk APK ZIP validation, and `EM_AARCH64` ELF verification (`sources.rs`), authoritative `boot<slot>` KMI parser (`kmi.rs`), `ZeroizingSecret` CSPRNG APatch SuperKey manager (`superkey.rs`), legacy manager detector (`legacy.rs`), and Bootloop-Guard + snapshot rollback (`boot_guard.rs`).
- **`aurad` Zero-Trust Daemon, Atomic 6-Phase Full-Takeover & Zero-UI `AuraTrigger` (`crates/aura-cli/src/daemon.rs`, `crates/aura-root/src/ipc.rs`, `takeover.rs`, `android-trigger/`):**
  - Implemented `aura daemon` (`aurad`) on `/data/adb/aura/aurad.sock` with Linux kernel `SO_PEERCRED` verification and APK V2 certificate SHA-256 pinning restricting `dev.ice.aura.trigger` (`Theme.NoDisplay` stub) strictly to `OpenGui`.
  - Implemented atomic 6-phase `aura takeover` migrating `dev.ice.aura` → `/data/adb/modules/aura/` (`id=aura`), verifying the mandatory **4-gate self-test** with automatic snapshot rollback on any gate failure, suppressing Magisk `stub.apk`, and cleaning up legacy manager APKs.
  - Updated `packaging/flashable-zip/` (`module.prop`, `customize.sh`, `service.sh`, `post-fs-data.sh`, `action.sh`, `update-binary`).
- **5-Tab IBM Carbon UI (`Overview | Root | Modules | Installer | System`):**
  - Added the new `Root` tab (`NavTab::Root`) and data-driven dynamic `SettingSchema` renderer in `crates/aura-core/src/renderer.rs`, plus `aurad` status and Bootloop-Guard / Snapshot Rollback controls in the `System` tab.
  - Deferred Phase 4 (`aura-webui`) and hid unused WebUI toggles from the `System` tab.
- **Native Boot-Patcher Pipeline & Recovery Parity (`crates/aura-root/src/boot_patch.rs`, `aura root boot-inspect|boot-patch`):**
  - Implemented strict per-method partition dispatch (no global `BLOCK=auto`): Magisk staging outside `/dev/tmp`, KernelSU LKM authoritative KMI resolution from `boot<slot>` + GKI 2.0 pre-flight, and APatch `boot`-ONLY hard assertion (`ApatchBootOnlyViolation`) with direct `kptools` exit-code & size verification.
  - Added A/B inactive OTA slot targeting (`_a` ↔ `_b`), automatic `/data/adb/modules/aura/` bootstrap embedding, deterministic `openrecoveryscript` handover when live writes are denied, and 100 % Recovery ↔ Android parity.
- **Documentation & Portal (`docs/AURA-ROOT-AIO-PACKAGING.md`, `docs/WIKI.md`, `README.md`, `site/`):**
  - Updated packaging documentation for Pure-AURA **`AURA-SU`** (MIT OR Apache-2.0, zero AnyKernel3) alongside the optional external GPLv3 wrapper boundary, added `AURA-SU` to the Online Hub registry (`registry/registry.*`, `scripts/sync_registry.py`), and added `AURA-SU` payload auto-discovery in `aura-root::boot_patch`.

---

## [V261205] — 2026-12-07

### Changes
- fix(haptics): align FfEffect union to 8 bytes (offset 16, size 48) for 64-bit Linux UAPI (`5f0508a`)
- feat(recovery): add Direct-ALSA PCM fallback and IBM Tactile Haptics with Settings UI (`a814827`)

---

## [V261204] — 2026-12-07

### Changes
- feat(recovery): add AERA Recovery audio bridge backend and volume sync (`262ad4a`)

---

## [V261203] — 2026-12-07

### Changes
- fix(ci): enforce embedded AuraBridge.dex in release builds & support AURA_DISPATCH secret (`90f0eb6`)
- feat(release): exclude AROMA/ANI from Online Hub, add auto-updated CHANGELOG.md & downstream auto-dispatch (`47994bc`)

---

## [V261202] — 2026-12-07

### 🌐 AURA Online Hub, Reusable GitHub Action & Ecosystem Auto-Updates
- **AURA Online Hub Built Directly Into AURA (`crates/aura-core/src/registry.rs`, `renderer.rs`, `aura-cli`):** Added the native **`ONLINE HUB · AURA ECOSYSTEM`** section inside AURA's Installer Hub with live `SYNC HUB` refresh (`ONLINE`/`CACHED` status), embedded offline fallback snapshot, and 1-tap `GET ZIP` download + launch into the 4-Step Universal Installer Wizard.
- **Strict AURA-Only Hub Filtering:** Automatically excludes legacy `AROMA` / `ANI` packages across the registry crawler, native Rust parser, and web directory so the Online Hub stays 100% pure AURA.
- **Reusable Zero-Config Packager Action (`action.yml`, `scripts/aura_package.py`):** External projects can now package dual-mode Recovery + Magisk/KernelSU/APatch flashable ZIPs with a single step (`uses: DEV-ICE-SOFTWARE-TECHNOLOGIES/AURA@main`), complete with Schema v2 manifest validation, LF normalization, SHA-256 output, and automatic Online Hub registration.
- **Automatic Downstream Project Updates (`.github/workflows/release.yml`):** Every new `VYYMMXX` AURA release automatically updates `CHANGELOG.md`, attaches combined release notes, and dispatches rebuilds across all downstream AURA-powered repositories (Org/User + Online Hub registry) with zero developer intervention.
- **Single-ZIP Clean Releases:** Streamlined Auto-Release assets to a single canonical `AURA-Universal-Installer-arm64.zip` (with `version=VYYMMXX` baked into `module.prop`), `aura-arm64`, `SHA256SUMS.txt`, and `CHANGELOG.md`.
- **Web Online Hub Portal (`site/hub.html`):** Added filterable, searchable IBM Carbon Online Hub directory to the AURA website.

---

## [V261201] — 2026-12-07

### 📱 Qualcomm Snapdragon SDE/MSM DRM Fix (OnePlus 15 `sm8850`)
- **Skip Virtual & Writeback DRM Connectors (`crates/aura-platform/src/linux_drm.rs`):** Fixed `EINVAL (os error 22)` on Qualcomm Snapdragon SDE/MSM kernels (`sm8850` / OnePlus 15) where `Virtual-1`/`Virtual-2` (`5120x2560`) are listed as `CONNECTED` ahead of the physical `DSI-1` OLED panel (`1272x2772 @ 120 Hz`).
- **Priority Connector Ranking & Active CRTC Mode Adoption:** Ranks physical panels (`DSI` > `eDP`/`DPI`/`LVDS` > `DP`/`HDMI`) with active-CRTC preference and reads the CRTC's active `DrmModeInfo` via `DRM_IOCTL_MODE_GETCRTC` for flicker-free 120 Hz scanout.

### 🎨 IBM Design Language Website, Pure-Rust WASM Simulator & Auto-Release CI
- **Full IBM Carbon v11 Website (`site/`):** Launched `index.html`, `simulator.html` (live Pure-Rust `wasm32` framebuffer), `studio.html` (3-column Schema v2 TOML/JSON Wizard Studio), `webflash.html` (Chrome/Edge WebUSB ADB installer + live screen mirror), and `wiki.html` (`docs/WIKI.md`), powered by AURA's 9-chapter IBM Kinetic Canvas and all 4 official IBM themes (`Gray 100`, `Gray 90`, `Gray 10`, `White`).
- **Pixel 7 Pro Hardware Captures (`site/media/`):** Added 7 real hardware screenshots covering Android 17 (120 Hz), 4-Step Universal Installer, Exit Confirmation Modal, Recovery DRM/KMS (~70 FPS), and Kinetic Screensaver.
- **Automated `VYYMMXX` Release Pipeline (`.github/workflows/release.yml`):** Automatically tests, builds `AuraBridge.dex` + static `aarch64-unknown-linux-musl` binary, and publishes tagged releases on AURA code pushes.

---

## [0.1.0-alpha.1] — 2026-12-06

### 🚀 Clean-Room Pure-Rust Universal Runtime Foundation
- **IBM Carbon v11 Pure-Rust UI Engine (`crates/aura-core`):** 4 official IBM themes (`Gray 100`, `Gray 90`, `Gray 10`, `White`), `0px` architectural geometry, IBM Plex Sans & Mono typography, 9-chapter procedural IBM Kinetic Canvas, IBM Sonic Brand PCM16 audio synthesis, Power-button Screensaver toggle, and Exit Confirmation Modal.
- **4-Step Universal Installer & Schema v2 (`crates/aura-pkg`, `templates/`):** Pre-Flight → Options → Review → Live IBM Plex Console with Dry-Run safety, `aura pack` CLI, and declarative templates for Systemless Modules, Custom ROMs, and System Tools.
- **Dual-Mode Android 10–17 & Recovery Backends (`crates/aura-platform`, `android-bridge/`, `packaging/flashable-zip/`):** Live-verified `AuraBridge.dex` SurfaceControl (120 Hz) in Android/Magisk/KSU/APatch AND Pure-Rust Linux DRM/KMS Atomic + Legacy + fbdev with `pidfd_getfd` DRM master handoff (~70 FPS in OrangeFox Recovery).
