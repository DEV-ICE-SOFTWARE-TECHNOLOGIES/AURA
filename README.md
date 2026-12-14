# AURA — Unified Root Manager & All-in-One Universal Runtime for Android

> **100% clean-room Pure-Rust runtime, unified root manager (Magisk & Forks / KernelSU & SukiSU+SUSFS / APatch), and universal installer for Android 10–17 & Custom Recovery.**
>
> *Strictly styled to the **IBM Design Language (Carbon v11)** · Dual-licensed under **MIT OR Apache-2.0** · Inspired by [amarullz's AROMA Installer](https://github.com/amarullz/AROMA-Installer).*

---

## Key Capabilities

- **100 % Pure Rust, Zero C Legacy:** Single static `arm64-v8a` binary (`aarch64-unknown-linux-musl`) for Android 10–17 (`SurfaceControl` 120 Hz GPU DisplayList via embedded `AuraBridge.dex`) and Custom Recovery (Pure-Rust `DRM/KMS` Atomic + `fbdev`, ~70 FPS), plus native `wasm32` browser simulator.
- **Unified 5-Tab IBM Carbon UI (`Overview | Root | Modules | Installer | System`):**
  - **`Root` Tab:** Capability-driven `SettingSchema` adapting automatically to **Magisk / Kitsune Mask (SuList) / Alpha**, **KernelSU / KSU-Next / SukiSU-Ultra (+ SUSFS probe)**, **APatch (SuperKey / KPM / Exclude)**, and **Recovery Offline (`BOOTMODE ONLY` gating)**.
  - **`System` Tab:** Official IBM themes (`Gray 100`, `Gray 90`, `Gray 10`, `White`), rotation, scaling, `EN`/`DE` i18n, 9-chapter IBM Kinetic Canvas, Power-button Screensaver, IBM Sonic Brand 48 kHz audio, tactile haptics, and universal `aurad` / Bootloop-Guard / Snapshot Rollback controls.
- **`aurad` Zero-Trust IPC Daemon & `AuraTrigger` Stub:**
  - Unix-domain socket (`/data/adb/aura/aurad.sock`) authenticated by kernel `SO_PEERCRED` (`uid == 0` full control; Zero-UI `dev.ice.aura.trigger` APK verified via V2 signing certificate SHA-256 pinning and strictly locked to `OpenGui`-only).
  - FBE-protected `0600` secrets under `/data/adb/aura/` (`apatch.key`).
- **Atomic 6-Phase Full-Takeover & Bootloop-Guard:**
  - Atomically migrates `dev.ice.aura` → `/data/adb/modules/aura/` with rollback snapshots, a mandatory **4-gate self-test** before legacy manager cleanup, Magisk `stub.apk` suppression, and automatic Safe-Mode rollback on 3 consecutive failed boots.
- **Native Boot-Patcher Pipeline & Recovery Parity (`aura-root::boot_patch`):**
  - Strict per-method partition dispatch (never global `BLOCK=auto`):
    - **Magisk & Forks:** `init_boot` (or `boot` fallback), staging strictly outside `/dev/tmp`, stub suppression.
    - **KernelSU & Forks (LKM):** authoritative KMI (`androidXX-Y.Z`) parsed from `boot<slot>` kernel binary + GKI 2.0 & `EM_AARCH64` `.ko` pre-flight before any block write.
    - **APatch (`KernelPatch`):** hard assertion `boot` ONLY (never `init_boot`), `ZeroizingSecret` SuperKey validation, `CONFIG_KALLSYMS` check, and direct `kptools` exit-code + size validation before repack/flash.
  - Full **A/B inactive OTA slot** targeting (`_a` ↔ `_b`), automatic `/data/adb/modules/aura/` bootstrap embedding, and deterministic `openrecoveryscript` handover when direct live writes are blocked.
- **Zero-Fork Upstream Manifest (`registry/sources.json`):** Declarative 7-method upstream manifest with SHA-256, APK structure, and `EM_AARCH64` ELF checks — zero third-party APKs or `.ko` binaries checked into this repository.
- **Official Pure-AURA Universal Root AIO (`AURA-SU`):** [DEV-ICE-SOFTWARE-TECHNOLOGIES/AURA-SU](https://github.com/DEV-ICE-SOFTWARE-TECHNOLOGIES/AURA-SU) packages `aura-arm64` + verified upstream root payloads under **MIT OR Apache-2.0** (zero AnyKernel3, zero GPLv3, automated upstream releases) and integrates directly with the AURA Online Hub & `aura-root::boot_patch`.

---

## Workspace Architecture

| Crate / Directory | Responsibility |
| --- | --- |
| `crates/aura-core` | OS-free (`wasm32`-ready) UI state machine, `NavTab` (`Overview \| Root \| Modules \| Installer \| System`), typed `SettingSchema`, Carbon v11 `DisplayList` renderer, 4 IBM themes, embedded IBM Plex fonts, i18n (`EN`/`DE`), Kinetic Canvas, Sonic Brand synth |
| `crates/aura-root` | Unified Root Engine: `RootBackend` probing & adapters (`magisk`, `kernelsu`, `apatch`, `recovery`), `/data/adb/modules/*` manager, `sources.json` verification, KMI parser, `ZeroizingSecret` SuperKey manager, Bootloop-Guard/Snapshots, `aurad` IPC protocol, 6-phase `takeover`, and native `boot_patch` pipeline |
| `crates/aura-pkg` | Pure-Rust ZIP engine (`aura pack`), Zip-Slip path guard, SHA-256 + Ed25519 verification, Schema v2 TOML/JSON wizard manifests, atomic `/data/adb/modules_update` staging |
| `crates/aura-platform` | Android 10–17 `AndroidBridgeDisplay` (`AuraBridge.dex`), Pure-Rust Linux `DRM/KMS` Atomic + Legacy + `fbdev` Recovery backend, `evdev` MT + RAII `EVIOCGRAB`, Direct-ALSA / AERA audio & haptics, device telemetry |
| `crates/aura-cli` | Single static ARM64 binary (`aura`): `run`, `render`, `pack`, `inspect`, `verify`, `daemon` (`aurad`), `takeover`, `root` |
| `crates/aura-wasm` | Pure-Rust `wasm32-unknown-unknown` browser simulator (zero Emscripten shims) |
| `android-bridge/` | Minimal `AuraBridge.dex` executing DisplayLists on Android HWUI Skia/Vulkan @ 120 Hz + 8-voice `AudioTrack` mixer |
| `android-trigger/` | Zero-UI launcher stub (`Theme.NoDisplay`, `dev.ice.aura.trigger`) sending only `OpenGui` over `/data/adb/aura/aurad.sock` |
| `packaging/flashable-zip/` | Canonical `id=aura` dual-mode flashable ZIP (`update-binary`, `customize.sh`, `service.sh`, `post-fs-data.sh`, `action.sh`, `module.prop`) |
| `registry/` | AURA Online Hub (`registry.json` / `registry.tsv`) + Zero-Fork upstream root manifest (`sources.json`) |
| `docs/` | [Developer & Architecture Wiki](docs/WIKI.md) and [`AURA-SU` & Packaging Spec](docs/AURA-ROOT-AIO-PACKAGING.md) |
| `site/` | GitHub Pages portal (`index.html`, `hub.html`, `webflash.html`, `simulator.html`, `studio.html`, `wiki.html`) |

---

## Quick Start

```bash
# Run formatting, strict clippy, and all workspace unit + integration tests
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

# Render QHD+ (1440x3120) previews across tabs (overview | root | modules | installer | system)
cargo run -p aura-cli -- render --out preview-root.png --width 1440 --height 3120 --theme g100 --tab root

# Inspect & verify packages
cargo run -p aura-cli -- inspect examples/demo-wizard.json
cargo run -p aura-cli -- verify templates/systemless-module/aura-manifest.toml

# Root manager & native Boot-Patcher CLI (on-device uid=0)
aura daemon                                         # Start aurad Unix-domain socket daemon
aura takeover --source /data/adb/modules_update/aura
aura root status
aura root boot-inspect --method ksu --slot inactive
aura root boot-patch --method magisk --slot inactive --ors-handover
```

---

## Documentation & Portal

- **GitHub Pages Portal & Live WASM Simulator:** https://dev-ice-software-technologies.github.io/AURA/
- **Official Pure-AURA Universal Root AIO (`AURA-SU`):** https://github.com/DEV-ICE-SOFTWARE-TECHNOLOGIES/AURA-SU
- **Developer & Architecture Wiki:** [docs/WIKI.md](docs/WIKI.md)
- **`AURA-SU` & Packaging Boundary Spec:** [docs/AURA-ROOT-AIO-PACKAGING.md](docs/AURA-ROOT-AIO-PACKAGING.md)
- **Changelog:** [CHANGELOG.md](CHANGELOG.md)

---

## License

Dual-licensed under either of:

- **MIT License** ([LICENSE-MIT](LICENSE-MIT))
- **Apache License, Version 2.0** ([LICENSE-APACHE](LICENSE-APACHE))

at your option. All code in this repository and [`AURA-SU`](https://github.com/DEV-ICE-SOFTWARE-TECHNOLOGIES/AURA-SU) is 100 % clean-room; see [docs/AURA-ROOT-AIO-PACKAGING.md](docs/AURA-ROOT-AIO-PACKAGING.md) for packaging details and optional external GPLv3 wrapper boundaries.
