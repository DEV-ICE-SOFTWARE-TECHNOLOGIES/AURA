# DEV-ICE AURA — Developer & Architecture Wiki

> **AURA** (*All-in-One Universal Runtime for Android*) is a 100% clean-room Pure-Rust runtime and universal installer adhering strictly to the **IBM Design Language (Carbon v11)**. Dual-licensed under **MIT / Apache-2.0**. Inspired by amarullz's AROMA Installer.

---

## Architecture Overview

AURA splits cleanly into five modular Rust crates plus a zero-APK Android SurfaceControl GPU bridge:

| Crate / Directory | Responsibility |
| --- | --- |
| `crates/aura-core` | IBM Carbon v11 layout, 4 official IBM themes, compact binary GPU `DisplayList`, 9-chapter procedural Kinetic Canvas, 48 kHz IBM Sonic Brand synth, 4-Step Universal Installer state machine, embedded IBM Plex TTFs |
| `crates/aura-pkg` | Pure-Rust ZIP engine (`aura pack`), Zip-Slip path guard, SHA-256 + Ed25519 verification, standard Magisk/KSU `module.prop` auto-wrapper, atomic `/data/adb/modules_update` staging |
| `crates/aura-platform` | Android 10–17 `AndroidBridgeDisplay`, pure-Rust Linux `DRM/KMS` Atomic + Legacy + `fbdev` Recovery backend, `evdev` MT Type-B + RAII `EVIOCGRAB`, live device telemetry |
| `crates/aura-cli` | Single static ARM64 / x86_64 binary (`aura run`, `aura render`, `aura pack`, `aura inspect`, `aura verify`) |
| `crates/aura-wasm` | Pure-Rust `wasm32-unknown-unknown` browser simulator (zero Emscripten) |
| `android-bridge/` | Minimal `AuraBridge.dex` executing DisplayLists on Android HWUI Skia/Vulkan @ 120 Hz + 8-voice `USAGE_MEDIA` AudioTrack mixer |

---

## Rendering Pipelines

### Android 10–17 (120 Hz GPU DisplayList)
In booted Android OS (`BOOTMODE=true` in Magisk/KernelSU/APatch or `su` shell), `aura run` launches the embedded `AuraBridge.dex` via `/system/bin/app_process64`:
- Streams a compact **~1.1 KB/frame** 11-opcode binary vector DisplayList over stdin/stdout pipes.
- Executes vector commands directly on Android's HWUI GPU pipeline (`Surface.lockHardwareCanvas()`, Skia Vulkan/GLES).
- Requests native panel refresh rate via `SurfaceControl.Transaction.setFrameRate(120f)` and loads the 4 embedded official IBM Plex TrueType fonts.
- Exits cleanly with `System.exit(0)` so Magisk/KSU/APatch module installs finish with zero hangs.

### Custom Recovery (Pure-Rust DRM/KMS Atomic + fbdev)
Inside Custom Recovery (OrangeFox, TWRP, Lineage Recovery), `aura run` automatically detects the Recovery environment and activates `RecoveryDisplay`:
- Probes `/dev/dri/card0` using zero-C-dependency Linux DRM ioctls (`DRM_CLIENT_CAP_UNIVERSAL_PLANES` + `DRM_CLIENT_CAP_ATOMIC`).
- Inspects primary plane FourCC formats (`ABGR8888`/`XBGR8888` zero-swap fast path on Mali/Tensor/Adreno, or fast RB-swap `ARGB8888`/`XRGB8888`).
- Allocates double-buffered DRM Dumb Buffers for tear-free scanout (~70 FPS @ `1440×3120` on Pixel 7 Pro).
- Falls back gracefully to legacy `SETCRTC` and `/dev/graphics/fb0` on older kernels.

---

## Hardware Controls & Safety

- **Power Button (`KEY_POWER`)**: Excl. grabbed via RAII `EVIOCGRAB` — toggles the playful **IBM Kinetic Screensaver** ON and OFF cleanly in both Android and Recovery without exiting AURA or sleeping Android.
- **Volume Up / Down (`KEY_VOLUMEUP` / `KEY_VOLUMEDOWN`)**: Adjusts real hardware media volume with smooth hold-repeat (`320ms` initial / `38ms` repeat) and auto-detects custom step counts (`ro.config.media_vol_steps`, e.g., `100` from Magisk modules or `15`/`25` stock).
- **Exit Confirmation Modal**: Tapping the top-right IBM Carbon Exit icon opens a danger confirmation modal blocking background taps so accidental touches never abort an active session.

---

## Declarative Package Manifest (`aura-manifest.toml`)

AURA uses a validated Schema v2 manifest (TOML or JSON) for **Systemless Modules**, **System Mod Packs**, and **Custom ROMs**:

```toml
schema_version = 2
id = "dev.ice.aura.audio_tuning"
name = "AURA Audio & Systemless Tuning"
version = "1.0.0"
author = "DEV-ICE SOFTWARE TECHNOLOGIES"
description = "Declarative systemless module with fine-grained system.prop toggles."
package_kind = "systemless-module" # systemless-module | system-mod | custom-rom
default_theme = "gray100"          # gray100 | gray90 | gray10 | white

[compat]
min_api = 30
allowed_abis = ["arm64-v8a"]
allowed_devices = []               # empty = universal, or ["cheetah", "panther"]
requires_root = true
requires_recovery = false

[[pages]]
id = "config"
kind = "checklist"
title = "Module Options"

[[pages.items]]
id = "vol_100"
title = "100-Step Precision Media Volume"
subtitle = "Writes ro.config.media_vol_steps=100 into module system.prop"
badge = "PROP"
selected = true
prop_override = "ro.config.media_vol_steps=100"
```

### Radio Groups & Selective Extraction
Set `radio_group = "profile"` on multiple items to render exclusive IBM Carbon radio buttons. Set `extract_dir = "mods/haptics"` to extract archive subtrees only when selected.

---

## CLI Reference (`aura`)

```bash
# Launch live Touch GUI (auto-detects Android 120Hz GPU vs Recovery DRM/KMS)
aura run --theme g100 --rot 0 --backend auto

# Pack any template or module directory into a Zip-Slip-clean ZIP with SHA-256
aura pack templates/systemless-module --out my-module.zip

# Inspect an AURA manifest, packed ZIP, or standard Magisk/KSU module.prop ZIP
aura inspect my-module.zip

# Verify SHA-256 & Ed25519 signatures
aura verify my-module.zip --sha256 <64-hex> --pubkey <hex> --sig <hex>

# Render deterministic IBM Carbon PNG previews on Desktop / CI
aura render --out preview.png --width 1440 --height 3120 --theme g100 --tab installer
```

---

## Magisk / KernelSU / APatch Integration

The dual-mode flashable archive **`AURA-Universal-Installer-arm64.zip`** includes:
- **`customize.sh`**: Automatically launches the 120 Hz IBM Carbon Touch GUI inside Magisk/KSU/APatch (`BOOTMODE=true`) and exits cleanly back to the module log when you confirm Exit.
- **`action.sh`**: Adds a native **Action** button on AURA's card inside Magisk 28+/31+, KernelSU, and APatch to launch AURA anytime with a single tap.
- **`system/bin/aura`**: Installs the `aura` CLI globally into `$PATH`.
- **`META-INF/com/google/android/update-binary`**: Supports direct flashing in Custom Recovery.

---

## Official IBM Design Language Compliance

AURA enforces strict **IBM Design Language / Carbon v11** fidelity:
- **4 Official Themes Only**: `Gray 100` (`#161616`), `Gray 90` (`#262626`), `Gray 10` (`#F4F4F4`), and `White` (`#FFFFFF`).
- **Geometry**: Strict `0px` sharp architectural corners, 8dp mini-unit grid, `3dp` `IBM Blue 60` (`#0F62FE`) selection rails, `IBM Red 60` (`#DA1E28`) danger accents.
- **Typography**: Embedded official **IBM Plex Sans** (Light, Regular, Medium) and **IBM Plex Mono**.
- **Motion & Sound**: IBM Productive & Expressive easing curves paired with clean-room IBM Sonic Brand polyphonic audio cues.
