# DEV-ICE AURA — Developer & Architecture Wiki

> **AURA** (*All-in-One Universal Runtime for Android*) is a 100% clean-room Pure-Rust unified root manager, graphics runtime, and universal installer adhering strictly to the **IBM Design Language (Carbon v11)**. Dual-licensed under **MIT / Apache-2.0**. Inspired by amarullz's AROMA Installer.

---

## Architecture Overview

AURA splits cleanly into six modular Rust crates plus minimal zero-bloat Android bridge/trigger helpers:

| Crate / Directory | Responsibility |
| --- | --- |
| `crates/aura-core` | OS-free (`wasm32`-ready) IBM Carbon v11 UI engine, 5-tab navigation (`Overview \| Root \| Modules \| Installer \| System`), typed `SettingSchema`, compact binary GPU `DisplayList`, 4 IBM themes, 9-chapter procedural Kinetic Canvas, 48 kHz IBM Sonic Brand synth, 4-Step Universal Installer state machine, embedded IBM Plex TTFs |
| `crates/aura-root` | Unified Root Engine: backend auto-probing & adapters (`magisk`, `kernelsu`, `apatch`, `recovery`), `/data/adb/modules/*` manager, Zero-Fork `sources.json` validator, authoritative KMI parser, `ZeroizingSecret` APatch SuperKey manager, Bootloop-Guard & snapshot rollback, `aurad` IPC protocol, 6-phase atomic `takeover`, and native `boot_patch` pipeline |
| `crates/aura-pkg` | Pure-Rust ZIP engine (`aura pack`), Zip-Slip path guard, SHA-256 + Ed25519 verification, standard Magisk/KSU `module.prop` auto-wrapper, atomic `/data/adb/modules_update` staging |
| `crates/aura-platform` | Android 10–17 `AndroidBridgeDisplay`, pure-Rust Linux `DRM/KMS` Atomic + Legacy + `fbdev` Recovery backend, `evdev` MT Type-B + RAII `EVIOCGRAB`, Direct-ALSA / AERA audio & tactile haptics, live device telemetry |
| `crates/aura-cli` | Single static ARM64 / x86_64 binary (`aura run\|render\|pack\|inspect\|verify\|daemon\|takeover\|root`) |
| `crates/aura-wasm` | Pure-Rust `wasm32-unknown-unknown` browser simulator (zero Emscripten) |
| `android-bridge/` | Minimal `AuraBridge.dex` executing DisplayLists on Android HWUI Skia/Vulkan @ 120 Hz + 8-voice `USAGE_MEDIA` AudioTrack mixer |
| `android-trigger/` | Zero-UI launcher stub (`Theme.NoDisplay`, `dev.ice.aura.trigger`) sending strictly `OpenGui` to `/data/adb/aura/aurad.sock` |
| `registry/sources.json` | Zero-Fork declarative upstream root manifest (7 methods, SHA-256 / `EM_AARCH64` / APK verification rules) |
| `docs/AURA-ROOT-AIO-PACKAGING.md` | [`AURA-SU`](https://github.com/DEV-ICE-SOFTWARE-TECHNOLOGIES/AURA-SU) Pure-AURA Universal Root AIO integration & optional external GPLv3 wrapper boundary |

---

## Unified Root Manager (`Root` Tab & Dynamic `SettingSchema`)

AURA renders a capability-driven `Root` tab between `Overview` and `Modules` (`Overview | Root | Modules | Installer | System`) using the exact same IBM Carbon cards, badges, toggles, selectors, app lists, and confirmation modals:

- **Magisk & Forks (`magisk`, `kitsune_mask`, `magisk_alpha`, `magisk_canary`):** `magisk.zygisk`, `magisk.denylist.enforce`, `magisk.denylist.apps`, `magisk.mnt_ns`, `magisk.multiuser`, `magisk.backup.sha1`, plus `magisk.sulist` & `magisk.magiskhide` gated strictly to detected **Kitsune Mask**.
- **KernelSU & Forks (`kernelsu_official`, `kernelsu_next`, `sukisu_ultra`):** `ksu.default_unmount`, `ksu.mount_mode` (`OverlayFS` / `MagicMount` / `Metamodule`), `ksu.app_profiles` (UID/GID/Caps/SELinux/Namespace), plus dynamic **`ksu.susfs.*`** controls gated strictly to active kernel/`ksud` SUSFS probing.
- **APatch (`KernelPatch`):** FBE-guarded `apatch.superkey` rotation (`0600` under `/data/adb/aura/apatch.key`, masked `Ab****9K` preview, never plaintext), `.kpm` load/unload/embed, `apatch.exclude_list`, `apatch.daemon_enabled`, and `apatch.kp_embed`.
- **Custom Recovery (`CustomRecovery`):** Booted-only daemon controls are cleanly locked and marked `BOOTMODE ONLY`, while offline module management, snapshot restore, and the native **Boot Image Patcher & A/B Slot** group remain 100 % active.

> **Note:** Optional Localhost WebUI (`aura-webui`, Phase 4) is currently deferred; unused WebUI toggles are hidden from the `System` tab until Phase 4 is enabled.

---

## `aurad` Daemon, Zero-Trust IPC & `AuraTrigger` Stub

- **Socket:** `/data/adb/aura/aurad.sock` (`0750` parent dir, `0660` socket, length-prefixed `[u32 BE len][UTF-8 JSON]`, `protocol_version = 1`, `4 MiB` max frame).
- **Zero-Trust Peer Authentication:**
  - `uid == 0` (via Linux kernel `SO_PEERCRED`): Full access (`Ping`, `GetStatus`, `GetSettingsSchema`, `ApplySetting`, `ListModules`, `RunTakeover`, `RunSelfTest`, `InspectBootTarget`, `PatchBootImage`, `ListSnapshots`, `RestoreSnapshot`, `OpenGui`).
  - `dev.ice.aura.trigger` (`uid >= 10000`): Mapped via `/data/system/packages.list` AND verified against the pinned APK V2 signing certificate SHA-256 (`/data/adb/aura/trigger.cert.sha256`). Strictly restricted to **`IpcRequest::OpenGui`** (all privileged opcodes return `EACCES`).
  - All other peers are dropped immediately with zero bytes written.

---

## Atomic 6-Phase Full-Takeover & Bootloop-Guard

`aura takeover` executes the same deterministic 6-phase flow for fresh installs, existing Magisk/KSU/APatch setups, and updates:

1. **Pre-Flight & Probe:** Verifies `euid == 0`, `/data/adb`, root backend, and legacy `/data/adb/modules/dev.ice.aura`.
2. **Snapshot Backup:** Saves `/data/adb/aura/snapshots/<id>/` (preserving modules, `magisk.db`, KSU allowlist, APatch `package_config` without duplicating SuperKeys).
3. **Atomic Staging:** Stages canonical `/data/adb/modules/aura/` (`id=aura`, `aura.sha256` manifest, `0755` binaries/scripts, `0644` `AuraTrigger.apk`), swaps atomically, and removes legacy `dev.ice.aura`.
4. **`aurad` Hot-Reload:** Restarts `aurad` and waits up to 5 s for `Ping` readiness.
5. **Mandatory 4-Gate Self-Test:** Verifies (1) `aurad` `euid == 0`, (2) staged files + permissions + `sh -n` + `aura.sha256`, (3) `SO_PEERCRED` + cert pinning + `OpenGui`-only stub gating, and (4) active `RootBackend` `SettingSchema` + `/data/adb/modules/aura` R/W. **Any failure triggers automatic snapshot rollback before touching legacy managers.**
6. **Legacy Manager Cleanup:** Uninstalls legacy manager APKs across Android users, suppresses Magisk `stub.apk`, and records `/data/adb/aura/state.json`.

**Bootloop-Guard (`post-fs-data.sh` / `service.sh`):** Tracks boot attempts via `aura root boot-guard`. Three consecutive failed boots before `sys.boot_completed=1` automatically trigger Safe-Mode rollback.

---

## Native Boot-Patcher Pipeline & Recovery Parity

`aura-root::boot_patch` provides 100 % parity between **Custom Recovery (DRM/KMS)** and **Booted Android (`SurfaceControl`)** with strict per-method partition dispatch (never global `BLOCK=auto`):

- **Magisk & Forks:** Targets `init_boot<slot>` if present else `boot<slot>`; staging directory strictly outside `/dev/tmp` (`/data/adb/aura/work` in Android, `/tmp/aura-work` in Recovery); suppresses `stub.apk`.
- **KernelSU & Forks (LKM):** Enforces `aarch64`, extracts authoritative KMI (`androidNN-X.Y`) from `boot<slot>` kernel binary (`Linux version ...`, fallback `ksud boot-info current-kmi` → `uname -r` → `/vendor/lib/modules/*.ko` `vermagic=`), requires GKI 2.0 + verified `EM_AARCH64` `<kmi>_kernelsu.ko` before any write.
- **APatch (`KernelPatch`):** **Hard assertion `boot` ONLY** (`ApatchBootOnlyViolation` on any `*init_boot*` target or input), validates SuperKey (`8..=63` ASCII alnum, letter + digit, no placeholders) in `ZeroizingSecret`, probes `CONFIG_KALLSYMS` (`kptools -f`), checks `kptools -p` exit status AND non-zero output size directly before repack/flash, and wipes temporary keys.
- **A/B Inactive Slot & `openrecoveryscript` Handover:** `--slot inactive` targets the opposite OTA slot (`_a` ↔ `_b`) safely; `--ors-handover` writes `/cache/recovery/openrecoveryscript` when live block writes are denied.
- **Official Pure-AURA Universal Root AIO (`AURA-SU`):** https://github.com/DEV-ICE-SOFTWARE-TECHNOLOGIES/AURA-SU (MIT OR Apache-2.0, zero AnyKernel3, stages verified payloads under `/data/adb/aura/su/payloads/`). See [docs/AURA-ROOT-AIO-PACKAGING.md](AURA-ROOT-AIO-PACKAGING.md).

---

## Rendering Pipelines

### Android 10–17 (120 Hz GPU DisplayList)
In booted Android OS (`BOOTMODE=true` in Magisk/KernelSU/APatch or `su` shell), `aura run` launches the embedded `AuraBridge.dex` via `/system/bin/app_process64`:
- Streams a compact **~1.1 KB/frame** 11-opcode binary vector DisplayList over stdin/stdout pipes.
- Executes vector commands directly on Android's HWUI GPU pipeline (`Surface.lockHardwareCanvas()`, Skia Vulkan/GLES).
- Requests native panel refresh rate via `SurfaceControl.Transaction.setFrameRate(120f)` and loads the 4 embedded official IBM Plex TrueType fonts.
- Exits cleanly with `System.exit(0)` so Magisk/KSU/APatch module installs finish with zero hangs.

### Custom Recovery (Pure-Rust DRM/KMS Atomic + fbdev)
Inside Custom Recovery (AERA, OrangeFox, TWRP, Lineage Recovery), `aura run` automatically activates `RecoveryDisplay`:
- Probes `/dev/dri/card0` using zero-C-dependency Linux DRM ioctls (`DRM_CLIENT_CAP_UNIVERSAL_PLANES` + `DRM_CLIENT_CAP_ATOMIC`), ranking physical panels (`DSI` > `eDP`/`DPI`/`LVDS` > `DP`/`HDMI`) ahead of virtual/writeback connectors.
- Inspects primary plane FourCC formats (`ABGR8888`/`XBGR8888` zero-swap fast path or RB-swap `ARGB8888`/`XRGB8888`).
- Allocates double-buffered DRM Dumb Buffers for tear-free scanout (~70 FPS @ `1440×3120` on Pixel 7 Pro) and falls back to legacy `SETCRTC` and `/dev/graphics/fb0`.

---

## Hardware Controls & Safety

- **Power Button (`KEY_POWER`)**: Exclusively grabbed via RAII `EVIOCGRAB` — toggles the playful **IBM Kinetic Screensaver** ON and OFF cleanly in both Android and Recovery without exiting AURA or sleeping Android.
- **Volume Up / Down (`KEY_VOLUMEUP` / `KEY_VOLUMEDOWN`)**: Adjusts real hardware media volume with smooth hold-repeat (`320ms` initial / `38ms` repeat) and auto-detects custom step counts (`ro.config.media_vol_steps`).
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

# Start aurad Unix-domain socket daemon (uid=0)
aura daemon [--socket /data/adb/aura/aurad.sock] [--trigger-cert-sha256 <64-hex>]

# Run atomic 6-phase Full-Takeover + 4-gate self-test
aura takeover --source /data/adb/modules_update/aura [--dry-run] [--json]

# Unified Root Manager & Native Boot-Patcher CLI
aura root status
aura root schema [--recovery]
aura root apply <key> <value>
aura root modules <list|enable|disable|remove> [id]
aura root legacy
aura root self-test
aura root snapshots <list|restore <id|latest>>
aura root boot-guard <status|record-attempt|boot-completed>
aura root boot-inspect --method <magisk|ksu|apatch> [--slot active|inactive|_a|_b]
aura root boot-patch --method <magisk|ksu|apatch> [--slot active|inactive] [--ors-handover] [--no-flash]
aura root open-gui
aura root ping

# Pack, inspect, verify & render
aura pack templates/systemless-module --out my-module.zip
aura inspect my-module.zip
aura verify my-module.zip --sha256 <64-hex> --pubkey <hex> --sig <hex>
aura render --out preview.png --width 1440 --height 3120 --theme g100 --tab root
```

---

## Magisk / KernelSU / APatch Integration

The dual-mode flashable archive **`AURA-Universal-Installer-arm64.zip`** installs the canonical module `/data/adb/modules/aura` (`id=aura`):
- **`customize.sh`**: Delegates booted installations/updates to `aura takeover --source "$MODPATH"`, atomically migrating any legacy `dev.ice.aura` module and running the 4-gate self-test.
- **`post-fs-data.sh` & `service.sh`**: Arm the 3-failure Bootloop-Guard and launch `aurad` (`uid=0`), resetting the failure counter once `sys.boot_completed=1`.
- **`action.sh`**: Sends `OpenGui` to `aurad` (falling back to `aura run`) from the Magisk / KernelSU / APatch Action button.
- **`system/app/AuraTrigger/AuraTrigger.apk`**: Minimal `Theme.NoDisplay` homescreen trigger stub with zero root execution.
- **`META-INF/com/google/android/update-binary`**: Launches the DRM/KMS Touch GUI in Custom Recovery and stages `/data/adb/modules/aura` cleanly when `/data/adb` is mounted.

---

## Official IBM Design Language Compliance

AURA enforces strict **IBM Design Language / Carbon v11** fidelity:
- **4 Official Themes Only**: `Gray 100` (`#161616`), `Gray 90` (`#262626`), `Gray 10` (`#F4F4F4`), and `White` (`#FFFFFF`).
- **Geometry**: Strict `0px` sharp architectural corners, 8dp mini-unit grid, `3dp` `IBM Blue 60` (`#0F62FE`) selection rails, `IBM Red 60` (`#DA1E28`) danger accents.
- **Typography**: Embedded official **IBM Plex Sans** (Light, Regular, Medium) and **IBM Plex Mono**.
- **Motion & Sound**: IBM Productive & Expressive easing curves paired with clean-room IBM Sonic Brand polyphonic audio cues.
