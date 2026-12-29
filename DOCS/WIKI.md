# DEV-ICE AURA-SU — Developer & Architecture Wiki

> **AURA-SU** (*All-in-One Universal Runtime for Android*) is a 100% clean-room Pure-Rust Zero-Touch root runtime (`aura_su.ko` over Generic Netlink `"aura_su_v1"`), graphics engine, and universal installer adhering strictly to the **IBM Design Language (Carbon v11)**. `CRATES/*` is dual-licensed under **MIT / Apache-2.0**; `KERNEL/aura-su-lkm/` is strictly **GPLv2-only**. Inspired by amarullz's AROMA Installer.

---

## Architecture Overview

AURA splits cleanly into thirteen modular Rust crates plus the isolated GPLv2-only GKI kernel module (`KERNEL/aura-su-lkm/`), minimal zero-bloat Android bridge/trigger helpers, and reusable CI packaging:

| Crate / Directory | Responsibility |
| --- | --- |
| `CRATES/aura-core` | OS-free (`wasm32`-ready) IBM Carbon v11 UI engine, grouped Hamburger SideNav (`☰ AURA`, zero bottom bar, overlay drawer in portrait + docked sidebar in landscape/tablet), 4-mode `NavTransitionEngine` (`KineticFlight \| CarbonPulse \| DeckSwing \| Instant`), typed `SettingSchema`, compact binary GPU `DisplayList`, 4 IBM themes, 9-chapter procedural Kinetic Canvas, 48 kHz IBM Sonic Brand synth, 4-Step Universal Installer state machine, embedded IBM Plex TTFs |
| `CRATES/aura-su` | Unified Root Engine: native AURA-SU UAPI client (`uapi.rs`, `uapi_netlink.rs`, `uapi_linux.rs`, `"aura_su_v1"` Generic Netlink, Ed25519 handshake, `KernelUapiTransport`), optional disabled `AttestationProvider` contract (`attestation.rs`, `dev-attestation-hook` OFF by default), `aura-init` PID 1 shim, companion Root Manager adapters (`magisk`, `kernelsu`, `apatch`, `recovery`) for existing setups, `/data/adb/modules/*` manager, authoritative KMI parser, `ZeroizingSecret` APatch SuperKey manager, Bootloop-Guard & snapshot rollback, `aurad` IPC protocol, 6-phase atomic `takeover`, OS-free `boot_img_core` (v0–v4, `newc` CPIO `rdev`, LZ4-legacy/frame/gzip, Pure-Rust `AVB0`/`AVBf` hash footer), Pure-Rust `ota_range`, and Pure-Rust `rustls` + `AndroidDnsResolver` OTA self-updater |
| `CRATES/aura-avb` | OS-free Pure-Rust AVB2 (`pkmd.bin` Montgomery encoder/decoder verified against AOSP `libavb` `modpowF4`, `AVB0` parser/rebuilder with typed `Hash`/`ChainPartition`/`Hashtree`/`KernelCmdline`/`Property` descriptors & strict `flags = 0`, 4 KiB-aligned `AVBf` signer, 8 MiB `init_boot` budget gate, `sign`/`inspect`/`lock-plan`/`verify` APIs, inactive-slot OTA resign helper, versioned `VaultHandoffManifest` (`AURAVLT1`-only), persistent `vault-state.json` dry-run/restore/prelock state machine), encrypted `vault-keys.enc` (`Argon2id` + `XChaCha20-Poly1305` with CSPRNG salt/nonce), X.509 v3 / `otacerts.zip` / CMS whole-file OTA ZIP signer, and `127.0.0.1` loopback HTTP Range Auto-OTA server |
| `CRATES/aura-tune` | KMI-safe Stage 1 runtime kernel tuning (ZSTD-ZRAM, MGLRU, TCP BBR, I/O schedulers, per-cgroup EAS/`uclamp`, safe efficiency capping — 21/21 Android 17 nodes live), low-power Per-App Auto-Switch (`auto_switch.rs`, `tune-profiles.toml`), and gated Stage 2 Pure-Rust Adreno FDT v17 & `0xd7b7_ab1e` DTBO OPP rewriter (`aura tune dtbo-rewrite`) |
| `KERNEL/aura-su-lkm/` | *(GPLv2-only — Live-verified on Pixel 7 Pro Android 17)* Minimal ARM64 GKI 2.0 Linux Kernel Module (`aura_su.ko`, 6.1/6.6/6.12+) strictly isolated behind Generic Netlink `"aura_su_v1"`. Built ephemerally in `.github/workflows/lkm-kmi.yml` via `SCRIPTS/build-aura-su-lkm.sh` + `SCRIPTS/generate_kmi_pool_manifest.py` and bundled lazily into Setup ZIPs (`kmi-pool-manifest.json` + `SHA256SUMS.txt`); zero `.ko` binaries committed to Git. |
| `CRATES/aura-pkg` | Pure-Rust ZIP engine (`aura pack --ci`), lazy single-KMI extractor (`stream_extract_aura_su_lkm`), Zip-Slip path guard, SHA-256 + Ed25519 signing/verification, Schema v2 + hardened Schema v3 (`module_v3.rs` scope-aware & parent-whiteout conflict detection, intra-module duplicate guard & legacy Magisk/KSU ZIP adapter), Online Hub registry validator (`aura registry validate`), atomic `/data/adb/modules_update` staging |
| `CRATES/aura-platform` | Android 10–17 `AndroidBridgeDisplay`, pure-Rust Linux `DRM/KMS` Atomic + Legacy + `fbdev` Recovery backend, `evdev` MT Type-B + RAII `EVIOCGRAB`, conflict-free `HardwareKeyArbitrator`, native atomic PNG `screenshot` pipeline, Direct-ALSA / AERA audio & tactile haptics, live device telemetry |
| `CRATES/aura-webui` | Optional loopback-only (`127.0.0.1:<port>`, default OFF) Pure-Rust HTTP/1.1 Localhost WebUI with 256-bit CSPRNG `0600` Bearer token, strict `Host`/`Origin`/`Sec-Fetch-Site` DNS-rebinding & CSRF guards, and typed `/api/v1/rpc` bridge to `aurad` |
| `CRATES/aura-super` | Pure-Rust Android `super` (`liblp` v10.0–10.2) parser/serializer, asymmetric A/B slot sizer, honest pre-flight scanner (`EROFS`/`shared_blocks`/VAB), and clean-room RO2RW & DFE pipeline (`BuildOnly` default, `DirectFlash` gated by backup SHA-256 + unmount + `PhysicalInputGate`, `fstab`/`vbmeta` patchers) |
| `CRATES/aura-recovery` | Universal Pure-Rust recovery engine: OS-free Stock-Recovery-Hijack (`recovery.img`, `boot.img`, `vendor_boot.img` v3/v4), donor converter (TWRP / OrangeFox / PBRP / Lineage), `vendor_dlkm` touch hydration (`dlkm_probe.state` crash blacklist), and isolated Live-Vendor FBE borrowing (never sends `early_boot_ended`) |
| `CRATES/aura-term` | OS-free Pure-Rust VT100/ANSI/TrueColor terminal emulator, dirty-row RLE encoder (`OP_DRAW_TERMINAL_GRID` `0x0C`), Zero-Trust privilege profiles (`ContainerUser`/`HostRoot`/`RecoveryEmergency`), Rich-Blocks, Carbon OSK, and mockable PTY backend |
| `CRATES/aura-linux` | Honest kernel/hardware capability scanner (`aura linux probe`), declarative `REGISTRY/linux-profiles.json`, loop/LUKS2 snapshots, 3 native modes (`SideBySide`, `SeamlessSoftBoot`, `AbSlotColdBoot`), and AURA-in-Linux guest bridge |
| `CRATES/aura-files` | OS-free Pure-Rust VFS across 5 storage worlds (`user://`..`aura-peer://`), traversal/Zip-Slip guard, SHA-256 pause/resume Transfer Queue, EROFS/SELinux/FBE guards, and viewer detector |
| `CRATES/aura-cli` | Single static ARM64 / x86_64 binary (`aura run\|render\|screenshot\|pack\|registry\|inspect\|verify\|daemon\|takeover\|root\|seamless\|super\|recovery\|slot\|term\|linux\|fs\|desk\|ghost\|sentinel\|automation\|dev watch\|dna\|rescue-stream\|medic\|blackbox\|webui`) |
| `CRATES/aura-wasm` | Pure-Rust `wasm32-unknown-unknown` browser simulator, Localhost WebUI frontend, and in-RAM WebPatcher + OTA Range extractor (zero Emscripten) |
| `ACTION/` | Reusable GitHub Action (`DEV-ICE-SOFTWARE-TECHNOLOGIES/AURA/ACTION@main`) for automated dual-mode ZIP packaging, SHA-256/Ed25519 signing, and Online Hub publishing |
| `ANDROID/bridge/` | Minimal `AuraBridge.dex` executing DisplayLists on Android HWUI Skia/Vulkan @ 120 Hz + 8-voice `USAGE_MEDIA` AudioTrack mixer |
| `ANDROID/trigger/` | Frozen Zero-UI launcher stub (`Theme.NoDisplay`, neutral `a.a.A`, manifest `meta-data` abstract socket) repacked on-device to `com.<rand8>.<rand6>` + ECDSA-P256 V2 cert (`OpenGui`-only) |
| `DOCS/AURA-ROOT-AIO-PACKAGING.md` | Single self-contained Release ZIP (`AURA-VXXXXXX.zip`), bundled GKI 2.0 `aura_su.ko` KMI pools & lazy single-KMI extraction specification |

---

## Honest Implementation and Maturity Matrix

This table separates **live hardware-verified capabilities** from **core contracts / libraries**, **preview CLI commands (`More` drawer)**, and **planned roadmap items**:

| Subsystem | Maturity | What Runs Today | What Remains Planned |
| --- | --- | --- | --- |
| **`aura_su.ko` & `"aura_su_v1"` UAPI** | **Live Verified** | Pixel 7 Pro Android 17 (`Enforcing`, ABI `0x440`, `53/53` CRCs, `10/10` KCFI, `52 domain(s)` policy, Ed25519 pinning, per-UID `su` shim) | Automated CI-prebuilt per-KMI `aura_su.ko` pool inside Setup ZIPs |
| **Zero-UI Randomized Launcher Icon** | **Live Verified** | Pure-Rust AXML + ECDSA-P256 V2 signer, streamed `cmd package install -r -S`, `aurad` auto-provision/hot-reload, tap → `1080×2340 @ 120Hz` (`88.9 FPS`, `0` denials) | — |
| **Pure-Rust `init_boot` Patcher** | **Live Verified** | LZ4-legacy, CPIO `rdev`, `aura-init` atomic restore, `AVB0`/`AVBf` hash footer (zero `avbtool`), optional legacy Magisk/KSU/APatch adapters | — |
| **Systemless Modules 2.0 (`Schema v3`)** | **Implemented** | `module_v3.rs` parser/validator, 4 visibility scopes, RCU double-buffered VFS table in LKM, legacy ZIP conversion (`LEGACY-SCRIPT` flagging) | End-to-end multi-module EROFS field stress tests across 6.6 / 6.12 kernels |
| **AURA Tune — Stage 1** | **Live Verified** | `battery`/`balanced`/`performance`/`gaming` presets, **21/21** real Android 17 `/sys`, `/proc`, `/dev/cpuctl` nodes matched (`skipped_missing: []`), Schema v3 `[tuning]` parser | — |
| **AURA Tune — Stage 2 & Feature LKMs** | **Implemented** | `WritePermit` gate, `REGISTRY/device-quirks.toml` matching, Try-Once/3-Fail check, Pure-Rust FDT v17 & `0xd7b7_ab1e` DTBO OPP rewriter (`aura tune dtbo-rewrite`), and optional ephemeral CI pipeline for GKI feature LKMs (`wireguard`, `btrfs`, `ntfs3`, `overlay`, `usb_f_hid`) | Device field validation on target Adreno SoCs |
| **3 Trust Modes (1 / 2 / 3)** | **Mode 3 Live · 1 & 2 Implemented** | **Mode 3 (`AURA Full`)** live today; **Mode 1 (`Ghost-Session` / `SesameHandoff`)** + `aura handoff`; **Mode 2 (`AURA Vault` `CRATES/aura-avb`)** with `pkmd.bin`, `vbmeta` `flags = 0`, FRP-Write-Guard, `127.0.0.1` Range Auto-OTA server & `SITE/webflash.html` 5-step wizard | Device field relock verification for Mode 2 on locked Pixel hardware |
| **BYO `AttestationProvider`** | **Disabled Contract** | Trait + 5 guardrails in `CRATES/aura-su/src/attestation.rs` (`dev-attestation-hook` OFF by default); zero keyboxes or fetchers | None planned in standard release (strictly opt-in dev boundary) |
| **Workstation Suite & 120-FPS Recovery** | **Implemented** | Triple-buffered DRM/KMS (`DRM_MODE_ATOMIC_NONBLOCK`, `buffer_age` damage tracker, NEON `64×64` tile scheduler), `liblp` slot cloning, live `/dev/ptmx` PTY + `AuraBridge` IME bridge, live Linux `/proc/config.gz` probe & `.tar.gz` extractor, `LinuxVfsProvider` / container inspector / WebDAV / 1-Tap server, Ghost `setns` worker audit, Sentinel quirks + live firewall/USB lockdown, Desk live `/sys` sampling, persistent ITTK, sanitized DNA, Blackbox `pstore`/`dmesg`, and Pure-Rust GApps Anti-Bootloop Gates (`CRATES/aura-pkg/src/gapps_gates.rs`) | Hardware stress validation on Pixel & Snapdragon devices |

---

## Native AURA-SU Engine, Kernel Architecture & Zero-UI Launcher Icon

The unified `AURA-SU` monorepo architecture supersedes the archived separate `AURA-SU` repository and is live-verified on **Pixel 7 Pro (Stock Android 17, `cheetah`, kernel `6.1.172-android14-11`, commit `4906b10`)**:

- **Strict UAPI Boundary (`"aura_su_v1"`):** `CRATES/*` (`MIT OR Apache-2.0`) communicates with `KERNEL/aura-su-lkm/` (`GPL-2.0-only`, zero `.ko` in Git) solely over Generic Netlink `"aura_su_v1"` (version `1`) — zero `/dev` nodes, zero `/proc` UAPI files:
  - Opcodes: `0x01 CMD_GET_INFO`, `0x02 CMD_AUTH_CHALLENGE`, `0x03 CMD_AUTH_VERIFY`, `0x10 CMD_GRANT_UID`, `0x11 CMD_REVOKE_UID`, `0x20 CMD_VFS_RULE_ADD`, `0x21 CMD_VFS_RULE_DEL`, `0x22 CMD_VFS_COMMIT`, `0x30 CMD_FRP_GUARD_SET`, `0x31 CMD_STEALTH_CONFIG`, `0x32 CMD_SEPOLICY_PATCH`.
  - Ed25519 challenge-verify handshake signs `("AURA_SU_AUTH_V1" || le64(session_id) || nonce[32] || le32(pid) || binary_sha256[32])` (5 s nonce TTL) and pins `(task_tgid, exe_inode, exe_dev, mount_ns_inum)` inside the kernel.
- **Active GKI 2.0 Kernel Hooks (`KERNEL/aura-su-lkm/src/hooks.c`):**
  - `selinux_policy_commit` kprobe: marks only type `su` permissive in `policydb->permissive_map` while keeping global SELinux **`Enforcing`**, adds `mlstrustedobject` + `mlstrustedsubject` on `su` (0-based bit in `type_attr_map_array`), inserts scoped `avtab` allow rules across **52 domains** (trigger apps including `untrusted_app_34` plus Android system services `system_server`, `surfaceflinger`, `servicemanager`, `audioserver`, `mediaserver`, graphics/audio/vibrator/power HALs for `fd { use }`, `binder { call transfer }`, `fifo_file`, `unix_stream_socket`), and runs `aura_su_patch_connectto_mls()` to set bit `su_type - 1` inside `secilc`'s pre-expanded `unix_stream_socket->constraints` (`CEXPR_NAMES`, `CEXPR_TYPE | CEXPR_TARGET`, `CEXPR_EQ`).
  - `security_bprm_check` kprobe: retry-safe one-shot `call_usermodehelper` spawn of `aurad` (`uid=0`, `u:r:su:s0`, up to `64` attempts).
  - `filename_lookup` kprobe: exposes `/system/bin/su`, `/system/xbin/su`, and `/sbin/su` via `/system/bin/sh` metadata strictly for UIDs holding `ROLE_FULL_ROOT | FLAG_EXPOSE_LEGACY_SU_SHIM` (no global `/system/bin/su` exists on disk).
  - `do_execveat_common` kprobe: elevates credentials on-demand and redirects `.../su` to `/data/adb/aura/bin/su` (`27.0:AURA-SU`). Ungranted apps see zero root (verified with `org.adaway` 6.1.4).
  - Lazy `getname_flags` kretprobe (registered only when VFS rules > 0): RCU double-buffered Opt-In VFS routing (`REPLACE`, `ADD`, `WHITEOUT`).
  - Lazy `submit_bio` kprobe (registered only when FRP-Write-Guard is enabled): returns `BLK_STS_PROTECTION` on writes targeting `frp`/`persistent`.
- **Ed25519-Signed Grants:** `aura root sign-grants --key su.key --input grants.toml --output grants.sig` signs per-UID grant manifests (`AURA_GRANTS_SIGN_DOMAIN`). `aurad` verifies signatures against kernel `pubkey_hex`, persists them `0600` to `/data/adb/aura/grants.{toml,sig}`, and applies them via `CMD_GRANT_UID`.
- **Native Launcher Icon Provisioning, Streamed Install & UMH Env (`runtime_install.rs`, `daemon.rs`):**
  - `aura trigger install [--template <path>] [--label <name>] [--no-randomize] [--no-self-heal] [--system-app] [--no-restart] [--json]` stages `AuraTrigger.apk`, removes old/duplicate packages, repacks & V2-signs a randomized `com.<rand8>.<rand6>` stub, persists `0600` `trigger.json` + `trigger.cert.sha256`, and restarts `aurad`.
  - `install_apk_with_hyperos_fallback()` falls back from `pm install -r` to streamed `sh -c "cmd package install -r -S <len> < <staging>"` (plus `--bypass-low-target-sdk-block` variants) so `system_server` installs cleanly under root without exposing `/data/adb`.
  - When `aurad` is spawned early by kernel UMH with a minimal environment (`HOME=/`), `DefaultGuiLauncher::launch_surface_control_gui()` inherits `BOOTCLASSPATH`, `DEX2OATBOOTCLASSPATH`, `SYSTEMSERVERCLASSPATH`, `STANDALONE_SYSTEMSERVER_JARS`, and `ANDROID_*` APEX roots from `zygote64`/`system_server` so `app_process64` links `libnativeloader.so` cleanly (`1080×2340 @ 120Hz`, `88.9 FPS avg`, `1.0 KB/frame`, **0 `connectto` denials**).
- **`AuraBridge.dex` Disk Fallback:** If `AURA_BRIDGE_DEX` is not embedded, `AndroidBridgeDisplay::start` falls back cleanly to `/data/adb/aura/AuraBridge.dex` and `/data/local/tmp/aura_bridge.dex`.
- **Static LKM Verification (`SCRIPTS/build-aura-su-lkm.sh`):** Verifies `struct module` ABI (`0x440 == 0x440` vs stock `zram.ko`), `vermagic`, `53/53` `__versions` CRCs, and **10/10 KCFI** indirect call hashes (including `avtab_search_node` and `avtab_insert_nonunique`).

---

## AURA Tune (`CRATES/aura-tune`, `aura tune`) — KMI-Safe Tuning Without Custom Kernel Forks

AURA-SU intentionally ships **zero invasive kernel source `.patch` files** or custom kernel forks (`[A23]`). On modern GKI 2.0 devices, out-of-tree kernel forks break KMI compatibility, monthly Android security updates, and vendor `*_dlkm` modules (camera, Wi-Fi, touch). Instead, AURA keeps the **stock GKI kernel untouched** and pairs the single minimal `aura_su.ko` LKM with **AURA Tune**:

### Stage 1 — Live-Verified KMI-Safe Runtime Tuning (All 3 Trust Modes)
- **Presets (`TuneProfileKind`):** `battery` · `balanced` · `performance` · `gaming` (also mapped from `aura-manifest.toml` Schema v3 `[tuning]`).
- **21 Real Android 17 Nodes Verified (`skipped_missing: []` on Pixel 7 Pro):**
  - **ZRAM & VM:** `/sys/block/zram0/comp_algorithm` (`zstd`/`lz4`), `/sys/block/zram0/disksize` (50–75% RAM), `/proc/sys/vm/page-cluster` (`0`), `/proc/sys/vm/swappiness`, `/proc/sys/vm/watermark_scale_factor`.
  - **MGLRU:** `/sys/kernel/mm/lru_gen/enabled` (`7`), `/sys/kernel/mm/lru_gen/min_ttl_ms` (`1000`).
  - **TCP & Qdisc:** `/proc/sys/net/ipv4/tcp_congestion_control` (`bbr`/`bbr2`/`bbr3`/`cubic`), `/proc/sys/net/core/default_qdisc` (`fq`/`fq_codel`), `/proc/sys/net/ipv4/tcp_ecn`.
  - **Block I/O:** `/sys/block/sda/queue/scheduler` (`mq-deadline`/`kyber`/`bfq`/`none`), `/sys/block/sda/queue/read_ahead_kb`, `/sys/block/sda/queue/iostats` (`0`).
  - **EAS / `uclamp` (8 nodes):** `cpu.uclamp.min` and `cpu.uclamp.max` across `/dev/cpuctl/{top-app,foreground,background,dex2oat}/`.
- **Safe Efficiency Capping:** `EfficiencyCapConfig` supports conservative Prime/Big-core frequency limits and `uclamp_max_cap` (never undervolts or overclocks).
- **CLI Commands:**
  ```bash
  aura tune presets [--json]
  aura tune plan --profile balanced --ram-mb 12288 [--json]
  aura tune apply --profile balanced --ram-mb 12288 [--dry-run] [--json]
  aura tune dtbo-check --file <dtbo.img>
  ```

### Stage 2 — Safety Gates & Planned Extensions (Honest Status)
- **Implemented Today (`CRATES/aura-tune/src/stage2_dtbo.rs`):** `validate_dtbo_tune_gates()` enforces `TrustMode != GhostSession`, compile-time `Option<&WritePermit>`, `REGISTRY/device-quirks.toml` `turnip_capable` Adreno matching, mandatory Try-Once + 3-Fail Bootloop-Guard (`max_boot_failures == 3`), safe strictly descending OPP bounds (`150..=1100 MHz`), and `avb_resign_required = true` in `AuraVault`. `inspect_fdt_blob()` verifies big-endian FDT headers (`0xd00dfeed`, version `>= 17`, zero C `libfdt`).
- **Planned (Not Yet Implemented):** Binary Qualcomm Adreno DTBO OPP table rewriter/flasher, and automated CI builds for optional KMI-verified feature LKMs (`FeatureLkmKind`: `wireguard.ko`, `overlay.ko`, `btrfs.ko`, `ntfs3.ko`, `usb_f_hid.ko` — only `check_kmi_lkm_compat()` exists today).

---

## Unified Root Manager (`Root` Tab & Dynamic `SettingSchema`)

AURA renders a capability-driven `Root` tab inside the grouped IBM Carbon SideNav (`Overview | Installer | Root | Modules | Terminal | Linux | Files | Desk Instrument | Slots & Storage | Recovery & Seamless | Security & Hardware | System`) using the exact same IBM Carbon cards, badges, toggles, selectors, app lists, and confirmation modals:

- **Magisk & Forks (`magisk`, `kitsune_mask`, `magisk_alpha`, `magisk_canary`):** `magisk.zygisk`, `magisk.denylist.enforce`, `magisk.denylist.apps`, `magisk.mnt_ns`, `magisk.multiuser`, `magisk.backup.sha1`, plus `magisk.sulist` & `magisk.magiskhide` gated strictly to detected **Kitsune Mask**.
- **KernelSU & Forks (`kernelsu_official`, `kernelsu_next`, `sukisu_ultra`):** `ksu.default_unmount`, `ksu.mount_mode` (`OverlayFS` / `MagicMount` / `Metamodule`), `ksu.app_profiles` (UID/GID/Caps/SELinux/Namespace), plus dynamic **`ksu.susfs.*`** controls gated strictly to active kernel/`ksud` SUSFS probing.
- **APatch (`KernelPatch`):** FBE-guarded `apatch.superkey` rotation (`0600` under `/data/adb/aura/apatch.key`, masked `Ab****9K` preview, never plaintext), `.kpm` load/unload/embed, `apatch.exclude_list`, `apatch.daemon_enabled`, and `apatch.kp_embed`.
- **Custom Recovery (`CustomRecovery`):** Booted-only daemon controls are cleanly locked and marked `BOOTMODE ONLY`, while offline module management, snapshot restore, and the native **Boot Image Patcher & A/B Slot** group remain 100 % active.

> **Localhost WebUI (`aura-webui`, Phase 4):** Active and controllable directly from the `System` tab or `aura webui start|stop|status|rotate-token|serve`. Default OFF, strictly bound to `127.0.0.1:<port>`, protected by a 256-bit CSPRNG token (`0600 root:root` under `/data/adb/aura/webui.token`) and strict `Host`/`Origin`/`Sec-Fetch-Site` DNS-rebinding & CSRF guards. Marked `BOOTMODE ONLY` in Custom Recovery.

---

## `aurad` Daemon, Module-Free Runtime & Randomized Stealth-Trigger

- **Module-Free Runtime (`/data/adb/aura/`, `0700`/`0600`):**
  - Stores `bin/aura`, `bin/su`, `bin/aura-init`, `AuraBridge.dex`, `trigger.json`, `trigger-template.apk`, `kmi-pool-manifest.json`, `version`, and `options.toml` without maintaining a permanent `/data/adb/modules/aura` overlay (unless the user explicitly activates the expert System-App toggle in the 4-Step Kiosk Setup Wizard).
  - Autostart hooks: `/data/adb/service.d/99-aura.sh` (Magisk / KernelSU / APatch) plus `/data/adb/ksu/late-load.d/99-aura.sh` (KernelSU / Temp Root), with CLI symlinks in `/data/adb/ksu/bin/aura`, `/data/adb/ap/bin/aura`, and `/data/adb/magisk/aura`.
  - Complete 1-tap uninstallation (`aura uninstall --yes` or `System` tab) removes `/data/adb/aura/`, all `99-aura.sh` hooks, CLI symlinks, and the randomized trigger APK.
- **Sockets & Single-Instance Lock:** `/data/adb/aura/aurad.sock` (`uid=0` control, `flock`-guarded via `/data/adb/aura/aurad.lock`) + dynamic abstract trigger socket (`@<rand12>`) read from `/data/adb/aura/trigger.json` (`0600`).
- **Zero-Trust Peer Authentication:**
  - `uid == 0` (via Linux kernel `SO_PEERCRED`): Full access (`Ping`, `GetStatus`, `GetSettingsSchema`, `ApplySetting`, `ListModules`, `RunTakeover`, `RunSelfTest`, `InspectBootTarget`, `PatchBootImage`, `ListSnapshots`, `RestoreSnapshot`, `ReRandomizeTrigger`, `UninstallAura`, `OpenGui`).
  - Randomized Stealth-Trigger (`com.<rand8>.<rand6>`, `uid >= 10000`, repacked & ECDSA-P256 APK Signature Scheme v2 signed on-device in Pure Rust by `CRATES/aura-pkg/src/apk_stealth.rs`): Mapped dynamically via `trigger.json` → `/data/system/packages.list` AND verified against the per-device V2 signing certificate SHA-256. Strictly restricted to **`IpcRequest::OpenGui`** (all privileged opcodes return `EACCES`).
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

`aura-su::boot_patch` provides 100 % parity between **Custom Recovery (DRM/KMS)** and **Booted Android (`SurfaceControl`)** with strict per-method partition dispatch (never global `BLOCK=auto`):

- **Magisk & Forks:** Targets `init_boot<slot>` if present else `boot<slot>`; staging directory strictly outside `/dev/tmp` (`/data/adb/aura/work` in Android, `/tmp/aura-work` in Recovery); suppresses `stub.apk`.
- **KernelSU & Forks (LKM):** Enforces `aarch64`, extracts authoritative KMI (`androidNN-X.Y`) from `boot<slot>` kernel binary (`Linux version ...`, fallback `ksud boot-info current-kmi` → `uname -r` → `/vendor/lib/modules/*.ko` `vermagic=`), requires GKI 2.0 + verified `EM_AARCH64` `<kmi>_kernelsu.ko` before any write.
- **APatch (`KernelPatch`):** **Hard assertion `boot` ONLY** (`ApatchBootOnlyViolation` on any `*init_boot*` target or input), validates SuperKey (`8..=63` ASCII alnum, letter + digit, no placeholders) in `ZeroizingSecret`, probes `CONFIG_KALLSYMS` (`kptools -f`), checks `kptools -p` exit status AND non-zero output size directly before repack/flash, and wipes temporary keys.
- **A/B Inactive Slot & `openrecoveryscript` Handover:** `--slot inactive` targets the opposite OTA slot (`_a` ↔ `_b`) safely; `--ors-handover` writes `/cache/recovery/openrecoveryscript` when live block writes are denied.
- **Single Self-Contained Release ZIP (`AURA-VXXXXXX.zip`):** Produced directly by AURA GitHub Releases with all GKI 2.0 `aura_su.ko` KMI pools bundled offline (`aura-assets/kmi-pool/`) and strict Recovery lazy-extraction (`update-binary` extracts only `aura-arm64` to `/tmp`; `aura-pkg::lazy_payload` streams only the single matching `<kmi>_aura_su.ko` directly from `$ZIPFILE` with SHA-256 verification). No third-party root installers are bundled; existing Magisk/KSU/APatch setups remain manageable via companion Root Manager adapters. See [DOCS/AURA-ROOT-AIO-PACKAGING.md](AURA-ROOT-AIO-PACKAGING.md).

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

## Hardware Controls, Key Arbitrator & Native Screenshots

- **Conflict-Free `HardwareKeyArbitrator` (`CRATES/aura-platform/src/key_arbitrator.rs`):**
  - **Volume Up / Down (`KEY_VOLUMEUP` / `KEY_VOLUMEDOWN`)**: Adjusts real hardware media volume (15/25/100 steps) with smooth hold-repeat (`340ms` initial / `38ms` repeat) after an `80ms` chord-disambiguation window.
  - **Power Button (`KEY_POWER`, single short press)**: Toggles the playful **IBM Kinetic Screensaver** ON and OFF cleanly in both Android and Recovery without exiting AURA or sleeping Android.
  - **Native AURA Screenshot (`Power + Vol-` short chord, `< 600 ms`)**: Captures the live framebuffer atomically in Pure Rust to `/sdcard/Pictures/AURA/AURA_YYYYMMDD_HHMMSS.png` (or `/tmp/aura_screenshots/` in Recovery / FBE-locked state) with a subtle Carbon capture flash.
  - **5-Second Hardware Kill-Switch (`Power + Vol-` held `>= 5000 ms`)**: Cleanly separated from the `< 600 ms` screenshot chord; aborts active sessions immediately.
  - **Hardware Key Navigation (`KeyNavMode`)**: Auto-activates only on touchless Recovery devices, or via conscious `Vol+ + Vol-` hold (`>= 1500 ms`, showing `KEY NAV ACTIVE · HOLD VOL+ & VOL- TO EXIT`). Screenshots and Kill-Switch remain active in `KeyNavMode`.
- **Exit Confirmation Modal**: Tapping the top-right IBM Carbon Exit icon opens a danger confirmation modal blocking background taps so accidental touches never abort an active session.

---

## Seamless & Zero-Trust Security Layer (Phase 9)

- **3-Tier Escalation Model (`CRATES/aura-core/src/seamless.rs`):**
  - **Path A — Live A/B (`ANDROID · 120 HZ`):** Zero-interruption inactive-slot flashing, root patching, module staging, and RO2RW while Android remains interactive.
  - **Path B — RAM Soft-Recovery (`RAM-RECOVERY · ISOLATED`):** Controlled userspace evacuation (`surfaceflinger`, `zygote`, `zygote64`, `vold`) via SHA-256 self-checked anonymous `memfd_create` + `F_ADD_SEALS` (`F_SEAL_WRITE | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL`) + `execveat(..., AT_EMPTY_PATH)` → `pivot_root` into RAM → DRM/KMS Atomic (~70 FPS). Automatically disabled when **`Strict Mode`** (`aura.seamless.strict_mode`) is ON.
  - **Path C — Native AURA Recovery (`NATIVE RECOVERY · OFFLINE`):** Ed25519-signed state handoff (`/metadata/aura/handoff.toml`) and strictly typed offline job queue (`/metadata/aura/queue.toml`, zero arbitrary shell scripting).
- **Kinetic Curtain Protocol & Trust Bar:**
  - Symmetric UI parting → saves `(chapter_id, t_phase_ms)` checkpoint of the 9-Chapter Kinetic Canvas → controlled `~120 ms` Carbon Gray 100 (`#161616`) Micro-Dip → atomic DRM/evdev handover (`< 50 ms`) → seamless resume from the exact phase.
  - Permanent, non-spoofable **Trust Bar** pinned directly beneath the top header (`ANDROID · 120 HZ` | `RAM-RECOVERY · ISOLATED` | `NATIVE RECOVERY · OFFLINE`), remaining visible even during the Kinetic Curtain Micro-Dip.
- **Zero-Trust Hardening (`CRATES/aura-platform/src/seamless/`, `CRATES/aura-su/src/seamless/`):**
  - **`PhysicalInputGate` (`input_gate.rs`):** Reads Linux `evdev` identity (`EVIOCGID`, `EVIOCGNAME`, `EVIOCGPHYS`, sysfs path), grabs exclusively with `EVIOCGRAB`, rejects `uinput`, `BUS_VIRTUAL`, empty `phys`, and `/sys/devices/virtual/input/*`, and binds every `ConfirmToken` cryptographically to the target `job_digest`.
  - **Ed25519 Handoff & Anti-Replay (`handoff.rs`):** Private key `0600` under `/data/adb/aura/seamless.key`, pinned public key under `/etc/aura/seamless.pub`, monotonic nonce counter (`/data/adb/aura/seamless.nonce`), SHA-256 verification of `queue.toml`, and immediate one-time deletion on consume.
  - **Append-Only Audit Log:** Synced JSONL records (`sync_data()`, mode `0600`) under `/data/adb/aura/audit.jsonl`, surfaced in both the `System` and `Recovery & Seamless` tabs and via `aura seamless audit`.
  - **5-Second Hardware Kill-Switch:** `Power + Vol-` held `>= 5000 ms` via `HardwareKeyArbitrator` releases hardware grabs and aborts Path B cleanly back to Android.

---

## Dynamic Partitions (`aura-super`), Universal Recovery (`aura-recovery`) & A/B Dual-Boot Slots

- **Dynamic Partitions (`CRATES/aura-super`):** Pure-Rust `liblp` v10.0–10.2 parser/serializer with overflow-safe bounds checks, asymmetric A/B slot sizer, honest preflight scanner (`EROFS`/`shared_blocks`/VAB), and clean-room RO2RW & DFE pipeline (`BuildOnly` default; `DirectFlash` gated by backup SHA-256 + unmount + `PhysicalInputGate`, `fstab`/`vbmeta` patchers). Backup/restore validates `backup_id` strictly against traversal.
- **Universal Recovery Engine (`CRATES/aura-recovery`):**
  - *Build-Time Stock-Recovery-Hijack (OS-free, `wasm32`-ready):* Supports standalone `recovery.img` (v0–v4), shared `boot.img`, and `vendor_boot.img` v4 (`VENDOR_RAMDISK_TYPE_RECOVERY` fragment only — `PLATFORM` and `DLKM` stay byte-identical). Strips `/res/images/*_text.png` localization bitmaps, patches `init.rc`/`recovery.rc` (`seclabel u:r:recovery:s0`, `--mode=recovery-hijack`), preserves original compression (`none`/`gzip`/`lz4_legacy`/`zstd`), auto-injects `/etc/aura/seamless.pub`, supports Split-Staging fallback, and integrates `AvbFooterStrategy` (`CRATES/aura-avb` compatible).
  - *Donor Recovery Bridge:* Converts TWRP / OrangeFox / PBRP / Lineage while preserving `/sbin/recovery_legacy` and FBE `prepdecrypt`/Keymint HALs.
  - *Runtime Hydration (`feature = "linux-runtime"`):* KeyNav-First at T=0 ms, strict allowlist `vendor_dlkm` touchscreen loader with `/metadata/aura/dlkm_probe.state` crash blacklist, and isolated Live-Vendor FBE borrowing (`unshare(CLONE_NEWPID | CLONE_NEWNS)`, 8 s watchdog, RAII `MountGuard` teardown, never sends `early_boot_ended`).
- **A/B Dual-Boot Slots & Shared-Root (`aura-su::slots`):** Android BCB (`BOOT_CTRL_MAGIC` + CRC32), `Try-Once` slot switching with Virtual-A/B merge guard, Shared-Root backing store (`/metadata/aura/aura_shared.img`), slot-scoped module routing (`Shared | Slot A | Slot B`), and 3-fail cross-slot Bootloop-Guard rescue.

---

## Workspace Suite: Terminal, Linux & 5-World Files VFS *(Preview / Core Libraries)*

> **Honest Status Note:** These secondary routes are tucked under **`More`** by default (`WorkspaceProfile::RootEssentials`). Their Pure-Rust core libraries and UI previews are implemented; CLI subcommands `aura term` (`MockPtyBackend`) and `aura fs` (`MockVfsProvider`) currently run mock/demo adapters rather than live host backends.

- **AURA Terminal (`CRATES/aura-term`):** OS-free Pure-Rust VT100/ANSI/TrueColor emulator, dirty-row RLE encoder (`OP_DRAW_TERMINAL_GRID` `0x0C`), privilege profiles (`ContainerUser`, `HostRoot`, `RecoveryEmergency`), Rich-Blocks, and Carbon OSK.
- **AURA Linux (`CRATES/aura-linux`):** Honest kernel/hardware capability scanner (`aura linux probe`), declarative `REGISTRY/linux-profiles.json`, loop/LUKS2 snapshots, 3 native modes (`SideBySide`, `SeamlessSoftBoot`, `AbSlotColdBoot`), and AURA-in-Linux host bridge.
- **AURA Files (`CRATES/aura-files`):** OS-free VFS across 5 storage worlds (`user://`..`aura-peer://`), path-traversal/Zip-Slip guards, SHA-256 pause/resume Transfer Queue, EROFS/SELinux/FBE guards, and viewer detector.

---

## Waves 4–7 Next-Gen Innovations *(Preview / Core Libraries)*

> **Honest Status Note:** The UI screens and OS-free pure-Rust planners/validators below exist, and the routes live under **`More`** by default. In `aura-cli`, `aura desk`, `aura ghost`, `aura sentinel`, `aura dev watch`, `aura dna`, `aura rescue-stream`, `aura medic`, and `aura blackbox` currently operate on default/sample structs or static status JSON rather than full live Android daemons.

- **AURA Desk Instrument (`desk_instrument.rs`, `desk_daemon.rs`):** OEM-/HyperOS-independent Always-On & Dock telemetry mode powered by live IBM Carbon oscilloscopes (CPU cluster % & true `V × A` Watt trace), 3 configurable layouts (`Telemetry Deck`, `Minimal Clock + Watt`, `Kinetic Art + Strip`), deterministic 60-second OLED burn-in pixel shift, night dimming, and auto-restoring `DreamService` bypass (`settings get/put secure screensaver_enabled`, restores `"0"` if previously unset).
- **AURA Ghost (`ghost.rs`, `ghost_probe.rs`):** Read-only `setns(CLONE_NEWNS)` target-app mount-namespace stealth auditor scanning `/proc/mounts`, `/proc/self/maps`, suspicious props, `/data/adb`, and `su` visibility, paired with 1-tap remediation mapping per active root variant (Magisk DenyList, Kitsune SuList, KernelSU/SukiSU SUSFS, APatch Exclude).
- **AURA Sentinel (`sentinel.rs`, `sentinel_hw.rs`):**
  - *Hardware Bypass Charging:* `sysfs` node prober (`input_suspend`, `charging_enabled`, `battery_charging_enabled`, `charge_control_limit`) with hysteresis smart-limit (e.g. stop 80% / resume 75%) and Dock/Desktop auto-mode.
  - *Zero-VPN Second-0 Early-Boot Firewall:* Atomic `nftables` (comment-sanitized, loopback `lo` exempt) + `iptables`/`ip6tables` fallback loaded from `0600` non-symlink files in `post-fs-data.sh` — 0% Android VPN slot consumed.
  - *USB Port Lockdown & Hardware Duress Boot:* Cuts USB data lines while locked (PD/QC charging continues; Custom Recovery exempt) and supports secret-key clean-slot stealth boot gated by `PhysicalInputGate`.
- **ITTK TOML Automations (`automation.rs`):** Zero-overhead declarative Event-Condition-Action rule engine supporting `BatteryLevel` threshold operators (`<=`, `<`, `>=`, `>`, `==`, `!=`), strict schema key validation (blocks `shell`/`exec` and unknown fields), and hard cycle-depth protection (`MAX_AUTOMATION_CHAIN_DEPTH = 4`).
- **`aura dev watch` (`dev_watch.rs`):** Wireless SHA-256 delta-sync planner with `--try-once-reboot` safety and live `dmesg`/`logcat`/`aurad` crash-severity log classifier.
- **AURA DNA & Time Machine (`dna.rs`):** Deterministic `aura-state.lock.toml` lockfile, diff engine detecting added/removed/**updated** modules and settings, atomic rollback plan generator (incl. `remove_setting:`), and compact `AURA-DNA1:<hex>` QR-code device migration.
- **Broken-Screen Rescue (`rescue_stream.rs`):** Authenticated `ARSK` framed ~1.1 KB DisplayList live mirror over USB/WLAN (paired Ed25519 key or loopback Bearer token, overflow-safe parser).
- **Phone-to-Phone Medic Mode (`medic.rs`):** Host-side USB-OTG Fastboot protocol orchestrator (`Connect -> Diagnose -> Patch -> Flash & Verify`) with strict slot validation, ASCII-safe reply parsing, and mandatory `PhysicalInputGate` confirmation.
- **Blackbox Flight Recorder (`blackbox.rs`):** Correlates `pstore`/`last_kmsg` kernel panic markers with recent `audit.jsonl` actions and runs a line-preserving deterministic privacy scrubber redacting IMEIs, IPv4/`IPv4:port`, MAC addresses, `serial=`/`ro.serialno=`/`androidboot.serialno=`, `/data/user/`, and `/data/media/` paths.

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
aura root uapi-status
aura root grant <uid> --role <sysfs|net|oneshot|full> [--ttl <s>] [--legacy-su-shim] [--landlock <path>] [--hardware-gate-confirmed]
aura root revoke <uid>
aura root vfs <add|del|commit|list> [options]
aura root frp-guard <status|on|off> [--hardware-gate-confirmed]
aura root stealth <status|config> [--mask-cmdline on|off] [--hide-modules on|off] [--filter-mountinfo on|off]
aura root open-gui
aura root ping

# Seamless & Zero-Trust Security (3-Tier, Strict Mode, Handoff Verify & Audit Log)
aura seamless <status|strict-mode <on|off>|handoff-verify|audit> [--socket /data/adb/aura/aurad.sock] [--limit 20]

# Optional Localhost WebUI (127.0.0.1 only, default OFF)
aura webui <start|stop|status|rotate-token|serve> [--port 8484] [--socket /data/adb/aura/aurad.sock]

# Dynamic Partitions, Universal Recovery & A/B Dual-Boot Slots
aura super <inspect|ro2rw|dfe|backup|restore> [options]
aura recovery inspect <image>
aura recovery convert <image> [--out <aura-recovery.img>] [--mode auto|stock|donor] [--split-stage] [--legacy-fallback|--no-legacy-fallback] [--avb-sign] [--avb-key <pem>] [--pubkey <hex>] [--codename <name>]
aura recovery probe-dlkm --dry-run [--platform <soc>] [--brand <brand>] [--device <codename>]
aura slot <status|switch|profile> [a|b] [--try-once]

# Workspace Suite (Terminal, Linux & 5-World Files VFS)
aura term <new|list|demo> [--profile container|root|recovery]
aura linux <probe|profiles|sysfs> [name]
aura fs <ls|inspect> [uri]

# Waves 4–7 Next-Gen CLI (Desk, Ghost, Sentinel, ITTK, Dev Watch, DNA, Rescue, Medic & Blackbox)
aura desk <start|stop|status|config>
aura ghost <scan|remediate> [--package <pkg>]
aura sentinel <status|bypass|firewall|usb-lockdown|duress>
aura automation <validate|demo> [file.toml]
aura dev watch <project_dir> [--target <ip|usb>] [--try-once-reboot]
aura dna <export|qr>
aura rescue-stream <status>
aura medic <probe>
aura blackbox <timeline|export>

# OS-free Boot Image & OTA Range CLI (matches aura-wasm WebPatcher)
aura root boot-inspect-file <boot.img|init_boot.img>
aura root boot-patch-file --input <boot.img> --out <patched.img> --method <magisk|ksu|apatch> [--superkey <key>]
aura root ota-inspect <ota.zip|payload.bin>

# Pack, CI lint/sign, Online Hub registry validate, inspect, verify, render & screenshot
aura pack TEMPLATES/systemless-module --out my-module.zip
aura pack . --ci --lint-only --json
aura pack . --ci --out dist/my-mod.zip --sign-key-hex <64-hex> --json
aura registry validate --json-file REGISTRY/registry.json --tsv-file REGISTRY/registry.tsv
aura inspect my-module.zip
aura verify my-module.zip --sha256 <64-hex> --pubkey <hex> --sig <hex>
aura render --out preview.png --width 1440 --height 3120 --theme g100 --tab root
aura render --out desk.png --width 1440 --height 3120 --theme g100 --mode desk-instrument
aura screenshot --out capture.png --width 1440 --height 3120 --theme g100 --tab overview
```

---

## Module-Free Setup, Runtime & Randomized Stealth-Trigger

The single self-contained release ZIP (**`AURA-VXXXXXX.zip`**) installs AURA cleanly into `/data/adb/aura/` (`0700`/`0600`) without requiring an internet connection or a permanent `/data/adb/modules/aura` overlay:
- **`PACKAGING/flashable-zip/customize.sh`:** Sets `SKIPUNZIP=1`, launches the 4-Step Kiosk Setup Wizard (`aura setup --backend android --zip "$ZIPFILE"`), and writes `$MODPATH/remove` for traceless self-deletion (unless the expert System-App toggle is explicitly enabled).
- **Autostart & CLI Symlinks:** `/data/adb/service.d/99-aura.sh` (+ `/data/adb/ksu/late-load.d/99-aura.sh`) arm the 3-failure Bootloop-Guard and start single-instance `aurad` (`uid=0`, `flock`). Symlinks expose `aura` under `/data/adb/ksu/bin/`, `/data/adb/ap/bin/`, and `/data/adb/magisk/`.
- **Randomized Stealth-Trigger APK (`ANDROID/trigger/`):** Pure-Rust AXML repacker + per-device ECDSA-P256 APK Signature Scheme v2 signer repacks the frozen Zero-UI stub (`Theme.NoDisplay`, `a.a.A`) on-device to a random `com.<rand8>.<rand6>` package and random abstract socket (`@<rand12>`), persisted in `/data/adb/aura/trigger.json` (`0600`) and restricted strictly to `OpenGui`.
- **`META-INF/com/google/android/update-binary`:** Uses lazy extraction in Custom Recovery (extracts ONLY `aura-arm64` to `/tmp`) and runs `aura setup --backend recovery --zip "$ZIPFILE"`.
- **1-Tap Uninstall:** `aura uninstall --yes` removes `/data/adb/aura/`, all `99-aura.sh` hooks, CLI symlinks, and the randomized trigger APK.

---

## AURA-SU Native Kernel Engine, Systemless Modules 2.0, AURA Tune & DIOS Convergence *(Implemented & Live-Verified)*

- **Monorepo UAPI Boundary:** `CRATES/*` remains 100% Pure Rust (`MIT OR Apache-2.0`). `KERNEL/aura-su-lkm/` (`aura_su.ko`, ARM64 GKI 2.0 6.1/6.6/6.12+) is strictly **GPLv2-only**, isolated behind Generic Netlink `"aura_su_v1"` (no `/dev` node, no `/proc` file, no global `/system/bin/su`, no `throne_uid`, no Zygote injection).
- **Live-Verified on Pixel 7 Pro (`cheetah`, Stock Android 17 `CP4A.261205.008.B2`, `6.1.172-android14-11`, commit `4906b10`):**
  - `SCRIPTS/build-aura-su-lkm.sh` enforces `struct module` BTF ABI parity (`0x440 == 0x440` vs `ref_zram.ko`), `53/53 __versions`-CRCs, and **10/10 KCFI type-hash matches** against stock `boot.img`.
  - Pure-Rust `init_boot.img` patcher (`CRATES/aura-su/src/boot_img_core.rs`) handles LZ4-legacy, full `CpioEntry` `rdev`/metadata preservation, idempotent `init.real` atomic restore (`aura-init`), and unsigned `AVB0`/`AVBf` hash footer emission (zero `avbtool`).
  - Global SELinux remains **`Enforcing`**; only type `su` is added to `policydb->permissive_map` alongside scoped `avtab`/MLS rules (`52 domain(s)`), allowing `aurad` (`u:r:su:s0`, `uid=0`, `[aurad-uapi-ok]`) and the randomized Launcher Icon (`com.sutvuebg.msdnrt/a.a.A`, `0 connectto denials`, `88.9 FPS avg`) to operate cleanly.
- **Ed25519 Session Handshake & Pinning:** `CMD_AUTH_CHALLENGE` (0x02, 32-byte nonce, 5 s TTL) + `CMD_AUTH_VERIFY` (0x03) over `("AURA_SU_AUTH_V1" || session_id || nonce || pid || binary_sha256)` pins `(task_tgid, binary_inode + dev_t, mount_ns_inum)` inside the kernel. `NLM_F_ACK` is omitted on reply-producing commands (`GetInfo`, `AuthChallenge`, `VfsCommit`, `FrpGuardSet`) and `NetlinkTransport::seq` uses `AtomicU32`.
- **3 Trust Modes:** **`AURA Ghost-Session`** (Locked BL GREEN, Sesame/RAM) · **`AURA Vault`** (Locked BL YELLOW, native Pure-Rust `CRATES/aura-avb` signing with `avb_custom_key` / `avb_pkmd.bin`, `dm-verity` `flags = 0`, 4 KiB-aligned `AVBf` footers, `aura avb keygen|inspect|sign|verify|lock-plan|resign-inactive-slot`, On-Device OTA resign, kernel FRP-Write-Guard) · **`AURA Full`** (Unlocked BL ORANGE / Custom ROMs, persistent `aura_core` 32–64 MB anchor in `super` + Auto-Re-Attach).
- **Systemless Modules 2.0 (EROFS) & Schema v3 (`CRATES/aura-pkg/src/module_v3.rs`):** Four visibility scopes (`Zero-Touch`, `System-Scoped`, `App-Scoped`, `Slot-Aware`), `[[vfs.rules]]`, `[[rro.overlays]]`, `[props]`, `[sepolicy]`, `[tuning]`, `[legacy]`. Classic Magisk/KSU ZIPs convert automatically to scope-isolated VFS rules; shell scripts are flagged `LEGACY-SCRIPT` under the 3-Fail Bootloop-Guard.
- **AURA Tune (`CRATES/aura-tune`, `aura tune`):** Stage 1 (100% KMI-safe across all 3 Trust Modes: ZSTD-ZRAM + MGLRU, TCP BBR + `sch_fq`/`fq_codel`, I/O schedulers, EAS/`uclamp` per-cgroup & per-app profiles, safe efficiency frequency capping, KMI LKM checks) & Stage 2 (expert opt-in Pure-Rust DTBO GPU OPP tuner for Qualcomm Adreno with `REGISTRY/device-quirks.toml`, AVB-Yellow re-sign flag, Try-Once + 3-Fail Bootloop-Guard, FDT header verifier; blocked under `LockedBootloaderGuard`).
- **Optional Disabled BYO `AttestationProvider` (`CRATES/aura-su/src/attestation.rs`):** Default `HardwarePassthrough`, Cargo feature `dev-attestation-hook` OFF by default, zero keyboxes/fetchers, per-UID opt-in allowlist (no `*`), physical `evdev` `PhysicalInputGate`, honest `"CUSTOM ATTESTATION · DEV"` Trust Bar (never `AVB GREEN`), `0600` `/data/adb/aura/attest/` hard-excluded from Cloud Backup (`planner.rs`) & `doctor`/Blackbox scrubber (`blackbox.rs`).
- **DIOS × AURA OS Convergence:** Core Pure-Rust subsystems (`aurad`, `aura-recovery`, `aura-files`, `aura-su`, `aura-tune`) are designed to plug directly into [`DEV-ICE-SOFTWARE-TECHNOLOGIES/DIOS`](https://github.com/DEV-ICE-SOFTWARE-TECHNOLOGIES/DIOS) (Clean AOSP 17, Purity-First 1:1 Pixel 17 parity -> Material X & Android Heritage -> `AVB Yellow` lock).

---

## Official IBM Design Language Compliance

AURA enforces strict **IBM Design Language / Carbon v11** fidelity:
- **4 Official Themes Only**: `Gray 100` (`#161616`), `Gray 90` (`#262626`), `Gray 10` (`#F4F4F4`), and `White` (`#FFFFFF`).
- **Geometry**: Strict `0px` sharp architectural corners, 8dp mini-unit grid, `3dp` `IBM Blue 60` (`#0F62FE`) selection rails, `IBM Red 60` (`#DA1E28`) danger accents.
- **Typography**: Embedded official **IBM Plex Sans** (Light, Regular, Medium) and **IBM Plex Mono**.
- **Motion & Sound**: IBM Productive & Expressive easing curves paired with clean-room IBM Sonic Brand polyphonic audio cues.

---

## Hardware Syscall & AuraBridge Audit

Verified real-hardware adapter status across `ANDROID/bridge/`, `CRATES/aura-platform/`, `CRATES/aura-core/`, and `CRATES/aura-super/`:

| Component | Target Path / Opcode | Status | Notes |
| --- | --- | --- | --- |
| `AuraBridge.java` | `OP_CLEAR..OP_STROKE_POLYLINE` (`0x01..0x0B`) | Verified | Full HWUI Canvas replay @ 120 Hz with `lockHardwareCanvas` + software fallback |
| `AuraBridge.java` + `display_list.rs` | `OP_DRAW_TERMINAL_GRID` (`0x0C`) | Verified | Shared RLE wire format (`rowCount`, `rowIdx`, `spanCount`, `colStart`, `fg/bg`, `flags`, `utf8`) implemented on CPU & HWUI GPU |
| `AuraBridge.java` + `android_bridge.rs` | `'I'` (IME bridge) & `'S'` (PNG screenshot) | Verified | Bounds-checked IPC commands for soft-input hide/show/commit and DisplayList-to-PNG capture |
| `seamless/memfd_exec.rs` | `memfd_create` + `F_ADD_SEALS` + `execveat` | Verified | SHA-256 readback before sealing (`WRITE/SHRINK/GROW/SEAL`) and `AT_EMPTY_PATH` exec |
| `linux_drm.rs` + `linux_evdev.rs` | `DRM_IOCTL_SET_MASTER` + `EVIOCGRAB` | Verified | RAII grab release, multi-evdev enumeration, rejects `uinput`/`BUS_VIRTUAL` |
| `ghost_probe.rs` | `LinuxNamespaceSnapshotProvider` | Verified | Read-only `/proc/<pid>/{cmdline,ns/mnt,mountinfo,maps,attr/current,root}` probe |
| `sentinel_hw.rs` | `LinuxSysfsProbe` + `bypass_write_value` | Verified | Covers `input_suspend`, `batt_slate_mode`, `store_mode`, `charging_enabled`, `mmi_charging_enable` + USB gadget `UDC` lockdown |
| `desk_daemon.rs` | `read_linux_power_supply` + `probe_backlight_node` + `AndroidSettingsKv` | Verified | Handles signed `current_now` microamp polarity + `/system/bin/settings` DreamService backup/restore |
| `aura-super` (`liblp.rs`) | `liblp` v10.0–10.2 RO2RW/DFE | Verified | Byte-preserving payload writes with `BuildOnly` default and gated `DirectFlash` |

*(Note: Android SDK `android.jar` is not installed on the Windows host; `AuraBridge.java` full DEX compilation runs in GitHub Actions via `ANDROID/bridge/build_dex.sh`.)*

---

## Temporary Root & Locked Bootloader Mode

AURA supports devices running **Temporary Root with a locked bootloader** (for example, KernelSU LKM loaded via `ksud late-load` after userspace boot) with zero exploits or binary blobs in the repository:

- **Compile-Time AVB Write-Guard (`WritePermit`):** All partition-modifying operations (`BootPartitionWrite`, `InitBootPartitionWrite`, `SuperPartitionDirectFlash`, `VbmetaWrite`, `RecoveryPartitionFlash`, `SlotSwitchOrBcbWrite`, `SeamlessPathBRamRecovery`, `SeamlessPathCRecoveryReboot`, `RawBlockDeviceRestore`) require an opaque `&WritePermit` issued exclusively by `LockedBootloaderGuard::issue_write_permit()`. Unknown bootloader state fails closed (`write_guard_active == true`).
- **Spoof-Resistant Detection:** `/proc/cmdline` (`androidboot.flash.locked`, `androidboot.verifiedbootstate`, `androidboot.vbmeta.device_state`) always takes precedence over `getprop`, preventing PlayIntegrityFix/TrickyStore/`resetprop` spoofing from misclassifying unlocked devices. When `/proc/cmdline` omits bootloader tokens (as on GKI 2.0 `bootconfig` devices such as Poco F8 Ultra / `myron`), AURA falls back to `ro.boot.*` and Xiaomi's `ro.secureboot.lockstate`.
- **Full Non-Destructive Feature Set:** `aurad`, the 120 Hz `AuraBridge.dex` UI, module overlays, Terminal, Linux (Stage 1), Files/VFS, Ghost, Desk, Sentinel, `boot-inspect`/`BuildOnly`, `super inspect`/`BuildOnly`, `recovery inspect`/`convert`, and `slot status` remain active.
- **`late-load.d` Bootstrap:** `PACKAGING/flashable-zip/late-load.d/99-aura-daemon.sh` creates `/dev/.aura_late_load` (`0600`), exports `KSU_LATE_LOAD=1` / `AURA_ENTRY_STAGE=late-load`, starts `aurad` idempotently via `aura daemon start --entry-stage late-load`, and waits for `surfaceflinger` (up to `2500 ms`) before binding `AuraBridge.dex`.
- **Safe `ksud soft-reboot`:** `aura root soft-reboot` (and IPC `TriggerSoftReboot`, restricted to `uid == 0`) persists `soft_reboot_count` atomically in `/dev/.aura_session.json` (`0600`, bound to `boot_id`) and logs to `/data/adb/aura/audit.jsonl` before running `ksud soft-reboot`. With default `require_preserve_root = true`, missing `ksud` fails with `SOFT_REBOOT_UNAVAILABLE` and never falls back to cold reboot.
- **HyperOS 4 Notes (Poco F8 Ultra / `myron` / `android16-6.12-4k`):** First-run `AuraTrigger.apk` provisioning falls back to `cmd package install -r --bypass-low-target-sdk-block` on `INSTALL_FAILED_USER_RESTRICTED` and logs hints to `/data/adb/aura/provision.log` without blocking `aurad`.

---

## Persistent Conflict-Free Options (`/data/adb/aura/options.toml`)

AURA persists user preferences (`theme`, `language`, `rotation`, `recovery_rotation`, `ui_scale`, `nav_animation`, `workspace_profile`, `onboarding_completed`, `kinetic_bg_enabled`, `screensaver_*`, `audio`, `haptics`, `desk_*`, `ota_*`, `backup_*`) independently from `/data/adb/modules/aura/` and boot snapshots so preferences survive restarts, Android ↔ Recovery mode switches, OTA updates, and rollbacks:

- **Schema Compatibility:** Every field carries `#[serde(default)]` and `#[serde(flatten)] pub extra: BTreeMap<String, toml::Value>` preserves unknown keys written by newer AURA versions across downgrades.
- **Atomic Writes & Corruption Recovery:** Writes go through `<path>.tmp` (`0600`) → `fsync` → atomic `rename`, keeping `/data/adb/aura/options.toml.bak` (`0600`) for automatic fallback if the primary file is truncated or corrupt.
- **Mode-Aware Rotation:** `recovery_rotation` overrides display orientation in Custom Recovery without modifying booted Android's saved `rotation`.
- **CLI & Packaging Parity:** `aura config <show|get|set|reset> [key] [value]` manages options directly; `action.sh`, `customize.sh`, `update-binary`, and `DefaultGuiLauncher` honor persisted themes instead of forcing `--theme g100`.

---

## Pure-Rust GitHub OTA Self-Updater (`rustls` + `rustls-rustcrypto`)

AURA fetches, verifies, and atomically installs GitHub Releases directly from `DEV-ICE-SOFTWARE-TECHNOLOGIES/AURA` with **zero `curl` and zero C TLS libraries** (`openssl-sys`, `aws-lc-sys`, `ring` absent from the `aarch64-unknown-linux-musl` dependency tree):

- **TLS Trust Store:** Uses `rustls` + `rustls-rustcrypto` via `ureq 3.6`, trusting Android's CA stores (`/system/etc/security/cacerts`, `/apex/com.android.conscrypt/cacerts`) with automatic `webpki-roots` fallback.
- **Version Detection & Channels:** `detect_installed_aura_version` resolves the active `VYYMMXX` tag from `module.prop`, `state.json`, or build-time `AURA_RELEASE_TAG` (injected by `.github/workflows/release.yml`). Supports `--channel stable|prerelease`.
- **Atomic Takeover & State Preservation:** Verifies `SHA-256` (mandatory) + optional `Ed25519` signature before atomic 6-phase takeover, preserving both `/data/adb/aura/options.toml` and `sole_manager` mode (when unlocked).
- **CLI & UI:** `aura update check|apply [--channel stable|prerelease] [--dry-run] [--pubkey <hex>] [--json]` and the conditional OTA update card in `System`.

---

## AURA Cloud Backup (Pre-Unlock, Google Drive v3 & Restore)

Zero-scratch, Pure-Rust backup and restore of `/data/media/0` (FUSE bypass), `AURA DNA`, metadata, and optional app data — fully usable under **Temporary Root with a locked bootloader (`LockedBootloaderGuard`)**:

- **OS-Free Core (`CRATES/aura-files/src/backup/`):** `#![forbid(unsafe_code)]`, `wasm32`-compatible. Implements `{DEVICE_UPPER}-BACKUP-{YYMMDD}` auto-naming with collision suffixes & resume detection, default cache/junk excludes, POSIX `ustar` + `lz4_flex`/`flate2` hybrid RAM streaming (`>= 10 MiB` 1:1 / `< 10 MiB` `.tar.lz4`), and optional chunked `XChaCha20-Poly1305` (64-KiB frames) + `Argon2id` encryption with `ZeroizingSecret`.
- **Pure-Rust Google Drive v3 (`gdrive://`):** Regular `VfsProvider` supporting resumable chunked uploads (`uploadType=resumable`, `308 Resume Incomplete` offset recovery), `429`/`5xx` exponential backoff, `storageQuotaExceeded` / 750-GB daily-limit classification, MD5 verification, and `MockGDriveTransport` for zero-network CI/WASM.
- **Zero-Trust OAuth2 Vault (`/data/adb/aura/cloud-auth.toml`, `0600`):** No secrets committed to the repo. BYO Client-ID / `AURA_GDRIVE_CLIENT_ID`, PKCE S256 loopback listener (closed immediately after callback), Device Authorization Flow with ASCII QR box, `drive.file` default scope, and proactive token refresh.
- **`aurad` Worker & Sentinel Coupling:** Doze/OOM-immune background jobs protected by RAII `AuraWakeLock` and opt-in `BackupBypassGuard` (restores original charging sysfs value on drop), with atomic `/data/adb/aura/backup-state.json` (`0600`) checkpoints.
- **Verify Gate & Post-Unlock Restore:** Commits `aura-backup-manifest.toml` (`verified_safe_to_unlock = true`) + `.sha256` only when every `remote_id`, size, and `md5Checksum` matches. Restore enforces strict Path-Traversal/Zip-Slip validation, storage pre-flight (`+5%`), 1-Tap `AURA DNA`, AppData UID/GID/mode/`security.selinux`, and MediaStore rescan.
- **CLI & UI:** `aura backup auth|create|resume|verify|list|restore` (with `--mock` for local end-to-end verification), IBM Carbon v11 `Files → Cloud Backup` 3-step Create & Restore wizards, Pre-Unlock quick-tile on `Overview` when `LockedBootloaderGuard` is active, and interactive `aura-wasm` mock backup/restore demos.

---

## Monochrome Burn-In-Safe Screensaver & Expressive Whole-UI Motion Engine

- **Monochrome Burn-In-Safe Screensaver:** Both the automatic idle Screensaver caption (`render_screensaver_signature`) and the interactive Fullscreen Showcase HUD (`render_showcase_hud`) render strictly in **Black/White monochrome** (`ibm::WHITE` / `ibm::GRAY_30` on dark themes, `ibm::GRAY_100` / `ibm::GRAY_70` on light themes) with zero saturated accent colors. The legacy `"TOUCH ANYWHERE TO WAKE"` prompt has been removed completely. Continuous OLED protection combines `compute_pixel_shift` (60-second offset cycle) with a slow, low-amplitude sinusoidal horizontal drift.
- **Emit-Time `DisplayList` 2D Transforms:** `DisplayList::set_transform(tx, ty, scale, pivot_x, pivot_y, alpha_mul)` transforms coordinates, radii, text sizes, clip rects, and alpha directly in Rust coordinate space before writing standard opcodes `0x01..0x0C` — keeping **100% binary compatibility with `AuraBridge.dex`** and bit-identical output when settled at identity.
- **Expressive Spring Motion Across the Whole UI:** `IbmCurve::ExpressiveSpring` (damped architectural spring with crisp ~6–7% overshoot) drives:
  - **`NavTransitionEngine`:** Upgraded `KineticFlight` (arcing comet chip + sweeping 3-bar kinetic ribbon), `CarbonPulse` (3 staggered expanding concentric Carbon squares + cross-axis hairline flash), and `DeckSwing` (bold 2D slide + parallax drawer recoil + architectural shutter seam), plus `Instant` (zero-motion accessibility).
  - **Animated UI Scaling (`set_scale_animated`):** Smooth `ui_scale` interpolation paired with an elastic whole-UI zoom kick and corner registration brackets.
  - **Screen Rotation & Form-Factor Flips (`trigger_rotation_motion`):** Elastic directional re-entry across content and chrome with Cyan corner registration brackets while keeping the Trust Bar rock-solid.
  - **Feature, Sub-Tab, Wizard & Theme Switches:** Snappy directional transitions (`trigger_feature_transition` + `shell_pulse`) wired across `Files` sub-tabs, Cloud Backup Create/Restore modes & wizard steps, `Slots & Storage` sub-tabs, Installer wizard steps, Desk Layout cycles, Workspace Profile changes, and Theme morphs.

---

## AURA DIOS Installer (Recovery Wi-Fi, 4-Step Kiosk, Dynamic AURA-GApps, Online Hub & WebFlash)

The **AURA DIOS Installer** unifies three entry points behind the same Kiosk setup engine (`ui_mode = "installer-only"`) and the same domain-separated Ed25519 trust contract:

1. **Web-Installer (`SITE/webflash.html` + `SITE/dios-installer.js` + `CRATES/aura-wasm/src/dios.rs`):** Checks hardware identity via WebFastboot (`getvar:product`) or WebUSB ADB (`ro.product.vendor.device`, fallback `ro.boot.hardware.sku` / `ro.product.odm.device`, `ro.board.platform` — never spoofable `ro.product.device`), flashes only the verified `aura-recovery-{device}.img` to `recovery` or `vendor_boot`, and offers a zero-dependency client-side 1-Pass Offline ZIP builder. Non-Chromium browsers display a clear compatibility notice while keeping offline verification and ZIP building usable.
2. **AURA Online Hub (`CRATES/aura-pkg/src/hub_dios.rs` + `CRATES/aura-core`):** Verifies `DIOS-Releases/catalog/devices-index.json` + `.sig` against the pinned Ed25519 public key and displays the DIOS installation card **only** when the running hardware matches an entry with `has_native_build = true` and a complete `latest` release (Zero-Noise for unsupported devices, honest fail-closed status note for unpublished or invalid catalogs). Launches directly into **Path A** (Live A/B inactive slot) or **Path C** (signed Ed25519 Seamless handoff to AURA Recovery with optional ephemeral Wi-Fi ticket, wiping credentials from UI memory immediately after signing).
3. **Local / 1-Pass Offline (`aura dios merge-offline`):** Bundles a minimal DIOS package with a verified `AURA-GApps-Offline-API<XX>-*.zip` using zero-recompression `STORE` copy into a single `DIOS-{device}-{ver}-Offline.aura.zip` containing `addons/aura-gapps/`, while online releases keep **0 MB** of GApps blobs.

### Pinned Trust Anchor & Central Release Repository (`DIOS-Releases`)

- **Repository:** `DEV-ICE-SOFTWARE-TECHNOLOGIES/DIOS-Releases` (zero-blob Git history: metadata, schema, signature, and public key only; all binaries live exclusively as GitHub Release assets strictly `<= 1.5 GiB` per chunk).
- **Pinned Ed25519 Public Key:** `0a79a9a17a2a47fc906752ac8be4bb0ad8644d19657365cc13434f520ace45fd` (identical across `DIOS-Releases/catalog/release-pubkey.hex`, `CRATES/aura-pkg/src/hub_dios.rs`, `CRATES/aura-wasm/src/dios.rs`, and `SITE/dios-installer.js`).
- **Domain Separation:**
  - `devices-index.json.sig`: `b"DIOS-DEVICES-INDEX-V1\0" || file_bytes`
  - `dios-{device}-manifest.toml.sig`: `b"DIOS-MANIFEST-V1\0" || file_bytes`
- **No Double GApps Hosting:** Online DIOS releases reference signed catalogs/chunks directly from `DEV-ICE-SOFTWARE-TECHNOLOGIES/AURA-GApps`.

### Recovery Wi-Fi & 3-Tier AURA-GApps Resolution

- **Vendor-Borrowed Recovery Wi-Fi (`CRATES/aura-recovery/src/runtime/{wifi,wpa_ctrl,dhcp,sntp}.rs`):** Configured declaratively under `[device.recovery_wifi]` in `REGISTRY/device-quirks.toml` (`modules`, `firmware_dirs`, `helper_daemons`, `sysfs_triggers`, `wpa_supplicant_paths`, `iface_name`). Loads kernel modules via the crash-blacklisted `/metadata/aura/dlkm_probe.state` tracker, runs a 100% Pure-Rust `UnixDatagram` `wpa_supplicant` client (WPA2-PSK & WPA3-SAE), Pure-Rust DHCPv4 + RTNETLINK + `/tmp/resolv.conf`, and Pure-Rust SNTPv4 (with HTTP `Date:` fallback) so `rustls` TLS verification succeeds even when the recovery RTC resets to 1970. Supports USB reverse-tethering auto-detection and wipes optional Ed25519-signed `[wifi_ephemeral]` tickets immediately after connect or abort.
- **4-Step Kiosk Setup Wizard (`CRATES/aura-core/src/wizard/dios_setup.rs`):** Step 1 Pre-Flight (authoritative Device-ID gate, A/B slot status, storage budget, Wi-Fi picker) → Step 2 Options (Clean Install vs Dirty Update, AURA-SU `Vanilla` / `AURA Full` / yellow-only `AURA Vault`, dynamic AURA-GApps preset & Custom live-MB dependency resolver) → Step 3 Review (physical hardware-key confirmation for destructive Clean Install) → Step 4 Zero-Scratch Streaming Flash (`CRATES/aura-pkg/src/stream_flash.rs`, Zstd SHA-256 verification + `addon.d-v2` + AURA-SU Auto-Re-Attach hook).
- **3-Tier GApps Priority (`CRATES/aura-pkg/src/gapps_bridge.rs`):** **1.** Embedded `addons/aura-gapps/` inside an offline DIOS ZIP → **2.** Verified sibling `AURA-GApps-Offline-API<XX>-*.zip` sidecar → **3.** Dynamic online `catalog-<api>.toml` + `.sig` streaming only user-selected chunks.

### Zero-Import WASM Exports (`CRATES/aura-wasm/src/dios.rs`)

- `verify_dios_index(index_ptr, index_len, sig_ptr, sig_len, pubkey_ptr, pubkey_len)`
- `match_dios_device(index_ptr, index_len, sig_ptr, sig_len, pubkey_ptr, pubkey_len, req_ptr, req_len)`
- `verify_dios_manifest(manifest_ptr, manifest_len, sig_ptr, sig_len, pubkey_ptr, pubkey_len, dev_ptr, dev_len, soc_ptr, soc_len)`
- `build_handoff_envelope(req_ptr, req_len)` (enforces `recovery` / `vendor_boot` allowlist and validates optional RAM-only Wi-Fi ticket)

```sh
# Deterministically merge a minimal DIOS ZIP and a verified AURA-GApps Offline ZIP (zero recompression)
aura dios merge-offline \
  --dios DIOS-myron.aura.zip \
  --gapps AURA-GApps-Offline-API37.zip \
  --profile profile_dios_snapdragon \
  --out DIOS-myron-Offline.aura.zip
```


