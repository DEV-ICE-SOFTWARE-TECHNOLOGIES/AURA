# Changelog

All notable changes in **DEV-ICE AURA (All-in-One Universal Runtime for Android)** are documented per release below, following the `VYYMMXX` (Year · Month · Release) versioning scheme.

## [V270101] — 2027-01-02

### Changes
- feat(aura-recovery,aura-pkg,aura-cli): add recovery FBE/wipe/format/flash ops, firmware base check, and DIOS OTA handoff (`063dc2f`)

---

## [V261290] — 2026-12-30

### Changes
- fix(aura-recovery): load odm touch firmware, disable raw THP mode, harden MT-B evdev, and auto-clear misc BCB (`c4c3277`)

---

## [V261289] — 2026-12-29

### Changes
- fix(myron): add defensive listen() for aurad init socket and SPI wait/fw path for recovery touch (`758b18e`)

---

## [V261288] — 2026-12-29

### Changes
- fix(aura-recovery,aura-su): resolve absolute modules.dep paths for dlkm touch/wifi and accept versioned platform_app peer domains (`6d0c07b`)

---

## [V261287] — 2026-12-29

### Changes
- fix(myron): real hardware device-id, canoe quirks, DM ioctl ABI, and recovery DRM retry (`b19b3c5`)
- fix(site): resolve GApps CORS fetch and remove internal phase/DIOS OS labels (`f765418`)
- feat(site): redesign AURA portal with IBM Carbon kinetic motion, unified nav, and tabbed webflash (`047dcbf`)

---

## [V261286] — 2026-12-29

### Changes
- feat(webflash,aura-wasm): add AURA DIOS web installer with device-id gate and offline gapps bundler (`a91f2ca`)

---

## [V261285] — 2026-12-29

### Changes
- feat(hub): add signed DIOS device-id filter and direct kiosk launch (`7ec9079`)

---

## [V261284] — 2026-12-29

### Changes
- feat(aura-pkg,aura-core): add DIOS kiosk setup with dynamic online and 1-pass offline AURA-GApps (`1448864`)

---

## [V261283] — 2026-12-29

### Changes
- feat(aura-recovery): add vendor-borrowed recovery wifi with pure-rust wpa_ctrl, dhcpv4 and sntp (`72cb887`)

---

## [V261282] — 2026-12-29

### Changes
- fix(aurad,recovery,platform): support init-socket aurad startup, recovery-hijack CLI mode, real xiaomi_touch ioctl and telemetry parity (`f7877ad`)

---

## [V261281] — 2026-12-29

### Changes
- feat(aurad,recovery): add DIOS IPC v2 role matrix, dios_hw probes, theme.toml sync and remove lite naming (`948117c`)

---

## [V261280] — 2026-12-28

### Changes
- Automated AURA release build.

---

## [V261279] — 2026-12-28

### Changes
- feat(aura-recovery): wire stock-hijack CLI, Carbon UI, zero-import WASM WebPatcher and docs (`0fa879d`)
- feat(aura-recovery): implement linux runtime vendor_dlkm touch hydration and isolated live-vendor FBE borrowing (`c59ac71`)

---

## [V261278] — 2026-12-28

### Changes
- feat(aura-recovery): add OS-free vendor_dlkm touch resolver, VINTF FBE borrow planner and RuntimePlatform trait (`252cb8d`)
- feat(aura-recovery): add OS-free stock-recovery hijack inspector, vendor_boot v4 repacker and quirks matcher (`40e1dd3`)

---

## [V261277] — 2026-12-27

### Changes
- fix(aura-su): hook do_filp_open for stealth hiding and quiet OEM-unlock watchdog (`b00c1f5`)

---

## [V261276] — 2026-12-27

### Changes
- fix(aura-su-lkm,aura-cli): harden kernel stealth and default StrictZeroTouch for banking/medical apps (`c29017f`)
- fix(webflash): await WebUSB ADB connect directly in Vault auto-sync (`b0223e3`)

---

## [V261275] — 2026-12-27

### Changes
- feat(aura-cli,aura-avb): add AVB Yellow OEM-Unlock self-healing watchdog and clean stock-backup re-patch (`c0c4ce8`)

---

## [V261274] — 2026-12-27

### Changes
- fix(aura-avb,webflash): exact avbtool footer parity, boot-digest prelock check, and reboot-bootloader relock flow (`3c71716`)

---

## [V261273] — 2026-12-27

### Changes
- Automated AURA release build.

---

## [V261272] — 2026-12-27

### Changes
- feat(aura-cli): support --daemon, --trigger, and --bridge-dex in aura avb sign (`25ada13`)
- fix(aura-cli): enter PID 1 mount namespace for UMH/app_process64 and re-sign grants.sig on cold-start key handoff (`ae673b2`)

---

## [V261271] — 2026-12-27

### Changes
- feat(aura-su): add SwitchRoot-proof gzip self-contained empty-/data bootstrap for AVB Yellow factory-reset survival (`586918a`)

---

## [V261270] — 2026-12-27

### Changes
- fix(aura-vault): keep masked passphrase into Step 2, raise Vault IPC timeout to 90s, and use fsynced write_at for block writes (`0cf8c1b`)

---

## [V261269] — 2026-12-27

### Changes
- feat(aura-core): add built-in IBM Carbon on-screen keyboard for Vault, Palette, and Terminal (`f6d69c9`)

---

## [V261268] — 2026-12-27

### Changes
- fix(aura-avb): inherit vbmeta rollback_index on init_boot, probe Android 17 persistent_data_block OEM unlock, and resolve assets KMI LKM (`6cc18b6`)

---

## [V261267] — 2026-12-27

### Changes
- feat(aura-vault): add 5-step In-App AVB Yellow wizard, persistent dry-run state machine, and automatic WebFlash handoff (`c2dffce`)

---

## [V261266] — 2026-12-27

### Changes
- feat(aura-avb): harden native AVB2 signing, 4K footer alignment, CLI, inactive-slot OTA resign, and WASM verification (`82e31f2`)

---

## [V261265] — 2026-12-27

### Changes
- feat(desk): wire real local clock, delta telemetry, scaled oscilloscopes, live DreamService bypass, and unified screensaver (`7088052`)

---

## [V261264] — 2026-12-27

### Changes
- fix(aura-su): animate live root prompt countdown and auto-expire timed-out requests (`4fcc614`)

---

## [V261263] — 2026-12-27

### Changes
- fix(aura-su): preserve gatekeeper euid across bprm_fill_uid and fix aurad prompt modal wakeup (`e1ea12e`)

---

## [V261262] — 2026-12-27

### Changes
- Automated AURA release build.

---

## [V261261] — 2026-12-27

### Changes
- fix(registry): remove obsolete AURA runtime entry from Online Hub and enforce module/ROM-only catalog (`b943a06`)
- feat(aura-core): make dashboard and status tiles interactive with touch-to-expand and drill-down (`5452900`)
- feat(aura-su): add interactive 120Hz root permission prompts with zero-touch protection (`7bca203`)

---

## [V261260] — 2026-12-27

### Changes
- fix(ui): wire all 12 workspace routes end-to-end to live aurad backends (`da70069`)

---

## [V261259] — 2026-12-27

### Changes
- feat(core,su,cli): unlock all 12 workspace routes, add kernel init_boot OTA sync, live Desk sampling, and Post-OTA restart/reboot/recovery modal (`b78a60c`)

---

## [V261258] — 2026-12-27

### Changes
- Automated AURA release build.

---

## [V261257] — 2026-12-27

### Changes
- feat(hardening,ux,docs): add fuzz_avb_vbmeta, doctor --report scrubbing, Wave A/B palette commands, and AURA 1.0 docs sync (`ef88f30`)
- feat(pkg,templates): add Pure-Rust AURA GApps anti-bootloop gates and declarative zero-blob recipes (`80fb7e4`)
- feat(platform,cli,core): wire live Ghost setns, Sentinel quirks/firewall, Desk sysfs sampling, ITTK persistence, DNA, and Blackbox pstore (`61a5f37`)

---

## [V261256] — 2026-12-27

### Changes
- feat(term,linux,files): add real /dev/ptmx PTY, AuraBridge IME forwarding, live Linux probe/rootfs extractor, and Linux VFS/container/WebDAV/1-Tap backends (`04a8638`)
- feat(platform,core,super): add triple-buffered 120-FPS DRM damage tracking, NEON tile scheduler, and liblp slot cloning (`6e7b48e`)

---

## [V261255] — 2026-12-27

### Changes
- feat(su,tune,ci): add Ghost-Session SesameHandoff, Pure-Rust Adreno DTBO OPP rewriter, and optional GKI feature-LKM CI pipeline (`43efc75`)
- feat(avb,vault): add Pure-Rust CRATES/aura-avb, aura avb CLI, zero-import WASM/WebFastboot relock wizard, auto-OTA loopback, and Carbon Vault UI (`9ae0b78`)

---

## [V261254] — 2026-12-27

### Changes
- feat(su,vault): harden atomic setup staging, self-contained init_boot budget/bootstrap, AvbFooterStrategy, and AuraVault FRP guard (`5437228`)

---

## [V261253] — 2026-12-27

### Changes
- refactor(release,setup): consolidate into single self-contained AURA-VXXXXXX.zip for AURA-SU and remove third-party root installers (`3878b12`)

---

## [V261252] — 2026-12-27

### Changes
- feat(ota,version): unify AURA release version tags, add Pure-Rust Android DNS resolver, and enable module-free 1-tap OTA updates (`d1a89cc`)

---

## [V261251] — 2026-12-27

### Changes
- Automated AURA release build.

---

## [V261250] — 2026-12-27

### Changes
- fix(su,ui): treat native AURA-SU as default sole manager without takeover prompt (`35cda58`)
- fix(su,tune): detect native AURA-SU, auto-apply Stage 1 tuning with live ZSTD-ZRAM, and drop /data/local/tmp poll spam (`e7f2aa1`)

---

## [V261249] — 2026-12-27

### Changes
- fix(aura-su,aura-cli): decompress LZ4-legacy/LZ4-frame/gzip boot kernels for KMI extraction & log setup details (`9309c5a`)

---

## [V261248] — 2026-12-27

### Changes
- fix(aura-cli,aura-core): probe bootconfig in-process as root/recovery & fix recovery warning contrast (`5dcd1b3`)

---

## [V261247] — 2026-12-26

### Changes
- fix(aura-su,aura-core,aura-cli): add bootconfig lock guard, native AURA-SU setup wizard & recovery trust bar (`678c31a`)

---

## [V261246] — 2026-12-26

### Changes
- fix(ci): advance V2612 release floor past immutable pre-reset tags (`ad8fdc1`)
- fix(ci): install libdw-dev for android16-6.12 gendwarfksyms (`e4c2d61`)
- fix(ci,aura-su-lkm): fix GKI 2.0 KMI resolver, 6.6/6.12 LKM build, and release workflows (`13c4a61`)
- feat(aura-su): initial clean-room AURA-SU monorepo (`e0a9ddd`)

---

