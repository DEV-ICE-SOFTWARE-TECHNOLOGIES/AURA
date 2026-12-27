//! Setup Wizard live executor, lazy payload resolver, `aura trigger`, and `aura uninstall` CLI commands.

#[cfg(target_os = "linux")]
use std::path::{Path, PathBuf};

#[cfg(target_os = "linux")]
use aura_core::{
    DeviceTelemetry, ExecutionContext, RootFamily, RootVariant, RuntimeControlState,
    SetupGateStatus, SetupInstallMode, SetupPayloadSource, SetupRootChoice, SetupWizardPlan,
    SetupWizardState,
};
#[cfg(target_os = "linux")]
use aura_pkg::{
    PayloadBundleKind, inspect_setup_zip, stream_extract_method_payloads, stream_extract_zip_entry,
};
#[cfg(target_os = "linux")]
use aura_su::{
    AURA_RUNTIME_BIN, AURA_RUNTIME_INIT_BIN, AURA_RUNTIME_KMI_MANIFEST,
    AURA_RUNTIME_TRIGGER_TEMPLATE, AuraSuPoolPatchParams, BootPatchArtifacts, BootPatchRequest,
    BootTargetInfo, KmiLkmSource, KmiPoolManifest, LockedBootloaderGuard, OfflineZipLkmSource,
    OnlineGithubLkmSource, PartitionKind, ProtectedOperation, RuntimeInstallConfig,
    detect_active_slot, flash_boot_image_to_block, install_module_free_runtime, is_arm64_arch,
    load_or_create_su_key, patch_boot_image, patch_init_boot_from_kmi_pool,
    resolve_partition_block, verify_aarch64_elf, verify_magisk_apk,
};
use aura_su::{
    AURAD_SOCKET_PATH, RealSys, boot_guard, ensure_stealth_trigger, install_trigger_from_template,
    load_trigger_config, re_randomize_trigger, uninstall_aura_completely,
};

use crate::daemon::LiveDaemonControl;
#[cfg(target_os = "linux")]
use crate::daemon::{current_euid, now_epoch_s};

/// Probes real device state and lazily inspects `zip_path` (Central Directory only)
/// to populate the 4-Step Kiosk Setup Wizard's Pre-Flight screen.
#[cfg(target_os = "linux")]
pub fn build_live_setup_wizard_state(
    telemetry: &DeviceTelemetry,
    runtime_state: &RuntimeControlState,
    zip_path: Option<&str>,
) -> SetupWizardState {
    let payload_source = detect_payload_source(zip_path);
    let free_gb = telemetry
        .storage_total_gb
        .saturating_sub(telemetry.storage_used_gb);
    SetupWizardState {
        device_model: telemetry.model.clone(),
        device_codename: telemetry.codename.clone(),
        active_slot: telemetry.active_slot.clone(),
        bootloader_locked: runtime_state.write_guard_active,
        temp_root_active: runtime_state.is_temp_root,
        active_root_backend: if !runtime_state.backend_label.is_empty()
            && runtime_state.backend_label != "Unknown"
        {
            runtime_state.backend_label.clone()
        } else {
            telemetry.root_provider.clone()
        },
        payload_source,
        free_storage_mb: u64::from(free_gb) * 1024,
        total_storage_mb: u64::from(telemetry.storage_total_gb) * 1024,
        zip_path: zip_path.map(str::to_string),
        ..SetupWizardState::default()
    }
}

#[cfg(target_os = "linux")]
fn detect_payload_source(zip_path: Option<&str>) -> SetupPayloadSource {
    if let Some(zp) = zip_path
        && let Ok(summary) = inspect_setup_zip(Path::new(zp))
        && summary.kind == PayloadBundleKind::OfflineBundle
        && !summary.embedded_methods.is_empty()
    {
        return SetupPayloadSource::OfflineBundle {
            methods: summary.embedded_methods,
        };
    }

    // Probe lightweight connectivity without blocking (TCP check or Android connectivity prop).
    if has_basic_network() {
        SetupPayloadSource::OnlineSourcesJson
    } else {
        SetupPayloadSource::OfflineNoNetwork
    }
}

#[cfg(target_os = "linux")]
fn has_basic_network() -> bool {
    #[cfg(target_os = "linux")]
    {
        if let Ok(routes) = std::fs::read_to_string("/proc/net/route") {
            for line in routes.lines().skip(1) {
                let mut cols = line.split_whitespace();
                let _iface = cols.next();
                if let Some(dest) = cols.next()
                    && dest == "00000000"
                {
                    return true;
                }
            }
            return false;
        }
        false
    }
    #[cfg(not(target_os = "linux"))]
    {
        true
    }
}

#[cfg(target_os = "linux")]
fn map_root_choice(choice: SetupRootChoice) -> Option<(RootFamily, RootVariant, &'static str)> {
    match choice {
        SetupRootChoice::KeepCurrent | SetupRootChoice::AuraSu => None,
        SetupRootChoice::Magisk => {
            Some((RootFamily::Magisk, RootVariant::MagiskOfficial, "magisk"))
        }
        SetupRootChoice::Kitsune => Some((RootFamily::Magisk, RootVariant::KitsuneMask, "kitsune")),
        SetupRootChoice::KernelSuLkm => {
            Some((RootFamily::KernelSu, RootVariant::KernelSuOfficial, "ksu"))
        }
        SetupRootChoice::SukiSuSusfs => {
            Some((RootFamily::KernelSu, RootVariant::SukiSuUltra, "sukisu"))
        }
        SetupRootChoice::APatch => Some((RootFamily::APatch, RootVariant::APatch, "apatch")),
    }
}

/// Executes the selected `SetupWizardPlan` (optional lazy/verified `boot_patch` +
/// module-free `/data/adb/aura/` runtime installation + randomized Stealth-Trigger + 4-Gate Self-Test).
#[cfg(target_os = "linux")]
pub fn execute_setup_wizard_plan(
    plan: &SetupWizardPlan,
    ctx: ExecutionContext,
    write_guard_active: bool,
) -> (
    bool,
    Vec<SetupGateStatus>,
    Option<String>,
    Option<String>,
    Vec<String>,
) {
    let result = execute_setup_wizard_plan_inner(plan, ctx, write_guard_active);
    for line in &result.4 {
        println!("[aura-setup] {line}");
    }
    result
}

#[cfg(target_os = "linux")]
fn execute_setup_wizard_plan_inner(
    plan: &SetupWizardPlan,
    ctx: ExecutionContext,
    write_guard_active: bool,
) -> (
    bool,
    Vec<SetupGateStatus>,
    Option<String>,
    Option<String>,
    Vec<String>,
) {
    let mut logs = Vec::new();
    let sys = RealSys;

    // 1. Optional Root Patching (strictly gated by LockedBootloaderGuard!)
    let tmp_stage_base = if Path::new("/tmp").is_dir() {
        PathBuf::from("/tmp")
    } else {
        PathBuf::from("/data/local/tmp")
    };

    if plan.root_choice == SetupRootChoice::AuraSu {
        if write_guard_active {
            logs.push(
                "BLOCKED: LockedBootloaderGuard forbids AURA-SU init_boot write on locked bootloader."
                    .into(),
            );
            return (false, Vec::new(), None, None, logs);
        }
        #[cfg(target_os = "linux")]
        let guard = LockedBootloaderGuard::probe(&aura_su::LinuxSessionProbeEnv);
        #[cfg(not(target_os = "linux"))]
        let guard = LockedBootloaderGuard::probe(&aura_su::MockSessionEnv::default());
        let permit = match guard.issue_write_permit(ProtectedOperation::InitBootPartitionWrite) {
            Ok(p) => p,
            Err(e) => {
                logs.push(format!(
                    "LockedBootloaderGuard refused init_boot permit: {e}"
                ));
                return (false, Vec::new(), None, None, logs);
            }
        };

        let detected_slot = detect_active_slot(&sys);
        let slot = if detected_slot.is_empty() {
            "_a".to_string()
        } else {
            detected_slot
        };
        let boot_part = format!("boot{slot}");
        let init_boot_part = format!("init_boot{slot}");
        let boot_blk = match resolve_partition_block(&sys, &boot_part) {
            Ok(p) => p,
            Err(e) => {
                logs.push(format!("Failed to resolve {boot_part}: {e}"));
                return (false, Vec::new(), None, None, logs);
            }
        };
        let init_boot_blk = match resolve_partition_block(&sys, &init_boot_part) {
            Ok(p) => p,
            Err(e) => {
                logs.push(format!("Failed to resolve {init_boot_part}: {e}"));
                return (false, Vec::new(), None, None, logs);
            }
        };
        let boot_bytes = match std::fs::read(&boot_blk) {
            Ok(b) => b,
            Err(e) => {
                logs.push(format!("Failed to read {}: {e}", boot_blk.display()));
                return (false, Vec::new(), None, None, logs);
            }
        };
        let init_boot_bytes = match std::fs::read(&init_boot_blk) {
            Ok(b) => b,
            Err(e) => {
                logs.push(format!("Failed to read {}: {e}", init_boot_blk.display()));
                return (false, Vec::new(), None, None, logs);
            }
        };

        // Save initial pre-patch backup snapshot once if not already present.
        let snap_dir = Path::new("/data/adb/aura/snapshots");
        let snap_path = snap_dir.join(format!("init_boot{slot}_pre_aura_su.img"));
        if !snap_path.is_file()
            && std::fs::create_dir_all(snap_dir).is_ok()
            && std::fs::write(&snap_path, &init_boot_bytes).is_ok()
        {
            logs.push(format!("Saved backup snapshot -> {}", snap_path.display()));
        }

        let (_secret, pk) = match load_or_create_su_key(
            &sys,
            Path::new("/data/adb/aura/su.key"),
            Some(Path::new("/data/adb/aura/su.pub")),
            None,
        ) {
            Ok(pair) => pair,
            Err(e) => {
                logs.push(format!("Failed to load/create Ed25519 su.key: {e}"));
                return (false, Vec::new(), None, None, logs);
            }
        };
        let pubkey_hex: String = pk.iter().map(|b| format!("{b:02x}")).collect();

        // Lazily extract aura-init and kmi-pool-manifest.json from setup ZIP when present.
        let mut aura_init_path = PathBuf::from(AURA_RUNTIME_INIT_BIN);
        let mut kmi_manifest_path = PathBuf::from(AURA_RUNTIME_KMI_MANIFEST);
        let mut zip_has_offline_aura_su = false;
        if let Some(zp) = &plan.zip_path {
            let dst_init = tmp_stage_base.join("aura_setup_init");
            if stream_extract_zip_entry(Path::new(zp), "aura-assets/aura-init", &dst_init, None)
                .is_ok()
            {
                aura_init_path = dst_init;
            }
            let dst_kmi = tmp_stage_base.join("aura_setup_kmi_manifest.json");
            if stream_extract_zip_entry(
                Path::new(zp),
                "aura-assets/kmi-pool-manifest.json",
                &dst_kmi,
                None,
            )
            .is_ok()
            {
                kmi_manifest_path = dst_kmi;
            }
            if let Ok(inv) = inspect_setup_zip(Path::new(zp)) {
                zip_has_offline_aura_su = inv.kind == PayloadBundleKind::OfflineBundle
                    && inv.embedded_methods.iter().any(|m| m == "aura_su");
            }
        }

        let aura_init_bytes = match std::fs::read(&aura_init_path) {
            Ok(b) => b,
            Err(e) => {
                logs.push(format!(
                    "Missing aura-init shim ({}): {e}",
                    aura_init_path.display()
                ));
                return (false, Vec::new(), None, None, logs);
            }
        };
        let manifest_raw = match std::fs::read_to_string(&kmi_manifest_path) {
            Ok(s) => s,
            Err(e) => {
                logs.push(format!(
                    "Missing kmi-pool-manifest.json ({}): {e}",
                    kmi_manifest_path.display()
                ));
                return (false, Vec::new(), None, None, logs);
            }
        };
        let manifest = match KmiPoolManifest::from_json(&manifest_raw) {
            Ok(m) => m,
            Err(e) => {
                logs.push(format!("Invalid kmi-pool-manifest.json: {e}"));
                return (false, Vec::new(), None, None, logs);
            }
        };

        let source: Box<dyn KmiLkmSource> = if zip_has_offline_aura_su {
            if let Some(zp) = &plan.zip_path {
                logs.push(format!(
                    "Resolving native aura_su.ko lazily from offline ZIP `{zp}`..."
                ));
                Box::new(OfflineZipLkmSource {
                    zip_path: PathBuf::from(zp),
                })
            } else {
                logs.push("Offline ZIP path missing for AURA-SU.".into());
                return (false, Vec::new(), None, None, logs);
            }
        } else {
            logs.push("Downloading matching aura_su.ko via OnlineGithubLkmSource...".into());
            Box::new(OnlineGithubLkmSource {
                manifest: manifest.clone(),
                timeout_secs: 60,
            })
        };

        let (patched, _report, entry) = match patch_init_boot_from_kmi_pool(
            &manifest,
            source.as_ref(),
            &AuraSuPoolPatchParams {
                boot_image_bytes: &boot_bytes,
                init_boot_bytes: &init_boot_bytes,
                aura_init_bin: &aura_init_bytes,
                pubkey_hex: &pubkey_hex,
                trust_mode: aura_su::uapi::TrustMode::AuraFull,
                slot: &slot,
                max_output_size: Some(init_boot_bytes.len()),
                skip_lkm: false,
                hooks_enable: true,
                daemon_path: Some(AURA_RUNTIME_BIN),
                flash_to_block: true,
            },
            Some(&permit),
        ) {
            Ok(res) => res,
            Err(e) => {
                logs.push(format!("AURA-SU init_boot patch failed: {e}"));
                return (false, Vec::new(), None, None, logs);
            }
        };

        let patched_path = tmp_stage_base.join(format!("aura_su_{init_boot_part}_patched.img"));
        if let Err(e) = std::fs::write(&patched_path, &patched) {
            logs.push(format!(
                "Failed to stage patched init_boot ({}): {e}",
                patched_path.display()
            ));
            return (false, Vec::new(), None, None, logs);
        }

        let target = BootTargetInfo {
            method: RootFamily::KernelSu,
            active_slot: slot.clone(),
            target_slot: slot.clone(),
            is_ab: true,
            is_inactive_slot: false,
            partition_kind: PartitionKind::InitBoot,
            partition_name: init_boot_part.clone(),
            block_device: init_boot_blk,
            partition_size: init_boot_bytes.len() as u64,
            kmi: None,
            is_arm64: is_arm64_arch(&sys),
        };
        let flash_res = flash_boot_image_to_block(&sys, &target, &patched_path, &patched, &permit);
        let _ = std::fs::remove_file(&patched_path);
        if let Err(e) = flash_res {
            logs.push(format!("AURA-SU flash to {init_boot_part} failed: {e}"));
            return (false, Vec::new(), None, None, logs);
        }
        logs.push(format!(
            "AURA-SU flashed to {init_boot_part}: kmi={} asset={} patched={}B",
            entry.kmi,
            entry.asset_name,
            patched.len()
        ));
    } else if let Some((family, variant, method_id)) = map_root_choice(plan.root_choice) {
        if write_guard_active {
            logs.push(
                "BLOCKED: LockedBootloaderGuard forbids boot_patch on locked bootloader.".into(),
            );
            return (false, Vec::new(), None, None, logs);
        }
        let stage_dir = if Path::new("/data/local/tmp").is_dir() {
            PathBuf::from("/data/local/tmp/aura_setup_payloads")
        } else {
            PathBuf::from("/tmp/aura_setup_payloads")
        };
        let mut artifacts = BootPatchArtifacts::default();
        if let Some(zp) = &plan.zip_path {
            logs.push(format!(
                "Lazy-extracting `{method_id}` payload from `{zp}` (SHA-256 verified)..."
            ));
            match stream_extract_method_payloads(Path::new(zp), method_id, &stage_dir) {
                Ok(extracted) => {
                    for item in &extracted {
                        let bytes = match std::fs::read(&item.dest_path) {
                            Ok(b) => b,
                            Err(e) => {
                                logs.push(format!("Failed to read extracted payload: {e}"));
                                return (false, Vec::new(), None, None, logs);
                            }
                        };
                        if item.entry_name.ends_with(".apk") {
                            if let Err(e) = verify_magisk_apk(&bytes) {
                                logs.push(format!("APK verification failed: {e}"));
                                return (false, Vec::new(), None, None, logs);
                            }
                            artifacts.magisk_apk = Some(item.dest_path.clone());
                        } else if item.entry_name.ends_with(".ko")
                            || item.entry_name.contains("ksud")
                            || item.entry_name.contains("kptools")
                            || item.entry_name.contains("magiskboot")
                        {
                            if let Err(e) = verify_aarch64_elf(&bytes) {
                                logs.push(format!("EM_AARCH64 ELF check failed: {e}"));
                                return (false, Vec::new(), None, None, logs);
                            }
                            if item.entry_name.ends_with(".ko") {
                                if artifacts.lkm_dir.is_none() {
                                    artifacts.lkm_dir =
                                        item.dest_path.parent().map(Path::to_path_buf);
                                }
                                if artifacts.lkm_path.is_none() {
                                    artifacts.lkm_path = Some(item.dest_path.clone());
                                }
                            } else if item.entry_name.contains("ksud") {
                                artifacts.ksud_bin = Some(item.dest_path.clone());
                            } else if item.entry_name.contains("kptools") {
                                artifacts.kptools_bin = Some(item.dest_path.clone());
                            } else if item.entry_name.contains("magiskboot") {
                                artifacts.magiskboot_bin = Some(item.dest_path.clone());
                            }
                        } else if item.entry_name.contains("kpimg") {
                            artifacts.kpimg_path = Some(item.dest_path.clone());
                        }
                    }
                    logs.push(format!(
                        "Verified {} lazy-extracted payload artifact(s) for `{method_id}`.",
                        extracted.len()
                    ));
                }
                Err(err) => {
                    logs.push(format!("Lazy payload extraction failed: {err}"));
                    return (false, Vec::new(), None, None, logs);
                }
            }
        } else {
            logs.push(format!(
                "No setup ZIP attached; discovering local payloads for `{method_id}`..."
            ));
        }

        let mut req = BootPatchRequest::new(family, variant, ctx);
        req.artifacts = artifacts;
        req.pid = std::process::id();
        req.flash_to_block = true;

        #[cfg(target_os = "linux")]
        let guard = LockedBootloaderGuard::probe(&aura_su::LinuxSessionProbeEnv);
        #[cfg(not(target_os = "linux"))]
        let guard = LockedBootloaderGuard::probe(&aura_su::MockSessionEnv::default());
        let permit = match guard.issue_write_permit(aura_su::ProtectedOperation::BootPartitionWrite)
        {
            Ok(p) => p,
            Err(e) => {
                logs.push(format!("LockedBootloaderGuard refused write permit: {e}"));
                return (false, Vec::new(), None, None, logs);
            }
        };
        match patch_boot_image(&sys, &req, Some(&permit)) {
            Ok(rep) => {
                logs.push(format!(
                    "boot_patch succeeded ({:?} on {}).",
                    rep.variant, rep.target.partition_name
                ));
            }
            Err(err) => {
                logs.push(format!("boot_patch failed: {err}"));
                return (false, Vec::new(), None, None, logs);
            }
        }
    }

    // 2. Module-Free Permanent Runtime Installation into /data/adb/aura/
    if plan.install_mode == SetupInstallMode::LiveSessionOnly {
        logs.push("Live-Session mode selected: no permanent hooks or files written.".into());
        return (true, Vec::new(), None, None, logs);
    }

    let source_bin = std::env::current_exe().unwrap_or_else(|_| PathBuf::from(AURA_RUNTIME_BIN));
    let mut template_apk_path: Option<PathBuf> = None;
    let mut bridge_dex_path: Option<PathBuf> = None;
    let mut sources_json_path: Option<PathBuf> = None;
    let mut aura_init_path: Option<PathBuf> = None;
    let mut kmi_manifest_path: Option<PathBuf> = None;

    // Lazily extract ONLY minimal runtime assets from $ZIPFILE if present (NEVER payloads/*).
    if let Some(zp) = &plan.zip_path {
        let tmp_base = &tmp_stage_base;
        for cand in [
            "aura-assets/AuraTrigger/AuraTrigger.apk",
            "system/app/AuraTrigger/AuraTrigger.apk",
        ] {
            let dst = tmp_base.join("aura_setup_trigger_tpl.apk");
            if stream_extract_zip_entry(Path::new(zp), cand, &dst, None).is_ok() {
                template_apk_path = Some(dst);
                break;
            }
        }
        for cand in [
            "aura-assets/AuraBridge.dex",
            "system/framework/AuraBridge.dex",
            "AuraBridge.dex",
        ] {
            let dst = tmp_base.join("aura_setup_bridge.dex");
            if stream_extract_zip_entry(Path::new(zp), cand, &dst, None).is_ok() {
                bridge_dex_path = Some(dst);
                break;
            }
        }
        let dst_sources = tmp_base.join("aura_setup_sources.json");
        if stream_extract_zip_entry(
            Path::new(zp),
            "aura-assets/sources.json",
            &dst_sources,
            None,
        )
        .is_ok()
        {
            sources_json_path = Some(dst_sources);
        }
        let dst_init = tmp_base.join("aura_setup_init");
        if stream_extract_zip_entry(Path::new(zp), "aura-assets/aura-init", &dst_init, None).is_ok()
        {
            aura_init_path = Some(dst_init);
        }
        let dst_kmi = tmp_base.join("aura_setup_kmi_manifest.json");
        if stream_extract_zip_entry(
            Path::new(zp),
            "aura-assets/kmi-pool-manifest.json",
            &dst_kmi,
            None,
        )
        .is_ok()
        {
            kmi_manifest_path = Some(dst_kmi);
        }
    }
    if template_apk_path.is_none() && Path::new(AURA_RUNTIME_TRIGGER_TEMPLATE).is_file() {
        template_apk_path = Some(PathBuf::from(AURA_RUNTIME_TRIGGER_TEMPLATE));
    }

    let cfg = RuntimeInstallConfig {
        source_binary: source_bin,
        source_trigger_template: template_apk_path,
        source_bridge_dex: bridge_dex_path,
        source_sources_json: sources_json_path,
        source_aura_init: aura_init_path,
        source_kmi_manifest: kmi_manifest_path,
        randomize_package: plan.randomize_package,
        label: plan.trigger_label.clone(),
        self_heal: plan.self_heal,
        system_app: plan.system_app,
        write_guard_active,
        context: ctx,
        current_euid: current_euid(),
        version: aura_core::aura_build_version().to_string(),
        now_epoch_s: now_epoch_s(),
    };
    let ctrl = LiveDaemonControl::new(AURAD_SOCKET_PATH);
    match install_module_free_runtime(&sys, &cfg, &ctrl) {
        Ok(report) => {
            logs.push(format!(
                "Installed module-free runtime -> {}",
                report.installed_binary
            ));
            for h in &report.hooks_installed {
                logs.push(format!("Installed boot hook -> {h}"));
            }
            for l in &report.cli_symlinks {
                logs.push(format!("Created CLI symlink -> {l}"));
            }
            let gates = report
                .self_test
                .gates
                .into_iter()
                .map(|g| SetupGateStatus {
                    gate: g.gate,
                    name: g.name,
                    passed: g.passed,
                    detail: g.detail,
                })
                .collect();
            let (pkg, sock) = match report.trigger {
                Some(t) => (Some(t.package_name), Some(t.socket_name)),
                None => (None, None),
            };
            (report.succeeded, gates, pkg, sock, logs)
        }
        Err(err) => {
            logs.push(format!("Runtime install failed: {err}"));
            (false, Vec::new(), None, None, logs)
        }
    }
}

/// CLI: `aura trigger <status|install|ensure|rerandomize [--label <name>]> [--json]`
pub fn cmd_trigger(args: &[String]) -> Result<(), String> {
    let sub = args.first().map(String::as_str).unwrap_or("status");
    let json_out = args.iter().any(|a| a == "--json");
    let sys = RealSys;

    match sub {
        "install" => {
            #[cfg(target_os = "linux")]
            if current_euid() != 0 {
                return Err(
                    "aura trigger install requires root (euid == 0); run via `su -c`".into(),
                );
            }
            let mut template_override: Option<std::path::PathBuf> = None;
            let mut label = String::from("AURA");
            let mut randomize_package = true;
            let mut self_heal = true;
            let mut system_app = false;
            let mut restart_daemon = true;
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--template" => {
                        i += 1;
                        let p = args.get(i).ok_or("--template requires a path")?;
                        template_override = Some(std::path::PathBuf::from(p));
                    }
                    "--label" => {
                        i += 1;
                        label = args.get(i).ok_or("--label requires a value")?.clone();
                    }
                    "--no-randomize" => randomize_package = false,
                    "--no-self-heal" => self_heal = false,
                    "--system-app" => system_app = true,
                    "--no-restart" => restart_daemon = false,
                    "--json" => {}
                    other => return Err(format!("unknown trigger install option '{other}'")),
                }
                i += 1;
            }
            let ctrl = LiveDaemonControl::new(AURAD_SOCKET_PATH);
            let daemon_opt = restart_daemon.then_some(&ctrl as &dyn aura_su::TakeoverDaemonControl);
            let cfg = install_trigger_from_template(
                &sys,
                template_override.as_deref(),
                randomize_package,
                &label,
                self_heal,
                system_app,
                daemon_opt,
            )
            .map_err(|e| e.to_string())?;
            if json_out {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&cfg).map_err(|e| e.to_string())?
                );
            } else {
                println!(
                    "Installed AURA Launcher Icon: package={} socket=@{} label=\"{}\" self_heal={} cert={}...",
                    cfg.package_name,
                    cfg.socket_name,
                    cfg.label,
                    cfg.self_heal,
                    &cfg.cert_sha256[..16.min(cfg.cert_sha256.len())]
                );
            }
            Ok(())
        }
        "status" => {
            let cfg = load_trigger_config(&sys);
            if json_out {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&cfg).map_err(|e| e.to_string())?
                );
            } else if let Some(c) = cfg {
                println!(
                    "Stealth Trigger: package={} socket=@{} label=\"{}\" self_heal={} system_app={} cert={}...",
                    c.package_name,
                    c.socket_name,
                    c.label,
                    c.self_heal,
                    c.system_app,
                    &c.cert_sha256[..16.min(c.cert_sha256.len())]
                );
            } else {
                println!("Stealth Trigger: not provisioned (/data/adb/aura/trigger.json absent)");
            }
            Ok(())
        }
        "ensure" => {
            let res = ensure_stealth_trigger(&sys).map_err(|e| e.to_string())?;
            if json_out {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&res).map_err(|e| e.to_string())?
                );
            }
            Ok(())
        }
        "rerandomize" | "re-randomize" => {
            let mut label: Option<String> = None;
            let mut i = 1;
            while i < args.len() {
                if args[i] == "--label" {
                    i += 1;
                    label = args.get(i).cloned();
                }
                i += 1;
            }
            let ctrl = LiveDaemonControl::new(AURAD_SOCKET_PATH);
            let cfg =
                re_randomize_trigger(&sys, label.as_deref(), &ctrl).map_err(|e| e.to_string())?;
            if json_out {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&cfg).map_err(|e| e.to_string())?
                );
            } else {
                println!(
                    "Re-randomized Stealth Trigger: package={} socket=@{} label=\"{}\"",
                    cfg.package_name, cfg.socket_name, cfg.label
                );
            }
            Ok(())
        }
        other => Err(format!(
            "unknown trigger subcommand '{other}' (expected status|install|ensure|rerandomize)"
        )),
    }
}

/// CLI: `aura uninstall [--yes] [--json]`
pub fn cmd_uninstall(args: &[String]) -> Result<(), String> {
    let yes = args.iter().any(|a| a == "--yes" || a == "-y");
    let json_out = args.iter().any(|a| a == "--json");
    if !yes {
        return Err(
            "pass --yes to completely uninstall AURA (/data/adb/aura/, 99-aura.sh hooks, CLI symlinks & trigger APK)".into(),
        );
    }
    let report = uninstall_aura_completely(&RealSys).map_err(|e| e.to_string())?;
    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
        );
    } else {
        println!(
            "AURA uninstalled cleanly: daemon_stopped={} packages={:?} removed_paths={}",
            report.daemon_stopped,
            report.uninstalled_packages,
            report.removed_paths.len()
        );
    }
    Ok(())
}

/// CLI shorthand called by `/data/adb/service.d/99-aura.sh`: `aura boot-guard mark-booted`
pub fn cmd_boot_guard_shorthand(args: &[String]) -> Result<(), String> {
    match args.first().map(String::as_str) {
        Some("mark-booted") => {
            boot_guard::mark_boot_completed(&RealSys).map_err(|e| e.to_string())?;
            Ok(())
        }
        Some("status") | None => {
            let st = boot_guard::read_boot_guard_status(&RealSys).map_err(|e| e.to_string())?;
            println!(
                "{}",
                serde_json::to_string_pretty(&st).map_err(|e| e.to_string())?
            );
            Ok(())
        }
        Some(other) => Err(format!(
            "unknown boot-guard subcommand '{other}' (expected mark-booted|status)"
        )),
    }
}
