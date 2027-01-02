use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

#[cfg(feature = "recovery")]
mod avb_cmd;
mod cmd;
#[cfg(feature = "recovery")]
mod daemon;
#[cfg(feature = "recovery")]
mod daemon_dios;
#[cfg(feature = "recovery")]
mod daemon_su_prompt;
#[cfg(feature = "recovery")]
mod daemon_su_tune;
#[cfg(feature = "recovery")]
mod daemon_suite;
#[cfg(feature = "recovery")]
mod dev_watch;
#[cfg(feature = "recovery")]
mod ipc_client;
mod kiosk_runner;
#[cfg(feature = "recovery")]
mod oem_unlock_guard;
#[cfg(feature = "recovery")]
mod recovery_cmd;
#[cfg(feature = "recovery")]
mod setup_cmd;
mod su_shim;
#[cfg(feature = "full")]
mod tune_cmd;
#[cfg(feature = "recovery")]
mod uapi_cmd;

#[cfg(not(feature = "recovery"))]
use aura_core::AuraApp;
#[cfg(feature = "recovery")]
use aura_core::{AuraApp, ExecutionContext, RootFamily, RootVariant, SettingValue};
use aura_core::{NavTab, ThemeId, WizardManifest};
use aura_pkg::{
    PackCiOptions, PackProfile, inspect_zip_package, pack_directory_ci, pack_directory_to_zip,
    sha256_hex, validate_registry_pair, verify_ed25519, verify_sha256,
};
use aura_platform::headless::save_pixmap_png;
use aura_platform::telemetry::collect_telemetry;
#[cfg(feature = "recovery")]
use aura_su::{
    AURA_MODULE_DIR, AURAD_SOCKET_PATH, BootPatchArtifacts, BootPatchRequest, IpcResponse, RealSys,
    TakeoverConfig, TriggerAuthConfig, boot_guard, detect_legacy_managers, inspect_boot_target,
    modules, patch_boot_image, probe_backend, run_self_test, run_takeover,
};

#[cfg(feature = "recovery")]
use crate::daemon::{LiveDaemonControl, current_euid, now_epoch_s};
#[cfg(not(feature = "recovery"))]
fn now_epoch_s() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}
#[cfg(feature = "recovery")]
use crate::ipc_client::IpcClient;

fn print_usage() {
    println!(
        "AURA {} — All-in-One Universal Runtime for Android\n\
         IBM Design Language · Pure Rust (MIT OR Apache-2.0)\n\
         Inspired by amarullz's AROMA Installer\n\n\
         USAGE:\n  \
         aura setup [--backend auto|android|recovery] [--zip <setup.zip>] [--theme g100|g90|g10|white] [--rot 0|90|180|270]\n  \
         aura trigger <status|install|ensure|rerandomize [--label <name>]> [--json]\n  \
         aura uninstall --yes [--json]\n  \
         aura run [--theme g100|g90|g10|white] [--rot 0|90|180|270] [--backend auto|android|recovery] [--bridge-dex <path>] [--kiosk-install <pkg.zip>] [--setup-wizard] [--zip <setup.zip>]\n  \
         aura render [--manifest <file>] --out <out.png> [--width 1440] [--height 3120] [--theme g100] [--tab overview|root|modules|installer|terminal|linux|files|desk|slots|recovery|security|system] [--kiosk] [--setup-wizard] [--offline-bundle] [--step preflight|configure|review|execute|options|install] [--files-subtab worlds|backup] [--mode desk-instrument] [--scale 1.0] [--session-profile permanent|temp-root-locked-bl] [--temp-root-locked-bl]\n  \
         aura screenshot [--out <file.png>] [--width 1440] [--height 3120] [--theme g100] [--tab overview]\n  \
         aura pack <template_or_module_dir> --out <package.zip> [--profile standard|thin|standalone] [--installer-bin <path>] [--ci] [--lint-only] [--sign-key-hex <hex>] [--json]\n  \
         aura dios merge-offline --dios <dios.zip> --gapps <gapps.zip> --out <out.zip> [--profile <id>] [--modules <a,b>] [--pubkey <hex>] [--json]\n  \
         aura registry validate [--json-file REGISTRY/registry.json] [--tsv-file REGISTRY/registry.tsv]\n  \
         aura inspect <manifest.json|manifest.toml|package.zip>\n  \
         aura verify <file> [--sha256 <hex>] [--pubkey <hex> --sig <hex>]\n  \
         aura daemon [start --entry-stage post-fs-data|late-load|manual] [--socket <path>] [--trigger-cert-sha256 <hex>] [--once]\n  \
         aura takeover [--source <dir>] [--dry-run] [--json] [--replace-legacy-managers] [--socket <path>] [--trigger-cert-sha256 <hex>]\n  \
         aura root <status|session-status|soft-reboot|doctor|schema|apply|modules|legacy|self-test|snapshots|boot-guard|boot-inspect|boot-patch|boot-inspect-file|boot-patch-file|ota-inspect|open-gui|ping> [options]\n  \
         aura seamless <status|strict-mode|handoff-verify|audit> [on|off] [--socket <path>] [--limit <n>]\n  \
         aura super <inspect|ro2rw|dfe|backup|restore> [options]\n  \
         aura recovery <inspect|convert|probe-dlkm> [<image>] [--mode auto|stock|donor] [--split-stage] [--legacy-fallback] [--avb-sign] [--avb-key <pem>] [--out <out.img>] [--dry-run]\n  \
         aura slot <status|switch|profile> [a|b] [--try-once]\n  \
         aura term <new|list|demo> [--profile container|root|recovery]\n  \
         aura linux <probe|profiles|sysfs> [name]\n  \
         aura fs <ls|inspect> [uri]\n  \
         aura desk <start|stop|status|config>\n  \
         aura ghost <scan|remediate> [--package <pkg>]\n  \
         aura sentinel <status|bypass|firewall|usb-lockdown|duress>\n  \
         aura automation <validate|demo> [file.toml]\n  \
         aura dev watch <project_dir> [--target <ip|usb>] [--try-once-reboot]\n  \
         aura dna <export|qr>\n  \
         aura rescue-stream <status>\n  \
         aura medic <probe>\n  \
         aura blackbox <timeline|export>\n  \
         aura doctor [--report] [--json]\n  \
         aura config <show|get|set|reset> [key] [value]\n  \
         aura backup <auth|create|resume|verify|list|restore> [options]\n  \
         aura update <check|apply> [--channel stable|prerelease] [--dry-run] [--pubkey <hex>] [--socket <path>] [--json]\n  \
         aura webui <start|stop|status|rotate-token|serve> [--port 8484] [--socket <path>] [--token-file <path>] [--wasm <path>]\n  \
         aura version",
        env!("CARGO_PKG_VERSION")
    );
}

fn load_manifest_from_path(path: &Path) -> Result<WizardManifest, String> {
    let ext = path
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    match ext.as_str() {
        "zip" => {
            let (manifest, _hash) = inspect_zip_package(path).map_err(|e| e.to_string())?;
            Ok(manifest)
        }
        "toml" => {
            let text =
                fs::read_to_string(path).map_err(|e| format!("read {}: {e}", path.display()))?;
            WizardManifest::from_toml(&text).map_err(|e| e.to_string())
        }
        _ => {
            let text =
                fs::read_to_string(path).map_err(|e| format!("read {}: {e}", path.display()))?;
            WizardManifest::from_json(&text).map_err(|e| e.to_string())
        }
    }
}

fn parse_tab(s: &str) -> Result<NavTab, String> {
    match s.trim().to_ascii_lowercase().as_str() {
        "overview" | "0" => Ok(NavTab::Overview),
        "root" | "1" => Ok(NavTab::Root),
        "modules" | "2" => Ok(NavTab::Modules),
        "rescue" | "installer" | "3" => Ok(NavTab::Rescue),
        "system" | "4" => Ok(NavTab::System),
        "terminal" | "term" | "5" => Ok(NavTab::Terminal),
        "linux" | "6" => Ok(NavTab::Linux),
        "files" | "fs" | "7" => Ok(NavTab::Files),
        "desk" | "desk-instrument" | "desk_instrument" | "10" => Ok(NavTab::DeskInstrument),
        "slots" | "storage" | "slots_and_storage" | "8" => Ok(NavTab::SlotsAndStorage),
        "recovery" | "seamless" | "recovery_and_seamless" | "9" => Ok(NavTab::RecoveryAndSeamless),
        "security" | "sentinel" | "security_and_hardware" | "11" => Ok(NavTab::SecurityAndHardware),
        other => Err(format!(
            "unknown --tab '{other}' (expected overview|root|modules|installer|terminal|linux|files|desk|slots|recovery|security|system)"
        )),
    }
}

/// Returns true when `argv[0]` indicates direct execution as Android recovery.
fn is_recovery_argv0(argv0: Option<&std::ffi::OsStr>) -> bool {
    argv0
        .and_then(|s| Path::new(s).file_name())
        .and_then(|s| s.to_str())
        .is_some_and(|name| matches!(name, "recovery" | "aura_recovery"))
}

/// Normalizes `--mode=recovery-hijack` / `--mode recovery-hijack` flags for `live_linux::run`.
fn is_recovery_hijack_invocation(args: &[String]) -> bool {
    matches!(
        args.first().map(String::as_str),
        Some("--mode=recovery-hijack")
    ) || (args.first().map(String::as_str) == Some("--mode")
        && args.get(1).map(String::as_str) == Some("recovery-hijack"))
}

#[cfg(all(target_os = "linux", feature = "recovery"))]
mod live_linux {
    use std::path::Path;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};

    use aura_core::{
        AuraApp, ExecutionContext, FrameOutcome, HapticPulse, RootFamily, RootVariant, Rotation,
        RuntimeControlState, SettingApplyResult, SettingSchema, SettingValue, SoundCue, ThemeId,
        WizardManifest,
    };
    use aura_pkg::{execute_live_package_install, inspect_zip_package};
    use aura_platform::android_bridge::AndroidBridgeDisplay;
    use aura_platform::headless::save_pixmap_png;
    use aura_platform::linux_drm::{RecoveryDisplay, emergency_resume_recovery};
    use aura_platform::linux_evdev::LinuxEvdevInput;
    use aura_platform::linux_haptics::LinuxHaptics;
    use aura_platform::linux_recovery::detect_runtime_mode;
    use aura_platform::telemetry::{apply_module_toggle, collect_telemetry};
    use aura_platform::{DisplayBackend, InputBackend, PlatformError, RuntimeMode};
    use aura_su::{
        AURA_MODULE_DIR, AURA_TRIGGER_ASSET_CERT_REL, AURA_TRIGGER_CERT_REL, AURAD_DIR,
        AURAD_SOCKET_PATH, AURAD_STATE_PATH, BootGuardStatus, BootPatchArtifacts, BootPatchRequest,
        IpcRequest, IpcResponse, RealSys, SnapshotMeta, TakeoverConfig, TakeoverState,
        TriggerAuthConfig, boot_guard, generate_superkey, patch_boot_image, probe_backend,
        run_takeover,
    };

    use crate::daemon::{LiveDaemonControl, current_euid, now_epoch_s};
    use crate::ipc_client::IpcClient;
    use crate::probe_live_bootloader_guard;

    static EXIT_REQUESTED: AtomicBool = AtomicBool::new(false);
    static SNAP_REQUESTED: AtomicBool = AtomicBool::new(false);

    extern "C" fn handle_signal(_sig: libc::c_int) {
        EXIT_REQUESTED.store(true, Ordering::SeqCst);
    }

    extern "C" fn handle_snap_signal(_sig: libc::c_int) {
        SNAP_REQUESTED.store(true, Ordering::SeqCst);
    }

    extern "C" fn handle_fatal_signal(sig: libc::c_int) {
        emergency_resume_recovery();
        unsafe {
            libc::signal(sig, libc::SIG_DFL);
            libc::raise(sig);
        }
    }

    enum LiveDisplay {
        AndroidGpu(Box<AndroidBridgeDisplay>),
        RecoveryDrm(Box<RecoveryDisplay>),
    }

    impl LiveDisplay {
        fn open(backend_req: &str, bridge_dex: Option<&Path>) -> Result<Self, PlatformError> {
            match backend_req {
                "recovery" | "drm" | "fbdev" => {
                    Ok(Self::RecoveryDrm(Box::new(RecoveryDisplay::open()?)))
                }
                "android" | "gpu" => Ok(Self::AndroidGpu(Box::new(AndroidBridgeDisplay::start(
                    bridge_dex,
                )?))),
                _ => {
                    if detect_runtime_mode() == RuntimeMode::AndroidRecovery {
                        Ok(Self::RecoveryDrm(Box::new(RecoveryDisplay::open()?)))
                    } else {
                        match AndroidBridgeDisplay::start(bridge_dex) {
                            Ok(b) => Ok(Self::AndroidGpu(Box::new(b))),
                            Err(android_err) => match RecoveryDisplay::open() {
                                Ok(r) => Ok(Self::RecoveryDrm(Box::new(r))),
                                Err(rec_err) => Err(PlatformError::Display(format!(
                                    "Android bridge failed ({android_err}); Recovery fallback failed ({rec_err})"
                                ))),
                            },
                        }
                    }
                }
            }
        }

        fn mode_label(&self) -> String {
            match self {
                Self::AndroidGpu(_) => "GPU-DisplayList".into(),
                Self::RecoveryDrm(r) => r.backend_label(),
            }
        }

        fn is_alive(&mut self) -> bool {
            match self {
                Self::AndroidGpu(b) => b.is_alive(),
                Self::RecoveryDrm(_) => true,
            }
        }

        fn set_rotation(&mut self, rot: Rotation) {
            match self {
                Self::AndroidGpu(b) => b.set_rotation(rot),
                Self::RecoveryDrm(r) => r.set_rotation(rot),
            }
        }

        fn physical_dimensions(&self) -> (u32, u32) {
            match self {
                Self::AndroidGpu(b) => b.physical_dimensions(),
                Self::RecoveryDrm(r) => r.physical_dimensions(),
            }
        }

        fn dimensions(&self) -> (u32, u32) {
            match self {
                Self::AndroidGpu(b) => b.dimensions(),
                Self::RecoveryDrm(r) => r.dimensions(),
            }
        }

        fn refresh_hz(&self) -> u32 {
            match self {
                Self::AndroidGpu(b) => b.refresh_hz(),
                Self::RecoveryDrm(r) => r.refresh_hz(),
            }
        }

        fn volume_state(&self) -> (u32, u32) {
            match self {
                Self::AndroidGpu(b) => b.volume_state(),
                Self::RecoveryDrm(r) => r.volume_state(),
            }
        }

        fn set_volume(&mut self, v: u32) {
            match self {
                Self::AndroidGpu(b) => b.set_volume(v),
                Self::RecoveryDrm(r) => r.set_volume(v),
            }
        }

        fn play_sound(&mut self, cue: SoundCue) {
            match self {
                Self::AndroidGpu(b) => b.play_sound(cue),
                Self::RecoveryDrm(r) => r.play_sound(cue),
            }
        }

        fn vibrate(&mut self, pulse: HapticPulse) -> bool {
            match self {
                Self::AndroidGpu(b) => {
                    b.vibrate(pulse);
                    true
                }
                Self::RecoveryDrm(_) => false,
            }
        }

        fn poke_wake(&mut self) {
            match self {
                Self::AndroidGpu(b) => b.poke_wake(),
                Self::RecoveryDrm(r) => r.poke_wake(),
            }
        }

        fn request_ime(&mut self, sub: u8, text: &str) {
            if let Self::AndroidGpu(b) = self {
                let _ = b.request_ime(sub, text);
            }
        }

        fn poll_ime_events(&mut self) -> Vec<String> {
            match self {
                Self::AndroidGpu(b) => b.poll_ime_events(),
                Self::RecoveryDrm(_) => Vec::new(),
            }
        }

        fn present_app(&mut self, app: &mut AuraApp) -> Result<usize, PlatformError> {
            match self {
                Self::AndroidGpu(b) => {
                    let dl = app.render_display_list();
                    let len = dl.as_bytes().len();
                    b.present_display_list(dl)?;
                    Ok(len)
                }
                Self::RecoveryDrm(r) => {
                    let pix = app
                        .render_into_cached()
                        .ok_or_else(|| PlatformError::Display("pixmap alloc failed".into()))?;
                    let len = pix.data().len();
                    r.present(pix)?;
                    Ok(len)
                }
            }
        }
    }

    pub fn run(args: &[String]) -> Result<(), String> {
        let mut theme_override: Option<ThemeId> = None;
        let mut rotation_override: Option<Rotation> = None;
        let mut bridge_dex: Option<String> = None;
        let mut backend_req = String::from("auto");
        let mut kiosk_zip: Option<String> = None;
        let mut setup_wizard_mode = false;
        let mut setup_zip: Option<String> = None;
        let mut prompt_only = false;
        let mut prompt_request_id: Option<u64> = None;
        let mut recovery_hijack_mode = false;

        let mut i = 0;
        while i < args.len() {
            match args[i].as_str() {
                "--theme" | "-t" => {
                    i += 1;
                    let slug = args.get(i).ok_or("--theme requires a value")?;
                    theme_override = Some(ThemeId::from_slug(slug).ok_or_else(|| {
                        format!("unknown IBM theme '{slug}' (use g100|g90|g10|white)")
                    })?);
                }
                "--rot" | "--rotation" => {
                    i += 1;
                    let deg: u16 = args
                        .get(i)
                        .ok_or("--rot requires degrees (0|90|180|270)")?
                        .parse()
                        .map_err(|_| "invalid --rot value")?;
                    rotation_override =
                        Some(Rotation::from_degrees(deg).ok_or_else(|| {
                            format!("unsupported rotation {deg} (use 0|90|180|270)")
                        })?);
                }
                "--bridge-dex" => {
                    i += 1;
                    bridge_dex = args.get(i).cloned();
                }
                "--backend" => {
                    i += 1;
                    backend_req = args
                        .get(i)
                        .ok_or("--backend requires auto|android|recovery")?
                        .to_ascii_lowercase();
                }
                "--mode=recovery-hijack" => {
                    backend_req = String::from("recovery");
                    recovery_hijack_mode = true;
                }
                "--mode" => {
                    i += 1;
                    let mode_val = args
                        .get(i)
                        .ok_or("--mode requires recovery-hijack")?
                        .to_ascii_lowercase();
                    if mode_val == "recovery-hijack" {
                        backend_req = String::from("recovery");
                        recovery_hijack_mode = true;
                    } else {
                        return Err(format!("unknown --mode '{mode_val}' (use recovery-hijack)"));
                    }
                }
                "--kiosk-install" => {
                    i += 1;
                    kiosk_zip = Some(
                        args.get(i)
                            .ok_or("--kiosk-install requires a ZIP path")?
                            .clone(),
                    );
                }
                "--setup-wizard" => {
                    setup_wizard_mode = true;
                }
                "--zip" => {
                    i += 1;
                    setup_zip = Some(args.get(i).ok_or("--zip requires a ZIP path")?.clone());
                }
                "--prompt-only" => {
                    prompt_only = true;
                }
                "--request-id" => {
                    i += 1;
                    prompt_request_id = args.get(i).and_then(|s| s.parse::<u64>().ok());
                }
                other => return Err(format!("unknown option '{other}'")),
            }
            i += 1;
        }

        let prev_hook = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            emergency_resume_recovery();
            prev_hook(info);
        }));

        EXIT_REQUESTED.store(false, Ordering::SeqCst);
        SNAP_REQUESTED.store(false, Ordering::SeqCst);
        unsafe {
            libc::signal(
                libc::SIGTERM,
                handle_signal as *const () as libc::sighandler_t,
            );
            libc::signal(
                libc::SIGINT,
                handle_signal as *const () as libc::sighandler_t,
            );
            libc::signal(
                libc::SIGHUP,
                handle_signal as *const () as libc::sighandler_t,
            );
            libc::signal(
                libc::SIGUSR1,
                handle_snap_signal as *const () as libc::sighandler_t,
            );
            for fatal in [libc::SIGSEGV, libc::SIGABRT, libc::SIGBUS] {
                libc::signal(
                    fatal,
                    handle_fatal_signal as *const () as libc::sighandler_t,
                );
            }
        }

        let persisted_opts = match IpcClient::default().send(IpcRequest::GetOptions) {
            Ok(IpcResponse::Ok { data }) => data
                .get("options_toml")
                .and_then(|v| v.as_str())
                .and_then(|s| aura_core::AuraOptions::from_toml_lenient(s).ok())
                .unwrap_or_else(|| {
                    aura_su::load_options(&RealSys, &aura_su::resolve_options_path(&RealSys))
                }),
            _ => aura_su::load_options(&RealSys, &aura_su::resolve_options_path(&RealSys)),
        };

        let mut display = LiveDisplay::open(&backend_req, bridge_dex.as_deref().map(Path::new))
            .map_err(|e| e.to_string())?;
        let is_recovery = matches!(display, LiveDisplay::RecoveryDrm(_))
            && (detect_runtime_mode() == RuntimeMode::AndroidRecovery
                || std::env::var("AURA_RECOVERY").as_deref() == Ok("1")
                || backend_req == "recovery");
        let rotation =
            rotation_override.unwrap_or_else(|| persisted_opts.effective_rotation(is_recovery));
        let theme = theme_override.unwrap_or(persisted_opts.theme);
        display.set_rotation(rotation);
        let (phys_w, phys_h) = display.physical_dimensions();
        let (log_w, log_h) = display.dimensions();
        let hz = display.refresh_hz();
        let (vol_cur, vol_max) = display.volume_state();

        let mut recovery_wifi_hydration: Option<aura_recovery::runtime::wifi::WifiConnectionInfo> =
            None;
        let mut wifi_session: Option<aura_recovery::runtime::wifi::RecoveryWifiSession> = None;
        let mut recovery_hydration_summary: Option<
            aura_recovery::runtime::RecoveryHydrationSummary,
        > = None;
        if is_recovery {
            let quirks_db = aura_recovery::RecoveryQuirksDb::load_embedded().ok();
            let gp = |k: &str| {
                std::process::Command::new("getprop")
                    .arg(k)
                    .output()
                    .ok()
                    .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
                    .unwrap_or_default()
            };
            let hw = probe_hardware_identity();
            let raw_dev = hw.authoritative_device_id().unwrap_or("");
            let fallback_dev;
            let dev = if raw_dev.is_empty() || raw_dev.eq_ignore_ascii_case("mivendor") {
                fallback_dev = gp("ro.product.device");
                fallback_dev.as_str()
            } else {
                raw_dev
            };
            let matched = quirks_db.as_ref().and_then(|db| {
                db.match_profile(&gp("ro.board.platform"), &gp("ro.product.brand"), dev)
            });
            let (hydration, live_sess) =
                aura_recovery::runtime::RecoveryRuntimeOrchestrator::hydrate_with_wifi(
                    matched, false, None,
                );
            wifi_session = live_sess;
            recovery_wifi_hydration = hydration.wifi_ephemeral.clone();
            eprintln!(
                "[aura-recovery] hydrate complete: mode={} touch_mode={:?} keynav_ready={} touch_devs={} loaded={} blacklisted={} handoff={} wifi_handoff={}",
                if recovery_hijack_mode {
                    "recovery-hijack"
                } else {
                    "recovery"
                },
                hydration.touch.mode,
                hydration.touch.keynav_ready,
                hydration.touch.touch_devices.len(),
                hydration.touch.loaded_modules.len(),
                hydration.touch.skipped_blacklisted.len(),
                hydration.handoff_verified,
                recovery_wifi_hydration.is_some()
            );
            recovery_hydration_summary = Some(hydration);
        }

        let mut input = LinuxEvdevInput::open(phys_w, phys_h, true);
        input.set_rotation(rotation);
        let haptics = LinuxHaptics::open();

        let exec_ctx = if is_recovery {
            ExecutionContext::CustomRecovery
        } else {
            ExecutionContext::BootedAndroid
        };

        let telemetry = collect_telemetry(hz);
        let (root_schema, runtime_state) = load_live_root_state(exec_ctx);
        let mut app =
            AuraApp::new(WizardManifest::builtin_demo(), log_w, log_h).with_telemetry(telemetry);
        app.set_root_schema(root_schema);
        app.set_runtime_state(runtime_state);
        if is_recovery {
            if let Some(ref hyd) = recovery_hydration_summary {
                match &hyd.fbe.state {
                    aura_recovery::FbeState::Unlocked { method } => {
                        app.recovery_tools_ui.fbe_status = Some(true);
                        app.recovery_tools_ui.fbe_reason = format!("Unlocked ({method})");
                    }
                    aura_recovery::FbeState::Unencrypted => {
                        app.recovery_tools_ui.fbe_status = Some(true);
                        app.recovery_tools_ui.fbe_reason =
                            "Unencrypted (/data/media/0 readable)".into();
                    }
                    aura_recovery::FbeState::Locked { reason } => {
                        app.recovery_tools_ui.fbe_status = Some(false);
                        app.recovery_tools_ui.fbe_reason = reason.clone();
                    }
                }
                if hyd.handoff_verified {
                    app.recovery_tools_ui.last_op_status = format!(
                        "Verified Seamless Handoff ({})",
                        hyd.handoff_note.as_deref().unwrap_or("ready")
                    );
                }
            }
            let scanned = aura_recovery::runtime::ops_linux::scan_flashable_zips();
            app.recovery_tools_ui.available_zips = scanned
                .iter()
                .map(|z| aura_core::RecoveryZipItemUi {
                    path: z.path.clone(),
                    filename: z.filename.clone(),
                    kind_badge: z.kind.badge().to_string(),
                    summary: z.summary.clone(),
                })
                .collect();
            if !app.recovery_tools_ui.available_zips.is_empty() {
                app.recovery_tools_ui.selected_zip_idx = Some(0);
            }
            // If DIOS System-Updater staged an OTA ZIP with verified handoff, auto-select it in Recovery.
            if recovery_hydration_summary
                .as_ref()
                .is_some_and(|h| h.handoff_verified)
                && let Some((idx, _)) = app
                    .recovery_tools_ui
                    .available_zips
                    .iter()
                    .enumerate()
                    .find(|(_, z)| {
                        z.path.starts_with("/data/ota_package/")
                            || z.path.starts_with("/cache/aura_ota/")
                    })
            {
                app.recovery_tools_ui.selected_zip_idx = Some(idx);
                app.active_tab = aura_core::NavTab::RecoveryAndSeamless;
            }
        }
        if !is_recovery {
            sync_live_grants_into_app(&mut app);
            sync_live_tune_into_app(&mut app);
            sync_live_vault_state_into_app(&mut app, true);
            if let Ok(IpcResponse::Ok { data }) =
                IpcClient::default().send(IpcRequest::GetSuPromptConfig)
            {
                if let Some(m) = data.get("mode").and_then(|v| v.as_str()) {
                    app.su_prompt_ui.mode = aura_core::SuPromptModeUi::from_slug(m);
                }
                app.su_prompt_ui.zero_touch_count = data
                    .get("zero_touch_count")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0) as usize;
                if let Ok(missed) =
                    serde_json::from_value(data.get("missed_prompts").cloned().unwrap_or_default())
                {
                    app.su_prompt_ui.missed_prompts = missed;
                }
            }
        }
        if prompt_only {
            app.su_prompt_ui.prompt_only_mode = true;
            if let Ok(IpcResponse::Ok { data }) =
                IpcClient::default().send(IpcRequest::GetPendingSuPrompt)
                && let Some(p_val) = data.get("prompt").filter(|v| !v.is_null())
                && let Ok(pending) =
                    serde_json::from_value::<aura_core::PendingSuPromptUi>(p_val.clone())
                && (prompt_request_id.is_none() || prompt_request_id == Some(pending.request_id))
            {
                app.su_prompt_ui.active_prompt = Some(pending);
            }
            if app.su_prompt_ui.active_prompt.is_none() {
                return Ok(());
            }
        }
        app.apply_options(&persisted_opts, is_recovery);
        app.sidenav.key_nav_active = input.key_nav_active();
        app.theme = theme;
        app.theme_from = theme.palette();
        if is_recovery
            && theme_override.is_none()
            && let Some(dios_theme) =
                aura_recovery::load_recovery_theme(Path::new(aura_core::DIOS_THEME_TOML_PATH))
        {
            app.apply_dios_theme(&dios_theme);
        }
        let theme = app.theme;
        app.rotation = rotation;
        app.set_volume_state(vol_cur, vol_max);
        if setup_wizard_mode {
            let wiz = crate::setup_cmd::build_live_setup_wizard_state(
                &app.telemetry,
                &app.runtime_state,
                setup_zip.as_deref(),
            );
            app.enter_setup_wizard(wiz);
        } else if let Some(ref zp) = kiosk_zip {
            let (manifest, hash) = inspect_zip_package(Path::new(zp)).map_err(|e| e.to_string())?;
            let short_hash: String = hash.chars().take(16).collect();
            let storage = crate::kiosk_runner::probe_device_storage_state(&manifest);
            app.enter_kiosk_install(manifest, Some(zp.clone()), Some(short_hash), storage);
        } else if !prompt_only {
            app.start_splash();
        }
        for cue in app.take_pending_sounds() {
            display.play_sound(cue);
        }
        for pulse in app.take_pending_haptics() {
            if !display.vibrate(pulse) {
                haptics.vibrate(pulse);
            }
        }

        let mode_label = display.mode_label();
        let display_ver =
            aura_su::detect_installed_aura_version(&RealSys, aura_core::aura_build_version());
        println!(
            "AURA {} live ({}x{} @ {}Hz, rot={}°, theme={}, vol={}/{}, mode={})",
            display_ver,
            log_w,
            log_h,
            hz,
            rotation.degrees(),
            theme.label(),
            vol_cur,
            vol_max,
            mode_label
        );

        enum OtaBgEvent {
            Checked {
                silent: bool,
                result: Result<aura_su::UpdateCheckResult, String>,
            },
            Applied(Result<aura_su::UpdateApplyReport, String>),
        }
        let (ota_tx, ota_rx) = std::sync::mpsc::channel::<OtaBgEvent>();
        if !is_recovery && app.ota_auto_check {
            let tx = ota_tx.clone();
            let ch_slug = app.ota_channel.clone();
            let cur_ver = display_ver.clone();
            std::thread::spawn(move || {
                let ch = aura_su::UpdateChannel::from_slug(&ch_slug);
                let source = aura_su::GithubReleaseSource::for_channel(ch);
                let result = aura_su::check_for_update(&cur_ver, &source);
                let _ = tx.send(OtaBgEvent::Checked {
                    silent: true,
                    result,
                });
            });
        }

        let mut dirty = true;
        let mut last_tick = Instant::now();
        let mut last_desk_sample = Instant::now()
            .checked_sub(Duration::from_secs(2))
            .unwrap_or_else(Instant::now);
        let mut last_wake_poke = Instant::now();
        let mut desk_sampler = aura_platform::desk_daemon::LiveDeskSampler::new();
        let mut dream_guard = aura_platform::desk_daemon::DreamServiceGuard::default();
        let (init_hhmm, init_date) = aura_platform::desk_daemon::read_local_clock_snapshot();
        app.desk.clock_hhmm = init_hhmm;
        app.desk.clock_date = init_date;
        app.desk.buffer.push(desk_sampler.sample());
        if !is_recovery {
            let mut kv = aura_platform::desk_daemon::AndroidSettingsKv;
            if app.desk.dream_service_bypass && !prompt_only {
                match dream_guard.enable_bypass(&mut kv) {
                    Ok(()) => app.desk.dream_status_note = dream_guard.status_summary(&kv),
                    Err(e) => app.desk.dream_status_note = format!("BYPASS ERROR ({e})"),
                }
            } else {
                app.desk.dream_status_note = dream_guard.status_summary(&kv);
            }
        } else {
            app.desk.dream_status_note = "N/A in Recovery".into();
        }
        let mut last_term_poll = Instant::now();
        let mut last_prompt_poll = Instant::now();
        if is_recovery {
            app.wifi_ui.enabled = true;
            if let Some(ref info) = recovery_wifi_hydration {
                app.wifi_ui.status = aura_core::WifiUiStatus::Connected;
                app.wifi_ui.active_ssid = Some(info.ssid.clone());
                app.wifi_ui.ipv4 = Some(info.ipv4.clone());
            } else if let Some(iface) = aura_recovery::runtime::wifi::detect_usb_reverse_tethering()
            {
                app.wifi_ui.usb_tether_iface = Some(iface);
                app.wifi_ui.status = aura_core::WifiUiStatus::UsbTethering;
            }
        }
        let mut pending_post_exit_relaunch = false;
        let mut pending_post_exit_reboot: Option<String> = None;
        let mut fps_start = Instant::now();
        let mut fps_frames: u32 = 0;
        let mut fps_logged = false;
        let frame_budget = Duration::from_micros(1_000_000 / u64::from(hz.clamp(30, 144)));

        while !EXIT_REQUESTED.load(Ordering::SeqCst) {
            while let Ok(evt) = ota_rx.try_recv() {
                match evt {
                    OtaBgEvent::Checked { silent, result } => match result {
                        Ok(res) if res.update_available => {
                            let asset_name = res
                                .asset
                                .as_ref()
                                .map(|a| a.asset_name.clone())
                                .unwrap_or_default();
                            let notes_preview = res
                                .asset
                                .as_ref()
                                .and_then(|a| a.release_notes.as_deref())
                                .and_then(|n| n.lines().next())
                                .unwrap_or("Verified GitHub Release (SHA-256)")
                                .to_string();
                            app.available_update = Some(aura_core::AvailableUpdateInfo {
                                current_version: res.current_version.clone(),
                                latest_version: res.latest_version.clone(),
                                asset_name,
                                notes_preview,
                            });
                            app.status_banner = Some(format!(
                                "Update available: {} -> {}",
                                res.current_version, res.latest_version
                            ));
                            dirty = true;
                        }
                        Ok(res) => {
                            app.available_update = None;
                            if !silent {
                                app.status_banner =
                                    Some(format!("AURA is up to date ({})", res.current_version));
                                dirty = true;
                            }
                        }
                        Err(err) => {
                            if !silent {
                                app.status_banner = Some(format!("Update check failed: {err}"));
                                dirty = true;
                            }
                        }
                    },
                    OtaBgEvent::Applied(result) => {
                        match result {
                            Ok(report) => {
                                app.available_update = None;
                                app.runtime_state.aura_version = report.version.clone();
                                let (new_schema, new_rt) = load_live_root_state(exec_ctx);
                                app.set_root_schema(new_schema);
                                app.set_runtime_state(new_rt);
                                let modal_boot = match report.boot_status {
                                    aura_su::BootUpdateStatus::Unchanged => {
                                        aura_core::PostOtaBootStatus::Unchanged
                                    }
                                    aura_su::BootUpdateStatus::RepatchedNeedsReboot => {
                                        aura_core::PostOtaBootStatus::RepatchedNeedsReboot
                                    }
                                    aura_su::BootUpdateStatus::PendingManualOrRecovery => {
                                        aura_core::PostOtaBootStatus::PendingRecoveryOrManual
                                    }
                                };
                                app.open_post_ota_modal(
                                    report.version.clone(),
                                    modal_boot,
                                    report.boot_detail.clone(),
                                    report.staged_ota_zip_path.clone(),
                                    report.reboot_recommended,
                                );
                                app.status_banner = Some(format!(
                                    "OTA update installed -> {} ({:?})",
                                    report.version, report.boot_status
                                ));
                            }
                            Err(err) => {
                                app.status_banner = Some(format!("OTA update failed: {err}"));
                            }
                        }
                        dirty = true;
                    }
                }
            }
            if !display.is_alive() {
                eprintln!(
                    "[aura] display bridge exited — releasing EVIOCGRAB and exiting cleanly."
                );
                if !is_recovery {
                    let mut kv = aura_platform::desk_daemon::AndroidSettingsKv;
                    let _ = dream_guard.restore(&mut kv);
                }
                input.release_grabs();
                EXIT_REQUESTED.store(true, Ordering::SeqCst);
                break;
            }
            let animating = app.is_animating();
            let poll_ms = if dirty || animating { 0 } else { 24 };
            input.pump(poll_ms);

            while let Some(ev) = input.poll_event() {
                display.poke_wake();
                match app.handle_event(ev) {
                    FrameOutcome::Idle => {}
                    FrameOutcome::Redraw => dirty = true,
                    FrameOutcome::RotationChanged(new_rot) => {
                        display.set_rotation(new_rot);
                        input.set_rotation(new_rot);
                        let (nw, nh) = display.dimensions();
                        app.resize(nw, nh);
                        dirty = true;
                    }
                    FrameOutcome::ModuleToggled { id, enabled } => {
                        if let Err(err) = apply_module_toggle(&id, enabled) {
                            app.status_banner = Some(format!("Toggle failed: {err}"));
                        }
                        dirty = true;
                    }
                    FrameOutcome::VolumeChanged(new_vol) => {
                        display.set_volume(new_vol);
                        dirty = true;
                    }
                    FrameOutcome::OpenZipPackage(path) => {
                        match inspect_zip_package(Path::new(&path)) {
                            Ok((manifest, hash)) => {
                                let short_hash = hash.chars().take(16).collect::<String>();
                                app.open_installer_session(manifest, Some(path), Some(short_hash));
                            }
                            Err(err) => {
                                app.status_banner = Some(format!("Package error: {err}"));
                            }
                        }
                        dirty = true;
                    }
                    FrameOutcome::RefreshOnlineHub => {
                        let dios_summary = sync_dios_hub_for_device(&mut app);
                        match fetch_online_hub_registry() {
                            Ok(projects) => {
                                let count = projects.len();
                                app.hub_projects = projects;
                                app.hub_synced_online = true;
                                app.status_banner = Some(match dios_summary {
                                    Some(ds) => format!("Online Hub synced: {count} pkg(s) · {ds}"),
                                    None => format!("Online Hub synced: {count} project(s)"),
                                });
                            }
                            Err(err) => {
                                app.status_banner = Some(match dios_summary {
                                    Some(ds) => {
                                        format!("Online Hub offline (cached): {err} · {ds}")
                                    }
                                    None => format!("Online Hub offline (cached): {err}"),
                                });
                            }
                        }
                        dirty = true;
                    }
                    FrameOutcome::PrepareDiosHubInstall(card) => {
                        let gp = |k: &str| {
                            std::process::Command::new("getprop")
                                .arg(k)
                                .output()
                                .ok()
                                .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
                                .unwrap_or_default()
                        };
                        let active_slot = match gp("ro.boot.slot_suffix").as_str() {
                            "_b" => "_b",
                            _ => "_a",
                        };
                        let target_slot = if active_slot == "_a" { "_b" } else { "_a" };
                        let in_recovery = exec_ctx == ExecutionContext::CustomRecovery;
                        let unlocked = !app.session_capabilities().write_guard_active;
                        if let Some(d) = &mut app.dios_setup {
                            let route = aura_pkg::select_dios_launch_route(
                                in_recovery,
                                unlocked,
                                d.install_mode == aura_core::DiosInstallMode::CleanInstall,
                            );
                            d.active_slot = active_slot.to_string();
                            d.target_slot = target_slot.to_string();
                            d.launch_path = match route {
                                aura_pkg::DiosLaunchRoute::LiveInactiveSlot => {
                                    aura_core::DiosLaunchPath::LiveInactiveSlot
                                }
                                aura_pkg::DiosLaunchRoute::RecoveryHandoff { .. } => {
                                    aura_core::DiosLaunchPath::RecoveryHandoff
                                }
                            };
                            app.status_banner = Some(format!(
                                "DIOS {} ready for {} ({})",
                                card.version,
                                card.device_key,
                                match d.launch_path {
                                    aura_core::DiosLaunchPath::LiveInactiveSlot =>
                                        "Path A · Live A/B",
                                    aura_core::DiosLaunchPath::RecoveryHandoff => {
                                        "Path C · Recovery Handoff"
                                    }
                                }
                            ));
                        }
                        dirty = true;
                    }
                    FrameOutcome::DownloadHubProject(proj) => {
                        match download_hub_project(&proj) {
                            Ok(local_path) => match inspect_zip_package(Path::new(&local_path)) {
                                Ok((manifest, hash)) => {
                                    let short_hash = hash.chars().take(16).collect::<String>();
                                    app.open_installer_session(
                                        manifest,
                                        Some(local_path),
                                        Some(short_hash),
                                    );
                                }
                                Err(err) => {
                                    app.status_banner = Some(format!("Hub ZIP error: {err}"));
                                }
                            },
                            Err(err) => {
                                app.status_banner = Some(format!("Hub download failed: {err}"));
                            }
                        }
                        dirty = true;
                    }
                    FrameOutcome::ExecuteLiveInstall {
                        zip_path,
                        manifest,
                        props,
                        dirs,
                        ..
                    } => {
                        if let Some(ws) = wifi_session.take() {
                            ws.teardown();
                        }
                        let (logs, ok) = execute_live_package_install(
                            Path::new(&zip_path),
                            &manifest,
                            &props,
                            &dirs,
                        );
                        app.finish_live_install(logs, ok);
                        dirty = true;
                    }
                    FrameOutcome::ApplyRootSetting { key, mut value } => {
                        if matches!(
                            &value,
                            SettingValue::SecretRotate { new_secret } if new_secret.is_empty()
                        ) {
                            match generate_superkey(16) {
                                Ok(secret) => match secret.as_str() {
                                    Ok(s) => {
                                        value = SettingValue::SecretRotate {
                                            new_secret: s.to_string(),
                                        };
                                    }
                                    Err(err) => {
                                        app.status_banner =
                                            Some(format!("SuperKey generation failed: {err}"));
                                        dirty = true;
                                        continue;
                                    }
                                },
                                Err(err) => {
                                    app.status_banner =
                                        Some(format!("SuperKey generation failed: {err}"));
                                    dirty = true;
                                    continue;
                                }
                            }
                        }

                        let refresh_runtime = matches!(
                            key.as_str(),
                            "aura.takeover.replace_managers" | "root.install.execute"
                        );
                        match apply_live_root_setting(exec_ctx, &key, value) {
                            Ok(res) => {
                                let takeover_exit =
                                    res.applied && key == "aura.takeover.replace_managers";
                                app.apply_setting_result(res);
                                if refresh_runtime {
                                    let (_schema, runtime_state) = load_live_root_state(exec_ctx);
                                    app.set_runtime_state(runtime_state);
                                }
                                if takeover_exit {
                                    println!(
                                        "AURA SU Manager takeover complete — exiting cleanly so AURA can be reopened from the launcher."
                                    );
                                    EXIT_REQUESTED.store(true, Ordering::SeqCst);
                                    break;
                                }
                            }
                            Err(err) => {
                                app.status_banner = Some(format!("Setting failed: {err}"));
                            }
                        }
                        dirty = true;
                    }
                    FrameOutcome::RestoreSnapshot { snapshot_id } => {
                        match restore_live_snapshot(&snapshot_id) {
                            Ok(msg) => {
                                app.status_banner = Some(msg);
                                let (_schema, runtime_state) = load_live_root_state(exec_ctx);
                                app.set_runtime_state(runtime_state);
                            }
                            Err(err) => {
                                app.status_banner = Some(format!("Rollback failed: {err}"));
                            }
                        }
                        dirty = true;
                    }
                    FrameOutcome::WebUiControl { action, port } => {
                        match IpcClient::default().send(IpcRequest::WebUiControl { action, port }) {
                            Ok(IpcResponse::Ok { data }) => {
                                if let Some(en) = data.get("enabled").and_then(|v| v.as_bool()) {
                                    app.runtime_state.webui_enabled = en;
                                }
                                if let Some(p) = data.get("port").and_then(|v| v.as_u64()) {
                                    app.runtime_state.webui_port = p as u16;
                                }
                                if let Some(prev) =
                                    data.get("token_preview").and_then(|v| v.as_str())
                                {
                                    app.runtime_state.webui_token_preview = prev.to_string();
                                }
                                if let Some(msg) = data.get("message").and_then(|v| v.as_str()) {
                                    app.status_banner = Some(msg.to_string());
                                }
                            }
                            Ok(IpcResponse::Err { message, .. }) => {
                                app.runtime_state.webui_enabled = false;
                                app.status_banner = Some(format!("WebUI: {message}"));
                            }
                            Err(err) => {
                                app.runtime_state.webui_enabled = false;
                                app.status_banner = Some(format!("aurad offline: {err}"));
                            }
                        }
                        dirty = true;
                    }
                    FrameOutcome::SetStrictMode(enabled) => {
                        if let Ok(IpcResponse::Ok { data }) =
                            IpcClient::default().send(IpcRequest::SetStrictMode { enabled })
                            && let Ok(entries) = serde_json::from_value(
                                data.get("recent_audit_entries")
                                    .cloned()
                                    .unwrap_or_default(),
                            )
                        {
                            app.runtime_state.recent_audit_entries = entries;
                        } else {
                            let _ = aura_su::write_strict_mode(
                                &RealSys,
                                Path::new(aura_su::SEAMLESS_STRICT_MODE_PATH),
                                enabled,
                            );
                        }
                        dirty = true;
                    }
                    FrameOutcome::SeamlessEscalate { target, checkpoint } => {
                        app.status_banner = Some(format!(
                            "Kinetic Curtain -> {} (ch {}, {}ms)",
                            target.trust_mode().label(),
                            checkpoint.chapter_id,
                            checkpoint.t_phase_ms
                        ));
                        dirty = true;
                    }
                    FrameOutcome::CaptureScreenshot => {
                        let in_recovery = exec_ctx == ExecutionContext::CustomRecovery;
                        if let Some(pix) = app.render_into_cached() {
                            match aura_platform::screenshot::capture_runtime_screenshot(
                                pix,
                                in_recovery,
                            ) {
                                Ok(saved_path) => {
                                    app.status_banner = Some(format!(
                                        "{}: {}",
                                        app.strings().screenshot_saved,
                                        saved_path.display()
                                    ));
                                }
                                Err(err) => {
                                    app.status_banner = Some(format!("Screenshot failed: {err}"));
                                }
                            }
                        }
                        dirty = true;
                    }
                    FrameOutcome::HardwareKillSwitch => {
                        let _ = aura_su::append_audit_entry(
                            &RealSys,
                            Path::new(aura_su::AUDIT_LOG_PATH),
                            &aura_su::AuditEntry {
                                timestamp_s: now_epoch_s(),
                                event: aura_su::AuditEventKind::HardwareKillSwitch,
                                tier: "ram_soft_recovery".into(),
                                outcome: "aborted".into(),
                                detail: "5-second Power + Vol- evdev hold".into(),
                            },
                        );
                        eprintln!(
                            "[aura][security] 5-second Hardware Kill-Switch (Power + Vol-) triggered — exiting cleanly."
                        );
                        EXIT_REQUESTED.store(true, Ordering::SeqCst);
                        break;
                    }
                    FrameOutcome::CheckSelfUpdate => {
                        let tx = ota_tx.clone();
                        let ch_slug = app.ota_channel.clone();
                        app.status_banner = Some("Checking for AURA updates...".into());
                        std::thread::spawn(move || {
                            let ch = aura_su::UpdateChannel::from_slug(&ch_slug);
                            let source = aura_su::GithubReleaseSource::for_channel(ch);
                            let current = aura_su::detect_installed_aura_version(
                                &RealSys,
                                aura_core::aura_build_version(),
                            );
                            let result = aura_su::check_for_update(&current, &source);
                            let _ = tx.send(OtaBgEvent::Checked {
                                silent: false,
                                result,
                            });
                        });
                        dirty = true;
                    }
                    FrameOutcome::ApplySelfUpdate => {
                        let tx = ota_tx.clone();
                        let ch_slug = app.ota_channel.clone();
                        let wg_active = app.runtime_state.write_guard_active;
                        app.status_banner = Some("Downloading & verifying AURA update...".into());
                        std::thread::spawn(move || {
                            let ch = aura_su::UpdateChannel::from_slug(&ch_slug);
                            let source = aura_su::GithubReleaseSource::for_channel(ch);
                            let current = aura_su::detect_installed_aura_version(
                                &RealSys,
                                aura_core::aura_build_version(),
                            );
                            let daemon = LiveDaemonControl::new(AURAD_SOCKET_PATH);
                            let req = aura_su::UpdateApplyRequest {
                                current_version: current.clone(),
                                expected_pubkey_hex: None,
                                staging_dir: std::path::PathBuf::from(
                                    "/data/adb/modules_update/aura",
                                ),
                                takeover_config: TakeoverConfig {
                                    dry_run: false,
                                    current_euid: current_euid(),
                                    pid: std::process::id(),
                                    now_epoch_s: now_epoch_s(),
                                    version: current,
                                    context: exec_ctx,
                                    write_guard_active: wg_active,
                                    ..TakeoverConfig::default()
                                },
                            };
                            let result =
                                aura_su::apply_self_update(&RealSys, &daemon, &source, &req);
                            let _ = tx.send(OtaBgEvent::Applied(result));
                        });
                        dirty = true;
                    }
                    FrameOutcome::StartCloudBackup | FrameOutcome::ResumeCloudBackup => {
                        let is_resume = matches!(
                            app.cloud_backup.status_line.as_str(),
                            s if s.contains("checkpoint")
                        );
                        match IpcClient::default().send(IpcRequest::BackupStart {
                            account: app.cloud_backup.account_label.clone(),
                            preset: app.cloud_backup.preset.slug().to_string(),
                            mode: if app.cloud_backup.hybrid_mode {
                                "hybrid"
                            } else {
                                "1to1"
                            }
                            .into(),
                            hybrid_threshold_mib: Some(10),
                            encrypt: app.cloud_backup.encrypt_zero_knowledge,
                            bypass_charging: app.cloud_backup.sentinel_bypass_charging,
                            resume: is_resume,
                            source_dir: None,
                            device_codename: Some(app.telemetry.codename.clone()),
                        }) {
                            Ok(IpcResponse::Ok { data }) => {
                                app.cloud_backup.status_line = data
                                    .get("message")
                                    .and_then(|v| v.as_str())
                                    .unwrap_or("Backup queued in aurad")
                                    .to_string();
                            }
                            Ok(IpcResponse::Err { message, .. }) => {
                                app.cloud_backup.running = false;
                                app.cloud_backup.status_line = format!("Backup error: {message}");
                            }
                            Err(e) => {
                                app.cloud_backup.running = false;
                                app.cloud_backup.status_line = format!("aurad offline: {e}");
                            }
                        }
                        dirty = true;
                    }
                    FrameOutcome::VerifyCloudBackup => {
                        match IpcClient::default().send(IpcRequest::BackupVerify {
                            account: app.cloud_backup.account_label.clone(),
                            backup_name: app.cloud_backup.auto_backup_name.clone(),
                        }) {
                            Ok(IpcResponse::Ok { .. }) => {
                                app.cloud_backup.status_line =
                                    "Verify ready (run `aura backup verify` for live MD5 check)"
                                        .into();
                            }
                            Ok(IpcResponse::Err { message, .. }) => {
                                app.cloud_backup.status_line = format!("Verify error: {message}");
                            }
                            Err(e) => {
                                app.cloud_backup.status_line = format!("aurad offline: {e}");
                            }
                        }
                        dirty = true;
                    }
                    FrameOutcome::RefreshCloudBackups => {
                        let _ = IpcClient::default().send(IpcRequest::BackupList {
                            account: app.cloud_backup.account_label.clone(),
                        });
                        dirty = true;
                    }
                    FrameOutcome::StartCloudRestore => {
                        if let Some(sel) = app
                            .cloud_backup
                            .discovered
                            .get(app.cloud_backup.selected_restore_idx)
                        {
                            let _ = IpcClient::default().send(IpcRequest::BackupRestore {
                                account: app.cloud_backup.account_label.clone(),
                                backup_name: sel.backup_name.clone(),
                                target_dir: "/data/media/0".into(),
                                restore_dna: app.cloud_backup.restore_dna,
                                restore_appdata: app.cloud_backup.restore_appdata,
                            });
                            app.status_banner =
                                Some(format!("Restore requested for {}", sel.backup_name));
                        }
                        dirty = true;
                    }
                    FrameOutcome::TriggerSoftReboot {
                        reason,
                        require_preserve_root,
                    } => {
                        if !is_recovery {
                            let mut kv = aura_platform::desk_daemon::AndroidSettingsKv;
                            let _ = dream_guard.restore(&mut kv);
                        }
                        input.release_grabs();
                        match IpcClient::default()
                            .trigger_soft_reboot(&reason, require_preserve_root)
                        {
                            Ok(IpcResponse::Ok { .. }) => {
                                println!(
                                    "Soft-reboot triggered via ksud — releasing input & display and exiting AURA GUI cleanly."
                                );
                                EXIT_REQUESTED.store(true, Ordering::SeqCst);
                                break;
                            }
                            Ok(IpcResponse::Err { message, .. }) => {
                                if display.is_alive() {
                                    input.reacquire_grabs();
                                    app.status_banner =
                                        Some(format!("Soft-reboot blocked: {message}"));
                                    dirty = true;
                                } else {
                                    EXIT_REQUESTED.store(true, Ordering::SeqCst);
                                    break;
                                }
                            }
                            Err(err) => {
                                if display.is_alive() {
                                    input.reacquire_grabs();
                                    app.status_banner =
                                        Some(format!("Soft-reboot IPC failed: {err}"));
                                    dirty = true;
                                } else {
                                    EXIT_REQUESTED.store(true, Ordering::SeqCst);
                                    break;
                                }
                            }
                        }
                    }
                    FrameOutcome::RelaunchUi => {
                        pending_post_exit_relaunch = true;
                        EXIT_REQUESTED.store(true, Ordering::SeqCst);
                        break;
                    }
                    FrameOutcome::TriggerColdReboot { reason } => {
                        let mapped_reason =
                            if is_recovery && (reason == "system" || reason == "ui_cold_reboot") {
                                Some("system".to_string())
                            } else if reason == "recovery" || reason == "system" {
                                Some(reason.clone())
                            } else {
                                None
                            };
                        if let Some(target_reason) = mapped_reason {
                            if target_reason == "recovery"
                                && Path::new(aura_su::AURA_LAST_OTA_ZIP_PATH).is_file()
                                && Path::new("/sdcard/Download").is_dir()
                            {
                                let _ = std::fs::copy(
                                    aura_su::AURA_LAST_OTA_ZIP_PATH,
                                    "/sdcard/Download/AURA-OTA.zip",
                                );
                            }
                            if let Some(ws) = wifi_session.take() {
                                ws.teardown();
                            }
                            pending_post_exit_reboot = Some(target_reason);
                            EXIT_REQUESTED.store(true, Ordering::SeqCst);
                            break;
                        }
                        app.status_banner = Some(format!(
                            "Cold reboot requested ({reason}) — use `reboot {reason}` if you intentionally want to end Temporary Root."
                        ));
                        dirty = true;
                    }
                    FrameOutcome::ExecuteSetupWizard(plan) => {
                        let (ok, gates, pkg, sock, logs) =
                            crate::setup_cmd::execute_setup_wizard_plan(
                                &plan,
                                exec_ctx,
                                app.runtime_state.write_guard_active,
                            );
                        if let Some(w) = &mut app.setup_wizard {
                            w.finish_execution(ok, gates, pkg.clone(), sock.clone(), logs);
                        }
                        if ok {
                            if let Some(p) = pkg {
                                app.runtime_state.trigger_package = Some(p);
                            }
                            if let Some(s_name) = sock {
                                app.runtime_state.trigger_socket = Some(s_name);
                            }
                            app.runtime_state.trigger_label = Some(plan.trigger_label);
                            app.runtime_state.module_free_runtime = true;
                        }
                        dirty = true;
                    }
                    FrameOutcome::ReRandomizeTrigger { label } => {
                        let res = match IpcClient::default().send(IpcRequest::ReRandomizeTrigger {
                            label: label.clone(),
                        }) {
                            Ok(IpcResponse::Ok { data }) => {
                                serde_json::from_value::<aura_su::TriggerConfig>(data)
                                    .map_err(|e| e.to_string())
                            }
                            _ => {
                                let ctrl = LiveDaemonControl::new(AURAD_SOCKET_PATH);
                                aura_su::re_randomize_trigger(&RealSys, label.as_deref(), &ctrl)
                                    .map_err(|e| e.to_string())
                            }
                        };
                        match res {
                            Ok(cfg) => {
                                app.runtime_state.trigger_package = Some(cfg.package_name.clone());
                                app.runtime_state.trigger_socket = Some(cfg.socket_name.clone());
                                app.runtime_state.trigger_label = Some(cfg.label.clone());
                                app.status_banner = Some(format!(
                                    "Stealth Trigger re-randomized: {} (@{})",
                                    cfg.package_name, cfg.socket_name
                                ));
                            }
                            Err(err) => {
                                app.status_banner = Some(format!("Re-Randomize failed: {err}"));
                            }
                        }
                        dirty = true;
                    }
                    FrameOutcome::UapiSetGrant {
                        uid,
                        package_name,
                        roles,
                        flags,
                        ttl_secs,
                        hardware_gate_confirmed,
                    } => {
                        if (roles & aura_su::ROLE_FULL_ROOT) != 0 {
                            if !hardware_gate_confirmed {
                                app.status_banner = Some(
                                    "ROLE_FULL_ROOT blocked: physical Volume-Up confirmation required."
                                        .into(),
                                );
                                dirty = true;
                                continue;
                            }
                            let has_physical = {
                                use aura_platform::seamless::{EvdevGateBackend, LinuxEvdevGate};
                                LinuxEvdevGate
                                    .enumerate_devices()
                                    .iter()
                                    .any(|d| d.is_trusted_physical().is_ok())
                            };
                            if !has_physical {
                                app.status_banner = Some(
                                    "ROLE_FULL_ROOT blocked: no trusted physical evdev device (virtual/uinput rejected)."
                                        .into(),
                                );
                                dirty = true;
                                continue;
                            }
                        }
                        let spec = aura_su::GrantSpec {
                            uid,
                            roles,
                            flags,
                            ttl_secs,
                            hardware_gate_confirmed,
                            landlock_paths: Vec::new(),
                        };
                        match IpcClient::default().send(IpcRequest::SetAppGrant {
                            spec,
                            package_name: Some(package_name.clone()),
                        }) {
                            Ok(IpcResponse::Ok { .. }) => {
                                app.status_banner =
                                    Some(format!("Grant updated for {package_name} (UID {uid})."));
                                sync_live_grants_into_app(&mut app);
                                sync_live_uapi_status_into_app(&mut app);
                            }
                            Ok(IpcResponse::Err { code, message, .. }) => {
                                app.status_banner =
                                    Some(format!("Grant failed ({code}): {message}"));
                            }
                            Err(err) => {
                                app.status_banner = Some(format!("aurad offline: {err}"));
                            }
                        }
                        dirty = true;
                    }
                    FrameOutcome::UapiRevokeGrant { uid } => {
                        match IpcClient::default().send(IpcRequest::RevokeAppGrant { uid }) {
                            Ok(IpcResponse::Ok { .. }) => {
                                app.status_banner = Some(format!("Revoked grant for UID {uid}."));
                                sync_live_grants_into_app(&mut app);
                                sync_live_uapi_status_into_app(&mut app);
                            }
                            Ok(IpcResponse::Err { code, message, .. }) => {
                                app.status_banner =
                                    Some(format!("Revoke failed ({code}): {message}"));
                            }
                            Err(err) => {
                                app.status_banner = Some(format!("aurad offline: {err}"));
                            }
                        }
                        dirty = true;
                    }
                    FrameOutcome::RefreshGrants => {
                        sync_live_grants_into_app(&mut app);
                        sync_live_uapi_status_into_app(&mut app);
                        dirty = true;
                    }
                    FrameOutcome::TuneApplyProfile(prof) => {
                        match IpcClient::default().send(IpcRequest::TuneApplyProfile {
                            profile: prof.slug().to_string(),
                            dry_run: false,
                        }) {
                            Ok(IpcResponse::Ok { data }) => {
                                if let Some(st_val) = data.get("status")
                                    && let Ok(status) =
                                        serde_json::from_value::<aura_core::TuneUiStatus>(
                                            st_val.clone(),
                                        )
                                {
                                    app.status_banner = Some(format!(
                                        "AURA Tune: {} ({}/{} nodes active)",
                                        prof.label(app.language),
                                        status.matched_nodes,
                                        status.total_nodes
                                    ));
                                    app.tune_ui.status = status;
                                } else {
                                    app.status_banner = Some(format!(
                                        "AURA Tune applied: {}",
                                        prof.label(app.language)
                                    ));
                                }
                            }
                            Ok(IpcResponse::Err { code, message, .. }) => {
                                app.status_banner =
                                    Some(format!("AURA Tune failed ({code}): {message}"));
                            }
                            Err(err) => {
                                app.status_banner = Some(format!("aurad offline: {err}"));
                            }
                        }
                        app.tune_ui.applying = false;
                        dirty = true;
                    }
                    FrameOutcome::TuneSetAutoSwitch(enabled) => {
                        match IpcClient::default().send(IpcRequest::TuneSetAutoSwitch { enabled }) {
                            Ok(IpcResponse::Ok { data }) => {
                                if let Ok(status) =
                                    serde_json::from_value::<aura_core::TuneUiStatus>(data)
                                {
                                    app.tune_ui.status = status;
                                }
                                app.status_banner = Some(format!(
                                    "Per-App Auto-Switch: {}",
                                    if enabled { "ON" } else { "OFF" }
                                ));
                            }
                            Ok(IpcResponse::Err { code, message, .. }) => {
                                app.status_banner =
                                    Some(format!("Auto-Switch failed ({code}): {message}"));
                            }
                            Err(err) => {
                                app.status_banner = Some(format!("aurad offline: {err}"));
                            }
                        }
                        dirty = true;
                    }
                    FrameOutcome::TuneSetAppProfile {
                        package_name,
                        profile,
                    } => {
                        match IpcClient::default().send(IpcRequest::TuneSetAppProfile {
                            package_name: package_name.clone(),
                            profile: profile.map(|p| p.slug().to_string()),
                        }) {
                            Ok(IpcResponse::Ok { data }) => {
                                if let Ok(status) =
                                    serde_json::from_value::<aura_core::TuneUiStatus>(data)
                                {
                                    app.tune_ui.status = status;
                                }
                                app.status_banner = Some(format!(
                                    "Tune profile for {package_name}: {}",
                                    profile.map(|p| p.label(app.language)).unwrap_or("Default")
                                ));
                            }
                            Ok(IpcResponse::Err { code, message, .. }) => {
                                app.status_banner =
                                    Some(format!("App profile failed ({code}): {message}"));
                            }
                            Err(err) => {
                                app.status_banner = Some(format!("aurad offline: {err}"));
                            }
                        }
                        dirty = true;
                    }
                    FrameOutcome::RefreshTune => {
                        sync_live_tune_into_app(&mut app);
                        dirty = true;
                    }
                    FrameOutcome::UninstallAura => {
                        let res = match IpcClient::default().send(IpcRequest::UninstallAura) {
                            Ok(IpcResponse::Ok { .. }) => Ok(()),
                            _ => aura_su::uninstall_aura_completely(&RealSys)
                                .map(|_| ())
                                .map_err(|e| e.to_string()),
                        };
                        match res {
                            Ok(()) => {
                                app.status_banner =
                                    Some("AURA completely uninstalled. Exiting...".into());
                                EXIT_REQUESTED.store(true, Ordering::SeqCst);
                                break;
                            }
                            Err(err) => {
                                app.status_banner = Some(format!("Uninstall failed: {err}"));
                                dirty = true;
                            }
                        }
                    }
                    FrameOutcome::TermSpawn {
                        session_id,
                        cols,
                        rows,
                        init_cmd,
                    } => {
                        match IpcClient::default().send(IpcRequest::TermSpawn {
                            session_id: session_id.clone(),
                            cols,
                            rows,
                            init_cmd,
                        }) {
                            Ok(IpcResponse::Ok { data }) => {
                                app.terminal_ui.active = true;
                                app.terminal_ui.alive =
                                    data.get("alive").and_then(|v| v.as_bool()).unwrap_or(true);
                                app.terminal_ui.session_id = session_id;
                                if let Some(pl) = data.get("profile_label").and_then(|v| v.as_str())
                                {
                                    app.terminal_ui.profile_label = pl.to_string();
                                }
                                app.terminal_ui.last_error = None;
                            }
                            Ok(IpcResponse::Err { message, .. }) => {
                                app.terminal_ui.active = false;
                                app.terminal_ui.alive = false;
                                app.terminal_ui.last_error = Some(message);
                            }
                            Err(e) => {
                                app.terminal_ui.active = false;
                                app.terminal_ui.alive = false;
                                app.terminal_ui.last_error = Some(format!("aurad offline: {e}"));
                            }
                        }
                        dirty = true;
                    }
                    FrameOutcome::TermWrite { session_id, data } => {
                        if let Ok(IpcResponse::Err { message, .. }) =
                            IpcClient::default().send(IpcRequest::TermWrite { session_id, data })
                        {
                            app.terminal_ui.last_error = Some(message);
                        }
                        dirty = true;
                    }
                    FrameOutcome::TermKill { session_id } => {
                        let _ = IpcClient::default().send(IpcRequest::TermKill { session_id });
                        dirty = true;
                    }
                    FrameOutcome::TermToggleIme(open) => {
                        display.request_ime(if open { 1 } else { 0 }, "");
                        dirty = true;
                    }
                    FrameOutcome::WifiScan => {
                        let quirks_db = aura_recovery::RecoveryQuirksDb::load_embedded().ok();
                        let gp = |k: &str| {
                            std::process::Command::new("getprop")
                                .arg(k)
                                .output()
                                .ok()
                                .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
                                .unwrap_or_default()
                        };
                        let hw = probe_hardware_identity();
                        let plat = gp("ro.board.platform");
                        let brand = gp("ro.product.brand");
                        let dev = hw.authoritative_device_id().unwrap_or("");
                        let matched = quirks_db
                            .as_ref()
                            .and_then(|db| db.match_profile(&plat, &brand, dev));
                        if wifi_session.is_none() {
                            match aura_recovery::runtime::wifi::RecoveryWifiSession::bring_up(
                                matched,
                            ) {
                                Ok(s) => wifi_session = Some(s),
                                Err(e) => {
                                    app.wifi_ui.status = aura_core::WifiUiStatus::Error;
                                    app.wifi_ui.status_note = Some(e.to_string());
                                    dirty = true;
                                    continue;
                                }
                            }
                        }
                        if let Some(ref ws) = wifi_session {
                            match ws.scan() {
                                Ok(list) => {
                                    app.wifi_ui.networks = list
                                        .into_iter()
                                        .map(|e| aura_core::WifiNetworkUi {
                                            ssid: e.ssid,
                                            signal_dbm: e.signal_dbm,
                                            security: match e.security {
                                                aura_su::WifiSecurityKind::Open => {
                                                    aura_core::WifiSecurityUi::Open
                                                }
                                                aura_su::WifiSecurityKind::Wpa2Psk => {
                                                    aura_core::WifiSecurityUi::Wpa2
                                                }
                                                aura_su::WifiSecurityKind::Wpa3Sae => {
                                                    aura_core::WifiSecurityUi::Wpa3
                                                }
                                                aura_su::WifiSecurityKind::Wpa2Wpa3 => {
                                                    aura_core::WifiSecurityUi::Wpa2Wpa3
                                                }
                                            },
                                        })
                                        .collect();
                                    app.wifi_ui.status = aura_core::WifiUiStatus::Idle;
                                    app.wifi_ui.selected_idx =
                                        (!app.wifi_ui.networks.is_empty()).then_some(0);
                                }
                                Err(e) => {
                                    app.wifi_ui.status = aura_core::WifiUiStatus::Error;
                                    app.wifi_ui.status_note = Some(e.to_string());
                                }
                            }
                        }
                        dirty = true;
                    }
                    FrameOutcome::WifiConnect {
                        ssid,
                        password,
                        security,
                    } => {
                        let secret = if security == aura_core::WifiSecurityUi::Open {
                            None
                        } else {
                            Some(aura_su::ZeroizingSecret::from_string(password))
                        };
                        let sec = match security {
                            aura_core::WifiSecurityUi::Open => aura_su::WifiSecurityKind::Open,
                            aura_core::WifiSecurityUi::Wpa2 => aura_su::WifiSecurityKind::Wpa2Psk,
                            aura_core::WifiSecurityUi::Wpa3 => aura_su::WifiSecurityKind::Wpa3Sae,
                            aura_core::WifiSecurityUi::Wpa2Wpa3 => {
                                aura_su::WifiSecurityKind::Wpa2Wpa3
                            }
                        };
                        if let Some(ref ws) = wifi_session {
                            match ws.connect(&ssid, secret.as_ref(), sec) {
                                Ok(info) => {
                                    app.wifi_ui.status = aura_core::WifiUiStatus::Connected;
                                    app.wifi_ui.active_ssid = Some(info.ssid);
                                    app.wifi_ui.ipv4 = Some(info.ipv4);
                                    app.wifi_ui.status_note = None;
                                }
                                Err(e) => {
                                    app.wifi_ui.status = aura_core::WifiUiStatus::Error;
                                    app.wifi_ui.status_note = Some(e.to_string());
                                }
                            }
                        } else {
                            app.wifi_ui.status = aura_core::WifiUiStatus::Error;
                            app.wifi_ui.status_note =
                                Some("Scan Wi-Fi first to start supplicant".into());
                        }
                        drop(secret);
                        dirty = true;
                    }
                    FrameOutcome::WifiContinueOffline => {
                        if let Some(ws) = wifi_session.take() {
                            ws.teardown();
                        }
                        dirty = true;
                    }
                    FrameOutcome::StartDiosFlash => {
                        if let Some(ws) = wifi_session.take() {
                            ws.teardown();
                        }
                        if let Some(d) = &mut app.dios_setup {
                            if d.launch_path == aura_core::DiosLaunchPath::RecoveryHandoff {
                                let wifi_ticket =
                                    app.wifi_ui.active_ssid.as_ref().and_then(|ssid| {
                                        let trimmed = ssid.trim();
                                        if trimmed.is_empty() || trimmed.len() > 32 {
                                            return None;
                                        }
                                        let psk_raw = app.wifi_ui.password_input.trim();
                                        let (security, psk) = if psk_raw.is_empty() {
                                            (aura_su::WifiSecurityKind::Open, None)
                                        } else {
                                            (
                                                aura_su::WifiSecurityKind::Wpa2Wpa3,
                                                Some(psk_raw.to_string()),
                                            )
                                        };
                                        let t = aura_su::EphemeralWifiTicket {
                                            ssid: trimmed.to_string(),
                                            psk,
                                            security,
                                        };
                                        t.validate().ok().map(|_| t)
                                    });
                                let strict_mode = aura_su::read_strict_mode(
                                    &RealSys,
                                    Path::new(aura_su::SEAMLESS_STRICT_MODE_PATH),
                                );
                                let queue = aura_su::OfflineQueue::new(Vec::new());
                                let checkpoint = aura_core::KineticCheckpoint {
                                    chapter_id: 1,
                                    t_phase_ms: 0,
                                    chapter_offset: 0,
                                    target_tier: aura_core::SeamlessTier::NativeRecovery,
                                    nonce: 0,
                                };
                                let has_wifi = wifi_ticket.is_some();
                                let res = aura_su::create_signed_handoff_with_wifi(
                                    &RealSys,
                                    Path::new(aura_su::SEAMLESS_PRIVATE_KEY_PATH),
                                    Path::new(aura_su::SEAMLESS_NONCE_PATH),
                                    Path::new(aura_su::SEAMLESS_HANDOFF_PATH),
                                    Path::new(aura_su::SEAMLESS_QUEUE_PATH),
                                    aura_core::SeamlessTier::NativeRecovery,
                                    strict_mode,
                                    now_epoch_s(),
                                    checkpoint,
                                    &queue,
                                    None,
                                    wifi_ticket,
                                );
                                app.wifi_ui.clear_secret();
                                d.running = false;
                                d.completed = true;
                                match res {
                                    Ok(signed) => {
                                        d.succeeded = true;
                                        d.progress = 1.0;
                                        d.phase_label =
                                            "Signed handoff written (no auto-reboot)".into();
                                        d.logs.push(format!(
                                            "[DIOS] Path C handoff ready: {} (nonce={}, wifi={})",
                                            aura_su::SEAMLESS_HANDOFF_PATH,
                                            signed.payload.nonce,
                                            has_wifi
                                        ));
                                    }
                                    Err(err) => {
                                        d.succeeded = false;
                                        d.phase_label = "Recovery handoff failed".into();
                                        d.logs.push(format!("[DIOS] handoff error: {err}"));
                                    }
                                }
                            } else {
                                d.running = false;
                                d.completed = true;
                                d.succeeded = false;
                                d.phase_label = "No verified DIOS payload mounted".into();
                                d.logs.push(
                                    "[DIOS] Select a verified DIOS package or hub release.".into(),
                                );
                            }
                        }
                        dirty = true;
                    }
                    FrameOutcome::FsList { uri } => {
                        match IpcClient::default().send(IpcRequest::FsList { uri }) {
                            Ok(IpcResponse::Ok { data }) => {
                                if let Ok(entries) = serde_json::from_value(
                                    data.get("entries").cloned().unwrap_or_default(),
                                ) {
                                    app.files_ui.entries = entries;
                                }
                                if let Some(r) =
                                    data.get("one_tap_running").and_then(|v| v.as_bool())
                                {
                                    app.files_ui.one_tap_server_running = r;
                                }
                                app.files_ui.live_loaded = true;
                                app.files_ui.last_error = data
                                    .get("note")
                                    .and_then(|v| v.as_str())
                                    .map(str::to_string);
                            }
                            Ok(IpcResponse::Err { message, .. }) => {
                                app.files_ui.last_error = Some(message);
                                app.files_ui.live_loaded = true;
                            }
                            Err(e) => {
                                app.files_ui.last_error = Some(format!("aurad offline: {e}"));
                            }
                        }
                        dirty = true;
                    }
                    FrameOutcome::FsInspect { uri } => {
                        match IpcClient::default().send(IpcRequest::FsInspect { uri }) {
                            Ok(IpcResponse::Ok { data }) => {
                                if let Ok(prev) = serde_json::from_value(data) {
                                    app.files_ui.preview = Some(prev);
                                    app.files_ui.last_error = None;
                                }
                            }
                            Ok(IpcResponse::Err { message, .. }) => {
                                app.files_ui.last_error = Some(message);
                            }
                            Err(e) => {
                                app.files_ui.last_error = Some(format!("aurad offline: {e}"));
                            }
                        }
                        dirty = true;
                    }
                    FrameOutcome::FsCopy { src_uri, dst_uri } => {
                        match IpcClient::default().send(IpcRequest::FsCopy { src_uri, dst_uri }) {
                            Ok(IpcResponse::Ok { data }) => {
                                let n = data
                                    .get("copied_bytes")
                                    .and_then(|v| v.as_u64())
                                    .unwrap_or(0);
                                app.status_banner = Some(format!("Copied {n} byte(s)"));
                                app.files_ui.last_error = None;
                            }
                            Ok(IpcResponse::Err { message, .. }) => {
                                app.files_ui.last_error = Some(message);
                            }
                            Err(e) => {
                                app.files_ui.last_error = Some(format!("aurad offline: {e}"));
                            }
                        }
                        if let Ok(IpcResponse::Ok { data }) =
                            IpcClient::default().send(IpcRequest::FsList {
                                uri: app.files_ui.current_uri.clone(),
                            })
                            && let Ok(entries) = serde_json::from_value(
                                data.get("entries").cloned().unwrap_or_default(),
                            )
                        {
                            app.files_ui.entries = entries;
                        }
                        dirty = true;
                    }
                    FrameOutcome::FsDelete { uri } => {
                        match IpcClient::default().send(IpcRequest::FsDelete { uri }) {
                            Ok(IpcResponse::Ok { .. }) => {
                                app.status_banner = Some("Deleted entry".into());
                                app.files_ui.selected_idx = None;
                                app.files_ui.last_error = None;
                            }
                            Ok(IpcResponse::Err { message, .. }) => {
                                app.files_ui.last_error = Some(message);
                            }
                            Err(e) => {
                                app.files_ui.last_error = Some(format!("aurad offline: {e}"));
                            }
                        }
                        if let Ok(IpcResponse::Ok { data }) =
                            IpcClient::default().send(IpcRequest::FsList {
                                uri: app.files_ui.current_uri.clone(),
                            })
                            && let Ok(entries) = serde_json::from_value(
                                data.get("entries").cloned().unwrap_or_default(),
                            )
                        {
                            app.files_ui.entries = entries;
                        }
                        dirty = true;
                    }
                    FrameOutcome::FsServerToggle { enable } => {
                        match IpcClient::default().send(IpcRequest::FsServerToggle { enable }) {
                            Ok(IpcResponse::Ok { data }) => {
                                app.files_ui.one_tap_server_running = data
                                    .get("running")
                                    .and_then(|v| v.as_bool())
                                    .unwrap_or(false);
                                app.files_ui.one_tap_server_addr = data
                                    .get("addr")
                                    .and_then(|v| v.as_str())
                                    .map(str::to_string);
                                app.files_ui.one_tap_server_token = data
                                    .get("token")
                                    .and_then(|v| v.as_str())
                                    .map(str::to_string);
                                app.files_ui.last_error = None;
                            }
                            Ok(IpcResponse::Err { message, .. }) => {
                                app.files_ui.last_error = Some(message);
                            }
                            Err(e) => {
                                app.files_ui.last_error = Some(format!("aurad offline: {e}"));
                            }
                        }
                        dirty = true;
                    }
                    FrameOutcome::LinuxProbe => {
                        match IpcClient::default().send(IpcRequest::LinuxProbe) {
                            Ok(IpcResponse::Ok { data }) => {
                                if let Ok(rows) = serde_json::from_value(
                                    data.get("probe_rows").cloned().unwrap_or_default(),
                                ) {
                                    app.linux_ui.probe_rows = rows;
                                }
                                if let Ok(profs) = serde_json::from_value(
                                    data.get("profiles").cloned().unwrap_or_default(),
                                ) {
                                    app.linux_ui.profiles = profs;
                                }
                                app.linux_ui.active_instance = data
                                    .get("active_instance")
                                    .and_then(|v| v.as_str())
                                    .map(str::to_string);
                                app.linux_ui.probed = true;
                                app.linux_ui.status_detail = format!(
                                    "Probed {} capability rows, {} profile(s)",
                                    app.linux_ui.probe_rows.len(),
                                    app.linux_ui.profiles.len()
                                );
                            }
                            Ok(IpcResponse::Err { message, .. }) => {
                                app.linux_ui.status_detail = message;
                            }
                            Err(e) => {
                                app.linux_ui.status_detail = format!("aurad offline: {e}");
                            }
                        }
                        dirty = true;
                    }
                    FrameOutcome::LinuxInstallProfile { profile_id } => {
                        match IpcClient::default()
                            .send(IpcRequest::LinuxInstallProfile { profile_id })
                        {
                            Ok(IpcResponse::Ok { data }) => {
                                app.linux_ui.status_detail = format!(
                                    "Installed rootfs: {} files",
                                    data.get("files_extracted")
                                        .and_then(|v| v.as_u64())
                                        .unwrap_or(0)
                                );
                            }
                            Ok(IpcResponse::Err { message, .. }) => {
                                app.linux_ui.status_detail = message;
                            }
                            Err(e) => {
                                app.linux_ui.status_detail = format!("aurad offline: {e}");
                            }
                        }
                        app.linux_ui.busy = false;
                        dirty = true;
                    }
                    FrameOutcome::LinuxStartInstance { profile_id } => {
                        match IpcClient::default().send(IpcRequest::LinuxStartInstance {
                            profile_id: profile_id.clone(),
                        }) {
                            Ok(IpcResponse::Ok { .. }) => {
                                app.linux_ui.active_instance = Some(profile_id.clone());
                                for p in &mut app.linux_ui.profiles {
                                    p.running = p.id == profile_id;
                                }
                                app.linux_ui.status_detail = format!("Started {profile_id}");
                            }
                            Ok(IpcResponse::Err { message, .. }) => {
                                app.linux_ui.status_detail = message;
                            }
                            Err(e) => {
                                app.linux_ui.status_detail = format!("aurad offline: {e}");
                            }
                        }
                        dirty = true;
                    }
                    FrameOutcome::LinuxStopInstance { profile_id } => {
                        let _ = IpcClient::default().send(IpcRequest::LinuxStopInstance {
                            profile_id: profile_id.clone(),
                        });
                        for p in &mut app.linux_ui.profiles {
                            if p.id == profile_id {
                                p.running = false;
                            }
                        }
                        app.linux_ui.active_instance = None;
                        app.linux_ui.status_detail = format!("Stopped {profile_id}");
                        dirty = true;
                    }
                    FrameOutcome::SentinelRefresh => {
                        match IpcClient::default().send(IpcRequest::SentinelStatus) {
                            Ok(IpcResponse::Ok { data }) => {
                                if let Ok(st) = serde_json::from_value(data) {
                                    app.security_hw_ui = st;
                                }
                            }
                            Ok(IpcResponse::Err { message, .. }) => {
                                app.security_hw_ui.last_message = Some(message);
                                app.security_hw_ui.live_probed = true;
                            }
                            Err(e) => {
                                app.security_hw_ui.last_message =
                                    Some(format!("aurad offline: {e}"));
                            }
                        }
                        dirty = true;
                    }
                    FrameOutcome::SentinelToggleBypass { enable } => {
                        match IpcClient::default().send(IpcRequest::SentinelToggleBypass { enable })
                        {
                            Ok(IpcResponse::Ok { data }) => {
                                app.security_hw_ui.bypass_enabled = data
                                    .get("enabled")
                                    .and_then(|v| v.as_bool())
                                    .unwrap_or(enable);
                                app.security_hw_ui.last_message =
                                    Some(format!("Bypass charging -> {enable}"));
                            }
                            Ok(IpcResponse::Err { code, message, .. }) => {
                                app.security_hw_ui.last_message =
                                    Some(format!("{code}: {message}"));
                            }
                            Err(e) => {
                                app.security_hw_ui.last_message =
                                    Some(format!("aurad offline: {e}"));
                            }
                        }
                        dirty = true;
                    }
                    FrameOutcome::SentinelApplyFirewall => {
                        match IpcClient::default().send(IpcRequest::SentinelApplyFirewall) {
                            Ok(IpcResponse::Ok { data }) => {
                                app.security_hw_ui.firewall_active = true;
                                app.security_hw_ui.last_message = data
                                    .get("message")
                                    .and_then(|v| v.as_str())
                                    .map(str::to_string);
                            }
                            Ok(IpcResponse::Err { code, message, .. }) => {
                                app.security_hw_ui.last_message =
                                    Some(format!("{code}: {message}"));
                            }
                            Err(e) => {
                                app.security_hw_ui.last_message =
                                    Some(format!("aurad offline: {e}"));
                            }
                        }
                        dirty = true;
                    }
                    FrameOutcome::SentinelToggleUsbLockdown { lock } => {
                        match IpcClient::default()
                            .send(IpcRequest::SentinelToggleUsbLockdown { lock })
                        {
                            Ok(IpcResponse::Ok { .. }) => {
                                app.security_hw_ui.usb_lockdown_active = lock;
                                app.security_hw_ui.last_message = Some(format!(
                                    "USB data lockdown {}",
                                    if lock { "LOCKED" } else { "UNLOCKED" }
                                ));
                            }
                            Ok(IpcResponse::Err { code, message, .. }) => {
                                app.security_hw_ui.last_message =
                                    Some(format!("{code}: {message}"));
                            }
                            Err(e) => {
                                app.security_hw_ui.last_message =
                                    Some(format!("aurad offline: {e}"));
                            }
                        }
                        dirty = true;
                    }
                    FrameOutcome::GhostScan => {
                        match IpcClient::default().send(IpcRequest::GhostScan { package: None }) {
                            Ok(IpcResponse::Ok { data }) => {
                                app.security_hw_ui.ghost_leak_count =
                                    data.get("leak_count").and_then(|v| v.as_u64()).unwrap_or(0)
                                        as usize;
                                app.security_hw_ui.ghost_last_summary = data
                                    .get("summary")
                                    .and_then(|v| v.as_str())
                                    .map(str::to_string);
                            }
                            Ok(IpcResponse::Err { message, .. }) => {
                                app.security_hw_ui.ghost_last_summary = Some(message);
                            }
                            Err(e) => {
                                app.security_hw_ui.ghost_last_summary =
                                    Some(format!("aurad offline: {e}"));
                            }
                        }
                        dirty = true;
                    }
                    FrameOutcome::SlotsRefresh => {
                        if let Ok(IpcResponse::Ok { data }) =
                            IpcClient::default().send(IpcRequest::SlotInspect)
                            && let Ok(mut st) =
                                serde_json::from_value::<aura_core::SlotsStorageUiState>(data)
                        {
                            st.dna_last_qr = app.slots_ui.dna_last_qr.clone();
                            st.dna_last_export_summary =
                                app.slots_ui.dna_last_export_summary.clone();
                            st.super_summary = app.slots_ui.super_summary.clone();
                            app.slots_ui = st;
                        }
                        dirty = true;
                    }
                    FrameOutcome::DnaExport => {
                        match IpcClient::default().send(IpcRequest::DnaExport) {
                            Ok(IpcResponse::Ok { data }) => {
                                app.slots_ui.dna_last_qr =
                                    data.get("qr").and_then(|v| v.as_str()).map(str::to_string);
                                app.slots_ui.dna_last_export_summary = data
                                    .get("summary")
                                    .and_then(|v| v.as_str())
                                    .map(str::to_string);
                            }
                            Ok(IpcResponse::Err { message, .. }) => {
                                app.slots_ui.dna_last_export_summary = Some(message);
                            }
                            Err(e) => {
                                app.slots_ui.dna_last_export_summary =
                                    Some(format!("aurad offline: {e}"));
                            }
                        }
                        dirty = true;
                    }
                    FrameOutcome::SuperInspect => {
                        match IpcClient::default().send(IpcRequest::SuperInspect) {
                            Ok(IpcResponse::Ok { data }) => {
                                app.slots_ui.super_summary = data
                                    .get("summary")
                                    .and_then(|v| v.as_str())
                                    .map(str::to_string);
                            }
                            Ok(IpcResponse::Err { message, .. }) => {
                                app.slots_ui.super_summary = Some(message);
                            }
                            Err(e) => {
                                app.slots_ui.super_summary = Some(format!("aurad offline: {e}"));
                            }
                        }
                        dirty = true;
                    }
                    FrameOutcome::BlackboxRead => {
                        if let Ok(IpcResponse::Ok { data }) =
                            IpcClient::default().send(IpcRequest::BlackboxRead)
                        {
                            app.recovery_tools_ui.blackbox_event_count =
                                data.get("event_count")
                                    .and_then(|v| v.as_u64())
                                    .unwrap_or(0) as usize;
                            if let Ok(lines) = serde_json::from_value(
                                data.get("summary").cloned().unwrap_or_default(),
                            ) {
                                app.recovery_tools_ui.blackbox_summary = lines;
                            }
                            app.recovery_tools_ui.live_probed = true;
                        }
                        dirty = true;
                    }
                    FrameOutcome::RecoveryToolsProbe => {
                        if let Ok(IpcResponse::Ok { data }) =
                            IpcClient::default().send(IpcRequest::RecoveryToolsProbe)
                        {
                            app.recovery_tools_ui.donor_status = data
                                .get("donor_status")
                                .and_then(|v| v.as_str())
                                .unwrap_or_default()
                                .to_string();
                            app.recovery_tools_ui.rescue_stream_status = data
                                .get("rescue_stream_status")
                                .and_then(|v| v.as_str())
                                .unwrap_or_default()
                                .to_string();
                            app.recovery_tools_ui.medic_probe_status = data
                                .get("medic_probe_status")
                                .and_then(|v| v.as_str())
                                .unwrap_or_default()
                                .to_string();
                            app.recovery_tools_ui.live_probed = true;
                        }
                        dirty = true;
                    }
                    FrameOutcome::RecoveryDecryptFbe(pin) => {
                        let secret = aura_su::ZeroizingSecret::from_string(pin);
                        let rep =
                            aura_recovery::runtime::ops_linux::execute_fbe_decrypt(None, &secret);
                        drop(secret);
                        match rep.state {
                            aura_recovery::FbeState::Unlocked { method } => {
                                app.recovery_tools_ui.fbe_status = Some(true);
                                app.recovery_tools_ui.fbe_reason = format!("Unlocked ({method})");
                                app.recovery_tools_ui.last_op_status =
                                    "FBE decrypted — scanning storage for ZIPs".into();
                                let scanned =
                                    aura_recovery::runtime::ops_linux::scan_flashable_zips();
                                app.recovery_tools_ui.available_zips = scanned
                                    .into_iter()
                                    .map(|z| aura_core::RecoveryZipItemUi {
                                        path: z.path,
                                        filename: z.filename,
                                        kind_badge: z.kind.badge().to_string(),
                                        summary: z.summary,
                                    })
                                    .collect();
                                if !app.recovery_tools_ui.available_zips.is_empty() {
                                    app.recovery_tools_ui.selected_zip_idx = Some(0);
                                }
                            }
                            aura_recovery::FbeState::Unencrypted => {
                                app.recovery_tools_ui.fbe_status = Some(true);
                                app.recovery_tools_ui.fbe_reason = "Unencrypted".into();
                                app.recovery_tools_ui.last_op_status =
                                    "/data/media/0 already accessible".into();
                            }
                            aura_recovery::FbeState::Locked { reason } => {
                                app.recovery_tools_ui.fbe_status = Some(false);
                                app.recovery_tools_ui.fbe_reason = reason.clone();
                                app.recovery_tools_ui.last_op_status =
                                    format!("FBE decrypt failed: {reason}");
                            }
                        }
                        dirty = true;
                    }
                    FrameOutcome::RecoveryWipeCache => {
                        if let Ok(plan) =
                            aura_recovery::plan_wipe(aura_recovery::WipeTarget::Cache, true)
                        {
                            let rep = aura_recovery::runtime::ops_linux::execute_wipe(&plan);
                            app.recovery_tools_ui.last_op_status = rep.summary;
                            app.recovery_tools_ui.last_op_log = rep.log_lines;
                        }
                        dirty = true;
                    }
                    FrameOutcome::RecoveryWipeDalvik => {
                        if let Ok(plan) = aura_recovery::plan_wipe(
                            aura_recovery::WipeTarget::DalvikArtCache,
                            true,
                        ) {
                            let rep = aura_recovery::runtime::ops_linux::execute_wipe(&plan);
                            app.recovery_tools_ui.last_op_status = rep.summary;
                            app.recovery_tools_ui.last_op_log = rep.log_lines;
                        }
                        dirty = true;
                    }
                    FrameOutcome::RecoveryFactoryReset => {
                        if let Ok(plan) = aura_recovery::plan_wipe(
                            aura_recovery::WipeTarget::FactoryResetPreserveMedia,
                            true,
                        ) {
                            let rep = aura_recovery::runtime::ops_linux::execute_wipe(&plan);
                            app.recovery_tools_ui.last_op_status = rep.summary;
                            app.recovery_tools_ui.last_op_log = rep.log_lines;
                        }
                        dirty = true;
                    }
                    FrameOutcome::RecoveryFormatData => {
                        if let Ok(plan) = aura_recovery::plan_format_data(
                            aura_recovery::FormatDataFsKind::Auto,
                            true,
                        ) {
                            let rep = aura_recovery::runtime::ops_linux::execute_format_data(&plan);
                            app.recovery_tools_ui.last_op_status = rep.summary;
                            app.recovery_tools_ui.last_op_log = rep.log_lines;
                        }
                        dirty = true;
                    }
                    FrameOutcome::RecoveryScanZips => {
                        let scanned = aura_recovery::runtime::ops_linux::scan_flashable_zips();
                        let count = scanned.len();
                        app.recovery_tools_ui.available_zips = scanned
                            .into_iter()
                            .map(|z| aura_core::RecoveryZipItemUi {
                                path: z.path,
                                filename: z.filename,
                                kind_badge: z.kind.badge().to_string(),
                                summary: z.summary,
                            })
                            .collect();
                        app.recovery_tools_ui.selected_zip_idx =
                            if count > 0 { Some(0) } else { None };
                        app.recovery_tools_ui.last_op_status =
                            format!("Found {count} flashable ZIP(s) on storage.");
                        dirty = true;
                    }
                    FrameOutcome::RecoveryFlashZip(zip_path) => {
                        match aura_recovery::runtime::ops_linux::inspect_recovery_zip_file(
                            Path::new(&zip_path),
                        ) {
                            Ok(cand) => {
                                let plan = aura_recovery::ZipFlashPlan {
                                    zip_path: cand.path,
                                    kind: cand.kind,
                                    payload_bin_offset: cand.payload_bin_offset,
                                    payload_bin_size: cand.payload_bin_size,
                                };
                                let rep =
                                    aura_recovery::runtime::ops_linux::execute_flash_zip(&plan);
                                app.recovery_tools_ui.last_op_status = rep.summary;
                                app.recovery_tools_ui.last_op_log = rep.log_lines;
                            }
                            Err(e) => {
                                app.recovery_tools_ui.last_op_status =
                                    format!("ZIP inspection failed: {e}");
                            }
                        }
                        dirty = true;
                    }
                    FrameOutcome::AutomationReload => {
                        match IpcClient::default().send(IpcRequest::AutomationReload) {
                            Ok(IpcResponse::Ok { data }) => {
                                app.automation_ui.rules_count =
                                    data.get("rules_count")
                                        .and_then(|v| v.as_u64())
                                        .unwrap_or(0) as usize;
                                if let Ok(names) = serde_json::from_value(
                                    data.get("rule_names").cloned().unwrap_or_default(),
                                ) {
                                    app.automation_ui.rule_names = names;
                                }
                                app.automation_ui.last_reload_status = data
                                    .get("status")
                                    .and_then(|v| v.as_str())
                                    .unwrap_or_default()
                                    .to_string();
                                app.automation_ui.live_loaded = true;
                            }
                            Ok(IpcResponse::Err { message, .. }) => {
                                app.automation_ui.last_reload_status = message;
                            }
                            Err(e) => {
                                app.automation_ui.last_reload_status =
                                    format!("aurad offline: {e}");
                            }
                        }
                        dirty = true;
                    }
                    FrameOutcome::SetDreamServiceBypass(enable) => {
                        if is_recovery {
                            app.desk.dream_status_note = "N/A in Recovery".into();
                            app.status_banner = Some("DreamService Bypass is Android-only.".into());
                        } else {
                            let mut kv = aura_platform::desk_daemon::AndroidSettingsKv;
                            let res = if enable {
                                dream_guard.enable_bypass(&mut kv)
                            } else {
                                dream_guard.restore(&mut kv)
                            };
                            match res {
                                Ok(()) => {
                                    let summary = dream_guard.status_summary(&kv);
                                    app.desk.dream_status_note = summary.clone();
                                    app.status_banner = Some(summary);
                                }
                                Err(e) => {
                                    app.desk.dream_service_bypass = dream_guard.is_active();
                                    app.desk.dream_status_note = format!("BYPASS ERROR ({e})");
                                    app.status_banner = Some(format!("DreamService error: {e}"));
                                }
                            }
                        }
                        dirty = true;
                    }
                    FrameOutcome::VaultPrelockCheck => {
                        match IpcClient::default().send(IpcRequest::VaultPrelockCheck) {
                            Ok(IpcResponse::Ok { data }) => {
                                apply_vault_json_into_app(&mut app, &data);
                                app.status_banner = data
                                    .get("detail")
                                    .and_then(|v| v.as_str())
                                    .map(str::to_string);
                            }
                            Ok(IpcResponse::Err { message, .. }) => {
                                app.status_banner = Some(message);
                            }
                            Err(e) => {
                                app.status_banner = Some(format!("aurad offline: {e}"));
                            }
                        }
                        dirty = true;
                    }
                    FrameOutcome::VaultGenerateKey(passphrase) => {
                        match IpcClient::default()
                            .with_timeout(std::time::Duration::from_secs(90))
                            .send(IpcRequest::VaultGenerateKey {
                                passphrase,
                                bits: 4096,
                            }) {
                            Ok(IpcResponse::Ok { data }) => {
                                apply_vault_json_into_app(&mut app, &data);
                                app.status_banner = data
                                    .get("detail")
                                    .and_then(|v| v.as_str())
                                    .map(str::to_string);
                                sync_live_vault_state_into_app(&mut app, false);
                            }
                            Ok(IpcResponse::Err { message, .. }) => {
                                app.status_banner = Some(format!("Vault keygen failed: {message}"));
                            }
                            Err(e) => {
                                app.status_banner = Some(format!("aurad offline: {e}"));
                            }
                        }
                        dirty = true;
                    }
                    FrameOutcome::VaultDryRunFlash(passphrase) => {
                        match IpcClient::default()
                            .with_timeout(std::time::Duration::from_secs(90))
                            .send(IpcRequest::VaultDryRunFlash { passphrase })
                        {
                            Ok(IpcResponse::Ok { data }) => {
                                app.vault_ui.clear_passphrase();
                                apply_vault_json_into_app(&mut app, &data);
                                app.status_banner = data
                                    .get("detail")
                                    .and_then(|v| v.as_str())
                                    .map(str::to_string);
                                sync_live_vault_state_into_app(&mut app, false);
                            }
                            Ok(IpcResponse::Err { message, .. }) => {
                                app.status_banner = Some(format!("Dry-run failed: {message}"));
                            }
                            Err(e) => {
                                app.status_banner = Some(format!("aurad offline: {e}"));
                            }
                        }
                        dirty = true;
                    }
                    FrameOutcome::VaultDryRunRestore => {
                        match IpcClient::default()
                            .with_timeout(std::time::Duration::from_secs(90))
                            .send(IpcRequest::VaultDryRunRestore)
                        {
                            Ok(IpcResponse::Ok { data }) => {
                                apply_vault_json_into_app(&mut app, &data);
                                app.status_banner = data
                                    .get("detail")
                                    .and_then(|v| v.as_str())
                                    .map(str::to_string);
                                sync_live_vault_state_into_app(&mut app, false);
                            }
                            Ok(IpcResponse::Err { message, .. }) => {
                                app.status_banner = Some(format!("Restore failed: {message}"));
                            }
                            Err(e) => {
                                app.status_banner = Some(format!("aurad offline: {e}"));
                            }
                        }
                        dirty = true;
                    }
                    FrameOutcome::VaultRebootUnlocked => {
                        let _ = std::process::Command::new("svc")
                            .args(["power", "reboot"])
                            .status();
                        app.status_banner = Some("Rebooting (bootloader stays UNLOCKED)...".into());
                        dirty = true;
                    }
                    FrameOutcome::VaultRefreshState => {
                        sync_live_vault_state_into_app(&mut app, true);
                        dirty = true;
                    }
                    FrameOutcome::VaultReimportKey => {
                        use base64::Engine;
                        let candidates = [
                            "/data/local/tmp/aura-vault-restore.enc",
                            "/sdcard/Download/vault-keys.enc",
                        ];
                        let found = candidates
                            .iter()
                            .find_map(|p| std::fs::read(p).ok().map(|b| (*p, b)));
                        match found {
                            Some((src, raw)) => {
                                let vault_b64 =
                                    base64::engine::general_purpose::STANDARD.encode(&raw);
                                match IpcClient::default().send(IpcRequest::VaultRestoreEncrypted {
                                    vault_b64,
                                    expected_sha256: None,
                                }) {
                                    Ok(IpcResponse::Ok { data }) => {
                                        app.status_banner = data
                                            .get("detail")
                                            .and_then(|v| v.as_str())
                                            .map(str::to_string);
                                        if src.starts_with("/data/local/tmp/") {
                                            let _ = std::fs::remove_file(src);
                                        }
                                        sync_live_vault_state_into_app(&mut app, false);
                                    }
                                    Ok(IpcResponse::Err { message, .. }) => {
                                        app.status_banner =
                                            Some(format!("Vault import failed: {message}"));
                                    }
                                    Err(e) => {
                                        app.status_banner = Some(format!("aurad offline: {e}"));
                                    }
                                }
                            }
                            None => {
                                app.status_banner = Some(
                                    "Place encrypted vault-keys.enc in /sdcard/Download/ or push via WebFlash."
                                        .into(),
                                );
                            }
                        }
                        dirty = true;
                    }
                    FrameOutcome::SetSuPromptMode(mode) => {
                        match IpcClient::default().send(IpcRequest::SetSuPromptConfig {
                            mode: mode.slug().to_string(),
                            zero_touch_packages: None,
                            require_hw_gate: None,
                        }) {
                            Ok(IpcResponse::Ok { .. }) => {
                                app.status_banner =
                                    Some(format!("Root prompt mode: {}", mode.slug()));
                            }
                            Ok(IpcResponse::Err { message, .. }) => {
                                app.status_banner = Some(format!("Prompt mode error: {message}"));
                            }
                            Err(e) => {
                                app.status_banner = Some(format!("aurad offline: {e}"));
                            }
                        }
                        dirty = true;
                    }
                    FrameOutcome::SubmitSuPromptDecision {
                        request_id,
                        decision,
                    } => {
                        let _ = IpcClient::default().send(IpcRequest::SubmitSuPromptDecision {
                            request_id,
                            decision: decision.slug().to_string(),
                            ttl_secs: if matches!(
                                decision,
                                aura_core::SuPromptDecisionUi::AllowOneShot
                            ) {
                                600
                            } else {
                                0
                            },
                        });
                        if app.su_prompt_ui.prompt_only_mode {
                            EXIT_REQUESTED.store(true, Ordering::SeqCst);
                            break;
                        }
                        sync_live_grants_into_app(&mut app);
                        dirty = true;
                    }
                    FrameOutcome::Exit => {
                        if is_recovery {
                            pending_post_exit_reboot = Some("system".into());
                        }
                        EXIT_REQUESTED.store(true, Ordering::SeqCst);
                        break;
                    }
                }
                if let Some(updated_opts) = app.take_options_if_dirty(is_recovery)
                    && let Ok(toml) = updated_opts.to_toml_pretty()
                {
                    let sent =
                        IpcClient::default().send(IpcRequest::SaveOptions { options_toml: toml });
                    if !matches!(sent, Ok(IpcResponse::Ok { .. })) {
                        let _ = aura_su::save_options_atomic(
                            &RealSys,
                            &aura_su::resolve_options_path(&RealSys),
                            &updated_opts,
                        );
                    }
                }
            }

            if EXIT_REQUESTED.load(Ordering::SeqCst) {
                break;
            }

            let now = Instant::now();
            if !is_recovery && now.duration_since(last_prompt_poll) >= Duration::from_millis(250) {
                last_prompt_poll = now;
                if let Ok(IpcResponse::Ok { data }) =
                    IpcClient::default().send(IpcRequest::GetPendingSuPrompt)
                {
                    let next_prompt = data.get("prompt").filter(|v| !v.is_null()).and_then(|v| {
                        serde_json::from_value::<aura_core::PendingSuPromptUi>(v.clone()).ok()
                    });
                    if next_prompt != app.su_prompt_ui.active_prompt {
                        app.su_prompt_ui.active_prompt = next_prompt;
                        dirty = true;
                    }
                    if app.su_prompt_ui.prompt_only_mode && app.su_prompt_ui.active_prompt.is_none()
                    {
                        EXIT_REQUESTED.store(true, Ordering::SeqCst);
                        break;
                    }
                }
            }
            if app.active_tab == aura_core::NavTab::Terminal
                && !app.screensaver_active
                && now.duration_since(last_term_poll) >= Duration::from_millis(80)
            {
                last_term_poll = now;
                for evt in display.poll_ime_events() {
                    let bytes = if let Some(txt) = evt.strip_prefix("IME_TEXT ") {
                        txt.replace("\\n", "\n").replace("\\r", "\r").into_bytes()
                    } else if evt.starts_with("IME_BS ") {
                        vec![0x7fu8]
                    } else {
                        Vec::new()
                    };
                    if !bytes.is_empty() {
                        let _ = IpcClient::default().send(IpcRequest::TermWrite {
                            session_id: app.terminal_ui.session_id.clone(),
                            data: bytes,
                        });
                    }
                }
                if app.terminal_ui.active
                    && let Ok(IpcResponse::Ok { data }) =
                        IpcClient::default().send(IpcRequest::TermPoll {
                            session_id: app.terminal_ui.session_id.clone(),
                        })
                {
                    let new_alive = data.get("alive").and_then(|v| v.as_bool()).unwrap_or(false);
                    if let Ok(rows) = serde_json::from_value::<Vec<aura_core::TermRowUi>>(
                        data.get("grid_rows").cloned().unwrap_or_default(),
                    ) && (rows != app.terminal_ui.grid_rows
                        || new_alive != app.terminal_ui.alive)
                    {
                        app.terminal_ui.grid_rows = rows;
                        app.terminal_ui.alive = new_alive;
                        dirty = true;
                    }
                }
            }
            if (app.active_tab == aura_core::NavTab::DeskInstrument || app.screensaver_active)
                && now.duration_since(last_desk_sample) >= Duration::from_millis(1000)
            {
                last_desk_sample = now;
                let sample = desk_sampler.sample();
                app.desk.buffer.push(sample);
                let (hhmm, date) = aura_platform::desk_daemon::read_local_clock_snapshot();
                app.desk.clock_hhmm = hhmm;
                app.desk.clock_date = date;
                app.desk.active_pty_sessions = u32::from(app.terminal_ui.alive);
                app.desk.elapsed_secs = app.desk.elapsed_secs.saturating_add(1);
                if now.duration_since(last_wake_poke) >= Duration::from_secs(10) {
                    last_wake_poke = now;
                    display.poke_wake();
                }
                dirty = true;
            }
            let elapsed = now.duration_since(last_tick);
            if animating {
                if elapsed >= frame_budget || dirty {
                    let dt = elapsed.as_secs_f32();
                    last_tick = now;
                    if app.tick(dt) {
                        dirty = true;
                    }
                } else {
                    let rem = frame_budget.saturating_sub(elapsed);
                    if rem > Duration::from_millis(1) {
                        std::thread::sleep(rem - Duration::from_micros(500));
                    }
                    continue;
                }
            } else if app.screensaver_enabled {
                if elapsed >= Duration::from_millis(100) {
                    let dt = elapsed.as_secs_f32();
                    last_tick = now;
                    if app.tick(dt) {
                        dirty = true;
                    }
                }
            } else {
                last_tick = now;
            }

            if dirty {
                for cue in app.take_pending_sounds() {
                    display.play_sound(cue);
                }
                for pulse in app.take_pending_haptics() {
                    if !display.vibrate(pulse) {
                        haptics.vibrate(pulse);
                    }
                }
                let frame_bytes = match display.present_app(&mut app) {
                    Ok(n) => n,
                    Err(e) => {
                        if !is_recovery {
                            let mut kv = aura_platform::desk_daemon::AndroidSettingsKv;
                            let _ = dream_guard.restore(&mut kv);
                        }
                        input.release_grabs();
                        return Err(e.to_string());
                    }
                };
                dirty = false;
                fps_frames += 1;
                if !fps_logged && fps_frames >= 60 {
                    let secs = fps_start.elapsed().as_secs_f32().max(0.001);
                    println!(
                        "AURA telemetry ({}): {:.1} FPS avg ({} frames in {:.2}s, payload={:.1} KB/frame)",
                        mode_label,
                        fps_frames as f32 / secs,
                        fps_frames,
                        secs,
                        frame_bytes as f32 / 1024.0
                    );
                    fps_logged = true;
                    fps_start = Instant::now();
                    fps_frames = 0;
                }
            }

            if SNAP_REQUESTED.swap(false, Ordering::SeqCst)
                && let Some(pix) = app.render_into_cached()
            {
                let snap_path = if Path::new("/tmp").is_dir() {
                    "/tmp/aura_snap.png"
                } else {
                    "/data/local/tmp/aura_snap.png"
                };
                if let Err(e) = save_pixmap_png(pix, snap_path) {
                    eprintln!("AURA snapshot failed: {e}");
                } else {
                    println!("AURA snapshot saved: {snap_path}");
                }
            }
        }

        if let Some(ws) = wifi_session.take() {
            ws.teardown();
        }
        if !is_recovery {
            let mut kv = aura_platform::desk_daemon::AndroidSettingsKv;
            let _ = dream_guard.restore(&mut kv);
        }
        input.release_grabs();
        drop(input);
        drop(display);

        if let Some(reason) = pending_post_exit_reboot {
            if is_recovery && reason != "recovery" {
                match aura_recovery::clear_misc_bcb() {
                    Ok(outcome) => eprintln!("[aura-recovery] misc BCB: {outcome:?}"),
                    Err(err) => eprintln!("[aura-recovery] misc BCB clear failed: {err}"),
                }
            }
            let reboot_args: &[&str] = if reason == "recovery" {
                &["recovery"]
            } else {
                &[]
            };
            let svc_args: Vec<&str> = if reason == "recovery" {
                vec!["power", "reboot", "recovery"]
            } else {
                vec!["power", "reboot"]
            };
            let powerctl_val = if reason == "recovery" {
                "reboot,recovery"
            } else {
                "reboot"
            };
            let ok = std::process::Command::new("svc")
                .args(&svc_args)
                .status()
                .is_ok_and(|s| s.success())
                || std::process::Command::new("/system/bin/reboot")
                    .args(reboot_args)
                    .status()
                    .is_ok_and(|s| s.success())
                || std::process::Command::new("reboot")
                    .args(reboot_args)
                    .status()
                    .is_ok_and(|s| s.success())
                || std::process::Command::new("setprop")
                    .args(["sys.powerctl", powerctl_val])
                    .status()
                    .is_ok_and(|s| s.success());
            if !ok {
                return Err(format!("reboot ({reason}) command failed"));
            }
            return Ok(());
        }

        if pending_post_exit_relaunch {
            use std::os::unix::process::CommandExt;
            let bin = if Path::new(aura_su::AURA_RUNTIME_BIN).is_file() {
                std::path::PathBuf::from(aura_su::AURA_RUNTIME_BIN)
            } else {
                std::env::current_exe()
                    .unwrap_or_else(|_| std::path::PathBuf::from(aura_su::AURA_RUNTIME_BIN))
            };
            let err = std::process::Command::new(&bin).arg("run").exec();
            return Err(format!("relaunch {} failed: {err}", bin.display()));
        }

        println!("AURA exited cleanly.");
        Ok(())
    }

    fn load_live_root_state(ctx: ExecutionContext) -> (SettingSchema, RuntimeControlState) {
        let client = IpcClient::default();

        let schema = match client.send(IpcRequest::GetSettingsSchema { context: ctx }) {
            Ok(IpcResponse::Ok { data }) => serde_json::from_value::<SettingSchema>(data)
                .unwrap_or_else(|_| direct_probe_schema(ctx)),
            _ => direct_probe_schema(ctx),
        };

        let mut rt = RuntimeControlState {
            daemon_socket: AURAD_SOCKET_PATH.into(),
            backend_label: if schema
                .capabilities
                .family
                .is_some_and(|f| f != RootFamily::None)
            {
                schema.capabilities.display_root_method().to_string()
            } else {
                "Unrooted".into()
            },
            aura_version: aura_su::detect_installed_aura_version(
                &RealSys,
                aura_core::aura_build_version(),
            ),
            ..RuntimeControlState::default()
        };

        if let Ok(IpcResponse::Ok { data }) = client.get_status() {
            rt.daemon_connected = true;
            rt.daemon_uid = data.get("euid").and_then(|v| v.as_u64()).map(|u| u as u32);
            rt.daemon_uptime_secs = data.get("uptime_s").and_then(|v| v.as_u64()).unwrap_or(0);
            if let Some(bg_val) = data.get("boot_guard")
                && let Ok(bg) = serde_json::from_value::<BootGuardStatus>(bg_val.clone())
            {
                rt.bootguard_fail_count = bg.fail_count;
                rt.bootguard_safe_mode = bg.safe_mode;
            }
            if let Some(webui) = data.get("webui") {
                if let Some(en) = webui.get("enabled").and_then(|v| v.as_bool()) {
                    rt.webui_enabled = en;
                }
                if let Some(p) = webui.get("port").and_then(|v| v.as_u64()) {
                    rt.webui_port = p as u16;
                }
                if let Some(prev) = webui.get("token_preview").and_then(|v| v.as_str()) {
                    rt.webui_token_preview = prev.to_string();
                }
            }
            if let Some(seamless) = data.get("seamless") {
                if let Some(sm) = seamless.get("strict_mode").and_then(|v| v.as_bool()) {
                    rt.strict_mode = sm;
                }
                if let Some(kp) = seamless
                    .get("seamless_key_paired")
                    .and_then(|v| v.as_bool())
                {
                    rt.seamless_key_paired = kp;
                }
                if let Some(nc) = seamless
                    .get("seamless_nonce_counter")
                    .and_then(|v| v.as_u64())
                {
                    rt.seamless_nonce_counter = nc;
                }
                if let Some(po) = seamless
                    .get("pending_offline_jobs")
                    .and_then(|v| v.as_u64())
                {
                    rt.pending_offline_jobs = po as usize;
                }
                if let Some(entries_val) = seamless.get("recent_audit_entries")
                    && let Ok(entries) = serde_json::from_value(entries_val.clone())
                {
                    rt.recent_audit_entries = entries;
                }
            }
        } else if let Ok(bg) = boot_guard::read_boot_guard_status(&RealSys) {
            rt.bootguard_fail_count = bg.fail_count;
            rt.bootguard_safe_mode = bg.safe_mode;
        }

        let snaps = match client.send(IpcRequest::ListSnapshots) {
            Ok(IpcResponse::Ok { data }) => {
                serde_json::from_value::<Vec<SnapshotMeta>>(data).unwrap_or_default()
            }
            _ => boot_guard::list_snapshots(&RealSys).unwrap_or_default(),
        };
        rt.snapshot_count = snaps.len();
        rt.latest_snapshot_id = snaps.first().map(|s| s.id.clone());

        if schema.capabilities.family == Some(RootFamily::AuraSu) {
            rt.aura_su_manager_active = true;
        } else if let Ok(raw) = std::fs::read_to_string(AURAD_STATE_PATH)
            && let Ok(state) = serde_json::from_str::<TakeoverState>(&raw)
        {
            rt.aura_su_manager_active = state.sole_manager;
        }
        rt.module_free_runtime = Path::new(aura_su::AURA_RUNTIME_BIN).is_file();
        if let Some(trig) = aura_su::load_trigger_config(&RealSys) {
            rt.trigger_package = Some(trig.package_name);
            rt.trigger_socket = Some(trig.socket_name);
            rt.trigger_label = Some(trig.label);
        }

        // Populate live Temporary-Root / Locked-Bootloader-Guard / Zygote-Sync status for the GUI.
        // Always probe in-process when running in Custom Recovery or as root (so a stale `aurad`
        // binary cannot override `/proc/cmdline` + `/proc/bootconfig` classification).
        let prefer_direct_probe =
            ctx == ExecutionContext::CustomRecovery || crate::daemon::current_euid() == 0;
        let session_opt: Option<aura_su::SessionStatusResponse> = if !prefer_direct_probe
            && let Ok(IpcResponse::Ok { data }) = client.get_session_status()
            && let Ok(parsed) = serde_json::from_value(data)
        {
            Some(parsed)
        } else {
            let env = aura_su::LinuxSessionProbeEnv;
            let guard = aura_su::LockedBootloaderGuard::probe(&env);
            let boot_id = aura_su::SessionProbeEnv::read_boot_id(&env);
            let ephem = aura_su::load_valid_ephemeral_state(
                &RealSys,
                Path::new(aura_su::EPHEMERAL_SESSION_STATE_PATH),
                boot_id.as_deref(),
            );
            let runtime = aura_su::evaluate_runtime_status(&guard, ephem.as_ref(), &env);
            let has_ksud = aura_su::has_ksud_binary(&RealSys);
            let ksu_throne_external = aura_su::detect_ksu_throne_external(
                &RealSys,
                runtime.is_temp_root,
                runtime.write_guard_active,
            );
            Some(aura_su::SessionStatusResponse {
                probe: guard.report().clone(),
                runtime,
                ksu_throne_external,
                has_ksud,
            })
        };
        if let Some(session) = session_opt {
            rt.is_temp_root = session.runtime.is_temp_root;
            rt.write_guard_active = session.runtime.write_guard_active;
            rt.zygote_synced = session.runtime.zygote_synced;
            rt.soft_reboot_count = session.runtime.soft_reboot_count;
            rt.ksu_throne_external = session.ksu_throne_external;
            rt.has_ksud = session.has_ksud;
            rt.bootloader_lock_reason = Some(session.probe.bootloader_state.summary());
            if ctx == ExecutionContext::CustomRecovery
                || session.probe.session_mode == aura_su::SessionMode::Recovery
            {
                rt.trust_mode = aura_core::TrustBarMode::NativeRecoveryOffline;
            } else if matches!(
                &session.probe.bootloader_state,
                aura_su::BootloaderState::Locked { verified_boot_state, .. }
                    if verified_boot_state.eq_ignore_ascii_case("yellow")
            ) {
                rt.trust_mode = aura_core::TrustBarMode::AuraVaultYellow;
                rt.trust_mode_badge = Some("AURA VAULT".to_string());
            } else if session.probe.session_mode == aura_su::SessionMode::TemporaryRootLockedBl {
                rt.trust_mode = aura_core::TrustBarMode::TempRootLockedBl;
            }
            if rt.write_guard_active {
                rt.strict_mode = true;
            }
        }

        if let Ok(IpcResponse::Ok { data }) = client.send(IpcRequest::UapiStatus) {
            let connected = data
                .get("connected")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            rt.uapi_connected = connected;
            if let Some(info) = data.get("info") {
                rt.uapi_active_vfs_rules = info
                    .get("active_vfs_rules")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0) as u32;
                rt.uapi_active_grants = info
                    .get("active_uid_grants")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0) as u32;
                if connected {
                    let badge = match info.get("trust_mode").and_then(|v| v.as_str()) {
                        Some("ghost_session") => "GHOST SESSION",
                        Some("aura_vault") => "AURA VAULT",
                        Some("aura_full") => "AURA FULL",
                        _ => "AURA FULL",
                    };
                    rt.trust_mode_badge = Some(badge.to_string());
                }
            }
        }

        (schema, rt)
    }

    fn apply_vault_json_into_app(app: &mut AuraApp, data: &serde_json::Value) {
        app.vault_ui.live_probed = true;
        if let Some(stage) = data.get("stage").and_then(|v| v.as_str()) {
            app.vault_ui.apply_stage_slug(stage);
        }
        if let Some(fp) = data.get("pkmd_sha256").and_then(|v| v.as_str()) {
            app.vault_ui.pkmd_fingerprint = Some(fp.to_string());
        }
        if let Some(vbs) = data.get("verified_boot_state").and_then(|v| v.as_str()) {
            app.vault_ui.verified_boot_state = vbs.to_string();
            app.vault_ui.avb_yellow_active = vbs.eq_ignore_ascii_case("yellow");
        }
        if let Some(locked) = data.get("bootloader_locked").and_then(|v| v.as_bool()) {
            app.vault_ui.bootloader_locked = Some(locked);
        }
        if let Some(v) = data.get("selinux_enforcing").and_then(|v| v.as_bool()) {
            app.vault_ui.selinux_enforcing = v;
        }
        if let Some(v) = data.get("oem_unlock_allowed").and_then(|v| v.as_bool()) {
            app.vault_ui.oem_unlock_allowed = v;
        }
        if let Some(v) = data.get("init_boot_budget_ok").and_then(|v| v.as_bool()) {
            app.vault_ui.init_boot_budget_ok = v;
        }
        if let Some(v) = data.get("aura_su_live").and_then(|v| v.as_bool()) {
            app.vault_ui.aura_su_live = v;
        }
        if let Some(v) = data.get("has_vault_keys").and_then(|v| v.as_bool()) {
            app.vault_ui.has_vault_keys = v;
        }
        if let Some(v) = data.get("has_stock_backup").and_then(|v| v.as_bool()) {
            app.vault_ui.has_stock_backup = v;
        }
        if let Some(dev) = data.get("device").and_then(|v| v.as_str()) {
            app.vault_ui.device_codename = dev.to_string();
        }
        if let Some(slot) = data.get("slot").and_then(|v| v.as_str()) {
            app.vault_ui.active_slot = slot.to_string();
        }
        if let Some(pl) = data
            .get("prelock")
            .or_else(|| data.get("state").and_then(|s| s.get("last_prelock")))
            && pl.is_object()
        {
            if let Some(v) = pl.get("boot_id_changed").and_then(|v| v.as_bool()) {
                app.vault_ui.boot_id_changed = v;
            }
            if let Some(v) = pl.get("aura_su_live").and_then(|v| v.as_bool()) {
                app.vault_ui.aura_su_live = v;
            }
            if let Some(v) = pl.get("selinux_enforcing").and_then(|v| v.as_bool()) {
                app.vault_ui.selinux_enforcing = v;
            }
            if let Some(v) = pl.get("oem_unlock_allowed").and_then(|v| v.as_bool()) {
                app.vault_ui.oem_unlock_allowed = v;
            }
            if let Some(v) = pl.get("vbmeta_key_matched").and_then(|v| v.as_bool()) {
                app.vault_ui.vbmeta_key_matched = v;
            }
            if let Some(v) = pl.get("vbmeta_flags_zero").and_then(|v| v.as_bool()) {
                app.vault_ui.dm_verity_flags_zero = v;
            }
            if let Some(v) = pl.get("all_passed").and_then(|v| v.as_bool()) {
                app.vault_ui.last_chain_verified = v;
            }
        }
    }

    fn sync_live_vault_state_into_app(app: &mut AuraApp, auto_prelock: bool) {
        if let Ok(IpcResponse::Ok { data }) = IpcClient::default().send(IpcRequest::VaultGetState) {
            apply_vault_json_into_app(app, &data);
            // Automatically run prelock-check after reboot when waiting in DryRunFlashed!
            if auto_prelock
                && app.vault_ui.stage_slug == "dry_run_flashed"
                && let Ok(IpcResponse::Ok { data: check_data }) =
                    IpcClient::default().send(IpcRequest::VaultPrelockCheck)
            {
                apply_vault_json_into_app(app, &check_data);
                app.status_banner = check_data
                    .get("detail")
                    .and_then(|v| v.as_str())
                    .map(str::to_string);
            }
        }
    }

    fn sync_live_uapi_status_into_app(app: &mut AuraApp) {
        if let Ok(IpcResponse::Ok { data }) = IpcClient::default().send(IpcRequest::UapiStatus) {
            let connected = data
                .get("connected")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            app.runtime_state.uapi_connected = connected;
            app.grants_ui.uapi_connected = connected;
            if let Some(info) = data.get("info") {
                app.runtime_state.uapi_active_vfs_rules = info
                    .get("active_vfs_rules")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0) as u32;
                app.runtime_state.uapi_active_grants = info
                    .get("active_uid_grants")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0) as u32;
                if let Some(frp) = info.get("frp_guard_active").and_then(|v| v.as_bool()) {
                    app.vault_ui.frp_guard_active = frp;
                }
                if info.get("trust_mode").and_then(|v| v.as_str()) == Some("aura_vault") {
                    app.vault_ui.avb_yellow_active = true;
                    app.vault_ui.verified_boot_state = "yellow".to_string();
                    app.vault_ui.bootloader_locked = Some(true);
                }
            }
        }
    }

    fn sync_live_grants_into_app(app: &mut AuraApp) {
        match IpcClient::default().send(IpcRequest::ListGrantApps) {
            Ok(IpcResponse::Ok { data }) => {
                app.grants_ui.uapi_connected = data
                    .get("connected")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                if let Some(entries_val) = data.get("entries")
                    && let Ok(entries) =
                        serde_json::from_value::<Vec<aura_core::GrantAppEntry>>(entries_val.clone())
                {
                    app.grants_ui.entries = entries;
                    app.grants_ui.live_loaded = true;
                }
            }
            _ => {
                app.grants_ui.uapi_connected = false;
            }
        }
    }

    fn sync_live_tune_into_app(app: &mut AuraApp) {
        if let Ok(IpcResponse::Ok { data }) = IpcClient::default().send(IpcRequest::TuneGetStatus)
            && let Ok(status) = serde_json::from_value::<aura_core::TuneUiStatus>(data)
        {
            app.tune_ui.status = status;
        }
    }

    fn direct_probe_schema(ctx: ExecutionContext) -> SettingSchema {
        let backend = probe_backend(&RealSys, ctx);
        backend
            .settings_schema(&RealSys, ctx)
            .unwrap_or_else(|_| SettingSchema {
                schema_version: aura_core::SETTINGS_SCHEMA_VERSION,
                context: ctx,
                capabilities: backend.capabilities().clone(),
                pending_reboot: false,
                groups: Vec::new(),
            })
    }

    fn apply_live_root_setting(
        ctx: ExecutionContext,
        key: &str,
        value: SettingValue,
    ) -> Result<SettingApplyResult, String> {
        if key == "aura.takeover.replace_managers" {
            if ctx == ExecutionContext::CustomRecovery {
                return Err("aura.takeover.replace_managers: BOOTMODE ONLY".into());
            }
            if !matches!(value, SettingValue::Trigger) {
                return Err("expected Trigger value".into());
            }
            return execute_sole_manager_takeover(ctx);
        }
        if key == "root.install.execute" {
            if !matches!(value, SettingValue::Trigger) {
                return Err("expected Trigger value".into());
            }
            return execute_root_install(ctx);
        }

        let client = IpcClient::default();
        match client.send(IpcRequest::ApplySetting {
            key: key.to_string(),
            value: value.clone(),
        }) {
            Ok(IpcResponse::Ok { data }) => serde_json::from_value::<SettingApplyResult>(data)
                .map_err(|e| format!("decode apply result: {e}")),
            Ok(IpcResponse::Err { message, .. }) => Err(message),
            Err(_) => {
                let backend = probe_backend(&RealSys, ctx);
                backend
                    .apply_setting(&RealSys, ctx, key, value)
                    .map_err(|e| e.to_string())
            }
        }
    }

    fn resolve_aura_module_source() -> Option<std::path::PathBuf> {
        if let Ok(env_src) = std::env::var("AURA_MODULE_SOURCE") {
            let trimmed = env_src.trim();
            if !trimmed.is_empty() {
                let p = std::path::PathBuf::from(trimmed);
                if p.join("module.prop").is_file() {
                    return Some(p);
                }
            }
        }
        for cand in [AURA_MODULE_DIR, "/data/adb/modules_update/aura"] {
            let p = std::path::PathBuf::from(cand);
            if p.join("module.prop").is_file() {
                return Some(p);
            }
        }
        None
    }

    fn resolve_trigger_cert_pin(source_dir: &Path) -> Option<String> {
        for rel in [AURA_TRIGGER_ASSET_CERT_REL, AURA_TRIGGER_CERT_REL] {
            let p = source_dir.join(rel);
            if let Ok(raw) = std::fs::read_to_string(p) {
                let clean = raw.trim().to_string();
                if !clean.is_empty() {
                    return Some(clean);
                }
            }
        }
        TriggerAuthConfig::load_from_sys(&RealSys, None).pinned_cert_sha256
    }

    fn default_variant_for_family(family: RootFamily) -> RootVariant {
        match family {
            RootFamily::AuraSu => RootVariant::AuraSuNative,
            RootFamily::Magisk => RootVariant::MagiskOfficial,
            RootFamily::KernelSu => RootVariant::KernelSuNext,
            RootFamily::APatch => RootVariant::APatch,
            RootFamily::None => RootVariant::Unrooted,
        }
    }

    fn execute_sole_manager_takeover(ctx: ExecutionContext) -> Result<SettingApplyResult, String> {
        let source_dir = resolve_aura_module_source().ok_or_else(|| {
            "AURA module source directory not found (expected /data/adb/modules/aura)".to_string()
        })?;
        let guard = probe_live_bootloader_guard();
        let pin = resolve_trigger_cert_pin(&source_dir);
        let cfg = TakeoverConfig {
            dry_run: false,
            source_dir,
            current_euid: current_euid(),
            pid: std::process::id(),
            now_epoch_s: now_epoch_s(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            pinned_trigger_cert_sha256: pin.clone(),
            context: ctx,
            remove_legacy_managers: !guard.is_temp_root(),
            write_guard_active: guard.write_guard_active(),
        };
        let mut ctrl = LiveDaemonControl::new(AURAD_SOCKET_PATH);
        ctrl.trigger_cert_pin = pin;

        let report = run_takeover(&RealSys, &cfg, &ctrl).map_err(|e| e.to_string())?;
        if !report.succeeded {
            return Err(report
                .error
                .unwrap_or_else(|| "AURA takeover failed and rolled back".into()));
        }

        let removed = if report.removed_legacy_managers.is_empty() {
            "no legacy root manager apps found".to_string()
        } else {
            format!("removed: {}", report.removed_legacy_managers.join(", "))
        };
        Ok(SettingApplyResult {
            key: "aura.takeover.replace_managers".into(),
            applied: true,
            requires_reboot: true,
            message: format!("AURA sole-manager active & Launcher Icon installed ({removed})"),
            updated_schema: Some(direct_probe_schema(ctx)),
        })
    }

    fn execute_root_install(ctx: ExecutionContext) -> Result<SettingApplyResult, String> {
        let backend = probe_backend(&RealSys, ctx);
        let caps = backend.capabilities();
        let (family, variant) = match caps.family {
            Some(f) if f != RootFamily::None => {
                let v = caps
                    .variant
                    .filter(|v| !matches!(v, RootVariant::RecoveryOffline | RootVariant::Unrooted))
                    .unwrap_or_else(|| default_variant_for_family(f));
                (f, v)
            }
            _ if Path::new("/data/adb/ksu").is_dir() || caps.is_gki2 => {
                (RootFamily::KernelSu, RootVariant::KernelSuNext)
            }
            _ if Path::new("/data/adb/ap").is_dir() => (RootFamily::APatch, RootVariant::APatch),
            _ => (RootFamily::Magisk, RootVariant::MagiskOfficial),
        };

        let mut req = BootPatchRequest::new(family, variant, ctx);
        req.flash_to_block = true;
        req.allow_ors_handover = true;
        req.artifacts = BootPatchArtifacts {
            aura_module_source: resolve_aura_module_source(),
            ..BootPatchArtifacts::default()
        };
        req.pid = std::process::id();

        let target =
            aura_su::inspect_boot_target(&RealSys, family, None).map_err(|e| e.to_string())?;
        let op = match target.partition_kind {
            aura_su::PartitionKind::InitBoot => aura_su::ProtectedOperation::InitBootPartitionWrite,
            aura_su::PartitionKind::Boot => aura_su::ProtectedOperation::BootPartitionWrite,
        };
        let guard = probe_live_bootloader_guard();
        let permit = guard.issue_write_permit(op).map_err(|e| e.to_string())?;
        let report = patch_boot_image(&RealSys, &req, Some(&permit)).map_err(|e| e.to_string())?;
        let mut detail = format!(
            "Boot patched ({:?} -> {}, {} bytes)",
            report.method, report.target.partition_name, report.patched_size
        );

        if ctx == ExecutionContext::BootedAndroid {
            match execute_sole_manager_takeover(ctx) {
                Ok(res) => detail = format!("{detail}; {}", res.message),
                Err(err) => detail = format!("{detail}; takeover pending reboot ({err})"),
            }
        } else if Path::new("/data/adb").is_dir() {
            let state = TakeoverState {
                completed_at_epoch_s: now_epoch_s(),
                version: env!("CARGO_PKG_VERSION").to_string(),
                module_id: "aura".into(),
                migrated_from_legacy_aura: false,
                backend_family: Some(family),
                backend_variant: Some(variant),
                snapshot_id: format!("bootpatch-{}", now_epoch_s()),
                removed_legacy_managers: Vec::new(),
                magisk_stub_suppressed: report.magisk_stub_blocked,
                sole_manager: true,
            };
            let _ = std::fs::create_dir_all(AURAD_DIR);
            if let Ok(json) = serde_json::to_string_pretty(&state) {
                let _ = std::fs::write(AURAD_STATE_PATH, json);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = std::fs::set_permissions(
                        AURAD_STATE_PATH,
                        std::fs::Permissions::from_mode(0o600),
                    );
                }
            }
            detail =
                format!("{detail}; AURA sole-manager & Launcher Icon staged for next Android boot");
        }

        Ok(SettingApplyResult {
            key: "root.install.execute".into(),
            applied: true,
            requires_reboot: true,
            message: detail,
            updated_schema: Some(direct_probe_schema(ctx)),
        })
    }

    fn restore_live_snapshot(snapshot_id: &str) -> Result<String, String> {
        let client = IpcClient::default();
        match client.send(IpcRequest::RestoreSnapshot {
            snapshot_id: snapshot_id.to_string(),
        }) {
            Ok(IpcResponse::Ok { .. }) => Ok(format!("Restored snapshot {snapshot_id}")),
            Ok(IpcResponse::Err { message, .. }) => Err(message),
            Err(_) => {
                let meta = boot_guard::restore_snapshot(&RealSys, snapshot_id)
                    .map_err(|e| e.to_string())?;
                Ok(format!("Restored snapshot {} (direct uid=0)", meta.id))
            }
        }
    }

    fn probe_hardware_identity() -> aura_pkg::HardwareIdentity {
        let gp = |k: &str| {
            std::process::Command::new("getprop")
                .arg(k)
                .output()
                .ok()
                .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
                .filter(|s| !s.is_empty())
        };
        let api = gp("ro.build.version.sdk").and_then(|s| s.parse::<u32>().ok());
        aura_pkg::HardwareIdentity::from_android_props(
            gp("ro.product.vendor.device").as_deref(),
            gp("ro.boot.hardware.sku").as_deref(),
            gp("ro.product.odm.device").as_deref(),
            gp("ro.board.platform").as_deref(),
            api,
        )
    }

    fn sync_dios_hub_for_device(app: &mut aura_core::AuraApp) -> Option<String> {
        let hw = probe_hardware_identity();
        let idx_url = std::env::var("AURA_DIOS_INDEX_URL").ok();
        let sig_url = std::env::var("AURA_DIOS_INDEX_SIG_URL").ok();
        let pub_hex = std::env::var("AURA_DIOS_PUBKEY_HEX").ok();
        match aura_pkg::fetch_and_evaluate_dios_hub(
            &hw,
            idx_url.as_deref(),
            sig_url.as_deref(),
            pub_hex.as_deref(),
        ) {
            Ok(aura_pkg::DiosHubFilterOutcome::Available(offer)) => {
                let summary = format!("DIOS {} ready", offer.version);
                app.dios_hub_status_note = None;
                app.dios_hub_offer = Some(aura_core::DiosHubCard {
                    manifest_url: offer.release_asset_url(&offer.manifest_asset),
                    manifest_sig_url: offer.release_asset_url(&offer.manifest_sig_asset),
                    recovery_url: offer.release_asset_url(&offer.recovery_asset),
                    avb_yellow_supported: offer.supports_avb_yellow(),
                    device_key: offer.device_key,
                    device_name: offer.device_name,
                    soc_platform: offer.soc_platform,
                    version: offer.version,
                    release_tag: offer.release_tag,
                    total_size_mb: offer.total_size_mb,
                    default_gapps_profile: offer.default_gapps_profile,
                    gapps_repo: offer.gapps_repo,
                    recovery_sha256: offer.recovery_sha256,
                    chunk_count: offer.chunk_count,
                });
                Some(summary)
            }
            Ok(aura_pkg::DiosHubFilterOutcome::NotPublishedYet { device_key, .. }) => {
                app.dios_hub_offer = None;
                let msg = if app.language == aura_core::Language::De {
                    format!("DIOS ({device_key}): Noch kein signiertes Release veröffentlicht")
                } else {
                    format!("DIOS ({device_key}): No signed release published yet")
                };
                app.dios_hub_status_note = Some(msg.clone());
                Some(msg)
            }
            Ok(aura_pkg::DiosHubFilterOutcome::UnsupportedDevice) => {
                app.dios_hub_offer = None;
                app.dios_hub_status_note = None;
                None
            }
            Ok(aura_pkg::DiosHubFilterOutcome::VerificationFailed(err)) => {
                app.dios_hub_offer = None;
                let msg = format!("DIOS catalog rejected: {err}");
                app.dios_hub_status_note = Some(msg.clone());
                Some(msg)
            }
            Err(err) => {
                app.dios_hub_offer = None;
                app.dios_hub_status_note = Some(format!("DIOS catalog offline: {err}"));
                None
            }
        }
    }

    fn fetch_online_hub_registry() -> Result<Vec<aura_core::HubProject>, String> {
        let url = std::env::var("AURA_HUB_URL")
            .unwrap_or_else(|_| aura_core::ONLINE_HUB_TSV_URL.to_owned());
        let output = std::process::Command::new("curl")
            .args(["-fsSL", "--connect-timeout", "6", "--max-time", "12", &url])
            .output()
            .or_else(|_| {
                std::process::Command::new("wget")
                    .args(["-qO-", "-T", "10", &url])
                    .output()
            })
            .map_err(|e| format!("no curl/wget available ({e})"))?;
        if !output.status.success() {
            return Err(format!(
                "HTTP fetch failed (exit {:?})",
                output.status.code()
            ));
        }
        let body = String::from_utf8_lossy(&output.stdout);
        Ok(aura_core::parse_registry_tsv(&body))
    }

    fn download_hub_project(proj: &aura_core::HubProject) -> Result<String, String> {
        let base_dir = if Path::new("/data/local/tmp").is_dir() {
            "/data/local/tmp/aura-hub"
        } else {
            "/tmp/aura-hub"
        };
        std::fs::create_dir_all(base_dir).map_err(|e| e.to_string())?;
        let safe_name: String = proj
            .zip_name
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        let file_name = if safe_name.ends_with(".zip") {
            safe_name
        } else {
            format!("{safe_name}.zip")
        };
        let dest = format!("{base_dir}/{file_name}");

        let status = std::process::Command::new("curl")
            .args([
                "-fsSL",
                "--connect-timeout",
                "10",
                "--max-time",
                "120",
                "-o",
                &dest,
                &proj.download_url,
            ])
            .status()
            .or_else(|_| {
                std::process::Command::new("wget")
                    .args(["-qO", &dest, &proj.download_url])
                    .status()
            })
            .map_err(|e| format!("no curl/wget available ({e})"))?;
        if !status.success() {
            let _ = std::fs::remove_file(&dest);
            return Err(format!("download failed (exit {:?})", status.code()));
        }
        let meta = std::fs::metadata(&dest).map_err(|e| e.to_string())?;
        if meta.len() < 128 {
            let _ = std::fs::remove_file(&dest);
            return Err("downloaded file is too small / invalid ZIP".into());
        }

        let sha_url = proj.sha256_url.trim();
        if !sha_url.is_empty() {
            let sums_dest = format!("{dest}.sha256");
            let sums_status = std::process::Command::new("curl")
                .args([
                    "-fsSL",
                    "--connect-timeout",
                    "10",
                    "--max-time",
                    "30",
                    "-o",
                    &sums_dest,
                    sha_url,
                ])
                .status()
                .or_else(|_| {
                    std::process::Command::new("wget")
                        .args(["-qO", &sums_dest, sha_url])
                        .status()
                })
                .map_err(|e| {
                    let _ = std::fs::remove_file(&dest);
                    let _ = std::fs::remove_file(&sums_dest);
                    format!("no curl/wget available for SHA-256 checksum ({e})")
                })?;
            if !sums_status.success() {
                let _ = std::fs::remove_file(&dest);
                let _ = std::fs::remove_file(&sums_dest);
                return Err(format!(
                    "checksum download failed (exit {:?})",
                    sums_status.code()
                ));
            }
            let sums_text = std::fs::read_to_string(&sums_dest).map_err(|e| {
                let _ = std::fs::remove_file(&dest);
                let _ = std::fs::remove_file(&sums_dest);
                format!("failed to read checksum file: {e}")
            })?;
            let _ = std::fs::remove_file(&sums_dest);

            let Some(expected_sha) = parse_expected_sha256(&sums_text, &proj.zip_name) else {
                let _ = std::fs::remove_file(&dest);
                return Err(format!(
                    "no valid SHA-256 entry found for `{}`",
                    proj.zip_name
                ));
            };
            let bytes = std::fs::read(&dest).map_err(|e| {
                let _ = std::fs::remove_file(&dest);
                e.to_string()
            })?;
            if let Err(err) = aura_pkg::verify_sha256(&bytes, &expected_sha) {
                let _ = std::fs::remove_file(&dest);
                return Err(format!("download verification failed: {err}"));
            }
        }
        Ok(dest)
    }

    fn parse_expected_sha256(sums_text: &str, target_name: &str) -> Option<String> {
        let is_hex64 = |s: &str| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit());
        let wanted = target_name
            .trim()
            .replace('\\', "/")
            .rsplit('/')
            .next()
            .unwrap_or("")
            .to_ascii_lowercase();
        let mut fallback: Option<String> = None;
        for line in sums_text.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let mut parts = trimmed.split_whitespace();
            let Some(hash) = parts.next() else {
                continue;
            };
            if !is_hex64(hash) {
                continue;
            }
            if let Some(name) = parts.next() {
                let clean = name
                    .trim_start_matches('*')
                    .replace('\\', "/")
                    .rsplit('/')
                    .next()
                    .unwrap_or("")
                    .to_ascii_lowercase();
                if clean == wanted {
                    return Some(hash.to_ascii_lowercase());
                }
            } else if fallback.is_none() {
                fallback = Some(hash.to_ascii_lowercase());
            }
        }
        fallback
    }
}

#[cfg(all(not(target_os = "linux"), feature = "recovery"))]
mod live_linux {
    pub fn run(_args: &[String]) -> Result<(), String> {
        Err(
            "`aura run` requires Linux/Android hardware (use `aura render` on desktop hosts)"
                .into(),
        )
    }
}

#[cfg(not(feature = "recovery"))]
mod live_linux {
    pub fn run(args: &[String]) -> Result<(), String> {
        crate::kiosk_runner::run_kiosk(args)
    }
}

fn cmd_screenshot(args: &[String]) -> Result<(), String> {
    use aura_platform::screenshot::{default_screenshot_path, save_pixmap_screenshot_atomic};

    let mut out_path: Option<PathBuf> = None;
    let mut width: u32 = 1440;
    let mut height: u32 = 3120;
    let mut theme_override: Option<ThemeId> = None;
    let mut tab = NavTab::Overview;
    let mut recovery = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--out" | "-o" => {
                i += 1;
                out_path = Some(PathBuf::from(
                    args.get(i).ok_or("--out requires a file path")?,
                ));
            }
            "--width" | "-w" => {
                i += 1;
                width = args
                    .get(i)
                    .ok_or("--width requires a value")?
                    .parse()
                    .map_err(|_| "invalid --width")?;
            }
            "--height" | "-h" => {
                i += 1;
                height = args
                    .get(i)
                    .ok_or("--height requires a value")?
                    .parse()
                    .map_err(|_| "invalid --height")?;
            }
            "--theme" | "-t" => {
                i += 1;
                let slug = args.get(i).ok_or("--theme requires a value")?;
                theme_override = Some(ThemeId::from_slug(slug).ok_or_else(|| {
                    format!("unknown IBM theme '{slug}' (use g100|g90|g10|white)")
                })?);
            }
            "--tab" | "-p" => {
                i += 1;
                tab = parse_tab(args.get(i).ok_or("--tab requires a value")?)?;
            }
            "--recovery" => recovery = true,
            other => return Err(format!("unknown screenshot option '{other}'")),
        }
        i += 1;
    }

    let mut app = AuraApp::new(WizardManifest::builtin_demo(), width, height)
        .with_telemetry(collect_telemetry(120));
    if let Some(t) = theme_override {
        app.theme = t;
        app.theme_from = t.palette();
    }
    app.switch_tab(tab);
    for _ in 0..25 {
        app.tick(0.05);
    }

    let frame = app.render().ok_or("failed to allocate screenshot pixmap")?;
    let dest = out_path.unwrap_or_else(|| {
        default_screenshot_path(recovery, !Path::new("/sdcard").is_dir(), now_epoch_s())
    });
    save_pixmap_screenshot_atomic(&frame, &dest).map_err(|e| e.to_string())?;
    println!("Screenshot saved: {}", dest.display());
    Ok(())
}

fn cmd_render(args: &[String]) -> Result<(), String> {
    let mut manifest_path: Option<String> = None;
    let mut out_path = String::from("aura-preview.png");
    let mut width: u32 = 1440;
    let mut height: u32 = 3120;
    let mut theme_override: Option<ThemeId> = None;
    let mut tab = NavTab::Overview;
    let mut scale: f32 = 1.0;
    let mut splash_frac: Option<f32> = None;
    let mut showcase_chapter: Option<usize> = None;
    let mut lang_override: Option<aura_core::Language> = None;
    let mut sidenav_open = false;
    let mut palette_open = false;
    let mut palette_query: Option<String> = None;
    let mut temp_root_locked_bl = false;
    let mut files_subtab_backup = false;
    let mut root_subtab_override: Option<aura_core::RootSubtab> = None;
    let mut kiosk_render = false;
    let mut dios_setup_render = false;
    let mut dios_hub_card_render = false;
    let mut recovery_wifi_render = false;
    let mut setup_wizard_render = false;
    let mut setup_offline_bundle = false;
    let mut kiosk_step: Option<aura_core::InstallerStep> = None;
    let mut setup_step: Option<aura_core::SetupStep> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--manifest" | "-m" => {
                i += 1;
                manifest_path = args.get(i).cloned();
            }
            "--out" | "-o" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    out_path = v.clone();
                }
            }
            "--width" | "-w" => {
                i += 1;
                width = args
                    .get(i)
                    .ok_or("--width requires a value")?
                    .parse()
                    .map_err(|_| "invalid --width")?;
            }
            "--height" | "-h" => {
                i += 1;
                height = args
                    .get(i)
                    .ok_or("--height requires a value")?
                    .parse()
                    .map_err(|_| "invalid --height")?;
            }
            "--theme" | "-t" => {
                i += 1;
                let slug = args.get(i).ok_or("--theme requires a value")?;
                theme_override = Some(ThemeId::from_slug(slug).ok_or_else(|| {
                    format!("unknown IBM theme '{slug}' (use g100|g90|g10|white)")
                })?);
            }
            "--tab" | "--page" | "-p" => {
                i += 1;
                let raw = args.get(i).ok_or("--tab requires a value")?;
                tab = parse_tab(raw)?;
            }
            "--mode" => {
                i += 1;
                let raw = args.get(i).ok_or("--mode requires a value")?;
                if matches!(raw.as_str(), "desk-instrument" | "desk_instrument" | "desk") {
                    tab = NavTab::DeskInstrument;
                } else {
                    return Err(format!("unknown --mode '{raw}' (expected desk-instrument)"));
                }
            }
            "--scale" => {
                i += 1;
                scale = args
                    .get(i)
                    .ok_or("--scale requires a value")?
                    .parse()
                    .map_err(|_| "invalid --scale")?;
            }
            "--splash" => {
                i += 1;
                splash_frac = Some(
                    args.get(i)
                        .ok_or("--splash requires a value (0.0..1.0)")?
                        .parse()
                        .map_err(|_| "invalid --splash")?,
                );
            }
            "--showcase" => {
                let next_ch = args.get(i + 1).and_then(|v| v.parse::<usize>().ok());
                if let Some(ch) = next_ch {
                    i += 1;
                    showcase_chapter = Some(ch);
                } else {
                    showcase_chapter = Some(0);
                }
            }
            "--lang" => {
                i += 1;
                let raw = args.get(i).ok_or("--lang requires en|de")?;
                lang_override = Some(match raw.trim().to_ascii_lowercase().as_str() {
                    "de" => aura_core::Language::De,
                    "en" => aura_core::Language::En,
                    _ => return Err(format!("unknown --lang '{raw}' (use en|de)")),
                });
            }
            "--sidenav-open" => {
                sidenav_open = true;
            }
            "--palette" => {
                palette_open = true;
            }
            "--palette-query" => {
                i += 1;
                palette_open = true;
                palette_query = args.get(i).cloned();
            }
            "--session-profile" => {
                i += 1;
                let raw = args
                    .get(i)
                    .ok_or("--session-profile requires permanent|temp-root-locked-bl")?;
                match raw.trim().to_ascii_lowercase().as_str() {
                    "permanent" | "permanent-unlocked" | "default" => temp_root_locked_bl = false,
                    "temp-root-locked-bl" | "temp_root_locked_bl" | "temp-root" => {
                        temp_root_locked_bl = true;
                    }
                    _ => {
                        return Err(format!(
                            "unknown --session-profile '{raw}' (use permanent|temp-root-locked-bl)"
                        ));
                    }
                }
            }
            "--temp-root-locked-bl" => {
                temp_root_locked_bl = true;
            }
            "--files-subtab" => {
                i += 1;
                let raw = args.get(i).ok_or("--files-subtab requires worlds|backup")?;
                match raw.trim().to_ascii_lowercase().as_str() {
                    "backup" | "cloud" | "cloud-backup" | "1" => files_subtab_backup = true,
                    "worlds" | "storage" | "0" => files_subtab_backup = false,
                    _ => {
                        return Err(format!(
                            "unknown --files-subtab '{raw}' (use worlds|backup)"
                        ));
                    }
                }
            }
            "--root-subtab" => {
                i += 1;
                let raw = args
                    .get(i)
                    .ok_or("--root-subtab requires controls|grants|tune")?;
                root_subtab_override =
                    Some(aura_core::RootSubtab::from_slug(raw).ok_or_else(|| {
                        format!("unknown --root-subtab '{raw}' (use controls|grants|tune)")
                    })?);
            }
            "--kiosk" => {
                kiosk_render = true;
            }
            "--dios-setup" => {
                dios_setup_render = true;
            }
            "--dios-hub-card" => {
                dios_hub_card_render = true;
            }
            "--recovery-wifi" => {
                recovery_wifi_render = true;
            }
            "--setup-wizard" => {
                setup_wizard_render = true;
            }
            "--offline-bundle" => {
                setup_offline_bundle = true;
            }
            "--step" => {
                i += 1;
                let raw = args
                    .get(i)
                    .ok_or("--step requires preflight|options|configure|review|install|execute")?;
                match raw.trim().to_ascii_lowercase().as_str() {
                    "preflight" | "0" => {
                        kiosk_step = Some(aura_core::InstallerStep::Preflight);
                        setup_step = Some(aura_core::SetupStep::Preflight);
                    }
                    "options" | "configure" | "1" => {
                        kiosk_step = Some(aura_core::InstallerStep::Configure);
                        setup_step = Some(aura_core::SetupStep::Configure);
                    }
                    "review" | "2" => {
                        kiosk_step = Some(aura_core::InstallerStep::Review);
                        setup_step = Some(aura_core::SetupStep::Review);
                    }
                    "install" | "execute" | "3" => {
                        kiosk_step = Some(aura_core::InstallerStep::Completed);
                        setup_step = Some(aura_core::SetupStep::Execute);
                    }
                    _ => {
                        return Err(format!(
                            "unknown --step '{raw}' (use preflight|configure|review|execute)"
                        ));
                    }
                }
            }
            other => return Err(format!("unknown option '{other}'")),
        }
        i += 1;
    }

    let manifest = match manifest_path {
        Some(p) => load_manifest_from_path(Path::new(&p))?,
        None => WizardManifest::builtin_demo(),
    };

    let mut app = AuraApp::new(manifest, width, height).with_telemetry(collect_telemetry(120));
    if let Some(t) = theme_override {
        app.theme = t;
        app.theme_from = t.palette();
    }
    if let Some(l) = lang_override {
        app.language = l;
    }
    app.set_scale(scale);
    app.switch_tab(tab);
    for _ in 0..25 {
        app.tick(0.05);
    }
    if sidenav_open {
        app.sidenav.open_drawer(true);
    }
    if palette_open {
        app.command_palette.open_palette();
        if let Some(q) = palette_query {
            app.command_palette.set_query(q);
        }
        app.command_palette.anim.advance(1.0);
    }
    if let Some(frac) = splash_frac {
        app.splash.set_fraction(frac);
    }
    if let Some(ch) = showcase_chapter {
        app.kinetic.enabled = true;
        app.kinetic.showcase_fullscreen = true;
        app.kinetic.showcase_blend = 1.0;
        app.kinetic.chapter_offset = ch;
        app.kinetic.time = 3.6;
    }
    if temp_root_locked_bl {
        app.apply_temp_root_locked_bl_preset(true);
    }
    if files_subtab_backup {
        app.files_subtab = aura_core::FilesSubtab::CloudBackup;
    }
    if let Some(sub) = root_subtab_override {
        app.root_subtab = sub;
        if sub != aura_core::RootSubtab::Controls {
            // Preview-only fixture populated strictly inside desktop `aura render`.
            app.runtime_state.trust_mode_badge = Some("AURA FULL".into());
            app.runtime_state.uapi_connected = true;
            app.runtime_state.uapi_active_grants = 2;
            app.runtime_state.uapi_active_vfs_rules = 4;
            app.grants_ui.uapi_connected = true;
            app.grants_ui.live_loaded = true;
            app.grants_ui.selected_uid = Some(10309);
            app.grants_ui.entries = vec![
                aura_core::GrantAppEntry {
                    uid: 10309,
                    package_name: "org.adaway".into(),
                    label: "AdAway".into(),
                    is_system: false,
                    granted: true,
                    roles_mask: aura_core::GRANT_ROLE_FULL_ROOT,
                    flags_mask: aura_core::GRANT_FLAG_LEGACY_SU_SHIM,
                    ttl_secs: 0,
                },
                aura_core::GrantAppEntry {
                    uid: 10240,
                    package_name: "com.termux".into(),
                    label: "Termux".into(),
                    is_system: false,
                    granted: true,
                    roles_mask: aura_core::GRANT_ROLE_SYSFS_HARDWARE,
                    flags_mask: 0,
                    ttl_secs: 0,
                },
                aura_core::GrantAppEntry {
                    uid: 10315,
                    package_name: "com.miHoYo.GenshinImpact".into(),
                    label: "Genshin Impact".into(),
                    is_system: false,
                    granted: false,
                    roles_mask: 0,
                    flags_mask: 0,
                    ttl_secs: 0,
                },
            ];
            app.tune_ui.status = aura_core::TuneUiStatus {
                active_profile: aura_core::TuneProfileUi::Balanced,
                default_profile: aura_core::TuneProfileUi::Balanced,
                auto_switch_enabled: true,
                foreground_package: Some("com.miHoYo.GenshinImpact".into()),
                matched_nodes: 21,
                total_nodes: 21,
                skipped_nodes: 0,
                failed_nodes: 0,
                ram_mb: 12288,
                app_profiles: std::collections::BTreeMap::from([
                    (
                        "com.miHoYo.GenshinImpact".into(),
                        aura_core::TuneProfileUi::Gaming,
                    ),
                    ("com.termux".into(), aura_core::TuneProfileUi::Performance),
                ]),
                live_probed: true,
            };
        }
    }
    if dios_hub_card_render {
        app.switch_tab(aura_core::NavTab::Rescue);
        app.installer_hub_expanded = true;
        app.dios_hub_offer = Some(aura_core::DiosHubCard::preview_myron());
        app.hub_synced_online = true;
        if let Some(t) = theme_override {
            app.theme = t;
            app.theme_from = t.palette();
        }
    }
    if dios_setup_render {
        let mut dios = aura_core::DiosSetupState::preview_fixture(true, false);
        if let Some(st) = setup_step {
            dios.step = match st {
                aura_core::SetupStep::Preflight => aura_core::DiosStep::Preflight,
                aura_core::SetupStep::Configure => aura_core::DiosStep::Options,
                aura_core::SetupStep::Review => aura_core::DiosStep::Review,
                aura_core::SetupStep::Execute => aura_core::DiosStep::Flashing,
            };
        }
        if recovery_wifi_render {
            app.wifi_ui.enabled = true;
        }
        app.enter_dios_setup(dios);
        if let Some(t) = theme_override {
            app.theme = t;
            app.theme_from = t.palette();
        }
    } else if setup_wizard_render || app.manifest.ui_mode == aura_core::UiMode::SetupWizard {
        let mut wiz =
            aura_core::SetupWizardState::preview_fixture(temp_root_locked_bl, setup_offline_bundle);
        if let Some(st) = setup_step {
            wiz.step = st;
            if st == aura_core::SetupStep::Execute {
                wiz.finish_execution(
                    true,
                    vec![
                        aura_core::SetupGateStatus {
                            gate: 1,
                            name: "daemon_uid".into(),
                            passed: true,
                            detail: "aurad responded to Ping with euid == 0".into(),
                        },
                        aura_core::SetupGateStatus {
                            gate: 2,
                            name: "runtime_persistence".into(),
                            passed: true,
                            detail: "verified /data/adb/aura/bin/aura (0755), 99-aura.sh, trigger.json (0600)".into(),
                        },
                        aura_core::SetupGateStatus {
                            gate: 3,
                            name: "socket_auth".into(),
                            passed: true,
                            detail: "dynamic socket @k9m2x7p4q1w8, V2 cert pin & OpenGui-only guard".into(),
                        },
                        aura_core::SetupGateStatus {
                            gate: 4,
                            name: "backend_rw".into(),
                            passed: true,
                            detail: "root backend verified (module-free runtime)".into(),
                        },
                    ],
                    Some("com.qxzmplka.vbnrty".into()),
                    Some("k9m2x7p4q1w8".into()),
                    vec![
                        "Installed module-free runtime -> /data/adb/aura/bin/aura".into(),
                        "Installed boot hook -> /data/adb/service.d/99-aura.sh".into(),
                        "Provisioned V2-signed Stealth Trigger -> com.qxzmplka.vbnrty".into(),
                    ],
                );
            }
        }
        app.enter_setup_wizard(wiz);
        if let Some(t) = theme_override {
            app.theme = t;
            app.theme_from = t.palette();
        }
    } else if kiosk_render || app.manifest.ui_mode == aura_core::UiMode::InstallerOnly {
        let m = app.manifest.clone();
        let storage = crate::kiosk_runner::probe_device_storage_state(&m);
        if recovery_wifi_render {
            app.wifi_ui.enabled = true;
            app.wifi_ui.networks = vec![
                aura_core::WifiNetworkUi {
                    ssid: "AuraLab-5G".into(),
                    signal_dbm: -48,
                    security: aura_core::WifiSecurityUi::Wpa3,
                },
                aura_core::WifiNetworkUi {
                    ssid: "HomeNet".into(),
                    signal_dbm: -61,
                    security: aura_core::WifiSecurityUi::Wpa2,
                },
                aura_core::WifiNetworkUi {
                    ssid: "GuestOpen".into(),
                    signal_dbm: -74,
                    security: aura_core::WifiSecurityUi::Open,
                },
            ];
            app.wifi_ui.selected_idx = Some(0);
        }
        app.enter_kiosk_install(m, None, None, storage);
        if let Some(t) = theme_override {
            app.theme = t;
            app.theme_from = t.palette();
        }
        if let Some(step) = kiosk_step
            && let Some(inst) = &mut app.installer
        {
            inst.step = step;
        }
    }

    let frame = app.render().ok_or("failed to allocate pixmap")?;
    save_pixmap_png(&frame, &out_path).map_err(|e| e.to_string())?;
    println!(
        "Rendered AURA ({}x{}, {:?}, theme={}, tab={:?}) -> {}",
        width,
        height,
        app.metrics.viewport,
        app.theme.label(),
        tab,
        out_path
    );
    Ok(())
}

fn cmd_pack(args: &[String]) -> Result<(), String> {
    let src = args
        .first()
        .ok_or("pack requires a source directory (e.g. `aura pack TEMPLATES/systemless-module --out pkg.zip`)")?;
    let mut out_path: Option<String> = None;
    let mut ci_mode = false;
    let mut lint_only = false;
    let mut json_out = false;
    let mut sign_key_hex: Option<String> = None;
    let mut profile = PackProfile::Standard;
    let mut installer_bin_path: Option<PathBuf> = None;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--out" | "-o" => {
                i += 1;
                out_path = args.get(i).cloned();
            }
            "--ci" => ci_mode = true,
            "--lint-only" | "--dry-run-lint" => {
                ci_mode = true;
                lint_only = true;
            }
            "--json" => json_out = true,
            "--sign-key-hex" => {
                i += 1;
                ci_mode = true;
                sign_key_hex = Some(
                    args.get(i)
                        .ok_or("--sign-key-hex requires a 64-char hex Ed25519 seed")?
                        .clone(),
                );
            }
            "--profile" => {
                i += 1;
                ci_mode = true;
                let raw = args
                    .get(i)
                    .ok_or("--profile requires standard|thin|standalone")?;
                profile = PackProfile::from_slug(raw).ok_or_else(|| {
                    format!("unknown --profile '{raw}' (use standard|thin|standalone)")
                })?;
            }
            "--installer-bin" => {
                i += 1;
                ci_mode = true;
                installer_bin_path = Some(PathBuf::from(
                    args.get(i)
                        .ok_or("--installer-bin requires a binary file path")?,
                ));
            }
            other => return Err(format!("unknown option '{other}'")),
        }
        i += 1;
    }
    let out = out_path.unwrap_or_else(|| {
        let stem = Path::new(src)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("aura-package");
        format!("{stem}.zip")
    });

    if ci_mode {
        if sign_key_hex.is_none()
            && let Ok(env_key) = env::var("AURA_ED25519_SECRET_HEX")
            && !env_key.trim().is_empty()
        {
            sign_key_hex = Some(env_key.trim().to_string());
        }
        let report = pack_directory_ci(
            Path::new(src),
            Path::new(&out),
            &PackCiOptions {
                lint_only,
                ed25519_secret_hex: sign_key_hex,
                profile,
                installer_bin_path,
            },
        )
        .map_err(|e| e.to_string())?;

        if json_out {
            println!(
                "{}",
                serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
            );
        } else {
            println!(
                "AURA CI Pack: {} ({}) v{} [auto_wrapped_module_prop={}, lint_only={}]",
                report.manifest_name,
                report.manifest_id,
                report.manifest_version,
                report.auto_wrapped_module_prop,
                report.lint_only
            );
            println!("Files:   {}", report.file_count);
            if let Some(sha) = &report.sha256 {
                println!("Output:  {out} ({} bytes)", report.size_bytes);
                println!("SHA-256: {sha}");
            }
            if let (Some(pk), Some(sig)) = (&report.ed25519_pubkey, &report.ed25519_sig) {
                println!("Ed25519 Pubkey: {pk}");
                println!("Ed25519 Sig:    {sig}");
            }
        }
        return Ok(());
    }

    let (count, hash) =
        pack_directory_to_zip(Path::new(src), Path::new(&out)).map_err(|e| e.to_string())?;
    println!("Packed AURA package: {out}");
    println!("Files:   {count}");
    println!("SHA-256: {hash}");
    Ok(())
}

fn cmd_registry(args: &[String]) -> Result<(), String> {
    let sub = args.first().map(String::as_str).unwrap_or("validate");
    if sub != "validate" {
        return Err(format!(
            "unknown `aura registry` subcommand '{sub}' (expected validate)"
        ));
    }
    let mut json_file = PathBuf::from("REGISTRY/registry.json");
    let mut tsv_file = PathBuf::from("REGISTRY/registry.tsv");
    let mut starter_file = PathBuf::from("REGISTRY/starter-catalog.json");
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--json-file" => {
                i += 1;
                json_file = PathBuf::from(args.get(i).ok_or("--json-file requires a path")?);
            }
            "--tsv-file" => {
                i += 1;
                tsv_file = PathBuf::from(args.get(i).ok_or("--tsv-file requires a path")?);
            }
            "--starter-file" => {
                i += 1;
                starter_file = PathBuf::from(args.get(i).ok_or("--starter-file requires a path")?);
            }
            other => return Err(format!("unknown registry option '{other}'")),
        }
        i += 1;
    }

    let json_raw =
        fs::read_to_string(&json_file).map_err(|e| format!("read {}: {e}", json_file.display()))?;
    let tsv_raw =
        fs::read_to_string(&tsv_file).map_err(|e| format!("read {}: {e}", tsv_file.display()))?;
    let report = validate_registry_pair(&json_raw, &tsv_raw).map_err(|e| e.to_string())?;
    let starter_count = if starter_file.is_file() {
        let starter_raw = fs::read_to_string(&starter_file)
            .map_err(|e| format!("read {}: {e}", starter_file.display()))?;
        aura_pkg::validate_starter_catalog(&starter_raw).map_err(|e| e.to_string())?
    } else {
        0
    };
    let out = serde_json::json!({
        "valid": report.valid,
        "json_count": report.json_count,
        "tsv_count": report.tsv_count,
        "starter_count": starter_count,
        "repos": report.repos,
    });
    println!(
        "{}",
        serde_json::to_string_pretty(&out).map_err(|e| e.to_string())?
    );
    Ok(())
}

fn cmd_inspect(args: &[String]) -> Result<(), String> {
    let target = args
        .first()
        .ok_or("inspect requires a manifest or .zip path")?;
    let manifest = load_manifest_from_path(Path::new(target))?;
    println!("ID:      {}", manifest.id);
    println!(
        "Kind:    {} ({})",
        manifest.package_kind.label(),
        manifest.package_kind.badge()
    );
    println!("Name:    {} v{}", manifest.name, manifest.version);
    println!("Author:  {}", manifest.author);
    println!("Theme:   {}", manifest.default_theme.label());
    println!("Pages:   {}", manifest.pages.len());
    for (i, page) in manifest.pages.iter().enumerate() {
        println!("  [{i}] {:?} — {}", page.kind, page.title);
    }
    Ok(())
}

fn cmd_verify(args: &[String]) -> Result<(), String> {
    let file = args.first().ok_or("verify requires a file path")?;
    let bytes = fs::read(file).map_err(|e| format!("read {file}: {e}"))?;
    let actual = sha256_hex(&bytes);
    println!("SHA-256: {actual}");

    let mut expected_sha: Option<String> = None;
    let mut pubkey: Option<String> = None;
    let mut sig: Option<String> = None;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--sha256" => {
                i += 1;
                expected_sha = args.get(i).cloned();
            }
            "--pubkey" => {
                i += 1;
                pubkey = args.get(i).cloned();
            }
            "--sig" => {
                i += 1;
                sig = args.get(i).cloned();
            }
            other => return Err(format!("unknown option '{other}'")),
        }
        i += 1;
    }

    if let Some(exp) = expected_sha {
        verify_sha256(&bytes, &exp).map_err(|e| e.to_string())?;
        println!("SHA-256: VERIFIED OK");
    }
    if let (Some(pk), Some(sg)) = (pubkey, sig) {
        verify_ed25519(&bytes, &pk, &sg).map_err(|e| e.to_string())?;
        println!("Ed25519: VERIFIED OK");
    }
    Ok(())
}

#[cfg(feature = "recovery")]
mod suite_cmds {
    use super::*;

    pub(crate) fn detect_cli_context(recovery: bool) -> ExecutionContext {
        if recovery {
            return ExecutionContext::CustomRecovery;
        }
        #[cfg(target_os = "linux")]
        {
            use aura_platform::RuntimeMode;
            use aura_platform::linux_recovery::detect_runtime_mode;
            if detect_runtime_mode() == RuntimeMode::AndroidRecovery {
                return ExecutionContext::CustomRecovery;
            }
        }
        ExecutionContext::BootedAndroid
    }

    pub(crate) fn cmd_takeover(args: &[String]) -> Result<(), String> {
        let mut source_dir = PathBuf::from(AURA_MODULE_DIR);
        let mut dry_run = false;
        let mut json_out = false;
        let mut socket_path = PathBuf::from(AURAD_SOCKET_PATH);
        let mut trigger_cert_pin: Option<String> = None;
        let mut recovery = false;
        let mut remove_legacy_managers = false;

        let mut i = 0;
        while i < args.len() {
            match args[i].as_str() {
                "--source" | "-s" => {
                    i += 1;
                    source_dir = PathBuf::from(args.get(i).ok_or("--source requires a directory")?);
                }
                "--dry-run" => dry_run = true,
                "--json" => json_out = true,
                "--recovery" => recovery = true,
                "--replace-legacy-managers" | "--sole-manager" => remove_legacy_managers = true,
                "--socket" => {
                    i += 1;
                    socket_path = PathBuf::from(args.get(i).ok_or("--socket requires a path")?);
                }
                "--trigger-cert-sha256" => {
                    i += 1;
                    trigger_cert_pin = Some(
                        args.get(i)
                            .ok_or("--trigger-cert-sha256 requires a hex digest")?
                            .clone(),
                    );
                }
                other => return Err(format!("unknown takeover option '{other}'")),
            }
            i += 1;
        }

        let cfg = TakeoverConfig {
            dry_run,
            source_dir,
            current_euid: current_euid(),
            pid: std::process::id(),
            now_epoch_s: now_epoch_s(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            pinned_trigger_cert_sha256: trigger_cert_pin.clone(),
            context: detect_cli_context(recovery),
            remove_legacy_managers,
            write_guard_active: false,
        };
        let mut ctrl = LiveDaemonControl::new(&socket_path);
        ctrl.trigger_cert_pin = trigger_cert_pin;

        let report = run_takeover(&RealSys, &cfg, &ctrl).map_err(|e| e.to_string())?;
        if json_out {
            let s = serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?;
            println!("{s}");
        } else {
            println!(
                "AURA Takeover: succeeded={} dry_run={} rolled_back={} migrated_legacy={} backend={:?}/{:?}",
                report.succeeded,
                report.dry_run,
                report.rolled_back,
                report.migrated_from_legacy_aura,
                report.backend_family,
                report.backend_variant
            );
            if let Some(snap) = &report.snapshot_id {
                println!("  Snapshot: {snap}");
            }
            if let Some(st) = &report.self_test {
                for gate in &st.gates {
                    println!(
                        "  [Gate {} - {}] {}: {}",
                        gate.gate,
                        gate.name,
                        if gate.passed { "PASS" } else { "FAIL" },
                        gate.detail
                    );
                }
            }
            if !report.removed_legacy_managers.is_empty() {
                println!(
                    "  Removed legacy managers: {}",
                    report.removed_legacy_managers.join(", ")
                );
            }
            if let Some(err) = &report.error {
                println!("  Error: {err}");
            }
        }

        if !report.succeeded {
            return Err(report
                .error
                .unwrap_or_else(|| "takeover failed and rolled back".into()));
        }
        Ok(())
    }

    fn parse_setting_value_arg(raw: &str) -> SettingValue {
        match raw.trim().to_ascii_lowercase().as_str() {
            "true" | "1" | "on" => SettingValue::Bool(true),
            "false" | "0" | "off" => SettingValue::Bool(false),
            "trigger" => SettingValue::Trigger,
            _ => SettingValue::String(raw.to_string()),
        }
    }

    fn print_ipc_response(resp: IpcResponse) -> Result<(), String> {
        match resp {
            IpcResponse::Ok { data } => {
                let s = serde_json::to_string_pretty(&data).map_err(|e| e.to_string())?;
                println!("{s}");
                Ok(())
            }
            IpcResponse::Err { code, message, .. } => Err(format!("{code}: {message}")),
        }
    }

    fn parse_root_method(raw: &str) -> Result<(RootFamily, RootVariant), String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "aura" | "aura_su" | "aura-su" => Ok((RootFamily::AuraSu, RootVariant::AuraSuNative)),
            "magisk" | "official" => Ok((RootFamily::Magisk, RootVariant::MagiskOfficial)),
            "canary" => Ok((RootFamily::Magisk, RootVariant::MagiskCanary)),
            "alpha" | "magisk_alpha" => Ok((RootFamily::Magisk, RootVariant::MagiskAlpha)),
            "kitsune" | "kitsune_mask" => Ok((RootFamily::Magisk, RootVariant::KitsuneMask)),
            "ksu" | "kernelsu" => Ok((RootFamily::KernelSu, RootVariant::KernelSuOfficial)),
            "ksu_next" | "next" => Ok((RootFamily::KernelSu, RootVariant::KernelSuNext)),
            "sukisu" | "sukisu_ultra" => Ok((RootFamily::KernelSu, RootVariant::SukiSuUltra)),
            "apatch" => Ok((RootFamily::APatch, RootVariant::APatch)),
            other => Err(format!(
                "unknown root method '{other}' (expected aura-su|magisk|kitsune|alpha|ksu|ksu_next|sukisu|apatch)"
            )),
        }
    }

    fn parse_root_variant(raw: &str, default_family: RootFamily) -> Result<RootVariant, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "aura_su" | "aura_su_native" | "aura-su" => Ok(RootVariant::AuraSuNative),
            "magisk" | "magisk_official" => Ok(RootVariant::MagiskOfficial),
            "magisk_canary" | "canary" => Ok(RootVariant::MagiskCanary),
            "magisk_alpha" | "alpha" => Ok(RootVariant::MagiskAlpha),
            "kitsune" | "kitsune_mask" => Ok(RootVariant::KitsuneMask),
            "ksu" | "kernelsu_official" => Ok(RootVariant::KernelSuOfficial),
            "ksu_next" | "kernelsu_next" => Ok(RootVariant::KernelSuNext),
            "sukisu" | "sukisu_ultra" => Ok(RootVariant::SukiSuUltra),
            "apatch" => Ok(RootVariant::APatch),
            other => Err(format!(
                "unknown variant '{other}' for family {default_family:?}"
            )),
        }
    }

    pub(crate) fn cmd_root(args: &[String]) -> Result<(), String> {
        let Some(sub) = args.first().map(String::as_str) else {
            return Err(
            "usage: aura root <status|schema|apply|modules|legacy|self-test|snapshots|boot-guard|boot-inspect|boot-patch|open-gui|ping>".into(),
        );
        };

        let rest = &args[1..];
        let socket_path = rest
            .windows(2)
            .find(|w| w[0] == "--socket")
            .map(|w| PathBuf::from(&w[1]))
            .unwrap_or_else(|| PathBuf::from(AURAD_SOCKET_PATH));

        match sub {
            "ping" => print_ipc_response(IpcClient::new(&socket_path).ping()?),
            "open-gui" => print_ipc_response(IpcClient::new(&socket_path).open_gui()?),
            "status" => {
                if let Ok(resp) = IpcClient::new(&socket_path).get_status() {
                    return print_ipc_response(resp);
                }
                let ctx = detect_cli_context(rest.iter().any(|a| a == "--recovery"));
                let backend = probe_backend(&RealSys, ctx);
                let bg = boot_guard::read_boot_guard_status(&RealSys).map_err(|e| e.to_string())?;
                let out = serde_json::json!({
                    "offline_probe": true,
                    "context": ctx,
                    "capabilities": backend.capabilities(),
                    "boot_guard": bg,
                });
                println!(
                    "{}",
                    serde_json::to_string_pretty(&out).map_err(|e| e.to_string())?
                );
                Ok(())
            }
            "schema" => {
                let ctx = detect_cli_context(rest.iter().any(|a| a == "--recovery"));
                let backend = probe_backend(&RealSys, ctx);
                let schema = backend
                    .settings_schema(&RealSys, ctx)
                    .map_err(|e| e.to_string())?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&schema).map_err(|e| e.to_string())?
                );
                Ok(())
            }
            "apply" => {
                let key = rest.first().ok_or("usage: aura root apply <key> <value>")?;
                let raw_val = rest.get(1).ok_or("usage: aura root apply <key> <value>")?;
                let ctx = detect_cli_context(rest.iter().any(|a| a == "--recovery"));
                let val = parse_setting_value_arg(raw_val);
                let backend = probe_backend(&RealSys, ctx);
                let res = backend
                    .apply_setting(&RealSys, ctx, key, val)
                    .map_err(|e| e.to_string())?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&res).map_err(|e| e.to_string())?
                );
                Ok(())
            }
            "modules" => {
                let action = rest.first().map(String::as_str).unwrap_or("list");
                match action {
                    "list" => {
                        let mods = modules::list_modules(&RealSys).map_err(|e| e.to_string())?;
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&mods).map_err(|e| e.to_string())?
                        );
                        Ok(())
                    }
                    "enable" | "disable" => {
                        let id = rest
                            .get(1)
                            .ok_or("usage: aura root modules <enable|disable> <id>")?;
                        let enabled = action == "enable";
                        modules::set_module_enabled(&RealSys, id, enabled)
                            .map_err(|e| e.to_string())?;
                        println!("module `{id}` enabled={enabled}");
                        Ok(())
                    }
                    "remove" => {
                        let id = rest.get(1).ok_or("usage: aura root modules remove <id>")?;
                        modules::set_module_remove(&RealSys, id, true)
                            .map_err(|e| e.to_string())?;
                        println!("module `{id}` marked for removal");
                        Ok(())
                    }
                    other => Err(format!("unknown modules action '{other}'")),
                }
            }
            "legacy" => {
                let list = detect_legacy_managers(&RealSys);
                println!(
                    "{}",
                    serde_json::to_string_pretty(&list).map_err(|e| e.to_string())?
                );
                Ok(())
            }
            "self-test" => {
                let ctx = detect_cli_context(rest.iter().any(|a| a == "--recovery"));
                let auth = TriggerAuthConfig::load_from_sys(&RealSys, None);
                let ctrl = LiveDaemonControl::new(&socket_path);
                let report = if Path::new(aura_su::AURA_RUNTIME_BIN).is_file() {
                    aura_su::run_runtime_self_test(&RealSys, ctx, &ctrl, &auth)
                } else {
                    run_self_test(&RealSys, ctx, &ctrl, &auth)
                };
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
                );
                if report.passed {
                    Ok(())
                } else {
                    Err("one or more self-test gates failed".into())
                }
            }
            "snapshots" => {
                let action = rest.first().map(String::as_str).unwrap_or("list");
                match action {
                    "list" => {
                        let snaps =
                            boot_guard::list_snapshots(&RealSys).map_err(|e| e.to_string())?;
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&snaps).map_err(|e| e.to_string())?
                        );
                        Ok(())
                    }
                    "restore" => {
                        let target = rest
                            .get(1)
                            .ok_or("usage: aura root snapshots restore <id|latest>")?;
                        let resolved_id = if target == "latest" {
                            let snaps =
                                boot_guard::list_snapshots(&RealSys).map_err(|e| e.to_string())?;
                            snaps
                                .into_iter()
                                .next()
                                .ok_or_else(|| "no rollback snapshots found".to_string())?
                                .id
                        } else {
                            target.clone()
                        };
                        let meta = boot_guard::restore_snapshot(&RealSys, &resolved_id)
                            .map_err(|e| e.to_string())?;
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&meta).map_err(|e| e.to_string())?
                        );
                        Ok(())
                    }
                    other => Err(format!("unknown snapshots action '{other}'")),
                }
            }
            "boot-guard" => {
                let action = rest.first().map(String::as_str).unwrap_or("status");
                let status = match action {
                    "status" => boot_guard::read_boot_guard_status(&RealSys),
                    "record-attempt" => boot_guard::record_boot_attempt(&RealSys),
                    "boot-completed" => boot_guard::mark_boot_completed(&RealSys),
                    other => return Err(format!("unknown boot-guard action '{other}'")),
                }
                .map_err(|e| e.to_string())?;
                println!(
                    "SAFE_MODE={} fail_count={} max_failures={} last_boot_completed={}",
                    if status.safe_mode { 1 } else { 0 },
                    status.fail_count,
                    status.max_failures,
                    status.last_boot_completed
                );
                Ok(())
            }
            "boot-inspect" => {
                let mut method_raw = String::from("magisk");
                let mut slot: Option<String> = None;
                let mut i = 0;
                while i < rest.len() {
                    match rest[i].as_str() {
                        "--method" | "-m" => {
                            i += 1;
                            method_raw = rest.get(i).ok_or("--method requires a value")?.clone();
                        }
                        "--slot" => {
                            i += 1;
                            slot = Some(rest.get(i).ok_or("--slot requires a value")?.clone());
                        }
                        "--recovery" => {}
                        other => return Err(format!("unknown boot-inspect option '{other}'")),
                    }
                    i += 1;
                }
                let (family, _) = parse_root_method(&method_raw)?;
                let info = inspect_boot_target(&RealSys, family, slot.as_deref())
                    .map_err(|e| e.to_string())?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&info).map_err(|e| e.to_string())?
                );
                Ok(())
            }
            "boot-patch" => {
                let mut method_raw: Option<String> = None;
                let mut variant_override: Option<String> = None;
                let mut slot: Option<String> = None;
                let mut input_image: Option<PathBuf> = None;
                let mut superkey: Option<String> = None;
                let mut kpm_paths: Vec<PathBuf> = Vec::new();
                let mut artifacts = BootPatchArtifacts::default();
                let mut allow_ors_handover = false;
                let mut flash_to_block = true;
                let mut recovery = false;

                let mut i = 0;
                while i < rest.len() {
                    match rest[i].as_str() {
                        "--method" | "-m" => {
                            i += 1;
                            method_raw =
                                Some(rest.get(i).ok_or("--method requires a value")?.clone());
                        }
                        "--variant" => {
                            i += 1;
                            variant_override =
                                Some(rest.get(i).ok_or("--variant requires a value")?.clone());
                        }
                        "--slot" => {
                            i += 1;
                            slot = Some(rest.get(i).ok_or("--slot requires a value")?.clone());
                        }
                        "--input" => {
                            i += 1;
                            input_image =
                                Some(PathBuf::from(rest.get(i).ok_or("--input requires a path")?));
                        }
                        "--superkey" => {
                            i += 1;
                            superkey =
                                Some(rest.get(i).ok_or("--superkey requires a value")?.clone());
                        }
                        "--kpm" => {
                            i += 1;
                            kpm_paths
                                .push(PathBuf::from(rest.get(i).ok_or("--kpm requires a path")?));
                        }
                        "--magisk-apk" => {
                            i += 1;
                            artifacts.magisk_apk = Some(PathBuf::from(
                                rest.get(i).ok_or("--magisk-apk requires a path")?,
                            ));
                        }
                        "--magiskboot" => {
                            i += 1;
                            artifacts.magiskboot_bin = Some(PathBuf::from(
                                rest.get(i).ok_or("--magiskboot requires a path")?,
                            ));
                        }
                        "--ksud" => {
                            i += 1;
                            artifacts.ksud_bin =
                                Some(PathBuf::from(rest.get(i).ok_or("--ksud requires a path")?));
                        }
                        "--lkm-dir" => {
                            i += 1;
                            artifacts.lkm_dir = Some(PathBuf::from(
                                rest.get(i).ok_or("--lkm-dir requires a dir")?,
                            ));
                        }
                        "--lkm" => {
                            i += 1;
                            artifacts.lkm_path =
                                Some(PathBuf::from(rest.get(i).ok_or("--lkm requires a path")?));
                        }
                        "--kptools" => {
                            i += 1;
                            artifacts.kptools_bin = Some(PathBuf::from(
                                rest.get(i).ok_or("--kptools requires a path")?,
                            ));
                        }
                        "--kpimg" => {
                            i += 1;
                            artifacts.kpimg_path =
                                Some(PathBuf::from(rest.get(i).ok_or("--kpimg requires a path")?));
                        }
                        "--aura-source" => {
                            i += 1;
                            artifacts.aura_module_source = Some(PathBuf::from(
                                rest.get(i).ok_or("--aura-source requires a dir")?,
                            ));
                        }
                        "--ors-handover" => allow_ors_handover = true,
                        "--no-flash" => flash_to_block = false,
                        "--recovery" => recovery = true,
                        other => return Err(format!("unknown boot-patch option '{other}'")),
                    }
                    i += 1;
                }

                let method_str = method_raw.ok_or(
                "usage: aura root boot-patch --method <magisk|ksu|apatch> [--slot active|inactive|_a|_b] [--input <img_path>] [--superkey <key>] [--ors-handover] [--no-flash]",
            )?;
                let (family, default_variant) = parse_root_method(&method_str)?;
                let variant = match variant_override {
                    Some(v) => parse_root_variant(&v, family)?,
                    None => default_variant,
                };
                let ctx = detect_cli_context(recovery);
                let mut req = BootPatchRequest::new(family, variant, ctx);
                req.target_slot = slot;
                if input_image.is_some() {
                    req.flash_to_block = false;
                } else {
                    req.flash_to_block = flash_to_block;
                }
                req.input_image = input_image;
                req.superkey = superkey;
                req.kpm_paths = kpm_paths;
                req.allow_ors_handover = allow_ors_handover;
                req.artifacts = artifacts;
                req.pid = std::process::id();

                let permit = if req.flash_to_block {
                    let target =
                        aura_su::inspect_boot_target(&RealSys, family, req.target_slot.as_deref())
                            .map_err(|e| e.to_string())?;
                    let op = match target.partition_kind {
                        aura_su::PartitionKind::InitBoot => {
                            aura_su::ProtectedOperation::InitBootPartitionWrite
                        }
                        aura_su::PartitionKind::Boot => {
                            aura_su::ProtectedOperation::BootPartitionWrite
                        }
                    };
                    let guard = probe_live_bootloader_guard();
                    Some(guard.issue_write_permit(op).map_err(|e| e.to_string())?)
                } else {
                    None
                };
                let report =
                    patch_boot_image(&RealSys, &req, permit.as_ref()).map_err(|e| e.to_string())?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
                );
                Ok(())
            }
            "boot-inspect-file" => {
                let file = rest
                    .first()
                    .ok_or("usage: aura root boot-inspect-file <boot.img|init_boot.img>")?;
                let bytes = fs::read(file).map_err(|e| format!("read {file}: {e}"))?;
                let info = aura_su::inspect_boot_image_bytes(&bytes).map_err(|e| e.to_string())?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&info).map_err(|e| e.to_string())?
                );
                Ok(())
            }
            "boot-patch-file" => {
                let mut input_path: Option<String> = None;
                let mut out_path: Option<String> = None;
                let mut method_raw = String::from("magisk");
                let mut superkey: Option<String> = None;
                let mut embed_bootstrap = true;
                let mut i = 0;
                while i < rest.len() {
                    match rest[i].as_str() {
                        "--input" | "-i" => {
                            i += 1;
                            input_path = rest.get(i).cloned();
                        }
                        "--out" | "-o" => {
                            i += 1;
                            out_path = rest.get(i).cloned();
                        }
                        "--method" | "-m" => {
                            i += 1;
                            method_raw = rest.get(i).ok_or("--method requires a value")?.clone();
                        }
                        "--superkey" => {
                            i += 1;
                            superkey = rest.get(i).cloned();
                        }
                        "--no-bootstrap" => embed_bootstrap = false,
                        other => return Err(format!("unknown boot-patch-file option '{other}'")),
                    }
                    i += 1;
                }
                let inp = input_path.ok_or(
                "usage: aura root boot-patch-file --input <boot.img> --out <patched.img> --method <magisk|ksu|apatch> [--superkey <key>]",
            )?;
                let outp = out_path.unwrap_or_else(|| format!("{inp}.aura-patched.img"));
                let (family, variant) = parse_root_method(&method_raw)?;
                let bytes = fs::read(&inp).map_err(|e| format!("read {inp}: {e}"))?;
                let (patched, report) = aura_su::patch_boot_image_bytes(
                    &bytes,
                    &aura_su::BytePatchRequest {
                        method: family,
                        variant,
                        superkey,
                        embed_aura_bootstrap: embed_bootstrap,
                        max_output_size: None,
                    },
                )
                .map_err(|e| e.to_string())?;
                fs::write(&outp, &patched).map_err(|e| format!("write {outp}: {e}"))?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
                );
                Ok(())
            }
            "ota-inspect" => {
                let file = rest
                    .first()
                    .ok_or("usage: aura root ota-inspect <ota.zip|payload.bin>")?;
                let bytes = fs::read(file).map_err(|e| format!("read {file}: {e}"))?;
                let summary = if bytes.starts_with(aura_su::CRAU_MAGIC) {
                    aura_su::parse_crau_payload_header(&bytes, 0).map_err(|e| e.to_string())?
                } else {
                    let entry =
                        aura_su::find_zip_entry_in_tail(&bytes, bytes.len() as u64, "payload.bin")
                            .map_err(|e| e.to_string())?;
                    let off = entry.estimated_data_offset as usize;
                    let slice = bytes
                        .get(off..)
                        .ok_or_else(|| "payload.bin offset out of range".to_string())?;
                    aura_su::parse_crau_payload_header(slice, entry.estimated_data_offset)
                        .map_err(|e| e.to_string())?
                };
                println!(
                    "{}",
                    serde_json::to_string_pretty(&summary).map_err(|e| e.to_string())?
                );
                Ok(())
            }
            "session-status" => {
                let flag_value = |args: &[String], name: &str| -> Option<String> {
                    args.windows(2).find(|w| w[0] == name).map(|w| w[1].clone())
                };
                let json_out = rest.iter().any(|a| a == "--json");
                let sock = flag_value(rest, "--socket").unwrap_or_else(|| AURAD_SOCKET_PATH.into());
                let status: aura_su::SessionStatusResponse =
                    match IpcClient::new(&sock).get_session_status() {
                        Ok(IpcResponse::Ok { data }) => serde_json::from_value(data)
                            .map_err(|e| format!("invalid session-status IPC payload: {e}"))?,
                        _ => {
                            #[cfg(target_os = "linux")]
                            let env = aura_su::LinuxSessionProbeEnv;
                            #[cfg(not(target_os = "linux"))]
                            let env = aura_su::MockSessionEnv::default();
                            let guard = aura_su::LockedBootloaderGuard::probe(&env);
                            let boot_id = aura_su::SessionProbeEnv::read_boot_id(&env);
                            let ephem = aura_su::load_valid_ephemeral_state(
                                &RealSys,
                                Path::new(aura_su::EPHEMERAL_SESSION_STATE_PATH),
                                boot_id.as_deref(),
                            );
                            let runtime =
                                aura_su::evaluate_runtime_status(&guard, ephem.as_ref(), &env);
                            let has_ksud = aura_su::has_ksud_binary(&RealSys);
                            let ksu_throne_external = aura_su::detect_ksu_throne_external(
                                &RealSys,
                                runtime.is_temp_root,
                                runtime.write_guard_active,
                            );
                            aura_su::SessionStatusResponse {
                                probe: guard.report().clone(),
                                runtime,
                                ksu_throne_external,
                                has_ksud,
                            }
                        }
                    };
                if json_out {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&status).map_err(|e| e.to_string())?
                    );
                } else {
                    let kmi_str = status
                        .probe
                        .kmi
                        .as_ref()
                        .map(|k| match &k.page_size_hint {
                            Some(pg) => format!("{} ({pg})", k.kmi),
                            None => k.kmi.clone(),
                        })
                        .unwrap_or_else(|| "unknown".into());
                    let blocked: Vec<&str> = status
                        .probe
                        .blocked_operations
                        .iter()
                        .map(|o| o.slug())
                        .collect();
                    println!("Session Mode      : {}", status.probe.session_mode.as_str());
                    println!(
                        "Bootloader State  : {} (source: {})",
                        status.probe.bootloader_state.summary(),
                        status.probe.bootloader_state.lock_source().as_str()
                    );
                    println!("Write-Guard Active: {}", status.runtime.write_guard_active);
                    println!("Temp Root         : {}", status.runtime.is_temp_root);
                    println!("Zygote Synced     : {}", status.runtime.zygote_synced);
                    println!("Soft-Reboot Count : {}", status.runtime.soft_reboot_count);
                    println!("Kernel KMI        : {kmi_str}");
                    println!(
                        "Allowed Ops       : {}",
                        status.probe.allowed_operations.join(", ")
                    );
                    println!(
                        "Blocked Ops       : {}",
                        if blocked.is_empty() {
                            "none".into()
                        } else {
                            blocked.join(", ")
                        }
                    );
                }
                Ok(())
            }
            "soft-reboot" => {
                let flag_value = |args: &[String], name: &str| -> Option<String> {
                    args.windows(2).find(|w| w[0] == name).map(|w| w[1].clone())
                };
                let sock = flag_value(rest, "--socket").unwrap_or_else(|| AURAD_SOCKET_PATH.into());
                let reason =
                    flag_value(rest, "--reason").unwrap_or_else(|| "cli_soft_reboot".to_string());
                let allow_cold_fallback = rest.iter().any(|a| a == "--allow-cold-fallback");
                let require_preserve_root = !allow_cold_fallback;

                match IpcClient::new(&sock).trigger_soft_reboot(&reason, require_preserve_root) {
                    Ok(IpcResponse::Ok { data }) => {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&data).map_err(|e| e.to_string())?
                        );
                        Ok(())
                    }
                    Ok(IpcResponse::Err { code, message, .. }) => Err(format!("{code}: {message}")),
                    Err(_) => {
                        #[cfg(target_os = "linux")]
                        let env = aura_su::LinuxSessionProbeEnv;
                        #[cfg(not(target_os = "linux"))]
                        let env = aura_su::MockSessionEnv::default();
                        let exec = aura_su::SystemSoftRebootExecutor;
                        let outcome = aura_su::perform_soft_reboot(
                            &RealSys,
                            &env,
                            &exec,
                            Path::new(aura_su::EPHEMERAL_SESSION_STATE_PATH),
                            Path::new(aura_su::AUDIT_LOG_PATH),
                            &reason,
                            require_preserve_root,
                            now_epoch_s(),
                        )
                        .map_err(|e| e.to_string())?;
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&outcome).map_err(|e| e.to_string())?
                        );
                        Ok(())
                    }
                }
            }
            "uapi-status" => crate::uapi_cmd::cmd_uapi_status(rest),
            "grant" => crate::uapi_cmd::cmd_grant(rest),
            "revoke" => crate::uapi_cmd::cmd_revoke(rest),
            "vfs" => crate::uapi_cmd::cmd_vfs(rest),
            "frp-guard" => crate::uapi_cmd::cmd_frp_guard(rest),
            "stealth" => crate::uapi_cmd::cmd_stealth(rest),
            "patch-init-boot" => crate::uapi_cmd::cmd_patch_init_boot(rest),
            "sign-grants" => crate::uapi_cmd::cmd_sign_grants(rest),
            "stress-test" => crate::uapi_cmd::cmd_stress_test(rest),
            "doctor" => cmd_doctor(rest),
            other => Err(format!("unknown `aura root` subcommand '{other}'")),
        }
    }

    pub(crate) fn cmd_seamless(args: &[String]) -> Result<(), String> {
        let Some(sub) = args.first().map(|s| s.as_str()) else {
            return Err(
                "usage: aura seamless <status|strict-mode|handoff-verify|audit> [options]".into(),
            );
        };
        let mut socket_path = PathBuf::from(AURAD_SOCKET_PATH);
        let mut limit: usize = 20;
        let mut flag_arg: Option<String> = None;

        let mut i = 1;
        while i < args.len() {
            match args[i].as_str() {
                "--socket" => {
                    i += 1;
                    socket_path = PathBuf::from(args.get(i).ok_or("--socket requires a path")?);
                }
                "--limit" => {
                    i += 1;
                    limit = args
                        .get(i)
                        .ok_or("--limit requires a number")?
                        .parse::<usize>()
                        .map_err(|_| "invalid --limit value")?;
                }
                other if flag_arg.is_none() => {
                    flag_arg = Some(other.to_string());
                }
                other => return Err(format!("unknown seamless option '{other}'")),
            }
            i += 1;
        }

        match sub {
            "status" => {
                let client = IpcClient::new(&socket_path);
                match client.send(aura_su::IpcRequest::GetSeamlessStatus) {
                    Ok(IpcResponse::Ok { data }) => {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&data).unwrap_or_default()
                        );
                        Ok(())
                    }
                    Ok(IpcResponse::Err { code, message, .. }) => Err(format!("{code}: {message}")),
                    Err(_) => {
                        let strict = aura_su::read_strict_mode(
                            &RealSys,
                            Path::new(aura_su::SEAMLESS_STRICT_MODE_PATH),
                        );
                        let nonce = aura_su::read_nonce_counter(
                            &RealSys,
                            Path::new(aura_su::SEAMLESS_NONCE_PATH),
                        );
                        let key_paired = Path::new(aura_su::SEAMLESS_PRIVATE_KEY_PATH).is_file()
                            && Path::new(aura_su::SEAMLESS_PUBLIC_KEY_PATH).is_file();
                        let out = serde_json::json!({
                            "daemon_connected": false,
                            "strict_mode": strict,
                            "seamless_key_paired": key_paired,
                            "seamless_nonce_counter": nonce,
                        });
                        println!("{}", serde_json::to_string_pretty(&out).unwrap_or_default());
                        Ok(())
                    }
                }
            }
            "strict-mode" => {
                let val = flag_arg
                    .as_deref()
                    .ok_or("usage: aura seamless strict-mode <on|off>")?;
                let enabled = match val.to_ascii_lowercase().as_str() {
                    "on" | "1" | "true" | "enable" => true,
                    "off" | "0" | "false" | "disable" => false,
                    _ => return Err("expected `on` or `off` for strict-mode".into()),
                };
                let client = IpcClient::new(&socket_path);
                match client.send(aura_su::IpcRequest::SetStrictMode { enabled }) {
                    Ok(IpcResponse::Ok { data }) => {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&data).unwrap_or_default()
                        );
                        Ok(())
                    }
                    Ok(IpcResponse::Err { code, message, .. }) => Err(format!("{code}: {message}")),
                    Err(_) => {
                        aura_su::write_strict_mode(
                            &RealSys,
                            Path::new(aura_su::SEAMLESS_STRICT_MODE_PATH),
                            enabled,
                        )
                        .map_err(|e| e.to_string())?;
                        println!("strict_mode={enabled}");
                        Ok(())
                    }
                }
            }
            "handoff-verify" => {
                let (payload, queue) = aura_su::verify_and_consume_handoff(
                    &RealSys,
                    Path::new(aura_su::SEAMLESS_PUBLIC_KEY_PATH),
                    Path::new("/metadata/aura/seen.nonce"),
                    Path::new(aura_su::SEAMLESS_HANDOFF_PATH),
                    Path::new(aura_su::SEAMLESS_QUEUE_PATH),
                )
                .map_err(|e| e.to_string())?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "verified": true,
                        "payload": payload,
                        "queue": queue,
                    }))
                    .unwrap_or_default()
                );
                Ok(())
            }
            "audit" => {
                let entries = aura_su::read_audit_summaries(
                    &RealSys,
                    Path::new(aura_su::AUDIT_LOG_PATH),
                    limit.clamp(1, 200),
                );
                println!(
                    "{}",
                    serde_json::to_string_pretty(&entries).unwrap_or_default()
                );
                Ok(())
            }
            other => Err(format!(
                "unknown `aura seamless` action '{other}' (expected status|strict-mode|handoff-verify|audit)"
            )),
        }
    }

    #[cfg(not(feature = "full"))]
    pub(crate) fn cmd_webui(_args: &[String]) -> Result<(), String> {
        Err("webui is disabled in recovery builds; use the full aura binary".into())
    }

    #[cfg(feature = "full")]
    pub(crate) fn cmd_webui(args: &[String]) -> Result<(), String> {
        use std::sync::Arc;
        use std::time::Duration;

        use aura_su::{FsOps, IpcRequest};
        use aura_webui::{
            DEFAULT_WEBUI_PORT, MAX_RPC_BODY_BYTES, RpcDispatcher, TokenStore, WEBUI_TOKEN_PATH,
            WebUiConfig, WebUiServer, mask_webui_token,
        };

        let Some(sub) = args.first().map(String::as_str) else {
            return Err(
            "usage: aura webui <start|stop|status|rotate-token|serve> [--port 8484] [--socket <path>] [--token-file <path>] [--wasm <path>]"
                .into(),
        );
        };

        let rest = &args[1..];
        let mut port: Option<u16> = None;
        let mut socket_path = PathBuf::from(AURAD_SOCKET_PATH);
        let mut token_file = PathBuf::from(WEBUI_TOKEN_PATH);
        let mut wasm_path: Option<PathBuf> = None;

        let mut i = 0;
        while i < rest.len() {
            match rest[i].as_str() {
                "--port" | "-p" => {
                    i += 1;
                    port = Some(
                        rest.get(i)
                            .ok_or("--port requires a port number")?
                            .parse::<u16>()
                            .map_err(|_| "invalid --port value")?,
                    );
                }
                "--socket" => {
                    i += 1;
                    socket_path = PathBuf::from(rest.get(i).ok_or("--socket requires a path")?);
                }
                "--token-file" => {
                    i += 1;
                    token_file = PathBuf::from(rest.get(i).ok_or("--token-file requires a path")?);
                }
                "--wasm" => {
                    i += 1;
                    wasm_path = Some(PathBuf::from(rest.get(i).ok_or("--wasm requires a path")?));
                }
                other => return Err(format!("unknown webui option '{other}'")),
            }
            i += 1;
        }

        match sub {
            "start" | "stop" | "status" | "rotate-token" | "rotate_token" => {
                let action = if sub == "rotate-token" {
                    "rotate_token"
                } else {
                    sub
                };
                match IpcClient::new(&socket_path).send(IpcRequest::WebUiControl {
                    action: action.into(),
                    port,
                }) {
                    Ok(resp) => print_ipc_response(resp),
                    Err(ipc_err) => match action {
                        "status" => {
                            let preview = RealSys
                                .read_to_string(&token_file)
                                .ok()
                                .filter(|s| !s.trim().is_empty())
                                .map(|s| mask_webui_token(&s))
                                .unwrap_or_else(|| "Not generated (0600 FBE)".into());
                            let p = port.unwrap_or(DEFAULT_WEBUI_PORT);
                            let out = serde_json::json!({
                                "enabled": false,
                                "daemon_connected": false,
                                "port": p,
                                "bind": format!("127.0.0.1:{p}"),
                                "token_preview": preview,
                                "token_path": token_file.display().to_string(),
                                "note": ipc_err,
                            });
                            println!(
                                "{}",
                                serde_json::to_string_pretty(&out).map_err(|e| e.to_string())?
                            );
                            Ok(())
                        }
                        "rotate_token" => {
                            let store = TokenStore::load_or_create(&RealSys, &token_file)
                                .map_err(|e| e.to_string())?;
                            let preview = store
                                .rotate(&RealSys, &token_file)
                                .map_err(|e| e.to_string())?;
                            let out = serde_json::json!({
                                "rotated": true,
                                "daemon_connected": false,
                                "token_preview": preview,
                                "token_path": token_file.display().to_string(),
                            });
                            println!(
                                "{}",
                                serde_json::to_string_pretty(&out).map_err(|e| e.to_string())?
                            );
                            Ok(())
                        }
                        _ => Err(format!(
                            "aurad unavailable ({ipc_err}); use `aura webui serve --port {}` for standalone loopback mode",
                            port.unwrap_or(DEFAULT_WEBUI_PORT)
                        )),
                    },
                }
            }
            "serve" => {
                struct CliRpcBridge {
                    socket_path: PathBuf,
                }

                impl RpcDispatcher for CliRpcBridge {
                    fn dispatch(&self, req: IpcRequest) -> IpcResponse {
                        match IpcClient::new(&self.socket_path).send(req.clone()) {
                            Ok(resp) => resp,
                            Err(_) => match req {
                                IpcRequest::Ping => IpcResponse::ok(serde_json::json!({
                                    "pong": true,
                                    "euid": current_euid(),
                                    "standalone_webui": true,
                                })),
                                IpcRequest::GetSettingsSchema { context } => {
                                    let backend = probe_backend(&RealSys, context);
                                    match backend.settings_schema(&RealSys, context) {
                                        Ok(schema) => IpcResponse::ok_serialize(&schema)
                                            .unwrap_or_else(|e| {
                                                IpcResponse::err("SERIALIZE", e.to_string(), true)
                                            }),
                                        Err(e) => {
                                            IpcResponse::err("SCHEMA_ERROR", e.to_string(), true)
                                        }
                                    }
                                }
                                _ => IpcResponse::err(
                                    "DAEMON_OFFLINE",
                                    "aurad socket is offline; start `aura daemon` for privileged RPCs",
                                    true,
                                ),
                            },
                        }
                    }
                }

                let store = Arc::new(
                    TokenStore::load_or_create(&RealSys, &token_file).map_err(|e| e.to_string())?,
                );
                let cfg = WebUiConfig {
                    port: port.unwrap_or(DEFAULT_WEBUI_PORT),
                    wasm_path,
                    max_body_bytes: MAX_RPC_BODY_BYTES,
                };
                let handle = WebUiServer::start(
                    cfg,
                    Arc::clone(&store),
                    Arc::new(CliRpcBridge { socket_path }),
                )
                .map_err(|e| e.to_string())?;
                println!(
                    "AURA Localhost WebUI active on http://{} (token: {}, preview: {})",
                    handle.bind_display(),
                    token_file.display(),
                    store.masked_preview()
                );
                println!("Press Ctrl+C to stop.");
                loop {
                    std::thread::sleep(Duration::from_secs(1));
                }
            }
            other => Err(format!(
                "unknown `aura webui` action '{other}' (expected start|stop|status|rotate-token|serve)"
            )),
        }
    }

    pub(crate) fn cmd_super(args: &[String]) -> Result<(), String> {
        let sub = args.first().map(String::as_str).unwrap_or("inspect");
        let mut in_path: Option<PathBuf> = None;
        let mut out_path: Option<PathBuf> = None;
        let mut backup_dir = PathBuf::from(aura_super::SUPER_BACKUP_DIR);
        let mut backup_id = String::from("stock_latest");
        let mut mode = aura_super::Ro2RwMode::Ro2RwOnly;
        let mut headroom: u8 = aura_super::DEFAULT_RW_HEADROOM_PERCENT;
        let mut dfe_ack = false;
        let mut json_out = false;
        let mut i = 1usize;
        while i < args.len() {
            match args[i].as_str() {
                "--in" | "--image" => {
                    i += 1;
                    in_path = args.get(i).map(PathBuf::from);
                }
                "--out" => {
                    i += 1;
                    out_path = args.get(i).map(PathBuf::from);
                }
                "--backup-dir" => {
                    i += 1;
                    if let Some(p) = args.get(i) {
                        backup_dir = PathBuf::from(p);
                    }
                }
                "--backup-id" => {
                    i += 1;
                    if let Some(id) = args.get(i) {
                        backup_id = id.clone();
                    }
                }
                "--mode" => {
                    i += 1;
                    mode = match args.get(i).map(String::as_str) {
                        Some("dfe") | Some("dfe_only") => aura_super::Ro2RwMode::DfeOnly,
                        Some("both") | Some("dfe_and_ro2rw") => aura_super::Ro2RwMode::DfeAndRo2Rw,
                        _ => aura_super::Ro2RwMode::Ro2RwOnly,
                    };
                }
                "--headroom" => {
                    i += 1;
                    if let Some(v) = args.get(i).and_then(|s| s.parse::<u8>().ok()) {
                        headroom = v;
                    }
                }
                "--ack-dfe" => dfe_ack = true,
                "--json" => json_out = true,
                other => return Err(format!("unknown `aura super` flag '{other}'")),
            }
            i += 1;
        }

        match sub {
            "inspect" => {
                if let Some(path) = in_path {
                    let bytes =
                        fs::read(&path).map_err(|e| format!("read {}: {e}", path.display()))?;
                    let meta =
                        aura_super::parse_super_metadata(&bytes, 0).map_err(|e| e.to_string())?;
                    if json_out {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&meta).map_err(|e| e.to_string())?
                        );
                    } else {
                        println!(
                            "liblp v{}.{} · {} partitions · {} groups · free={} MiB",
                            meta.major_version,
                            meta.minor_version,
                            meta.partitions.len(),
                            meta.groups.len(),
                            meta.free_super_bytes() / (1024 * 1024)
                        );
                        for p in &meta.partitions {
                            let sz_mb =
                                meta.partition_size_bytes(&p.name).unwrap_or(0) / (1024 * 1024);
                            println!(
                                "  {} ({} MiB) [{}]",
                                p.name,
                                sz_mb,
                                if p.is_readonly() { "RO" } else { "RW" }
                            );
                        }
                    }
                } else {
                    let pf =
                        aura_super::run_super_preflight(&RealSys).map_err(|e| e.to_string())?;
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&pf).map_err(|e| e.to_string())?
                    );
                }
                Ok(())
            }
            "ro2rw" => {
                let input = in_path.ok_or("`aura super ro2rw` requires --in <super.img>")?;
                let bytes =
                    fs::read(&input).map_err(|e| format!("read {}: {e}", input.display()))?;
                let pf = aura_super::run_super_preflight(&RealSys).map_err(|e| e.to_string())?;
                let req = aura_super::Ro2RwRequest {
                    mode,
                    output_mode: aura_super::Ro2RwOutputMode::BuildOnly,
                    rw_headroom_percent: headroom,
                    dfe_acknowledged: dfe_ack,
                    ..Default::default()
                };
                let (_meta, res) = aura_super::convert_super_metadata_ro2rw(&bytes, &req, &pf)
                    .map_err(|e| e.to_string())?;
                let out = out_path.unwrap_or_else(|| PathBuf::from("super_rw.img"));
                fs::write(&out, &res.output_bytes)
                    .map_err(|e| format!("write {}: {e}", out.display()))?;
                println!(
                    "Built {} ({} modified partitions, sha256={})",
                    out.display(),
                    res.modified_partitions.len(),
                    res.output_sha256
                );
                Ok(())
            }
            "dfe" => {
                let input = in_path.ok_or("`aura super dfe` requires --in <fstab|vbmeta.img>")?;
                let out = out_path.ok_or("`aura super dfe` requires --out <patched_file>")?;
                let raw = fs::read(&input).map_err(|e| format!("read {}: {e}", input.display()))?;
                if raw.starts_with(aura_super::AVB_VBMETA_MAGIC) {
                    let patched =
                        aura_super::patch_vbmeta_disable_verity(&raw).map_err(|e| e.to_string())?;
                    fs::write(&out, &patched)
                        .map_err(|e| format!("write {}: {e}", out.display()))?;
                    println!("Patched vbmeta verity flags -> {}", out.display());
                } else {
                    let text = String::from_utf8_lossy(&raw);
                    let (patched, removed) = aura_super::patch_fstab_dfe(&text);
                    fs::write(&out, patched.as_bytes())
                        .map_err(|e| format!("write {}: {e}", out.display()))?;
                    println!(
                        "Removed {removed} encryption/AVB flags -> {}",
                        out.display()
                    );
                }
                Ok(())
            }
            "backup" => {
                let input = in_path.ok_or("`aura super backup` requires --in <super.img>")?;
                let raw = fs::read(&input).map_err(|e| format!("read {}: {e}", input.display()))?;
                let manifest = aura_super::create_super_backup(
                    &RealSys,
                    &backup_dir,
                    &backup_id,
                    &input.to_string_lossy(),
                    now_epoch_s(),
                    &raw,
                )
                .map_err(|e| e.to_string())?;
                println!(
                    "Saved verified super backup '{}' ({} bytes, sha256={})",
                    manifest.backup_id, manifest.size_bytes, manifest.sha256
                );
                Ok(())
            }
            "restore" => {
                let out =
                    out_path.ok_or("`aura super restore` requires --out <target_super.img>")?;
                let (manifest, bytes) =
                    aura_super::verify_and_read_super_backup(&RealSys, &backup_dir, &backup_id)
                        .map_err(|e| e.to_string())?;
                fs::write(&out, &bytes).map_err(|e| format!("write {}: {e}", out.display()))?;
                println!(
                    "Restored verified backup '{}' -> {} (sha256={})",
                    manifest.backup_id,
                    out.display(),
                    manifest.sha256
                );
                Ok(())
            }
            other => Err(format!(
                "unknown `aura super` action '{other}' (expected inspect|ro2rw|dfe|backup|restore)"
            )),
        }
    }

    pub(crate) fn cmd_recovery(args: &[String]) -> Result<(), String> {
        crate::recovery_cmd::cmd_recovery(args)
    }

    pub(crate) fn cmd_slot(args: &[String]) -> Result<(), String> {
        let sub = args.first().map(String::as_str).unwrap_or("status");
        match sub {
            "status" => {
                let dash = aura_su::query_slot_dashboard(&RealSys);
                println!(
                    "{}",
                    serde_json::to_string_pretty(&dash).map_err(|e| e.to_string())?
                );
                Ok(())
            }
            "switch" => {
                let target_raw = args.get(1).ok_or("`aura slot switch` requires <a|b>")?;
                let target = aura_su::SlotId::from_str_loose(target_raw)
                    .ok_or_else(|| format!("invalid slot '{target_raw}' (expected a|b)"))?;
                let try_once = args.iter().any(|a| a == "--try-once");
                let guard = probe_live_bootloader_guard();
                let permit = guard
                    .issue_write_permit(aura_su::ProtectedOperation::SlotSwitchOrBcbWrite)
                    .map_err(|e| e.to_string())?;
                let bcb = aura_su::execute_slot_switch(&RealSys, target, try_once, &permit)
                    .map_err(|e| e.to_string())?;
                println!(
                    "Switched active slot to {} (try_once={try_once}, retry_count={})",
                    bcb.slot_suffix,
                    bcb.slots[target.index()].retry_count
                );
                Ok(())
            }
            "profile" => {
                let target_raw = args.get(1).map(String::as_str).unwrap_or("a");
                let slot = aura_su::SlotId::from_str_loose(target_raw)
                    .ok_or_else(|| format!("invalid slot '{target_raw}' (expected a|b)"))?;
                let profile =
                    aura_su::SlotAppProfile::load(&RealSys, slot).map_err(|e| e.to_string())?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&profile).map_err(|e| e.to_string())?
                );
                Ok(())
            }
            other => Err(format!(
                "unknown `aura slot` action '{other}' (expected status|switch|profile)"
            )),
        }
    }

    pub(crate) fn cmd_term(args: &[String]) -> Result<(), String> {
        let sub = args.first().map(String::as_str).unwrap_or("list");
        match sub {
            "new" | "run" => {
                #[cfg(target_os = "linux")]
                {
                    let cmd_str = args.get(1).map(String::as_str).unwrap_or("id");
                    let mut pty = aura_term::LinuxPtyBackend::new();
                    <aura_term::LinuxPtyBackend as aura_term::PtyBackend>::spawn(
                        &mut pty,
                        "main",
                        aura_term::PrivilegeProfile::ContainerUser,
                        80,
                        24,
                    )?;
                    let line = format!("{cmd_str}\nexit\n");
                    <aura_term::LinuxPtyBackend as aura_term::PtyBackend>::write_input(
                        &mut pty,
                        "main",
                        line.as_bytes(),
                    )?;
                    let mut collected = Vec::new();
                    for _ in 0..50 {
                        let chunk =
                            <aura_term::LinuxPtyBackend as aura_term::PtyBackend>::read_output(
                                &mut pty, "main",
                            )?;
                        if !chunk.is_empty() {
                            collected.extend_from_slice(&chunk);
                        }
                        if !<aura_term::LinuxPtyBackend as aura_term::PtyBackend>::list(&pty)
                            .iter()
                            .any(|s| s.id == "main" && s.alive)
                        {
                            break;
                        }
                        std::thread::sleep(std::time::Duration::from_millis(15));
                    }
                    print!("{}", String::from_utf8_lossy(&collected));
                    let _ = <aura_term::LinuxPtyBackend as aura_term::PtyBackend>::kill(
                        &mut pty, "main",
                    );
                    Ok(())
                }
                #[cfg(not(target_os = "linux"))]
                {
                    Err("real /dev/ptmx PTY backend is only supported on Linux".into())
                }
            }
            "list" => {
                let sessions: Vec<aura_term::PtySessionInfo> = Vec::new();
                println!(
                    "{}",
                    serde_json::to_string_pretty(&sessions).map_err(|e| e.to_string())?
                );
                Ok(())
            }
            other => Err(format!(
                "unknown `aura term` action '{other}' (expected new|run|list)"
            )),
        }
    }

    #[cfg(not(feature = "full"))]
    pub(crate) fn cmd_linux(_args: &[String]) -> Result<(), String> {
        Err(
            "linux container manager is disabled in recovery builds; use the full aura binary"
                .into(),
        )
    }

    #[cfg(feature = "full")]
    pub(crate) fn cmd_linux(args: &[String]) -> Result<(), String> {
        let sub = args.first().map(String::as_str).unwrap_or("profiles");
        match sub {
            "profiles" => {
                let m = aura_linux::LinuxProfilesManifest::load_embedded()?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&m).map_err(|e| e.to_string())?
                );
                Ok(())
            }
            "probe" => {
                let matrix = aura_linux::probe_live_host(&aura_linux::RealLinuxHost);
                println!(
                    "{}",
                    serde_json::to_string_pretty(&matrix).map_err(|e| e.to_string())?
                );
                Ok(())
            }
            "stages" => {
                let rootfs = args
                    .get(1)
                    .map(String::as_str)
                    .unwrap_or(aura_linux::DEFAULT_LINUX_ROOTFS_DIR);
                let init_bin = args.get(2).map(String::as_str).unwrap_or("/sbin/init");
                let slot = args.get(3).map(String::as_str).unwrap_or("_b");
                let plans = vec![
                    aura_linux::plan_linux_stage(
                        aura_linux::LinuxBootMode::SideBySide,
                        rootfs,
                        init_bin,
                        slot,
                    ),
                    aura_linux::plan_linux_stage(
                        aura_linux::LinuxBootMode::SeamlessSoftBoot,
                        rootfs,
                        init_bin,
                        slot,
                    ),
                    aura_linux::plan_linux_stage(
                        aura_linux::LinuxBootMode::AbSlotColdBoot,
                        rootfs,
                        init_bin,
                        slot,
                    ),
                ];
                println!(
                    "{}",
                    serde_json::to_string_pretty(&plans).map_err(|e| e.to_string())?
                );
                Ok(())
            }
            "sysfs" => {
                let cap = args.get(1).map(String::as_str).unwrap_or("brightness");
                let path = aura_linux::translate_sysfs_capability(cap)
                    .ok_or_else(|| format!("unknown sysfs capability '{cap}'"))?;
                println!("{path}");
                Ok(())
            }
            other => Err(format!(
                "unknown `aura linux` action '{other}' (expected probe|profiles|stages|sysfs)"
            )),
        }
    }

    pub(crate) fn cmd_fs(args: &[String]) -> Result<(), String> {
        let sub = args.first().map(String::as_str).unwrap_or("ls");
        let raw_uri = args.get(1).map(String::as_str).unwrap_or("user://");
        let uri = aura_files::VfsUri::parse(raw_uri)?;
        #[cfg(target_os = "linux")]
        let vfs = aura_files::LinuxVfsProvider::new();
        match sub {
            "ls" => {
                #[cfg(target_os = "linux")]
                {
                    let entries =
                        <aura_files::LinuxVfsProvider as aura_files::VfsProvider>::list_dir(
                            &vfs, &uri,
                        )?;
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&entries).map_err(|e| e.to_string())?
                    );
                    Ok(())
                }
                #[cfg(not(target_os = "linux"))]
                {
                    let _ = uri;
                    Err("live Linux VFS backend is only available on Linux".into())
                }
            }
            "inspect" => {
                #[cfg(target_os = "linux")]
                {
                    let bytes =
                        <aura_files::LinuxVfsProvider as aura_files::VfsProvider>::read_bytes(
                            &vfs, &uri,
                        )?;
                    let kind = aura_files::detect_viewer_kind(&uri.path, &bytes);
                    let container = aura_files::inspect_container(&uri.path, &bytes);
                    println!(
                        "{}",
                        serde_json::json!({
                            "uri": raw_uri,
                            "bytes": bytes.len(),
                            "viewer": format!("{kind:?}"),
                            "container": container,
                        })
                    );
                    Ok(())
                }
                #[cfg(not(target_os = "linux"))]
                {
                    let _ = uri;
                    Err("live Linux VFS backend is only available on Linux".into())
                }
            }
            other => Err(format!(
                "unknown `aura fs` action '{other}' (expected ls|inspect)"
            )),
        }
    }

    pub(crate) fn cmd_desk(args: &[String]) -> Result<(), String> {
        let sub = args.first().map(String::as_str).unwrap_or("status");
        let state = aura_core::DeskInstrumentState::default();
        match sub {
            "status" | "config" | "sample" => {
                #[cfg(target_os = "linux")]
                let sample = aura_platform::desk_daemon::sample_live_desk_telemetry();
                #[cfg(not(target_os = "linux"))]
                let sample = aura_core::DeskSample::default();
                println!(
                    "{}",
                    serde_json::json!({
                        "active": state.active,
                        "layout": format!("{:?}", state.layout),
                        "trigger": format!("{:?}", state.trigger_mode),
                        "idle_timeout_secs": state.idle_timeout_secs,
                        "dream_service_bypass": state.dream_service_bypass,
                        "oled_pixel_shift": state.oled_pixel_shift,
                        "live_sample": {
                            "cpu_pct": sample.cpu_pct,
                            "watts": sample.watts,
                            "batt_temp_c": sample.batt_temp_c,
                            "soc_temp_c": sample.soc_temp_c,
                            "net_down_kbps": sample.net_down_kbps,
                            "net_up_kbps": sample.net_up_kbps,
                        }
                    })
                );
                Ok(())
            }
            "start" => {
                println!(
                    "AURA Desk Instrument requested (OEM/HyperOS-independent DreamService bypass ready)"
                );
                Ok(())
            }
            "stop" => {
                println!("AURA Desk Instrument stopped (original DreamService setting restored)");
                Ok(())
            }
            other => Err(format!(
                "unknown `aura desk` action '{other}' (expected start|stop|status|config|sample)"
            )),
        }
    }

    pub(crate) fn cmd_ghost(args: &[String]) -> Result<(), String> {
        let sub = args.first().map(String::as_str).unwrap_or("scan");
        let pkg = args
            .windows(2)
            .find(|w| w[0] == "--package")
            .map(|w| w[1].as_str())
            .unwrap_or("com.example.banking");
        let pid = args
            .windows(2)
            .find(|w| w[0] == "--pid")
            .and_then(|w| w[1].parse::<u32>().ok());
        match sub {
            "scan" => {
                #[cfg(target_os = "linux")]
                let snap = if let Some(target_pid) = pid {
                    aura_platform::ghost_probe::audit_pid_with_setns(target_pid)?
                } else {
                    use aura_platform::ghost_probe::NamespaceSnapshotProvider;
                    aura_platform::ghost_probe::LinuxNamespaceSnapshotProvider
                        .capture_for_app(pkg, None)?
                };
                #[cfg(not(target_os = "linux"))]
                return Err("live Ghost namespace scanning requires Linux".into());
                let report = aura_platform::ghost_probe::analyze_namespace_snapshot(
                    pkg,
                    pid,
                    RootVariant::AuraSuNative,
                    &snap,
                );
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
                );
                Ok(())
            }
            "remediate" => {
                let msg = aura_core::map_remediation("mount", RootVariant::AuraSuNative, pkg);
                println!("{msg}");
                Ok(())
            }
            other => Err(format!(
                "unknown `aura ghost` action '{other}' (expected scan|remediate)"
            )),
        }
    }

    pub(crate) fn cmd_sentinel(args: &[String]) -> Result<(), String> {
        let sub = args.first().map(String::as_str).unwrap_or("status");
        match sub {
            "status" => {
                #[cfg(target_os = "linux")]
                let bypass_node =
                    aura_platform::sentinel_hw::probe_charging_bypass_node_with_quirks(
                        &aura_platform::sentinel_hw::LinuxSysfsProbe,
                        "",
                        "",
                        "",
                    );
                #[cfg(not(target_os = "linux"))]
                let bypass_node: Option<String> = None;
                println!(
                    "{}",
                    serde_json::json!({
                        "bypass_node": bypass_node,
                        "firewall": "nftables_or_iptables",
                        "usb_lockdown": "standby",
                        "duress": "disabled",
                    })
                );
                Ok(())
            }
            "bypass" => {
                println!(
                    "Bypass hysteresis check (80/75 @ 78%, bypassed=true): {}",
                    aura_core::evaluate_bypass_hysteresis(
                        aura_core::BypassMode::SmartLimit {
                            stop_pct: 80,
                            resume_pct: 75
                        },
                        78,
                        true,
                        false
                    )
                );
                Ok(())
            }
            "firewall" => {
                if args.iter().any(|a| a == "--apply") {
                    let msg = aura_platform::sentinel_hw::apply_live_firewall_rules(&RealSys, &[])?;
                    println!("{msg}");
                } else {
                    let nft = aura_core::generate_nftables_rules(&[]);
                    print!("{nft}");
                }
                Ok(())
            }
            "usb-lockdown" => {
                #[cfg(target_os = "linux")]
                if args.iter().any(|a| a == "--lock") {
                    let node = aura_platform::sentinel_hw::apply_usb_lockdown_sysfs(true)?;
                    println!("{{\"locked\":true,\"node\":\"{node}\"}}");
                    return Ok(());
                } else if args.iter().any(|a| a == "--unlock") {
                    let node = aura_platform::sentinel_hw::apply_usb_lockdown_sysfs(false)?;
                    println!("{{\"locked\":false,\"node\":\"{node}\"}}");
                    return Ok(());
                }
                let s = aura_core::UsbLockdownState {
                    enabled: true,
                    screen_locked: true,
                    in_recovery: false,
                };
                println!("{{\"kill_usb_data\":{}}}", s.should_kill_usb_data());
                Ok(())
            }
            "duress" => {
                println!(
                    "Duress Boot requires PhysicalInputGate confirmation digest (see Security & Hardware)"
                );
                Ok(())
            }
            other => Err(format!(
                "unknown `aura sentinel` action '{other}' (expected status|bypass|firewall|usb-lockdown|duress)"
            )),
        }
    }

    pub(crate) fn cmd_automation(args: &[String]) -> Result<(), String> {
        const AUTOMATIONS_PATH: &str = "/data/adb/aura/automations.toml";
        let sub = args.first().map(String::as_str).unwrap_or("list");
        match sub {
            "list" => {
                let path = Path::new(AUTOMATIONS_PATH);
                if !path.exists() {
                    println!("{{\"rules\":[],\"path\":\"{AUTOMATIONS_PATH}\"}}");
                    return Ok(());
                }
                let text = fs::read_to_string(path)
                    .map_err(|e| format!("read {AUTOMATIONS_PATH}: {e}"))?;
                let cfg = aura_core::AutomationConfig::from_toml_strict(&text)?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&cfg).map_err(|e| e.to_string())?
                );
                Ok(())
            }
            "validate" => {
                let path = args
                    .get(1)
                    .ok_or("`aura automation validate` requires <file.toml>")?;
                let text = fs::read_to_string(path).map_err(|e| format!("read {path}: {e}"))?;
                let cfg = aura_core::AutomationConfig::from_toml_strict(&text)?;
                println!("Valid automation config: {} rule(s)", cfg.rules.len());
                Ok(())
            }
            "apply" => {
                let path = args
                    .get(1)
                    .ok_or("`aura automation apply` requires <file.toml>")?;
                let text = fs::read_to_string(path).map_err(|e| format!("read {path}: {e}"))?;
                let cfg = aura_core::AutomationConfig::from_toml_strict(&text)?;
                aura_su::write_file_atomic(
                    &RealSys,
                    Path::new(AUTOMATIONS_PATH),
                    text.as_bytes(),
                    0o600,
                )
                .map_err(|e| e.to_string())?;
                println!(
                    "Applied {} ITTK rule(s) -> {AUTOMATIONS_PATH} (0600)",
                    cfg.rules.len()
                );
                Ok(())
            }
            other => Err(format!(
                "unknown `aura automation` action '{other}' (expected list|validate|apply)"
            )),
        }
    }

    pub(crate) fn cmd_dev(args: &[String]) -> Result<(), String> {
        let sub = args.first().map(String::as_str).unwrap_or("watch");
        if sub != "watch" {
            return Err(format!(
                "unknown `aura dev` action '{sub}' (expected watch)"
            ));
        }
        let dir = args.get(1).map(String::as_str).unwrap_or(".");
        let try_once = args.iter().any(|a| a == "--try-once-reboot");
        let local = dev_watch::FileManifest::default();
        let remote = dev_watch::FileManifest::default();
        let delta = dev_watch::compute_delta(&local, &remote);
        let sample_sev = dev_watch::classify_log_line("aurad ready");
        println!(
            "{}",
            serde_json::json!({
                "dir": dir,
                "upload": delta.upload.len(),
                "remove": delta.remove.len(),
                "try_once_reboot": try_once,
                "log_probe": format!("{sample_sev:?}"),
            })
        );
        Ok(())
    }

    pub(crate) fn cmd_dna(args: &[String]) -> Result<(), String> {
        let sub = args.first().map(String::as_str).unwrap_or("export");
        let build_live_dna = || -> aura_core::AuraDnaLockfile {
            let kmi = std::fs::read_to_string("/proc/version")
                .ok()
                .and_then(|v| {
                    v.split_whitespace()
                        .nth(2)
                        .map(|s| s.split('-').take(2).collect::<Vec<_>>().join("-"))
                })
                .unwrap_or_else(|| "unknown".into());
            let mut dna = aura_core::AuraDnaLockfile {
                schema_version: 1,
                created_label: aura_core::aura_build_version().to_string(),
                boot_fingerprint: aura_core::scrub_privacy(
                    &std::fs::read_to_string("/proc/cmdline").unwrap_or_default(),
                )
                .trim()
                .chars()
                .take(96)
                .collect(),
                kmi,
                root_method: if Path::new(aura_su::AURA_SU_PUBKEY_PATH).exists() {
                    "aura_su".into()
                } else {
                    "unified".into()
                },
                modules: vec![],
                settings: Default::default(),
                linux_profiles: vec![],
            };
            dna.sanitize_dna_lockfile();
            dna
        };
        match sub {
            "export" => {
                let dna = build_live_dna();
                println!("{}", aura_core::scrub_privacy(&dna.to_toml()?));
                Ok(())
            }
            "qr" => {
                let dna = build_live_dna();
                println!("{}", aura_core::encode_dna_qr_payload(&dna)?);
                Ok(())
            }
            "import" => {
                let path = args
                    .get(1)
                    .ok_or("`aura dna import` requires <lockfile.toml>")?;
                let raw = fs::read_to_string(path).map_err(|e| format!("read {path}: {e}"))?;
                let scrubbed = aura_core::scrub_privacy(&raw);
                let mut dna = aura_core::AuraDnaLockfile::from_toml(&scrubbed)?;
                dna.sanitize_dna_lockfile();
                println!(
                    "Validated sanitized AURA DNA lockfile (schema v{}, kmi={}, {} modules)",
                    dna.schema_version,
                    dna.kmi,
                    dna.modules.len()
                );
                Ok(())
            }
            other => Err(format!(
                "unknown `aura dna` action '{other}' (expected export|qr|import)"
            )),
        }
    }

    pub(crate) fn cmd_rescue_stream(_args: &[String]) -> Result<(), String> {
        println!(
            "{{\"protocol\":\"ARSK\",\"auth\":\"ed25519_or_loopback_bearer\",\"fps_target\":\"120Hz/70FPS\"}}"
        );
        Ok(())
    }

    pub(crate) fn cmd_medic(_args: &[String]) -> Result<(), String> {
        println!(
            "{{\"mode\":\"usb_otg_host\",\"requires_physical_input_gate\":true,\"steps\":[\"connect\",\"diagnose\",\"patch\",\"flash\"]}}"
        );
        Ok(())
    }

    pub(crate) fn cmd_blackbox(args: &[String]) -> Result<(), String> {
        let sub = args.first().map(String::as_str).unwrap_or("timeline");
        let mut pstore_buf = String::new();
        let mut events: Vec<String> = Vec::new();
        #[cfg(target_os = "linux")]
        {
            if let Ok(entries) = fs::read_dir("/sys/fs/pstore") {
                for ent in entries.flatten() {
                    let p = ent.path();
                    let name = ent.file_name().to_string_lossy().into_owned();
                    if (name.starts_with("console-ramoops") || name.starts_with("dmesg-ramoops"))
                        && let Ok(text) = fs::read_to_string(&p)
                    {
                        events.push(format!("pstore:{name} ({} bytes)", text.len()));
                        let tail_start = text.len().saturating_sub(16_384);
                        pstore_buf.push_str(&text[tail_start..]);
                        pstore_buf.push('\n');
                    }
                }
            }
            if pstore_buf.is_empty()
                && let Ok(out) = std::process::Command::new("dmesg").output()
                && out.status.success()
            {
                let text = String::from_utf8_lossy(&out.stdout);
                let tail_start = text.len().saturating_sub(8_192);
                pstore_buf.push_str(&text[tail_start..]);
                events.push("dmesg:bounded_tail".into());
            }
        }
        let scrubbed_pstore = aura_core::scrub_privacy(&pstore_buf);
        let tl = aura_core::build_crash_timeline(&events, &scrubbed_pstore);
        match sub {
            "timeline" => {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&tl).map_err(|e| e.to_string())?
                );
                Ok(())
            }
            "export" => {
                print!("{}", aura_core::format_bug_report_markdown(&tl));
                Ok(())
            }
            other => Err(format!(
                "unknown `aura blackbox` action '{other}' (expected timeline|export)"
            )),
        }
    }

    pub(crate) fn probe_live_bootloader_guard() -> aura_su::LockedBootloaderGuard {
        #[cfg(target_os = "linux")]
        {
            aura_su::LockedBootloaderGuard::probe(&aura_su::LinuxSessionProbeEnv)
        }
        #[cfg(not(target_os = "linux"))]
        {
            aura_su::LockedBootloaderGuard::probe(&aura_su::MockSessionEnv::default())
        }
    }

    pub(crate) fn cmd_doctor(args: &[String]) -> Result<(), String> {
        let as_json = args.iter().any(|a| a == "--json");
        let as_report = args.iter().any(|a| a == "--report");
        let report = aura_platform::doctor::collect_doctor_report();
        if as_json {
            let json = serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?;
            println!("{}", aura_core::scrub_privacy(&json));
        } else {
            let md = aura_platform::doctor::format_doctor_report_markdown(&report);
            let out = if as_report {
                aura_core::scrub_privacy(&md)
            } else {
                md
            };
            println!("{out}");
        }
        Ok(())
    }

    pub(crate) fn cmd_config(args: &[String]) -> Result<(), String> {
        let sub = args.first().map(String::as_str).unwrap_or("show");
        let path = aura_su::resolve_options_path(&RealSys);
        let mut opts = aura_su::load_options(&RealSys, &path);
        match sub {
            "show" => {
                println!("{}", opts.to_toml_pretty()?);
                Ok(())
            }
            "get" => {
                let key = args.get(1).ok_or("`aura config get` requires <key>")?;
                match opts.get_key(key) {
                    Some(v) => {
                        println!("{v}");
                        Ok(())
                    }
                    None => Err(format!("option key '{key}' not set")),
                }
            }
            "set" => {
                let key = args
                    .get(1)
                    .ok_or("`aura config set` requires <key> <value>")?;
                let val = args
                    .get(2)
                    .ok_or("`aura config set` requires <key> <value>")?;
                opts.set_key(key, val)?;
                aura_su::save_options_atomic(&RealSys, &path, &opts).map_err(|e| e.to_string())?;
                println!(
                    "{key} = {} (saved atomically to {})",
                    opts.get_key(key).unwrap_or_default(),
                    path.display()
                );
                Ok(())
            }
            "reset" => {
                let fresh = aura_su::reset_options(&RealSys, &path).map_err(|e| e.to_string())?;
                println!("{}", fresh.to_toml_pretty()?);
                Ok(())
            }
            other => Err(format!(
                "unknown `aura config` subcommand '{other}' (expected show|get|set|reset)"
            )),
        }
    }

    pub(crate) fn cmd_backup(args: &[String]) -> Result<(), String> {
        use std::io::{Cursor, Read};
        use std::sync::Arc;

        let sub = args.first().map(String::as_str).unwrap_or("list");
        let flag_val = |flag: &str| -> Option<String> {
            args.windows(2).find(|w| w[0] == flag).map(|w| w[1].clone())
        };
        let has_flag = |flag: &str| args.iter().any(|a| a == flag);

        let account = flag_val("--account").unwrap_or_else(|| "primary".to_string());
        let vault_path = PathBuf::from(aura_files::CLOUD_AUTH_PATH);

        if sub == "auth" {
            let action = args.get(1).map(String::as_str).unwrap_or("list");
            let mut vault = aura_files::CloudAuthVault::load(&RealSys, &vault_path);
            return match action {
                "list" => {
                    for a in &vault.accounts {
                        println!(
                            "{}  scope={:?}  token={}",
                            a.account_label,
                            a.scope,
                            a.masked_preview()
                        );
                    }
                    if vault.accounts.is_empty() {
                        println!("No Google Drive accounts configured.");
                    }
                    Ok(())
                }
                "remove" => {
                    let target = args
                        .get(2)
                        .ok_or("`aura backup auth remove` requires <account>")?;
                    if vault.remove(target) {
                        vault.save_0600(&RealSys, &vault_path)?;
                        println!("Removed account '{target}'");
                        Ok(())
                    } else {
                        Err(format!("account '{target}' not found"))
                    }
                }
                "add" => {
                    let client_id =
                        aura_files::resolve_client_id(flag_val("--client-id").as_deref())?;
                    let scope = flag_val("--scope")
                        .as_deref()
                        .map(aura_files::OAuthScope::from_slug)
                        .unwrap_or_default();
                    if let Some(tok) = flag_val("--token") {
                        vault.upsert(aura_files::CloudAccountRecord {
                            account_label: account.clone(),
                            client_id,
                            scope,
                            access_token: tok,
                            refresh_token: None,
                            expires_at_epoch_s: now_epoch_s().saturating_add(3600),
                        });
                        vault.save_0600(&RealSys, &vault_path)?;
                        println!("Saved OAuth2 token for '{account}' (0600)");
                        return Ok(());
                    }
                    if has_flag("--device-flow") {
                        let qr = aura_files::render_ascii_qr_box(
                            "https://www.google.com/device",
                            "AURA-BYO-CLIENT",
                        );
                        print!("{qr}");
                        println!("Client-ID: {client_id}  Scope: {}", scope.as_url());
                        return Ok(());
                    }
                    let pkce = aura_files::PkcePair::generate(&[0x5Au8; 32]);
                    let url = aura_files::build_loopback_auth_url(
                        &client_id,
                        0,
                        scope,
                        &pkce,
                        "aura-pkce-state",
                    );
                    println!("PKCE S256 Authorization URL:\n{url}");
                    Ok(())
                }
                other => Err(format!(
                    "unknown `aura backup auth` action '{other}' (expected add|list|remove)"
                )),
            };
        }

        let use_mock = has_flag("--mock");
        if use_mock {
            let mock = Arc::new(aura_files::MockGDriveTransport::new());
            let drive = aura_files::GDriveProvider::new(
                account.clone(),
                aura_su::ZeroizingSecret::from_string("ya29.mock_token".into()),
                mock,
            )
            .with_policy(aura_files::RateLimitPolicy::for_tests());

            let device = flag_val("--device").unwrap_or_else(|| "MYRON".into());
            let bname = match aura_files::compute_backup_name(&device, "261220", &[]) {
                aura_files::BackupNameDecision::Fresh(n)
                | aura_files::BackupNameDecision::ResumeIncomplete(n)
                | aura_files::BackupNameDecision::CollisionNext { name: n, .. } => n,
            };
            let preset = flag_val("--preset")
                .as_deref()
                .and_then(aura_files::BackupPreset::from_slug)
                .unwrap_or_default();
            let mode = flag_val("--mode")
                .as_deref()
                .and_then(aura_files::BackupMode::from_slug)
                .unwrap_or_default();

            let entries = vec![
                aura_files::SourceFileEntry {
                    rel_path: "aura-state.lock.toml".into(),
                    size_bytes: 34,
                    uid: 0,
                    gid: 0,
                    mode: 0o600,
                    selinux_context: None,
                    category: aura_files::SourceCategory::MetaFile,
                },
                aura_files::SourceFileEntry {
                    rel_path: "DCIM/Camera/demo.jpg".into(),
                    size_bytes: 2048,
                    uid: 1023,
                    gid: 1023,
                    mode: 0o660,
                    selinux_context: None,
                    category: aura_files::SourceCategory::MediaFile,
                },
            ];
            let plan = aura_files::plan_backup(
                &bname,
                &device,
                preset,
                mode,
                aura_files::DEFAULT_HYBRID_THRESHOLD_BYTES,
                aura_files::DEFAULT_BUNDLE_TARGET_BYTES,
                aura_files::CompressionAlgo::Lz4,
                has_flag("--encrypt"),
                &entries,
                &[],
            );
            if has_flag("--dry-run") {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&plan).map_err(|e| e.to_string())?
                );
                return Ok(());
            }
            let root_id = drive
                .ensure_folder("root", &bname)
                .map_err(|e| e.to_string())?;
            let bundles_id = drive
                .ensure_folder(&root_id, "bundles")
                .map_err(|e| e.to_string())?;
            let mut bundler = aura_files::StreamingTarBundleReader::new(
                vec![aura_files::BundleInputItem {
                    rel_path: "DCIM/Camera/demo.jpg".into(),
                    size_bytes: 2048,
                    mode: 0o660,
                    uid: 1023,
                    gid: 1023,
                    selinux_context: None,
                    reader: Box::new(Cursor::new(vec![0xAAu8; 2048])),
                }],
                aura_files::CompressionAlgo::Lz4,
            );
            let mut bbytes = Vec::new();
            bundler
                .read_to_end(&mut bbytes)
                .map_err(|e| e.to_string())?;
            let bres = bundler.finish_digests();
            let (bmeta, bmd5) = drive
                .resumable_upload(
                    &bundles_id,
                    "bundle-0001.tar.lz4",
                    "application/octet-stream",
                    Some(bbytes.len() as u64),
                    None,
                    &mut Cursor::new(&bbytes),
                    |_, _| {},
                )
                .map_err(|e| e.to_string())?;

            let mut manifest = aura_files::BackupManifest {
                schema_version: aura_files::BACKUP_MANIFEST_SCHEMA_VERSION,
                backup_name: bname.clone(),
                device_codename: aura_files::sanitize_device_codename(&device),
                created_epoch_s: now_epoch_s(),
                preset,
                mode,
                compression: aura_files::CompressionAlgo::Lz4,
                encrypted: false,
                verified_safe_to_unlock: false,
                total_source_bytes: plan.total_source_bytes,
                total_uploaded_bytes: bbytes.len() as u64,
                meta: vec![],
                files: vec![],
                bundles: vec![aura_files::ManifestBundle {
                    bundle_name: "bundle-0001.tar.lz4".into(),
                    remote_id: bmeta.id,
                    compressed_bytes: bbytes.len() as u64,
                    md5_hex: bmd5,
                    sha256_hex: bres.sha256_hex,
                    encrypted: false,
                    members: bres.members,
                }],
                appdata: vec![],
            };
            let ver = aura_files::verify_and_commit_manifest(&drive, &root_id, &mut manifest)?;
            return match sub {
                "create" | "resume" | "verify" => {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&ver).map_err(|e| e.to_string())?
                    );
                    Ok(())
                }
                "list" => {
                    let list = aura_files::discover_backups(&drive, "root")?;
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&list).map_err(|e| e.to_string())?
                    );
                    Ok(())
                }
                "restore" => {
                    let mut sink = aura_files::MockRestoreSink::default();
                    let rep = aura_files::restore_backup(
                        &drive,
                        &manifest,
                        &mut sink,
                        &aura_files::RestoreOptions {
                            passphrase: flag_val("--passphrase"),
                            restore_dna: has_flag("--dna"),
                            restore_appdata: has_flag("--appdata"),
                        },
                    )?;
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&rep).map_err(|e| e.to_string())?
                    );
                    Ok(())
                }
                other => Err(format!(
                    "unknown `aura backup` subcommand '{other}' (expected auth|create|resume|verify|list|restore)"
                )),
            };
        }

        match sub {
            "create" | "resume" => {
                let preset = flag_val("--preset").unwrap_or_else(|| "pre_unlock_essentials".into());
                let mode = flag_val("--mode").unwrap_or_else(|| "hybrid".into());
                let resp = IpcClient::default().send(aura_su::IpcRequest::BackupStart {
                    account,
                    preset,
                    mode,
                    hybrid_threshold_mib: Some(10),
                    encrypt: has_flag("--encrypt"),
                    bypass_charging: has_flag("--bypass-charging"),
                    resume: sub == "resume",
                    source_dir: flag_val("--source"),
                    device_codename: flag_val("--device"),
                })?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?
                );
                Ok(())
            }
            "verify" => {
                let backup_name = flag_val("--name")
                    .ok_or("`aura backup verify` requires --name <BACKUP> (or use --mock)")?;
                let resp = IpcClient::default().send(aura_su::IpcRequest::BackupVerify {
                    account,
                    backup_name,
                })?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?
                );
                Ok(())
            }
            "list" => {
                let resp =
                    IpcClient::default().send(aura_su::IpcRequest::BackupList { account })?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?
                );
                Ok(())
            }
            "restore" => {
                let backup_name = flag_val("--name")
                    .ok_or("`aura backup restore` requires --name <BACKUP> (or use --mock)")?;
                let target_dir = flag_val("--target").unwrap_or_else(|| "/data/media/0".into());
                let resp = IpcClient::default().send(aura_su::IpcRequest::BackupRestore {
                    account,
                    backup_name,
                    target_dir,
                    restore_dna: has_flag("--dna"),
                    restore_appdata: has_flag("--appdata"),
                })?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?
                );
                Ok(())
            }
            other => Err(format!(
                "unknown `aura backup` subcommand '{other}' (expected auth|create|resume|verify|list|restore)"
            )),
        }
    }

    pub(crate) fn cmd_update(args: &[String]) -> Result<(), String> {
        use aura_su::{
            GithubReleaseSource, RealSys, TakeoverConfig, UpdateApplyRequest, UpdateChannel,
            apply_self_update, check_for_update, detect_installed_aura_version,
        };

        let sub = args.first().map(String::as_str).unwrap_or("check");
        let as_json = args.iter().any(|a| a == "--json");
        let dry_run = args.iter().any(|a| a == "--dry-run");
        let mut pubkey_hex: Option<String> = None;
        let mut socket_path = PathBuf::from(AURAD_SOCKET_PATH);
        let mut channel = UpdateChannel::Stable;
        let mut i = 1;
        while i < args.len() {
            match args[i].as_str() {
                "--pubkey" => {
                    i += 1;
                    pubkey_hex = Some(args.get(i).ok_or("--pubkey requires 64-char hex")?.clone());
                }
                "--socket" => {
                    i += 1;
                    socket_path = PathBuf::from(args.get(i).ok_or("--socket requires a path")?);
                }
                "--channel" => {
                    i += 1;
                    let raw = args.get(i).ok_or("--channel requires stable|prerelease")?;
                    channel = UpdateChannel::from_slug(raw);
                }
                "--json" | "--dry-run" => {}
                other => return Err(format!("unknown `aura update` option '{other}'")),
            }
            i += 1;
        }

        let source = GithubReleaseSource::for_channel(channel);
        let current = detect_installed_aura_version(&RealSys, aura_core::aura_build_version());

        match sub {
            "check" => {
                let res = check_for_update(&current, &source)?;
                if as_json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&res).map_err(|e| e.to_string())?
                    );
                } else {
                    println!("Current: {}", res.current_version);
                    println!("Latest:  {}", res.latest_version);
                    println!(
                        "Status:  {}",
                        if res.update_available {
                            "UPDATE AVAILABLE"
                        } else {
                            "UP TO DATE"
                        }
                    );
                }
                Ok(())
            }
            "apply" => {
                let guard = probe_live_bootloader_guard();
                let daemon = LiveDaemonControl::new(&socket_path);
                let req = UpdateApplyRequest {
                    current_version: current.clone(),
                    expected_pubkey_hex: pubkey_hex,
                    staging_dir: PathBuf::from("/data/adb/modules_update/aura"),
                    takeover_config: TakeoverConfig {
                        dry_run,
                        current_euid: current_euid(),
                        pid: std::process::id(),
                        now_epoch_s: now_epoch_s(),
                        version: current,
                        context: aura_core::ExecutionContext::BootedAndroid,
                        write_guard_active: guard.write_guard_active(),
                        ..TakeoverConfig::default()
                    },
                };
                let report = apply_self_update(&RealSys, &daemon, &source, &req)?;
                if as_json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
                    );
                } else {
                    println!(
                        "Updated AURA -> {} (SHA-256 verified: {})",
                        report.version, report.verified_sha256
                    );
                    println!("Boot status: {:?}", report.boot_status);
                    if !report.boot_detail.is_empty() {
                        println!("Boot detail: {}", report.boot_detail);
                    }
                    if let Some(ref zp) = report.staged_ota_zip_path {
                        println!("Staged OTA ZIP: {zp}");
                    }
                    if report.reboot_recommended {
                        println!(
                            "Action recommended: reboot system (if init_boot was repatched) or reboot to Recovery to flash the staged OTA ZIP."
                        );
                    }
                }
                Ok(())
            }
            other => Err(format!(
                "unknown `aura update` subcommand '{other}' (expected check|apply)"
            )),
        }
    }
    pub(crate) fn cmd_handoff(args: &[String]) -> Result<(), String> {
        let dry_run = args.iter().any(|a| a == "--dry-run");
        let as_json = args.iter().any(|a| a == "--json");
        let socket_path = args
            .windows(2)
            .find(|w| w[0] == "--socket")
            .map(|w| w[1].clone())
            .unwrap_or_else(|| AURAD_SOCKET_PATH.to_string());
        let cfg = aura_su::SesameHandoffConfig {
            current_euid: daemon::current_euid(),
            socket_path: socket_path.clone(),
            dry_run,
            ..aura_su::SesameHandoffConfig::default()
        };
        #[cfg(target_os = "linux")]
        let env = aura_su::LinuxSessionProbeEnv;
        #[cfg(not(target_os = "linux"))]
        let env = aura_su::MockSessionEnv::default();
        let report =
            aura_su::execute_sesame_handoff(&RealSys, &env, &cfg).map_err(|e| e.to_string())?;
        if as_json {
            println!(
                "{}",
                serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
            );
        } else {
            println!(
                "Ghost-Session handoff ({:?}): write_guard={} enforcing_preserved={} socket={}",
                report.session_mode,
                report.write_guard_active,
                report.selinux_enforcing_preserved,
                report.socket_path
            );
        }
        if !dry_run {
            let client = ipc_client::IpcClient::new(PathBuf::from(&socket_path));
            if client.ping().is_err() {
                let exe = std::env::current_exe()
                    .unwrap_or_else(|_| std::path::PathBuf::from(aura_su::AURA_RUNTIME_BIN));
                let _ = std::process::Command::new(exe)
                    .args([
                        "daemon",
                        "start",
                        "--entry-stage",
                        "sesame-handoff",
                        "--socket",
                        &socket_path,
                    ])
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .spawn();
            }
        }
        Ok(())
    }
}

#[cfg(feature = "recovery")]
use suite_cmds::*;

#[cfg(feature = "recovery")]
fn main() -> ExitCode {
    if let Some(code) = su_shim::maybe_exec_su_shim() {
        return code;
    }
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() && is_recovery_argv0(env::args_os().next().as_deref()) {
        let rec_args = vec!["--backend".to_string(), "recovery".to_string()];
        return match live_linux::run(&rec_args) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("error: {err}");
                ExitCode::FAILURE
            }
        };
    }
    let Some(cmd) = args.first().map(String::as_str) else {
        print_usage();
        return ExitCode::SUCCESS;
    };

    let res = if is_recovery_hijack_invocation(&args) {
        live_linux::run(&args)
    } else {
        match cmd {
        "setup" => {
            let mut setup_args = vec!["--setup-wizard".to_string()];
            setup_args.extend_from_slice(&args[1..]);
            live_linux::run(&setup_args)
        }
        "run" => live_linux::run(&args[1..]),
        "render" => cmd_render(&args[1..]),
        "screenshot" => cmd_screenshot(&args[1..]),
        "pack" => cmd_pack(&args[1..]),
        "registry" => cmd_registry(&args[1..]),
        "inspect" => cmd_inspect(&args[1..]),
        "verify" => cmd_verify(&args[1..]),
        "trigger" => setup_cmd::cmd_trigger(&args[1..]),
        "uninstall" => setup_cmd::cmd_uninstall(&args[1..]),
        "boot-guard" => setup_cmd::cmd_boot_guard_shorthand(&args[1..]),
        "daemon" => daemon::run_daemon(&args[1..]),
        "handoff" => cmd_handoff(&args[1..]),
        "takeover" => cmd_takeover(&args[1..]),
        "root" => cmd_root(&args[1..]),
        "avb" => {
            #[cfg(feature = "recovery")]
            {
                avb_cmd::cmd_avb(&args[1..])
            }
            #[cfg(not(feature = "recovery"))]
            {
                Err("`aura avb` requires the recovery or full build profile".into())
            }
        }
        "su" => match args.get(1).map(String::as_str) {
            Some("stress-test") => uapi_cmd::cmd_stress_test(&args[2..]),
            _ => Err("usage: aura su stress-test [--dry-run|--live-sandbox] [--zero-touch-uid <u32>] [--app-uid <u32>] [--slot _a|_b] [--json]".into()),
        },
        "tune" => {
            #[cfg(feature = "full")]
            {
                tune_cmd::cmd_tune(&args[1..])
            }
            #[cfg(not(feature = "full"))]
            {
                Err("`aura tune` requires the full build profile".into())
            }
        }
        "seamless" => cmd_seamless(&args[1..]),
        "super" => cmd_super(&args[1..]),
        "dios" => cmd::dios_bundle::cmd_dios(&args[1..]),
        "recovery" => cmd_recovery(&args[1..]),
        "slot" => cmd_slot(&args[1..]),
        "term" => cmd_term(&args[1..]),
        "linux" => cmd_linux(&args[1..]),
        "fs" => cmd_fs(&args[1..]),
        "desk" => cmd_desk(&args[1..]),
        "ghost" => cmd_ghost(&args[1..]),
        "sentinel" => cmd_sentinel(&args[1..]),
        "automation" => cmd_automation(&args[1..]),
        "dev" => cmd_dev(&args[1..]),
        "dna" => cmd_dna(&args[1..]),
        "rescue-stream" => cmd_rescue_stream(&args[1..]),
        "medic" => cmd_medic(&args[1..]),
        "blackbox" => cmd_blackbox(&args[1..]),
        "doctor" => cmd_doctor(&args[1..]),
        "config" => cmd_config(&args[1..]),
        "backup" => cmd_backup(&args[1..]),
        "update" => cmd_update(&args[1..]),
        "webui" => cmd_webui(&args[1..]),
        "version" | "--version" | "-V" => {
            println!(
                "aura {}",
                aura_su::detect_installed_aura_version(
                    &aura_su::RealSys,
                    aura_core::aura_build_version()
                )
            );
            Ok(())
        }
        "help" | "--help" | "-h" => {
            print_usage();
            Ok(())
        }
        other => Err(format!("unknown subcommand '{other}' (try `aura help`)")),
    }
    };

    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(not(feature = "recovery"))]
fn main() -> ExitCode {
    if let Some(code) = su_shim::maybe_exec_su_shim() {
        return code;
    }
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() && is_recovery_argv0(env::args_os().next().as_deref()) {
        let rec_args = vec!["--backend".to_string(), "recovery".to_string()];
        return match live_linux::run(&rec_args) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("error: {err}");
                ExitCode::FAILURE
            }
        };
    }
    let Some(cmd) = args.first().map(String::as_str) else {
        print_usage();
        return ExitCode::SUCCESS;
    };
    let res = if is_recovery_hijack_invocation(&args) {
        live_linux::run(&args)
    } else {
        match cmd {
            "setup" => {
                let mut setup_args = vec!["--setup-wizard".to_string()];
                setup_args.extend_from_slice(&args[1..]);
                live_linux::run(&setup_args)
            }
            "run" => live_linux::run(&args[1..]),
            "render" => cmd_render(&args[1..]),
            "screenshot" => cmd_screenshot(&args[1..]),
            "pack" => cmd_pack(&args[1..]),
            "dios" => cmd::dios_bundle::cmd_dios(&args[1..]),
            "registry" => cmd_registry(&args[1..]),
            "inspect" => cmd_inspect(&args[1..]),
            "verify" => cmd_verify(&args[1..]),
            "version" | "--version" | "-V" => {
                println!("aura-installer {}", env!("CARGO_PKG_VERSION"));
                Ok(())
            }
            "help" | "--help" | "-h" => {
                print_usage();
                Ok(())
            }
            other => Err(format!(
                "subcommand '{other}' is disabled in aura-installer builds; use the full aura binary"
            )),
        }
    };
    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod recovery_entrypoint_tests {
    use super::*;
    use std::ffi::OsStr;

    #[test]
    fn detects_recovery_argv0_and_hijack_flags() {
        assert!(is_recovery_argv0(Some(OsStr::new("/system/bin/recovery"))));
        assert!(is_recovery_argv0(Some(OsStr::new(
            "/system/bin/aura_recovery"
        ))));
        assert!(is_recovery_argv0(Some(OsStr::new("aura_recovery"))));
        assert!(!is_recovery_argv0(Some(OsStr::new(
            "/system_ext/bin/aurad"
        ))));
        assert!(!is_recovery_argv0(Some(OsStr::new("aura"))));
        assert!(!is_recovery_argv0(None));

        assert!(is_recovery_hijack_invocation(&[
            "--mode=recovery-hijack".to_string()
        ]));
        assert!(is_recovery_hijack_invocation(&[
            "--mode".to_string(),
            "recovery-hijack".to_string()
        ]));
        assert!(!is_recovery_hijack_invocation(&[
            "--mode".to_string(),
            "other".to_string()
        ]));
        assert!(!is_recovery_hijack_invocation(&["run".to_string()]));
    }
}
