use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

mod daemon;
mod ipc_client;

use aura_core::{
    AuraApp, ExecutionContext, NavTab, RootFamily, RootVariant, SettingValue, ThemeId,
    WizardManifest,
};
use aura_pkg::{
    inspect_zip_package, pack_directory_to_zip, sha256_hex, verify_ed25519, verify_sha256,
};
use aura_platform::headless::save_pixmap_png;
use aura_platform::telemetry::collect_telemetry;
use aura_root::{
    AURA_MODULE_DIR, AURA_TRIGGER_PACKAGE, AURAD_SOCKET_PATH, BootPatchArtifacts, BootPatchRequest,
    IpcResponse, RealSys, TakeoverConfig, TriggerAuthConfig, boot_guard, detect_legacy_managers,
    inspect_boot_target, modules, patch_boot_image, probe_backend, run_self_test, run_takeover,
};

use crate::daemon::{LiveDaemonControl, current_euid, now_epoch_s};
use crate::ipc_client::IpcClient;

fn print_usage() {
    println!(
        "AURA {} — All-in-One Universal Runtime for Android\n\
         IBM Design Language · Pure Rust (MIT OR Apache-2.0)\n\
         Inspired by amarullz's AROMA Installer\n\n\
         USAGE:\n  \
         aura run [--theme g100|g90|g10|white] [--rot 0|90|180|270] [--backend auto|android|recovery] [--bridge-dex <path>]\n  \
         aura render [--manifest <file>] --out <out.png> [--width 1440] [--height 3120] [--theme g100] [--tab overview|root|modules|installer|system] [--scale 1.0]\n  \
         aura pack <template_or_module_dir> --out <package.zip>\n  \
         aura inspect <manifest.json|manifest.toml|package.zip>\n  \
         aura verify <file> [--sha256 <hex>] [--pubkey <hex> --sig <hex>]\n  \
         aura daemon [--socket <path>] [--trigger-cert-sha256 <hex>] [--once]\n  \
         aura takeover [--source <dir>] [--dry-run] [--json] [--replace-legacy-managers] [--socket <path>] [--trigger-cert-sha256 <hex>]\n  \
         aura root <status|schema|apply|modules|legacy|self-test|snapshots|boot-guard|boot-inspect|boot-patch|open-gui|ping> [options]\n  \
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
        other => Err(format!(
            "unknown --tab '{other}' (expected overview|root|modules|installer|system)"
        )),
    }
}

#[cfg(target_os = "linux")]
mod live_linux {
    use std::path::Path;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};

    use aura_core::{
        AuraApp, ExecutionContext, FrameOutcome, RootFamily, RootVariant, Rotation,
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
    use aura_root::{
        AURA_MODULE_DIR, AURA_TRIGGER_ASSET_CERT_REL, AURA_TRIGGER_CERT_REL, AURAD_DIR,
        AURAD_SOCKET_PATH, AURAD_STATE_PATH, BootGuardStatus, BootPatchArtifacts, BootPatchRequest,
        IpcRequest, IpcResponse, RealSys, SnapshotMeta, TakeoverConfig, TakeoverState,
        TriggerAuthConfig, boot_guard, generate_superkey, patch_boot_image, probe_backend,
        run_takeover,
    };

    use crate::daemon::{LiveDaemonControl, current_euid, now_epoch_s};
    use crate::ipc_client::IpcClient;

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

        fn poke_wake(&mut self) {
            match self {
                Self::AndroidGpu(b) => b.poke_wake(),
                Self::RecoveryDrm(r) => r.poke_wake(),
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
        let mut theme = ThemeId::Gray100;
        let mut rotation = Rotation::Deg0;
        let mut bridge_dex: Option<String> = None;
        let mut backend_req = String::from("auto");

        let mut i = 0;
        while i < args.len() {
            match args[i].as_str() {
                "--theme" | "-t" => {
                    i += 1;
                    let slug = args.get(i).ok_or("--theme requires a value")?;
                    theme = ThemeId::from_slug(slug).ok_or_else(|| {
                        format!("unknown IBM theme '{slug}' (use g100|g90|g10|white)")
                    })?;
                }
                "--rot" | "--rotation" => {
                    i += 1;
                    let deg: u16 = args
                        .get(i)
                        .ok_or("--rot requires degrees (0|90|180|270)")?
                        .parse()
                        .map_err(|_| "invalid --rot value")?;
                    rotation = Rotation::from_degrees(deg)
                        .ok_or_else(|| format!("unsupported rotation {deg} (use 0|90|180|270)"))?;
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

        let mut display = LiveDisplay::open(&backend_req, bridge_dex.as_deref().map(Path::new))
            .map_err(|e| e.to_string())?;
        display.set_rotation(rotation);
        let (phys_w, phys_h) = display.physical_dimensions();
        let (log_w, log_h) = display.dimensions();
        let hz = display.refresh_hz();
        let (vol_cur, vol_max) = display.volume_state();

        let mut input = LinuxEvdevInput::open(phys_w, phys_h, true);
        input.set_rotation(rotation);
        let haptics = LinuxHaptics::open();

        let exec_ctx = if matches!(display, LiveDisplay::RecoveryDrm(_))
            && detect_runtime_mode() == RuntimeMode::AndroidRecovery
        {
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
        app.theme = theme;
        app.theme_from = theme.palette();
        app.rotation = rotation;
        app.set_volume_state(vol_cur, vol_max);
        app.start_splash();
        for cue in app.take_pending_sounds() {
            display.play_sound(cue);
        }
        for pulse in app.take_pending_haptics() {
            haptics.vibrate(pulse);
        }

        let mode_label = display.mode_label();
        println!(
            "AURA {} live ({}x{} @ {}Hz, rot={}°, theme={}, vol={}/{}, mode={})",
            env!("CARGO_PKG_VERSION"),
            log_w,
            log_h,
            hz,
            rotation.degrees(),
            theme.label(),
            vol_cur,
            vol_max,
            mode_label
        );

        let mut dirty = true;
        let mut last_tick = Instant::now();
        let mut fps_start = Instant::now();
        let mut fps_frames: u32 = 0;
        let mut fps_logged = false;
        let frame_budget = Duration::from_micros(1_000_000 / u64::from(hz.clamp(30, 144)));

        while !EXIT_REQUESTED.load(Ordering::SeqCst) {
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
                        match fetch_online_hub_registry() {
                            Ok(projects) => {
                                let count = projects.len();
                                app.hub_projects = projects;
                                app.hub_synced_online = true;
                                app.status_banner =
                                    Some(format!("Online Hub synced: {count} project(s)"));
                            }
                            Err(err) => {
                                app.status_banner =
                                    Some(format!("Online Hub offline (cached): {err}"));
                            }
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
                    } => {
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
                    FrameOutcome::Exit => {
                        EXIT_REQUESTED.store(true, Ordering::SeqCst);
                        break;
                    }
                }
            }

            if EXIT_REQUESTED.load(Ordering::SeqCst) {
                break;
            }

            let now = Instant::now();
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
                    haptics.vibrate(pulse);
                }
                let frame_bytes = display.present_app(&mut app).map_err(|e| e.to_string())?;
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
            backend_label: schema
                .capabilities
                .variant
                .map(|v| format!("{v:?}"))
                .unwrap_or_else(|| "Unrooted".into()),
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
        rt.latest_snapshot_id = snaps.last().map(|s| s.id.clone());

        if let Ok(raw) = std::fs::read_to_string(AURAD_STATE_PATH)
            && let Ok(state) = serde_json::from_str::<TakeoverState>(&raw)
        {
            rt.aura_su_manager_active = state.sole_manager;
        }

        (schema, rt)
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
            remove_legacy_managers: true,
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

        let report = patch_boot_image(&RealSys, &req).map_err(|e| e.to_string())?;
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
        let parsed = aura_core::parse_registry_tsv(&body);
        if parsed.is_empty() {
            return Err("empty registry response".into());
        }
        Ok(parsed)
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
        Ok(dest)
    }
}

#[cfg(not(target_os = "linux"))]
mod live_linux {
    pub fn run(_args: &[String]) -> Result<(), String> {
        Err(
            "`aura run` requires Linux/Android hardware (use `aura render` on desktop hosts)"
                .into(),
        )
    }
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
    app.set_scale(scale);
    app.switch_tab(tab);
    for _ in 0..25 {
        app.tick(0.05);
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
        .ok_or("pack requires a source directory (e.g. `aura pack templates/systemless-module --out pkg.zip`)")?;
    let mut out_path: Option<String> = None;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--out" | "-o" => {
                i += 1;
                out_path = args.get(i).cloned();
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
    let (count, hash) =
        pack_directory_to_zip(Path::new(src), Path::new(&out)).map_err(|e| e.to_string())?;
    println!("Packed AURA package: {out}");
    println!("Files:   {count}");
    println!("SHA-256: {hash}");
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

fn detect_cli_context(recovery: bool) -> ExecutionContext {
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

fn cmd_takeover(args: &[String]) -> Result<(), String> {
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
        "magisk" | "official" => Ok((RootFamily::Magisk, RootVariant::MagiskOfficial)),
        "canary" => Ok((RootFamily::Magisk, RootVariant::MagiskCanary)),
        "alpha" | "magisk_alpha" => Ok((RootFamily::Magisk, RootVariant::MagiskAlpha)),
        "kitsune" | "kitsune_mask" => Ok((RootFamily::Magisk, RootVariant::KitsuneMask)),
        "ksu" | "kernelsu" => Ok((RootFamily::KernelSu, RootVariant::KernelSuOfficial)),
        "ksu_next" | "next" => Ok((RootFamily::KernelSu, RootVariant::KernelSuNext)),
        "sukisu" | "sukisu_ultra" => Ok((RootFamily::KernelSu, RootVariant::SukiSuUltra)),
        "apatch" => Ok((RootFamily::APatch, RootVariant::APatch)),
        other => Err(format!(
            "unknown root method '{other}' (expected magisk|kitsune|alpha|ksu|ksu_next|sukisu|apatch)"
        )),
    }
}

fn parse_root_variant(raw: &str, default_family: RootFamily) -> Result<RootVariant, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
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

fn cmd_root(args: &[String]) -> Result<(), String> {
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
                    modules::set_module_remove(&RealSys, id, true).map_err(|e| e.to_string())?;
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
            let auth = TriggerAuthConfig {
                expected_package: AURA_TRIGGER_PACKAGE.into(),
                pinned_cert_sha256: TriggerAuthConfig::load_from_sys(&RealSys, None)
                    .pinned_cert_sha256,
            };
            let ctrl = LiveDaemonControl::new(&socket_path);
            let report = run_self_test(&RealSys, ctx, &ctrl, &auth);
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
                    let snaps = boot_guard::list_snapshots(&RealSys).map_err(|e| e.to_string())?;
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
                        method_raw = Some(rest.get(i).ok_or("--method requires a value")?.clone());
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
                        superkey = Some(rest.get(i).ok_or("--superkey requires a value")?.clone());
                    }
                    "--kpm" => {
                        i += 1;
                        kpm_paths.push(PathBuf::from(rest.get(i).ok_or("--kpm requires a path")?));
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

            let report = patch_boot_image(&RealSys, &req).map_err(|e| e.to_string())?;
            println!(
                "{}",
                serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
            );
            Ok(())
        }
        other => Err(format!("unknown `aura root` subcommand '{other}'")),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let Some(cmd) = args.first().map(String::as_str) else {
        print_usage();
        return ExitCode::SUCCESS;
    };

    let res = match cmd {
        "run" => live_linux::run(&args[1..]),
        "render" => cmd_render(&args[1..]),
        "pack" => cmd_pack(&args[1..]),
        "inspect" => cmd_inspect(&args[1..]),
        "verify" => cmd_verify(&args[1..]),
        "daemon" => daemon::run_daemon(&args[1..]),
        "takeover" => cmd_takeover(&args[1..]),
        "root" => cmd_root(&args[1..]),
        "version" | "--version" | "-V" => {
            println!("aura {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        "help" | "--help" | "-h" => {
            print_usage();
            Ok(())
        }
        other => Err(format!("unknown subcommand '{other}' (try `aura help`)")),
    };

    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}
