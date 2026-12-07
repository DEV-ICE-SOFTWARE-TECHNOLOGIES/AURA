use std::env;
use std::fs;
use std::path::Path;
use std::process::ExitCode;

use aura_core::{AuraApp, NavTab, ThemeId, WizardManifest};
use aura_pkg::{
    inspect_zip_package, pack_directory_to_zip, sha256_hex, verify_ed25519, verify_sha256,
};
use aura_platform::headless::save_pixmap_png;
use aura_platform::telemetry::collect_telemetry;

fn print_usage() {
    println!(
        "AURA {} — All-in-One Universal Runtime for Android\n\
         IBM Design Language · Pure Rust (MIT OR Apache-2.0)\n\
         Inspired by amarullz's AROMA Installer\n\n\
         USAGE:\n  \
         aura run [--theme g100|g90|g10|white] [--rot 0|90|180|270] [--backend auto|android|recovery] [--bridge-dex <path>]\n  \
         aura render [--manifest <file>] --out <out.png> [--width 1440] [--height 3120] [--theme g100] [--tab overview|modules|installer|system] [--scale 1.0]\n  \
         aura pack <template_or_module_dir> --out <package.zip>\n  \
         aura inspect <manifest.json|manifest.toml|package.zip>\n  \
         aura verify <file> [--sha256 <hex>] [--pubkey <hex> --sig <hex>]\n  \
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
        "modules" | "1" => Ok(NavTab::Modules),
        "rescue" | "installer" | "2" => Ok(NavTab::Rescue),
        "system" | "3" => Ok(NavTab::System),
        other => Err(format!(
            "unknown --tab '{other}' (expected overview|modules|installer|system)"
        )),
    }
}

#[cfg(target_os = "linux")]
mod live_linux {
    use std::path::Path;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};

    use aura_core::{AuraApp, FrameOutcome, Rotation, SoundCue, ThemeId, WizardManifest};
    use aura_pkg::{execute_live_package_install, inspect_zip_package};
    use aura_platform::android_bridge::AndroidBridgeDisplay;
    use aura_platform::headless::save_pixmap_png;
    use aura_platform::linux_drm::{RecoveryDisplay, emergency_resume_recovery};
    use aura_platform::linux_evdev::LinuxEvdevInput;
    use aura_platform::linux_haptics::LinuxHaptics;
    use aura_platform::linux_recovery::detect_runtime_mode;
    use aura_platform::telemetry::{apply_module_toggle, collect_telemetry};
    use aura_platform::{DisplayBackend, InputBackend, PlatformError, RuntimeMode};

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

        let telemetry = collect_telemetry(hz);
        let mut app =
            AuraApp::new(WizardManifest::builtin_demo(), log_w, log_h).with_telemetry(telemetry);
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
