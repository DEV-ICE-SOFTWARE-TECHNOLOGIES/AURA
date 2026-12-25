//! Focused Kiosk Installer runtime & live Linux storage prober (`installer-lite` & `--kiosk-install`).

use aura_core::{DeviceStorageState, WizardManifest};

/// Probe live Android / Recovery partition space, EROFS mutability, first-boot GMS cleanliness,
/// and sizes of existing `replaces_aosp` paths (falls back to simulated snapshot on desktop hosts).
pub fn probe_device_storage_state(manifest: &WizardManifest) -> DeviceStorageState {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = manifest;
        DeviceStorageState::simulated()
    }

    #[cfg(target_os = "linux")]
    {
        use std::collections::BTreeMap;
        use std::path::Path;

        if !Path::new("/proc/mounts").is_file() {
            return DeviceStorageState {
                product_free_mb: 0,
                product_total_mb: 0,
                product_fs: aura_core::PartitionFsKind::Unknown,
                system_ext_free_mb: 0,
                system_ext_total_mb: 0,
                system_ext_fs: aura_core::PartitionFsKind::Unknown,
                data_free_mb: 0,
                data_total_mb: 0,
                existing_aosp_sizes_mb: BTreeMap::new(),
                is_recovery: false,
                has_root_modules_dir: false,
                first_boot_gms_clean: false,
                signature_spoofing_supported: false,
            };
        }

        let mounts = std::fs::read_to_string("/proc/mounts").unwrap_or_default();
        let prod_fs = detect_mount_fs(&mounts, "/product");
        let sysext_fs = detect_mount_fs(&mounts, "/system_ext");
        let (prod_free, prod_total) = statvfs_mb("/product");
        let (sysext_free, sysext_total) = statvfs_mb("/system_ext");
        let (data_free, data_total) = statvfs_mb("/data");

        let mut existing = BTreeMap::new();
        for page in &manifest.pages {
            for item in &page.items {
                for aosp in &item.replaces_aosp {
                    if existing.contains_key(aosp) {
                        continue;
                    }
                    let p = Path::new(aosp);
                    if p.exists() {
                        let bytes = dir_size_bytes(p);
                        existing.insert(aosp.clone(), bytes.div_ceil(1024 * 1024) as u32);
                    }
                }
            }
        }

        let is_recovery = Path::new("/sbin/recovery").exists()
            || Path::new("/system/bin/recovery").exists()
            || !Path::new("/system/bin/app_process64").exists();
        let has_root_modules_dir = Path::new("/data/adb").is_dir();
        let first_boot_gms_clean = !Path::new("/data/system/users/0").exists();
        let signature_spoofing_supported =
            Path::new("/product/etc/permissions/privapp-permissions-microg.xml").exists()
                || Path::new("/system/etc/permissions/privapp-permissions-microg.xml").exists();

        DeviceStorageState {
            product_free_mb: prod_free,
            product_total_mb: prod_total,
            product_fs: prod_fs,
            system_ext_free_mb: sysext_free,
            system_ext_total_mb: sysext_total,
            system_ext_fs: sysext_fs,
            data_free_mb: data_free,
            data_total_mb: data_total,
            existing_aosp_sizes_mb: existing,
            is_recovery,
            has_root_modules_dir,
            first_boot_gms_clean,
            signature_spoofing_supported,
        }
    }
}

#[cfg(target_os = "linux")]
fn detect_mount_fs(mounts: &str, target: &str) -> aura_core::PartitionFsKind {
    use aura_core::PartitionFsKind;
    let mut best: Option<(&str, &str)> = None;
    for line in mounts.lines() {
        let mut cols = line.split_whitespace();
        let _dev = cols.next();
        let Some(mp) = cols.next() else { continue };
        let Some(fstype) = cols.next() else { continue };
        let opts = cols.next().unwrap_or("");
        if mp == target {
            best = Some((fstype, opts));
            break;
        }
    }
    match best {
        Some(("erofs", _)) => PartitionFsKind::ErofsRo,
        Some((_, opts)) if opts.split(',').any(|o| o == "ro") => PartitionFsKind::ErofsRo,
        Some(("ext4" | "f2fs" | "overlay", _)) => PartitionFsKind::Ext4Rw,
        Some(_) => PartitionFsKind::Unknown,
        None => PartitionFsKind::Unknown,
    }
}

#[cfg(target_os = "linux")]
fn statvfs_mb(path: &str) -> (u32, u32) {
    use std::ffi::CString;
    let Ok(cpath) = CString::new(path) else {
        return (0, 0);
    };
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statvfs(cpath.as_ptr(), &mut st) };
    if rc != 0 {
        return (0, 0);
    }
    let fr = st.f_frsize as u64;
    let total = (st.f_blocks as u64).saturating_mul(fr) / (1024 * 1024);
    let free = (st.f_bavail as u64).saturating_mul(fr) / (1024 * 1024);
    (free as u32, total as u32)
}

#[cfg(target_os = "linux")]
fn dir_size_bytes(path: &std::path::Path) -> u64 {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return 0;
    };
    if meta.is_file() {
        return meta.len();
    }
    if !meta.is_dir() {
        return 0;
    }
    let mut sum = 0u64;
    if let Ok(entries) = std::fs::read_dir(path) {
        for e in entries.flatten() {
            sum = sum.saturating_add(dir_size_bytes(&e.path()));
        }
    }
    sum
}

/// Minimal pure-Rust Kiosk GUI launcher used by `aura-installer-lite` builds.
#[cfg(all(target_os = "linux", not(feature = "recovery-lite")))]
pub fn run_kiosk(args: &[String]) -> Result<(), String> {
    use std::path::Path;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};

    use aura_core::{AuraApp, FrameOutcome, Rotation, ThemeId};
    use aura_pkg::{execute_live_package_install, inspect_zip_package};
    use aura_platform::android_bridge::AndroidBridgeDisplay;
    use aura_platform::linux_drm::{RecoveryDisplay, emergency_resume_recovery};
    use aura_platform::linux_evdev::LinuxEvdevInput;
    use aura_platform::linux_haptics::LinuxHaptics;
    use aura_platform::linux_recovery::detect_runtime_mode;
    use aura_platform::telemetry::collect_telemetry;
    use aura_platform::{DisplayBackend, InputBackend, PlatformError, RuntimeMode};

    static EXIT_REQ: AtomicBool = AtomicBool::new(false);
    extern "C" fn on_sig(_sig: libc::c_int) {
        EXIT_REQ.store(true, Ordering::SeqCst);
    }

    let mut theme_override: Option<ThemeId> = None;
    let mut rotation = Rotation::Deg0;
    let mut backend_req = String::from("auto");
    let mut kiosk_zip: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--theme" | "-t" => {
                i += 1;
                let slug = args.get(i).ok_or("--theme requires a value")?;
                theme_override = ThemeId::from_slug(slug);
            }
            "--rot" | "--rotation" => {
                i += 1;
                let deg: u16 = args
                    .get(i)
                    .ok_or("--rot requires degrees")?
                    .parse()
                    .map_err(|_| "invalid --rot value")?;
                rotation = Rotation::from_degrees(deg).unwrap_or(Rotation::Deg0);
            }
            "--backend" => {
                i += 1;
                backend_req = args
                    .get(i)
                    .ok_or("--backend requires auto|android|recovery")?
                    .to_ascii_lowercase();
            }
            "--kiosk-install" => {
                i += 1;
                kiosk_zip = Some(
                    args.get(i)
                        .ok_or("--kiosk-install requires a ZIP path")?
                        .clone(),
                );
            }
            "--bridge-dex" => {
                i += 1;
            }
            other => return Err(format!("unknown option '{other}'")),
        }
        i += 1;
    }

    let (manifest, src_zip, sha_short) = if let Some(zp) = kiosk_zip {
        let (m, hash) = inspect_zip_package(Path::new(&zp)).map_err(|e| e.to_string())?;
        let short: String = hash.chars().take(16).collect();
        (m, Some(zp), Some(short))
    } else {
        let m = WizardManifest::from_toml(include_str!(
            "../../../TEMPLATES/aura-gapps/aura-manifest.toml"
        ))
        .map_err(|e| e.to_string())?;
        (m, None, None)
    };

    let prev_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        emergency_resume_recovery();
        prev_hook(info);
    }));
    EXIT_REQ.store(false, Ordering::SeqCst);
    unsafe {
        libc::signal(libc::SIGTERM, on_sig as *const () as libc::sighandler_t);
        libc::signal(libc::SIGINT, on_sig as *const () as libc::sighandler_t);
    }

    enum Disp {
        Android(Box<AndroidBridgeDisplay>),
        Recovery(Box<RecoveryDisplay>),
    }
    impl Disp {
        fn open(req: &str) -> Result<Self, PlatformError> {
            match req {
                "recovery" | "drm" | "fbdev" => {
                    Ok(Self::Recovery(Box::new(RecoveryDisplay::open()?)))
                }
                "android" | "gpu" => {
                    Ok(Self::Android(Box::new(AndroidBridgeDisplay::start(None)?)))
                }
                _ => {
                    if detect_runtime_mode() == RuntimeMode::AndroidRecovery {
                        Ok(Self::Recovery(Box::new(RecoveryDisplay::open()?)))
                    } else {
                        AndroidBridgeDisplay::start(None)
                            .map(|b| Self::Android(Box::new(b)))
                            .or_else(|_| {
                                RecoveryDisplay::open().map(|r| Self::Recovery(Box::new(r)))
                            })
                    }
                }
            }
        }
        fn set_rotation(&mut self, r: Rotation) {
            match self {
                Self::Android(b) => b.set_rotation(r),
                Self::Recovery(d) => d.set_rotation(r),
            }
        }
        fn physical_dimensions(&self) -> (u32, u32) {
            match self {
                Self::Android(b) => b.physical_dimensions(),
                Self::Recovery(d) => d.physical_dimensions(),
            }
        }
        fn dimensions(&self) -> (u32, u32) {
            match self {
                Self::Android(b) => b.dimensions(),
                Self::Recovery(d) => d.dimensions(),
            }
        }
        fn refresh_hz(&self) -> u32 {
            match self {
                Self::Android(b) => b.refresh_hz(),
                Self::Recovery(d) => d.refresh_hz(),
            }
        }
        fn is_alive(&mut self) -> bool {
            match self {
                Self::Android(b) => b.is_alive(),
                Self::Recovery(_) => true,
            }
        }
        fn present_app(&mut self, app: &mut AuraApp) -> Result<(), PlatformError> {
            match self {
                Self::Android(b) => b.present_display_list(app.render_display_list()),
                Self::Recovery(d) => {
                    let pix = app
                        .render_into_cached()
                        .ok_or_else(|| PlatformError::Display("pixmap alloc failed".into()))?;
                    d.present(pix)
                }
            }
        }
    }

    let mut display = Disp::open(&backend_req).map_err(|e| e.to_string())?;
    display.set_rotation(rotation);
    let (pw, ph) = display.physical_dimensions();
    let (lw, lh) = display.dimensions();
    let hz = display.refresh_hz();
    let mut input = LinuxEvdevInput::open(pw, ph, true);
    input.set_rotation(rotation);
    let haptics = LinuxHaptics::open();

    let storage = probe_device_storage_state(&manifest);
    let mut app = AuraApp::new(manifest.clone(), lw, lh).with_telemetry(collect_telemetry(hz));
    app.enter_kiosk_install(manifest, src_zip, sha_short, storage);
    if let Some(t) = theme_override {
        app.theme = t;
        app.theme_from = t.palette();
    }
    app.rotation = rotation;

    let mut dirty = true;
    let mut last_tick = Instant::now();
    let budget = Duration::from_micros(1_000_000 / u64::from(hz.clamp(30, 144)));

    while !EXIT_REQ.load(Ordering::SeqCst) {
        if !display.is_alive() {
            break;
        }
        input.pump(if dirty || app.is_animating() { 0 } else { 24 });
        while let Some(ev) = input.poll_event() {
            match app.handle_event(ev) {
                FrameOutcome::Idle => {}
                FrameOutcome::Redraw => dirty = true,
                FrameOutcome::RotationChanged(rot) => {
                    display.set_rotation(rot);
                    input.set_rotation(rot);
                    let (nw, nh) = display.dimensions();
                    app.resize(nw, nh);
                    dirty = true;
                }
                FrameOutcome::ExecuteLiveInstall {
                    zip_path,
                    manifest,
                    props,
                    dirs,
                    ..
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
                    EXIT_REQ.store(true, Ordering::SeqCst);
                    break;
                }
                _ => {}
            }
        }
        if EXIT_REQ.load(Ordering::SeqCst) {
            break;
        }
        let now = Instant::now();
        let elapsed = now.duration_since(last_tick);
        if app.is_animating() && (elapsed >= budget || dirty) {
            last_tick = now;
            if app.tick(elapsed.as_secs_f32()) {
                dirty = true;
            }
        } else {
            last_tick = now;
        }
        if dirty {
            for p in app.take_pending_haptics() {
                haptics.vibrate(p);
            }
            display.present_app(&mut app).map_err(|e| e.to_string())?;
            dirty = false;
        }
    }
    input.release_grabs();
    Ok(())
}

#[cfg(all(not(target_os = "linux"), not(feature = "recovery-lite")))]
pub fn run_kiosk(_args: &[String]) -> Result<(), String> {
    Err("`aura run` requires Linux/Android hardware (use `aura render` on desktop hosts)".into())
}
