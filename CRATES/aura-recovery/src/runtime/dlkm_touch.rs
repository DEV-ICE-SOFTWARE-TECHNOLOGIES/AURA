//! Phase A Linux runtime: KeyNav-First registration, direct-touch auto-probe,
//! panic-safe `vendor_dlkm` touchscreen module loading (`dlkm_probe.state`),
//! and `inotify` hotplug detection.

#![forbid(unsafe_code)]

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::converter::{RecoveryError, RecoveryResult};
use crate::mod_resolve::{
    DLKM_PROBE_STATE_PATH, DlkmProbeState, TouchLoadPlan, parse_modules_alias, parse_modules_dep,
    resolve_touch_load_order,
};
use crate::model::{DirectTouchDevice, QuirkProfile, TouchHydrationMode, TouchHydrationReport};
use crate::runtime::dm_mount::{MountGuard, detect_active_slot, mount_super_partition_ro};
use crate::runtime::sys;

const FW_CLASS_PATH_NODE: &str = "/sys/module/firmware_class/parameters/path";
const LIB_FIRMWARE_DIR: &str = "/lib/firmware";
const DEFAULT_FIRMWARE_CANDIDATES: &[&str] = &[
    "/mnt/aura_dlkm_odm/firmware",
    "/mnt/aura_dlkm_vendor/firmware",
    "/mnt/aura_dlkm_vendor/firmware_mnt/image",
];
const BUS_DIRS: &[&str] = &[
    "/sys/bus/i2c/devices",
    "/sys/bus/spi/devices",
    "/sys/bus/platform/devices",
];

/// Read-only dry-run report emitted by `aura recovery probe-dlkm --dry-run`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DlkmDryRunReport {
    pub matched_quirk_id: Option<String>,
    pub modules_dir: Option<String>,
    pub bus_modaliases_count: usize,
    pub keynav_devices: Vec<String>,
    pub native_touch_devices: Vec<DirectTouchDevice>,
    pub load_plan: TouchLoadPlan,
    pub blacklist_recovered: Option<String>,
}

/// Scans `/dev/input/event*` for hardware keys (KeyNav-First) and direct touch devices.
pub fn scan_input_devices() -> (Vec<String>, Vec<DirectTouchDevice>) {
    let mut keynav = Vec::new();
    let mut touch = Vec::new();
    let Ok(entries) = fs::read_dir("/dev/input") else {
        return (keynav, touch);
    };
    let mut paths: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("event"))
        })
        .collect();
    paths.sort();

    for path in paths {
        if let Ok(caps) = sys::evdev_probe_device(&path) {
            let p_str = path.to_string_lossy().into_owned();
            if caps.has_keynav() {
                keynav.push(p_str.clone());
            }
            if caps.is_direct_touch() {
                touch.push(DirectTouchDevice {
                    event_path: p_str,
                    name: caps.name,
                    has_input_prop_direct: caps.has_input_prop_direct,
                    has_abs_mt_position_x: caps.has_abs_mt_position_x,
                });
            }
        }
    }
    (keynav, touch)
}

/// Collects live bus modaliases from `/sys/bus/{i2c,spi,platform}/devices/*/modalias`.
pub fn read_live_bus_modaliases() -> Vec<String> {
    let mut out = Vec::new();
    for bus in BUS_DIRS {
        let Ok(entries) = fs::read_dir(bus) else {
            continue;
        };
        for entry in entries.filter_map(Result::ok) {
            let modalias = entry.path().join("modalias");
            if let Ok(raw) = fs::read_to_string(modalias) {
                let t = raw.trim();
                if !t.is_empty() {
                    out.push(t.to_string());
                }
            }
        }
    }
    out.sort();
    out.dedup();
    out
}

/// Writes `DlkmProbeState` durably using `sync_data()` before calling `finit_module`.
pub fn persist_probe_state(path: &Path, state: &DlkmProbeState) -> RecoveryResult<()> {
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let mut file = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(path)
        .map_err(|e| RecoveryError::UnsupportedRamdisk(format!("open probe state: {e}")))?;
    file.write_all(state.serialize().as_bytes())
        .map_err(|e| RecoveryError::UnsupportedRamdisk(format!("write probe state: {e}")))?;
    file.sync_data()
        .map_err(|e| RecoveryError::UnsupportedRamdisk(format!("sync probe state: {e}")))?;
    Ok(())
}

/// Loads `DlkmProbeState` from disk (returning default if missing).
pub fn load_probe_state(path: &Path) -> DlkmProbeState {
    fs::read_to_string(path)
        .map(|raw| DlkmProbeState::parse(&raw))
        .unwrap_or_default()
}

fn find_modules_dir_within(base: &Path) -> Option<PathBuf> {
    if base.join("modules.dep").is_file() {
        return Some(base.to_path_buf());
    }
    if let Ok(rd) = fs::read_dir(base) {
        for ent in rd.filter_map(Result::ok) {
            let sub = ent.path();
            if sub.is_dir() && sub.join("modules.dep").is_file() {
                return Some(sub);
            }
        }
    }
    None
}

fn find_modules_dir(override_dir: Option<&Path>) -> Option<PathBuf> {
    if let Some(d) = override_dir {
        // Never fall back to ramdisk `/lib/modules` when an explicit directory
        // (e.g. a freshly mounted `vendor_dlkm`) was provided.
        return find_modules_dir_within(d);
    }
    for base in [
        "/mnt/aura_dlkm/lib/modules",
        "/vendor_dlkm/lib/modules",
        "/lib/modules",
    ] {
        if let Some(found) = find_modules_dir_within(Path::new(base)) {
            return Some(found);
        }
    }
    None
}

/// Resolves a `modules.dep` entry inside `mod_dir`, stripping Android absolute
/// prefixes (such as `/vendor/lib/modules/...`) so `Path::join` never discards
/// `mod_dir`, and falling back to the flat filename inside `mod_dir`.
pub(crate) fn resolve_ko_in_modules_dir(mod_dir: &Path, dep_entry: &str) -> PathBuf {
    let trimmed = dep_entry.trim();
    let stripped = [
        "/vendor/lib/modules/",
        "/vendor_dlkm/lib/modules/",
        "/system_dlkm/lib/modules/",
        "/lib/modules/",
    ]
    .iter()
    .find_map(|prefix| trimmed.strip_prefix(prefix))
    .unwrap_or_else(|| trimmed.trim_start_matches('/'));

    let direct = mod_dir.join(stripped);
    if direct.is_file() {
        return direct;
    }
    if let Some(file_name) = Path::new(trimmed).file_name() {
        let flat = mod_dir.join(file_name);
        if flat.is_file() {
            return flat;
        }
    }
    direct
}

/// Read-only dry-run resolving touch DLKMs without mounting or calling `finit_module`.
pub fn probe_dlkm_dry_run(
    quirk: Option<&QuirkProfile>,
    modules_dir_override: Option<&Path>,
    probe_state_path: &Path,
) -> DlkmDryRunReport {
    let (keynav_devices, native_touch_devices) = scan_input_devices();
    let modaliases = read_live_bus_modaliases();
    let mut state = load_probe_state(probe_state_path);
    let blacklist_recovered = state.recover_from_previous_boot();

    let extra_mods = quirk
        .map(|q| q.dlkm_touch.extra_modules.as_slice())
        .unwrap_or(&[]);

    let mod_dir = find_modules_dir(modules_dir_override);
    let load_plan = if let Some(ref dir) = mod_dir {
        let dep_raw = fs::read_to_string(dir.join("modules.dep")).unwrap_or_default();
        let alias_raw = fs::read_to_string(dir.join("modules.alias")).unwrap_or_default();
        let deps = parse_modules_dep(&dep_raw);
        let aliases = parse_modules_alias(&alias_raw);
        resolve_touch_load_order(&deps, &aliases, &modaliases, extra_mods, &state)
    } else {
        TouchLoadPlan::default()
    };

    DlkmDryRunReport {
        matched_quirk_id: quirk.map(|q| q.id.clone()),
        modules_dir: mod_dir.map(|p| p.to_string_lossy().into_owned()),
        bus_modaliases_count: modaliases.len(),
        keynav_devices,
        native_touch_devices,
        load_plan,
        blacklist_recovered,
    }
}

/// Bounded wait for SPI/platform bus enumeration before resolving touch modaliases.
fn wait_for_spi_bus_ready(max_wait_ms: u64) {
    let start = std::time::Instant::now();
    let deadline = std::time::Duration::from_millis(max_wait_ms);
    let spi_dir = Path::new("/sys/bus/spi/devices");
    let platform_spi = Path::new("/sys/bus/platform/devices/1a80000.spi");
    loop {
        let has_spi = spi_dir
            .read_dir()
            .ok()
            .and_then(|mut it| it.next())
            .is_some();
        if has_spi || platform_spi.exists() {
            return;
        }
        if start.elapsed() >= deadline {
            eprintln!("aura_recovery: SPI bus wait timed out after {max_wait_ms}ms");
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
}

/// Selects the first existing firmware directory, giving priority to the matched
/// quirk's `firmware_dir` before falling back to standard mounted `odm`/`vendor` paths.
pub(crate) fn select_firmware_dir(
    quirk_dir: Option<&str>,
    candidates: &[&Path],
) -> Option<PathBuf> {
    if let Some(dir) = quirk_dir {
        let p = Path::new(dir);
        if p.is_dir() {
            return Some(p.to_path_buf());
        }
    }
    for cand in candidates {
        if cand.is_dir() {
            return Some((*cand).to_path_buf());
        }
    }
    None
}

fn ensure_dir_mode_755(path: &Path) {
    let _ = fs::create_dir_all(path);
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o755));
}

/// Executes Phase A live touch hydration:
/// 1. KeyNav-First scan at T=0 ms.
/// 2. Skip DLKM phase if direct touch already present.
/// 3. Mount `vendor_dlkm_{slot}`, `vendor_{slot}`, and `odm_{slot}` RO (0755 for kernel reads).
/// 4. Expose firmware via both `firmware_class.path` and a RO bind-mount at `/lib/firmware`.
/// 5. Panic-safe `dlkm_probe.state` write+sync around every `finit_module`.
/// 6. Poll via `inotify` until a direct-touch device appears AND honor the full settle delay
///    so async firmware loaders (e.g. `fts_fwupg_work` at +300 ms) finish before unmounting.
/// 7. Clear `firmware_class.path` and drop `MountGuard`s in reverse order.
pub fn hydrate_touch_dlkm(quirk: Option<&QuirkProfile>) -> TouchHydrationReport {
    let (keynav, native_touch) = scan_input_devices();
    let mut report = TouchHydrationReport {
        keynav_ready: !keynav.is_empty(),
        ..Default::default()
    };
    if !native_touch.is_empty() {
        report.mode = TouchHydrationMode::Native;
        report.touch_devices = native_touch;
        return report;
    }

    let slot = detect_active_slot();
    let dlkm_mnt = Path::new("/mnt/aura_dlkm");
    ensure_dir_mode_755(dlkm_mnt);
    let dlkm_guard = match mount_super_partition_ro("vendor_dlkm", &slot, dlkm_mnt, true) {
        Ok(g) => g,
        Err(e) => {
            report.mode = TouchHydrationMode::KeyNavFallback;
            report.notes.push(format!("vendor_dlkm mount skipped: {e}"));
            return report;
        }
    };

    let vendor_mnt = Path::new("/mnt/aura_dlkm_vendor");
    let odm_mnt = Path::new("/mnt/aura_dlkm_odm");
    ensure_dir_mode_755(vendor_mnt);
    ensure_dir_mode_755(odm_mnt);
    let vendor_guard = mount_super_partition_ro("vendor", &slot, vendor_mnt, true).ok();
    let odm_guard = mount_super_partition_ro("odm", &slot, odm_mnt, true).ok();
    if odm_guard.is_some() {
        eprintln!(
            "aura_recovery: mounted odm{slot} RO at {}",
            odm_mnt.display()
        );
    }

    let fw_candidates: Vec<&Path> = DEFAULT_FIRMWARE_CANDIDATES.iter().map(Path::new).collect();
    let fw_dir = select_firmware_dir(
        quirk.and_then(|q| q.dlkm_touch.firmware_dir.as_deref()),
        &fw_candidates,
    );
    let mut wrote_fw_class_path = false;
    let mut fw_bind_guard: Option<MountGuard> = None;
    if let Some(ref fw_path) = fw_dir {
        let fw_str = fw_path.to_string_lossy();
        match fs::write(FW_CLASS_PATH_NODE, fw_str.as_bytes()) {
            Ok(()) => {
                wrote_fw_class_path = true;
                eprintln!("aura_recovery: firmware_class.path={fw_str}");
            }
            Err(e) => {
                eprintln!("aura_recovery: failed writing firmware_class.path={fw_str}: {e}");
                report
                    .notes
                    .push(format!("firmware_class.path write failed: {e}"));
            }
        }
        let lib_fw = Path::new(LIB_FIRMWARE_DIR);
        ensure_dir_mode_755(lib_fw);
        match sys::mount_bind_ro(fw_path, lib_fw) {
            Ok(()) => {
                eprintln!(
                    "aura_recovery: bind-mounted {fw_str} RO -> {}",
                    lib_fw.display()
                );
                fw_bind_guard = Some(MountGuard::new(lib_fw.to_path_buf(), None));
            }
            Err(e) => {
                eprintln!(
                    "aura_recovery: bind-mount {fw_str} -> {} skipped: {e}",
                    lib_fw.display()
                );
            }
        }
    } else {
        eprintln!("aura_recovery: no firmware directory found in odm/vendor mounts");
    }

    let state_path = Path::new(DLKM_PROBE_STATE_PATH);
    let mut state = load_probe_state(state_path);
    if let Some(crashed) = state.recover_from_previous_boot() {
        report.notes.push(format!(
            "blacklisted crashed module from prior boot: {crashed}"
        ));
        let _ = persist_probe_state(state_path, &state);
    }

    let Some(mod_dir) = find_modules_dir(Some(&dlkm_mnt.join("lib/modules"))) else {
        if wrote_fw_class_path {
            let _ = fs::write(FW_CLASS_PATH_NODE, "");
        }
        drop(fw_bind_guard);
        drop(odm_guard);
        drop(vendor_guard);
        drop(dlkm_guard);
        report.mode = TouchHydrationMode::KeyNavFallback;
        report
            .notes
            .push("modules.dep not found under vendor_dlkm".into());
        eprintln!("aura_recovery: modules.dep not found under vendor_dlkm");
        return report;
    };

    wait_for_spi_bus_ready(1500);

    let dep_raw = fs::read_to_string(mod_dir.join("modules.dep")).unwrap_or_default();
    let alias_raw = fs::read_to_string(mod_dir.join("modules.alias")).unwrap_or_default();
    let modaliases = read_live_bus_modaliases();
    let extra_mods = quirk
        .map(|q| q.dlkm_touch.extra_modules.as_slice())
        .unwrap_or(&[]);
    let plan = resolve_touch_load_order(
        &parse_modules_dep(&dep_raw),
        &parse_modules_alias(&alias_raw),
        &modaliases,
        extra_mods,
        &state,
    );
    report.skipped_blacklisted = plan.blacklisted_skipped.clone();
    eprintln!(
        "aura_recovery: touch load plan ({} mods) from {}",
        plan.load_order.len(),
        mod_dir.display()
    );

    for rel_ko in &plan.load_order {
        let full_path = resolve_ko_in_modules_dir(&mod_dir, rel_ko);
        if !full_path.is_file() {
            report
                .notes
                .push(format!("missing ko under {}: {rel_ko}", mod_dir.display()));
            eprintln!("aura_recovery: missing ko {}", full_path.display());
            continue;
        }
        state.mark_loading(rel_ko);
        let _ = persist_probe_state(state_path, &state);

        match File::open(&full_path).and_then(|f| sys::finit_module_file(&f, "")) {
            Ok(()) => {
                eprintln!("aura_recovery: loaded {rel_ko}");
                report.loaded_modules.push(rel_ko.clone());
            }
            Err(e) if e.raw_os_error() == Some(libc::EEXIST) => {
                eprintln!("aura_recovery: already loaded {rel_ko}");
                report.loaded_modules.push(rel_ko.clone());
            }
            Err(e) => {
                eprintln!("aura_recovery: finit_module FAILED for {rel_ko}: {e}");
                report.notes.push(format!("finit_module {rel_ko}: {e}"));
                state.add_blacklist(rel_ko);
            }
        }
        state.mark_loaded();
        let _ = persist_probe_state(state_path, &state);
    }

    let load_finished_at = Instant::now();
    let settle_ms = quirk
        .and_then(|q| q.dlkm_touch.load_delay_ms)
        .unwrap_or(1000)
        .clamp(800, 2000);
    let settle_deadline = load_finished_at + Duration::from_millis(settle_ms);

    // Keep polling until a real direct-touch device appears (never stop early on unrelated event*).
    let mut post_touch = scan_input_devices().1;
    while post_touch.is_empty() && Instant::now() < settle_deadline {
        let rem_ms = settle_deadline
            .saturating_duration_since(Instant::now())
            .as_millis()
            .min(250) as u64;
        if rem_ms == 0 {
            break;
        }
        let _ = sys::watch_dev_input_hotplug(rem_ms);
        post_touch = scan_input_devices().1;
    }

    // Hold firmware mounts through the full settle window so async FW loaders (e.g. fts_fwupg_work)
    // complete cleanly before we unmount.
    let remaining_settle = settle_deadline.saturating_duration_since(Instant::now());
    if !remaining_settle.is_zero() {
        std::thread::sleep(remaining_settle);
        if post_touch.is_empty() {
            post_touch = scan_input_devices().1;
        }
    }

    eprintln!(
        "aura_recovery: touch devices after settle ({settle_ms}ms): {:?}",
        post_touch
            .iter()
            .map(|d| format!("{} ({})", d.event_path, d.name))
            .collect::<Vec<_>>()
    );

    if let Some(q) = quirk {
        for (node, val) in &q.dlkm_touch.post_load_sysfs {
            match fs::write(node, val.as_bytes()) {
                Ok(()) => eprintln!("aura_recovery: touch post_load_sysfs {node}={val}"),
                Err(e) => {
                    eprintln!("aura_recovery: touch post_load_sysfs {node}={val} failed: {e}");
                    report
                        .notes
                        .push(format!("post_load_sysfs {node}={val}: {e}"));
                }
            }
        }
    }

    // Clear firmware_class.path and release mounts in strict reverse order so `super` stays free.
    if wrote_fw_class_path {
        let _ = fs::write(FW_CLASS_PATH_NODE, "");
    }
    drop(fw_bind_guard);
    drop(odm_guard);
    drop(vendor_guard);
    drop(dlkm_guard);

    if !post_touch.is_empty() {
        report.mode = TouchHydrationMode::DlkmLoaded;
        report.touch_devices = post_touch;
    } else {
        report.mode = TouchHydrationMode::KeyNavFallback;
        report
            .notes
            .push("no direct touch input detected after DLKM load".into());
    }
    report
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn make_temp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "aura_dlkm_touch_{label}_{}_{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn find_modules_dir_respects_override_and_nested_subdir() {
        let base = make_temp_dir("override");
        let empty = base.join("empty_override");
        let flat = base.join("flat_dlkm");
        let nested_root = base.join("nested_dlkm");
        let nested_kver = nested_root.join("6.12.58-android16");
        fs::create_dir_all(&empty).unwrap();
        fs::create_dir_all(&flat).unwrap();
        fs::create_dir_all(&nested_kver).unwrap();
        fs::write(flat.join("modules.dep"), "").unwrap();
        fs::write(nested_kver.join("modules.dep"), "").unwrap();

        // Explicit empty override MUST return None (never fall back to host /lib/modules).
        assert_eq!(find_modules_dir(Some(&empty)), None);
        assert_eq!(find_modules_dir(Some(&flat)), Some(flat.clone()));
        assert_eq!(
            find_modules_dir(Some(&nested_root)),
            Some(nested_kver.clone())
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn myron_canoe_absolute_modules_dep_resolves_in_mounted_dlkm() {
        let base = make_temp_dir("myron");
        let mounted_dlkm = base.join("mnt_aura_dlkm_lib_modules");
        let ramdisk_lib_modules = base.join("ramdisk_lib_modules");
        fs::create_dir_all(&mounted_dlkm).unwrap();
        fs::create_dir_all(&ramdisk_lib_modules).unwrap();

        let dep_content = "\
/vendor/lib/modules/focaltech_touch_3683.ko: /vendor/lib/modules/gh_irq_lend.ko /vendor/lib/modules/xiaomi_touch.ko /vendor/lib/modules/panel_event_notifier.ko\n\
/vendor/lib/modules/xiaomi_touch.ko: /vendor/lib/modules/panel_event_notifier.ko\n";
        fs::write(mounted_dlkm.join("modules.dep"), dep_content).unwrap();
        fs::write(mounted_dlkm.join("modules.alias"), "").unwrap();
        fs::write(mounted_dlkm.join("xiaomi_touch.ko"), b"").unwrap();
        fs::write(mounted_dlkm.join("focaltech_touch_3683.ko"), b"").unwrap();

        let resolved =
            resolve_ko_in_modules_dir(&mounted_dlkm, "/vendor/lib/modules/focaltech_touch_3683.ko");
        assert_eq!(resolved, mounted_dlkm.join("focaltech_touch_3683.ko"));
        assert!(resolved.is_file());

        let quirk = QuirkProfile {
            id: "myron-test".into(),
            dlkm_touch: crate::DlkmTouchQuirk {
                extra_modules: vec!["focaltech_touch_3683.ko".into()],
                ..Default::default()
            },
            ..Default::default()
        };
        let state_path = base.join("dlkm_probe.state");
        let dry = probe_dlkm_dry_run(Some(&quirk), Some(&mounted_dlkm), &state_path);
        assert_eq!(
            dry.modules_dir.as_deref(),
            Some(mounted_dlkm.to_string_lossy().as_ref())
        );

        let xiaomi_pos = dry
            .load_plan
            .load_order
            .iter()
            .position(|m| m.ends_with("xiaomi_touch.ko"))
            .expect("xiaomi_touch.ko must be in load_order");
        let focal_pos = dry
            .load_plan
            .load_order
            .iter()
            .position(|m| m.ends_with("focaltech_touch_3683.ko"))
            .expect("focaltech_touch_3683.ko must be in load_order");
        assert!(
            xiaomi_pos < focal_pos,
            "xiaomi_touch.ko must load before focaltech_touch_3683.ko: {:?}",
            dry.load_plan.load_order
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn select_firmware_dir_prefers_quirk_odm_then_fallbacks() {
        let base = make_temp_dir("fw_select");
        let odm_fw = base.join("odm_fw");
        let vendor_fw = base.join("vendor_fw");
        let missing_fw = base.join("missing_fw");
        fs::create_dir_all(&odm_fw).unwrap();
        fs::create_dir_all(&vendor_fw).unwrap();

        let odm_str = odm_fw.to_string_lossy().into_owned();
        let missing_str = missing_fw.to_string_lossy().into_owned();

        // Explicit existing quirk dir wins over fallback order.
        assert_eq!(
            select_firmware_dir(Some(&odm_str), &[&vendor_fw, &odm_fw]),
            Some(odm_fw.clone())
        );
        // Missing quirk dir falls back to first existing candidate.
        assert_eq!(
            select_firmware_dir(Some(&missing_str), &[&missing_fw, &odm_fw, &vendor_fw]),
            Some(odm_fw.clone())
        );
        // All missing -> None.
        assert_eq!(
            select_firmware_dir(Some(&missing_str), &[&missing_fw]),
            None
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn embedded_myron_quirk_sets_odm_firmware_and_disables_raw_thp() {
        let db = crate::RecoveryQuirksDb::load_embedded().expect("embedded quirks");
        let myron = db
            .match_profile("canoe", "POCO", "myron")
            .expect("xiaomi-myron-sm8850 quirk must exist");
        assert_eq!(myron.id, "xiaomi-myron-sm8850");
        assert_eq!(
            myron.dlkm_touch.firmware_dir.as_deref(),
            Some("/mnt/aura_dlkm_odm/firmware")
        );
        assert_eq!(
            myron
                .dlkm_touch
                .post_load_sysfs
                .get("/sys/class/touch/touch_dev/enable_touch_raw")
                .map(String::as_str),
            Some("0")
        );
    }
}
