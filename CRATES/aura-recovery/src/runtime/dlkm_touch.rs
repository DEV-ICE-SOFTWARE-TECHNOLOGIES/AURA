//! Phase A Linux runtime: KeyNav-First registration, direct-touch auto-probe,
//! panic-safe `vendor_dlkm` touchscreen module loading (`dlkm_probe.state`),
//! and `inotify` hotplug detection.

#![forbid(unsafe_code)]

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::converter::{RecoveryError, RecoveryResult};
use crate::mod_resolve::{
    DLKM_PROBE_STATE_PATH, DlkmProbeState, TouchLoadPlan, parse_modules_alias, parse_modules_dep,
    resolve_touch_load_order,
};
use crate::model::{DirectTouchDevice, QuirkProfile, TouchHydrationMode, TouchHydrationReport};
use crate::runtime::dm_mount::{detect_active_slot, mount_super_partition_ro};
use crate::runtime::sys;

const FW_CLASS_PATH_NODE: &str = "/sys/module/firmware_class/parameters/path";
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

fn find_modules_dir(override_dir: Option<&Path>) -> Option<PathBuf> {
    if let Some(d) = override_dir
        && d.join("modules.dep").is_file()
    {
        return Some(d.to_path_buf());
    }
    for base in [
        "/vendor_dlkm/lib/modules",
        "/lib/modules",
        "/mnt/aura_dlkm/lib/modules",
    ] {
        let p = Path::new(base);
        if p.join("modules.dep").is_file() {
            return Some(p.to_path_buf());
        }
        if let Ok(rd) = fs::read_dir(p) {
            for ent in rd.filter_map(Result::ok) {
                let sub = ent.path();
                if sub.is_dir() && sub.join("modules.dep").is_file() {
                    return Some(sub);
                }
            }
        }
    }
    None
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

/// Executes Phase A live touch hydration:
/// 1. KeyNav-First scan at T=0 ms.
/// 2. Skip DLKM phase if direct touch already present.
/// 3. Mount `vendor_dlkm_{slot}` RO (+ `vendor_{slot}` RO for firmware if present).
/// 4. Panic-safe `dlkm_probe.state` write+sync around every `finit_module`.
/// 5. Wait up to 800 ms (or quirk delay capped at 2000 ms) via `inotify` for new `/dev/input/event*`.
/// 6. Explicitly drop `MountGuard`s so `super` is immediately released.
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
    let dlkm_guard = match mount_super_partition_ro("vendor_dlkm", &slot, dlkm_mnt, true) {
        Ok(g) => g,
        Err(e) => {
            report.mode = TouchHydrationMode::KeyNavFallback;
            report.notes.push(format!("vendor_dlkm mount skipped: {e}"));
            return report;
        }
    };

    let vendor_mnt = Path::new("/mnt/aura_dlkm_vendor");
    let _vendor_guard = mount_super_partition_ro("vendor", &slot, vendor_mnt, true).ok();
    let fw_dir = quirk
        .and_then(|q| q.dlkm_touch.firmware_dir.as_deref())
        .unwrap_or("/mnt/aura_dlkm_vendor/firmware");
    if Path::new(fw_dir).is_dir() {
        let _ = fs::write(FW_CLASS_PATH_NODE, fw_dir);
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
        drop(_vendor_guard);
        drop(dlkm_guard);
        report.mode = TouchHydrationMode::KeyNavFallback;
        report
            .notes
            .push("modules.dep not found under vendor_dlkm".into());
        return report;
    };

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

    for rel_ko in &plan.load_order {
        let full_path = mod_dir.join(rel_ko);
        if !full_path.is_file() {
            continue;
        }
        state.mark_loading(rel_ko);
        let _ = persist_probe_state(state_path, &state);

        match File::open(&full_path).and_then(|f| sys::finit_module_file(&f, "")) {
            Ok(()) => {
                report.loaded_modules.push(rel_ko.clone());
            }
            Err(e) if e.raw_os_error() == Some(libc::EEXIST) => {
                report.loaded_modules.push(rel_ko.clone());
            }
            Err(e) => {
                report.notes.push(format!("finit_module {rel_ko}: {e}"));
                state.add_blacklist(rel_ko);
            }
        }
        state.mark_loaded();
        let _ = persist_probe_state(state_path, &state);
    }

    let timeout_ms = quirk
        .and_then(|q| q.dlkm_touch.load_delay_ms)
        .unwrap_or(800)
        .clamp(800, 2000);
    let _created = sys::watch_dev_input_hotplug(timeout_ms);
    let (_, post_touch) = scan_input_devices();

    // Release vendor & vendor_dlkm mounts immediately so `super` stays free.
    drop(_vendor_guard);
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
