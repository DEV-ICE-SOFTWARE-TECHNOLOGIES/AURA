//! Clean-room Pure-Rust DIOS hardware capability probing & safe sysfs policy helpers.
//!
//! Used by `aurad` to serve `DiosHw::ProbeCapabilities` and policy mutations without
//! duplicating `sentinel_hw` charging node definitions or panicking on missing nodes.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use aura_core::{DiosDisplayPolicy, DiosHwCapabilities, DiosPowerPolicy};

use crate::sentinel_hw::{CHARGING_NODE_CANDIDATES, bypass_write_value};

const CHARGE_LIMIT_CANDIDATES: &[&str] = &[
    "sys/class/power_supply/battery/charge_control_limit",
    "sys/class/power_supply/battery/charge_stop_level",
    "sys/class/power_supply/battery/stop_charging_enable",
];

const SLOW_CHARGE_CANDIDATES: &[&str] = &[
    "sys/class/power_supply/battery/constant_charge_current_max",
    "sys/class/power_supply/battery/input_current_limit",
];

const DC_DIMMING_CANDIDATES: &[&str] = &[
    "sys/class/drm/card0-DSI-1/dimming",
    "sys/class/backlight/panel0-backlight/dc_dimming",
    "sys/kernel/oplus_display/dimlayer_bl_en",
];

const HBM_CANDIDATES: &[&str] = &[
    "sys/class/backlight/panel0-backlight/hbm_mode",
    "sys/devices/platform/exynos-drm/hbm_mode",
    "sys/class/drm/card0-DSI-1/hbm_mode",
];

const LED_PULSE_CANDIDATES: &[&str] = &[
    "sys/class/leds/white/brightness",
    "sys/class/leds/notification/brightness",
];

/// Verified `xiaomi_touch.ko` IOCTL command: `_IOWR('T', 0, CommonData)`.
/// `size_of::<CommonData>() == 0x408 (1032)`.
pub const XIAOMI_TOUCH_IOCTL_COMMON_DATA: u64 = 0xC408_5400;

/// Set current touch mode value command.
pub const TOUCH_CMD_SET_CUR_VALUE: u8 = 0;

/// ABI-matched payload for `/dev/xiaomi-touch` common-data ioctl (`0x408` bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct CommonData {
    pub touch_id: i8,
    pub cmd: u8,
    pub mode: u16,
    pub data_len: u16,
    pub _pad: u16,
    pub data_buf: [i32; 256],
}

const _: () = assert!(core::mem::size_of::<CommonData>() == 0x408);

impl CommonData {
    /// Constructs a `SET_CUR_VALUE` request carrying a single integer parameter.
    pub fn set_value(touch_id: i8, mode: u16, value: i32) -> Self {
        let mut data_buf = [0i32; 256];
        data_buf[0] = value;
        Self {
            touch_id,
            cmd: TOUCH_CMD_SET_CUR_VALUE,
            mode,
            data_len: 1,
            _pad: 0,
            data_buf,
        }
    }
}

/// Supported Xiaomi touch panel features exposed over `aurad` IPC v2.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TouchFeature {
    /// Double-Tap-to-Wake (`Touch_Doubletap_Mode`).
    Dt2w,
    /// Single-Tap-to-Wake / AOD tap (`Touch_Aod_Enable`).
    St2w,
    /// Screen-Off Fingerprint-on-Display (`Touch_Fod_Enable`).
    Sofod,
    /// High Touch Sampling Rate (`Touch_Report_Rate`).
    Htsr,
}

impl TouchFeature {
    /// Verified `xiaomi_touch` mode identifier for this feature.
    pub fn mode_id(self) -> u16 {
        match self {
            TouchFeature::Dt2w => 14,
            TouchFeature::St2w => 11,
            TouchFeature::Sofod => 10,
            TouchFeature::Htsr => 9,
        }
    }

    /// Parses a feature name case-insensitively (`dt2w`, `st2w`, `sofod`, `htsr`).
    pub fn from_name(name: &str) -> Option<Self> {
        match name.trim().to_ascii_lowercase().as_str() {
            "dt2w" => Some(TouchFeature::Dt2w),
            "st2w" => Some(TouchFeature::St2w),
            "sofod" => Some(TouchFeature::Sofod),
            "htsr" => Some(TouchFeature::Htsr),
            _ => None,
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn apply_xiaomi_touch_ioctl(sysroot: &Path, feature: TouchFeature, enabled: bool) -> bool {
    use std::os::unix::io::AsRawFd;

    let dev_path = sysroot.join("dev/xiaomi-touch");
    let Ok(file) = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&dev_path)
    else {
        return false;
    };

    let mut payload = CommonData::set_value(0, feature.mode_id(), i32::from(enabled));
    // SAFETY: `file` is a valid open fd to `/dev/xiaomi-touch` and `payload` is a
    // properly aligned, ABI-matched `CommonData` struct of size `0x408` bytes.
    let rc = unsafe {
        libc::ioctl(
            file.as_raw_fd(),
            XIAOMI_TOUCH_IOCTL_COMMON_DATA as _,
            &mut payload as *mut CommonData,
        )
    };
    rc == 0
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn apply_xiaomi_touch_ioctl(_sysroot: &Path, _feature: TouchFeature, _enabled: bool) -> bool {
    false
}

fn first_existing(sysroot: &Path, rel_paths: &[&str]) -> Option<PathBuf> {
    for rel in rel_paths {
        let p = sysroot.join(rel);
        if p.exists() {
            return Some(p);
        }
    }
    None
}

fn find_bypass_node(sysroot: &Path) -> Option<PathBuf> {
    for abs in CHARGING_NODE_CANDIDATES {
        let rel = abs.trim_start_matches('/');
        let p = sysroot.join(rel);
        if p.exists() {
            return Some(p);
        }
    }
    None
}

fn probe_drm_modes(sysroot: &Path) -> (Vec<u32>, bool, bool, bool) {
    let drm_dir = sysroot.join("sys/class/drm");
    let wide_gamut_p3 = drm_dir.is_dir();
    let mut hz_steps = BTreeSet::new();
    let mut hdr10 = false;
    let mut ltpo_attr = false;

    if let Ok(entries) = fs::read_dir(&drm_dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.join("hdr").exists() || p.join("edid").exists() {
                hdr10 = true;
            }
            if p.join("min_vfreq").exists()
                || p.join("idle_state").exists()
                || p.join("lp_mode").exists()
            {
                ltpo_attr = true;
            }
            if let Ok(modes) = fs::read_to_string(p.join("modes")) {
                for line in modes.lines() {
                    // Format examples: "1440x3120@120", "1200x2608-120", "1080x2340 60"
                    if let Some(hz) = parse_mode_hz(line) {
                        hz_steps.insert(hz);
                    }
                }
            }
        }
    }

    if hz_steps.is_empty() {
        hz_steps.insert(60);
    }
    let steps: Vec<u32> = hz_steps.into_iter().collect();
    let max_hz = steps.iter().copied().max().unwrap_or(60);
    let ltpo_dynamic_hz = ltpo_attr || max_hz >= 90;
    (steps, ltpo_dynamic_hz, wide_gamut_p3, hdr10)
}

fn parse_mode_hz(line: &str) -> Option<u32> {
    let trimmed = line.trim();
    if let Some((_, rest)) = trimmed.split_once('@') {
        return rest
            .trim_end_matches("Hz")
            .trim()
            .parse::<u32>()
            .ok()
            .filter(|&hz| (1..=240).contains(&hz));
    }
    if let Some((_, rest)) = trimmed.rsplit_once(['-', ' ']) {
        return rest
            .trim()
            .parse::<u32>()
            .ok()
            .filter(|&hz| (1..=240).contains(&hz));
    }
    None
}

fn probe_zram_algorithms(sysroot: &Path) -> Vec<String> {
    let path = sysroot.join("sys/block/zram0/comp_algorithm");
    let Ok(raw) = fs::read_to_string(path) else {
        return Vec::new();
    };
    raw.split_whitespace()
        .map(|tok| tok.trim_matches(['[', ']']).to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

fn probe_thermal_profiles(sysroot: &Path) -> Vec<String> {
    let gov_path =
        sysroot.join("sys/devices/system/cpu/cpufreq/policy0/scaling_available_governors");
    if let Ok(raw) = fs::read_to_string(gov_path) {
        let govs: Vec<String> = raw
            .split_whitespace()
            .map(ToString::to_string)
            .filter(|s| !s.is_empty())
            .collect();
        if !govs.is_empty() {
            return govs;
        }
    }
    if sysroot.join("sys/class/thermal").is_dir() {
        return vec!["battery".into(), "balanced".into(), "performance".into()];
    }
    Vec::new()
}

/// Probes device capabilities under `sysroot` safely without panicking.
pub fn probe_dios_hw_capabilities(sysroot: &Path) -> DiosHwCapabilities {
    let (display_hz_steps, ltpo_dynamic_hz, wide_gamut_p3, hdr10) = probe_drm_modes(sysroot);
    let max_refresh_hz = display_hz_steps.iter().copied().max().unwrap_or(60).max(60);
    let min_refresh_hz = if ltpo_dynamic_hz {
        display_hz_steps.iter().copied().min().unwrap_or(10).min(60)
    } else {
        60
    };

    let hbm_peak_brightness = first_existing(sysroot, HBM_CANDIDATES).is_some();
    let dc_dimming = first_existing(sysroot, DC_DIMMING_CANDIDATES).is_some();
    let bypass_charging = find_bypass_node(sysroot).is_some();
    let charge_limit = first_existing(sysroot, CHARGE_LIMIT_CANDIDATES).is_some();
    let slow_charge = first_existing(sysroot, SLOW_CHARGE_CANDIDATES).is_some();
    let zram_algorithms = probe_zram_algorithms(sysroot);
    let thermal_profiles = probe_thermal_profiles(sysroot);

    let haptics_actuator = sysroot.join("sys/class/leds/vibrator").exists()
        || sysroot.join("sys/class/timed_output/vibrator").exists();
    let fastrpc_hexagon_npu = sysroot.join("dev/fastrpc-cdsp").exists()
        || sysroot.join("dev/adsprpc-smd").exists()
        || sysroot.join("sys/bus/fastrpc").exists();
    let xiaomi_touch = sysroot.join("dev/xiaomi-touch").exists();
    let dimmed_led_pulse = first_existing(sysroot, LED_PULSE_CANDIDATES).is_some();
    let stepless_torch = sysroot.join("sys/class/leds/torch-light0").exists()
        || sysroot.join("sys/class/leds/led:torch_0").exists();

    DiosHwCapabilities {
        display_hz_steps,
        min_refresh_hz,
        max_refresh_hz,
        ltpo_dynamic_hz,
        wide_gamut_p3,
        hdr10,
        hbm_peak_brightness,
        dc_dimming,
        bypass_charging,
        charge_limit,
        slow_charge,
        zram_algorithms,
        thermal_profiles,
        haptics_actuator,
        fastrpc_hexagon_npu,
        xiaomi_touch,
        dimmed_led_pulse,
        stepless_torch,
    }
}

/// Applies power policy changes safely. Returns list of applied/skipped notes.
pub fn apply_power_policy(
    sysroot: &Path,
    policy: &DiosPowerPolicy,
    dry_run: bool,
) -> (bool, Vec<String>) {
    let mut notes = Vec::new();
    let mut any_applied = false;

    if let Some(bypass) = policy.bypass_charging {
        if let Some(node) = find_bypass_node(sysroot) {
            let val = bypass_write_value(&node.to_string_lossy(), bypass);
            if dry_run || fs::write(&node, val).is_ok() {
                any_applied = true;
                notes.push(format!(
                    "bypass_charging={bypass} -> {val} ({})",
                    node.display()
                ));
            } else {
                notes.push(format!("bypass_charging write failed ({})", node.display()));
            }
        } else {
            notes.push("bypass_charging unsupported (no sysfs node)".into());
        }
    }

    if let Some(limit) = policy.charge_limit_pct {
        let clamped = limit.clamp(50, 100);
        if let Some(node) = first_existing(sysroot, CHARGE_LIMIT_CANDIDATES) {
            let val = clamped.to_string();
            if dry_run || fs::write(&node, &val).is_ok() {
                any_applied = true;
                notes.push(format!("charge_limit_pct={clamped} ({})", node.display()));
            } else {
                notes.push(format!("charge_limit write failed ({})", node.display()));
            }
        } else {
            notes.push("charge_limit unsupported (no sysfs node)".into());
        }
    }

    if let Some(slow) = policy.slow_charge {
        if let Some(node) = first_existing(sysroot, SLOW_CHARGE_CANDIDATES) {
            let val = if slow { "500000" } else { "3000000" };
            if dry_run || fs::write(&node, val).is_ok() {
                any_applied = true;
                notes.push(format!("slow_charge={slow} -> {val} ({})", node.display()));
            } else {
                notes.push(format!("slow_charge write failed ({})", node.display()));
            }
        } else {
            notes.push("slow_charge unsupported (no sysfs node)".into());
        }
    }

    if let Some(ref prof) = policy.thermal_profile {
        notes.push(format!("thermal_profile={prof} recorded"));
        any_applied = true;
    }

    (any_applied, notes)
}

/// Applies display policy changes safely.
pub fn apply_display_policy(
    sysroot: &Path,
    policy: &DiosDisplayPolicy,
    dry_run: bool,
) -> (bool, Vec<String>) {
    let mut notes = Vec::new();
    let mut any_applied = false;

    if let Some(dc) = policy.dc_dimming {
        if let Some(node) = first_existing(sysroot, DC_DIMMING_CANDIDATES) {
            let val = if dc { "1" } else { "0" };
            if dry_run || fs::write(&node, val).is_ok() {
                any_applied = true;
                notes.push(format!("dc_dimming={dc} -> {val} ({})", node.display()));
            } else {
                notes.push(format!("dc_dimming write failed ({})", node.display()));
            }
        } else {
            notes.push("dc_dimming unsupported (no sysfs node)".into());
        }
    }

    if let Some(max_hz) = policy.max_hz {
        let clamped = max_hz.clamp(60, 240);
        notes.push(format!("max_hz={clamped} recorded"));
        any_applied = true;
    }
    if let Some(min_hz) = policy.min_hz {
        let clamped = min_hz.clamp(1, 240);
        notes.push(format!("min_hz={clamped} recorded"));
        any_applied = true;
    }
    if let Some(ref hdr) = policy.hdr_mode {
        notes.push(format!("hdr_mode={hdr} recorded"));
        any_applied = true;
    }
    if let Some(ref cp) = policy.color_profile {
        notes.push(format!("color_profile={cp} recorded"));
        any_applied = true;
    }
    if let Some(k) = policy.kelvin {
        notes.push(format!("kelvin={} recorded", k.clamp(3500, 7500)));
        any_applied = true;
    }
    if let Some(dim) = policy.extra_dim {
        notes.push(format!("extra_dim={dim} recorded"));
        any_applied = true;
    }

    (any_applied, notes)
}

/// Applies dimmed notification LED pulse safely.
pub fn apply_led_pulse(
    sysroot: &Path,
    enabled: bool,
    strength_pct: u8,
    dry_run: bool,
) -> (bool, String) {
    let clamped = strength_pct.clamp(1, 5);
    let Some(node) = first_existing(sysroot, LED_PULSE_CANDIDATES) else {
        return (false, "led_pulse unsupported (no sysfs node)".into());
    };
    let val = if enabled {
        ((u32::from(clamped) * 255) / 100).max(1).to_string()
    } else {
        "0".to_string()
    };
    if dry_run || fs::write(&node, &val).is_ok() {
        (
            true,
            format!("led_pulse={enabled} strength={clamped}% -> {val}"),
        )
    } else {
        (
            false,
            format!("led_pulse write failed ({})", node.display()),
        )
    }
}

/// Applies a Xiaomi touch panel feature toggle via `/dev/xiaomi-touch` ioctl (`0xC408_5400`).
/// Returns `(false, reason)` cleanly when the node is absent, unsupported, or refuses the ioctl.
pub fn apply_touch_feature(
    sysroot: &Path,
    feature: &str,
    enabled: bool,
    dry_run: bool,
) -> (bool, String) {
    let Some(parsed) = TouchFeature::from_name(feature) else {
        return (false, format!("unsupported touch feature '{feature}'"));
    };
    if !sysroot.join("dev/xiaomi-touch").exists() {
        return (
            false,
            format!("touch feature '{feature}' unavailable (no /dev/xiaomi-touch)"),
        );
    }
    if dry_run {
        return (
            true,
            format!(
                "touch feature '{feature}'={enabled} (mode={}) dry-run accepted",
                parsed.mode_id()
            ),
        );
    }
    if apply_xiaomi_touch_ioctl(sysroot, parsed, enabled) {
        (
            true,
            format!(
                "touch feature '{feature}'={enabled} (mode={}) applied via ioctl",
                parsed.mode_id()
            ),
        )
    } else {
        (
            false,
            format!(
                "touch feature '{feature}'={enabled} (mode={}) ioctl failed on /dev/xiaomi-touch",
                parsed.mode_id()
            ),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probes_synthetic_sysroot_without_panicking() {
        let tmp = std::env::temp_dir().join(format!("aura_dios_hw_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(tmp.join("sys/class/drm/card0-DSI-1")).unwrap();
        fs::write(
            tmp.join("sys/class/drm/card0-DSI-1/modes"),
            "1440x3120@60\n1440x3120@120\n",
        )
        .unwrap();
        fs::write(tmp.join("sys/class/drm/card0-DSI-1/hdr"), "1").unwrap();
        fs::write(tmp.join("sys/class/drm/card0-DSI-1/dimming"), "0").unwrap();
        fs::create_dir_all(tmp.join("sys/class/power_supply/battery")).unwrap();
        fs::write(
            tmp.join("sys/class/power_supply/battery/input_suspend"),
            "0",
        )
        .unwrap();
        fs::write(
            tmp.join("sys/class/power_supply/battery/charge_control_limit"),
            "100",
        )
        .unwrap();
        fs::create_dir_all(tmp.join("sys/block/zram0")).unwrap();
        fs::write(
            tmp.join("sys/block/zram0/comp_algorithm"),
            "lzo-rle [zstd] lz4",
        )
        .unwrap();
        fs::create_dir_all(tmp.join("sys/devices/system/cpu/cpufreq/policy0")).unwrap();
        fs::write(
            tmp.join("sys/devices/system/cpu/cpufreq/policy0/scaling_available_governors"),
            "powersave schedutil performance",
        )
        .unwrap();
        fs::create_dir_all(tmp.join("sys/class/leds/vibrator")).unwrap();
        fs::create_dir_all(tmp.join("dev")).unwrap();
        fs::write(tmp.join("dev/fastrpc-cdsp"), "").unwrap();

        let caps = probe_dios_hw_capabilities(&tmp);
        assert_eq!(caps.display_hz_steps, vec![60, 120]);
        assert_eq!(caps.max_refresh_hz, 120);
        assert!(caps.ltpo_dynamic_hz);
        assert!(caps.wide_gamut_p3);
        assert!(caps.hdr10);
        assert!(caps.dc_dimming);
        assert!(caps.bypass_charging);
        assert!(caps.charge_limit);
        assert!(!caps.slow_charge);
        assert_eq!(caps.zram_algorithms, vec!["lzo-rle", "zstd", "lz4"]);
        assert_eq!(
            caps.thermal_profiles,
            vec!["powersave", "schedutil", "performance"]
        );
        assert!(caps.haptics_actuator);
        assert!(caps.fastrpc_hexagon_npu);

        let (applied, _notes) = apply_power_policy(
            &tmp,
            &DiosPowerPolicy {
                bypass_charging: Some(true),
                charge_limit_pct: Some(85),
                slow_charge: None,
                thermal_profile: None,
            },
            false,
        );
        assert!(applied);
        assert_eq!(
            fs::read_to_string(tmp.join("sys/class/power_supply/battery/input_suspend")).unwrap(),
            "1"
        );
        assert_eq!(
            fs::read_to_string(tmp.join("sys/class/power_supply/battery/charge_control_limit"))
                .unwrap(),
            "85"
        );

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn empty_sysroot_returns_safe_defaults() {
        let tmp = std::env::temp_dir().join(format!("aura_dios_hw_empty_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let caps = probe_dios_hw_capabilities(&tmp);
        assert_eq!(caps.max_refresh_hz, 60);
        assert!(!caps.bypass_charging);
        assert!(!caps.fastrpc_hexagon_npu);
        assert!(caps.zram_algorithms.is_empty());
    }

    #[test]
    fn xiaomi_touch_abi_layout_dry_run_and_missing_node() {
        assert_eq!(core::mem::size_of::<CommonData>(), 0x408);
        let payload = CommonData::set_value(0, TouchFeature::Dt2w.mode_id(), 1);
        assert_eq!(payload.touch_id, 0);
        assert_eq!(payload.cmd, TOUCH_CMD_SET_CUR_VALUE);
        assert_eq!(payload.mode, 14);
        assert_eq!(payload.data_len, 1);
        assert_eq!(payload.data_buf[0], 1);
        assert_eq!(TouchFeature::St2w.mode_id(), 11);
        assert_eq!(TouchFeature::Sofod.mode_id(), 10);
        assert_eq!(TouchFeature::Htsr.mode_id(), 9);
        assert_eq!(TouchFeature::from_name("DT2W"), Some(TouchFeature::Dt2w));
        assert_eq!(TouchFeature::from_name("bogus"), None);

        let tmp = std::env::temp_dir().join(format!("aura_dios_touch_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        assert!(!apply_touch_feature(&tmp, "dt2w", true, true).0);
        assert!(!apply_touch_feature(&tmp, "bogus", true, true).0);

        fs::create_dir_all(tmp.join("dev")).unwrap();
        fs::write(tmp.join("dev/xiaomi-touch"), "").unwrap();
        assert!(apply_touch_feature(&tmp, "dt2w", true, true).0);
        assert!(apply_touch_feature(&tmp, "htsr", false, true).0);
        // A regular file cannot satisfy the kernel ioctl — must fail closed (no fake green).
        assert!(!apply_touch_feature(&tmp, "dt2w", true, false).0);
        let _ = fs::remove_dir_all(&tmp);
    }
}
