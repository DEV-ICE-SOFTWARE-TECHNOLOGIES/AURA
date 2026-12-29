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

/// Checks touch feature availability without issuing unsafe vendor ioctls.
pub fn apply_touch_feature(sysroot: &Path, feature: &str, enabled: bool) -> (bool, String) {
    let allowed = matches!(feature, "dt2w" | "st2w" | "sofod" | "htsr");
    if !allowed {
        return (false, format!("unsupported touch feature '{feature}'"));
    }
    let has_node = sysroot.join("dev/xiaomi-touch").exists();
    if !has_node {
        return (
            false,
            format!("touch feature '{feature}' unavailable (no /dev/xiaomi-touch)"),
        );
    }
    (
        true,
        format!("touch feature '{feature}'={enabled} accepted"),
    )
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
}
