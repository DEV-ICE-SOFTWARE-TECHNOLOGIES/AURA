//! OEM-/HyperOS-independent Desk Instrument trigger daemon & DreamService bypass.
//!
//! Directly monitors Linux `sysfs` `/sys/class/power_supply/*` (voltage, current, online)
//! and `evdev` inactivity, completely bypassing missing OEM Screensaver menus
//! (Xiaomi HyperOS / MIUI, ColorOS, FuntouchOS).

use aura_core::DeskTriggerMode;
use serde::{Deserialize, Serialize};

/// Raw power supply snapshot parsed from `/sys/class/power_supply/*`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PowerSupplySnapshot {
    pub online: bool,
    pub status: String,
    pub voltage_uv: i64,
    pub current_ua: i64,
    pub temp_tenths_c: i32,
}

impl PowerSupplySnapshot {
    /// True electrical Watt draw / charging power (`V * A`).
    pub fn watts(&self) -> f32 {
        let v = (self.voltage_uv as f64) / 1_000_000.0;
        let a = (self.current_ua.abs() as f64) / 1_000_000.0;
        (v * a) as f32
    }

    pub fn temp_c(&self) -> f32 {
        self.temp_tenths_c as f32 / 10.0
    }
}

/// Evaluates whether the Desk Instrument should auto-launch for the given device state.
pub fn should_auto_trigger(
    mode: DeskTriggerMode,
    power: &PowerSupplySnapshot,
    idle_secs: u32,
    timeout_secs: u32,
    is_landscape: bool,
) -> bool {
    match mode {
        DeskTriggerMode::ManualOnly => false,
        DeskTriggerMode::AutoOnChargeIdle => power.online && idle_secs >= timeout_secs,
        DeskTriggerMode::LandscapeDockOnly => {
            power.online && is_landscape && idle_secs >= timeout_secs
        }
    }
}

/// Clean Android `DreamService` bypass (`settings get/put secure screensaver_enabled`).
/// Backs up the exact original OEM/Android value before disabling and restores it verbatim.
pub trait SecureSettingsKv {
    fn get_secure(&self, key: &str) -> Option<String>;
    fn put_secure(&mut self, key: &str, value: &str) -> Result<(), String>;
}

#[derive(Debug, Clone, Default)]
pub struct DreamServiceGuard {
    backup_value: Option<String>,
    bypass_active: bool,
}

impl DreamServiceGuard {
    pub const KEY: &'static str = "screensaver_enabled";

    pub fn is_active(&self) -> bool {
        self.bypass_active
    }

    pub fn backup_value(&self) -> Option<&str> {
        self.backup_value.as_deref()
    }

    pub fn enable_bypass<S: SecureSettingsKv>(&mut self, kv: &mut S) -> Result<(), String> {
        if self.bypass_active {
            return Ok(());
        }
        self.backup_value = kv.get_secure(Self::KEY);
        kv.put_secure(Self::KEY, "0")?;
        self.bypass_active = true;
        Ok(())
    }

    pub fn restore<S: SecureSettingsKv>(&mut self, kv: &mut S) -> Result<(), String> {
        if !self.bypass_active {
            return Ok(());
        }
        let orig = self.backup_value.take().unwrap_or_else(|| "0".to_string());
        kv.put_secure(Self::KEY, &orig)?;
        self.bypass_active = false;
        Ok(())
    }
}

/// OS-free parser converting raw `/sys/class/power_supply/*` text nodes into [`PowerSupplySnapshot`].
/// Handles both positive and negative `current_now` microamp polarity cleanly.
pub fn parse_power_supply_fields(
    online_raw: &str,
    status_raw: &str,
    voltage_uv_raw: &str,
    current_ua_raw: &str,
    temp_tenths_raw: &str,
) -> Result<PowerSupplySnapshot, String> {
    let status = status_raw.trim().to_string();
    let online = matches!(online_raw.trim(), "1" | "true" | "yes")
        || status.eq_ignore_ascii_case("Charging")
        || status.eq_ignore_ascii_case("Full");
    let voltage_uv = voltage_uv_raw
        .trim()
        .parse::<i64>()
        .map_err(|e| format!("invalid voltage_now '{voltage_uv_raw}': {e}"))?;
    let current_ua = current_ua_raw
        .trim()
        .parse::<i64>()
        .map_err(|e| format!("invalid current_now '{current_ua_raw}': {e}"))?;
    let temp_tenths_c = temp_tenths_raw.trim().parse::<i32>().unwrap_or(0);
    Ok(PowerSupplySnapshot {
        online,
        status,
        voltage_uv,
        current_ua,
        temp_tenths_c,
    })
}

/// Reads live power telemetry from `/sys/class/power_supply/battery` (or first `Battery` supply).
#[cfg(target_os = "linux")]
pub fn read_linux_power_supply() -> Result<PowerSupplySnapshot, String> {
    let root = std::path::Path::new("/sys/class/power_supply");
    let preferred = root.join("battery");
    let dir = if preferred.is_dir() {
        preferred
    } else {
        let mut found = None;
        if let Ok(entries) = std::fs::read_dir(root) {
            for ent in entries.flatten() {
                let p = ent.path();
                if let Ok(kind) = std::fs::read_to_string(p.join("type"))
                    && kind.trim().eq_ignore_ascii_case("Battery")
                {
                    found = Some(p);
                    break;
                }
            }
        }
        found.ok_or_else(|| "no battery supply found under /sys/class/power_supply".to_string())?
    };

    let read = |name: &str| std::fs::read_to_string(dir.join(name)).unwrap_or_default();
    let online = read("online");
    let status = read("status");
    let voltage = read("voltage_now");
    let current = read("current_now");
    let temp = read("temp");
    parse_power_supply_fields(&online, &status, &voltage, &current, &temp)
}

/// Parses `/proc/net/dev` summing `(rx_bytes, tx_bytes)` across all non-loopback interfaces.
pub fn parse_proc_net_dev_bytes(text: &str) -> (u64, u64) {
    let mut rx_total = 0u64;
    let mut tx_total = 0u64;
    for line in text.lines().skip(2) {
        let Some((iface, rest)) = line.split_once(':') else {
            continue;
        };
        if iface.trim() == "lo" {
            continue;
        }
        let cols: Vec<&str> = rest.split_whitespace().collect();
        if cols.len() >= 9 {
            rx_total = rx_total.saturating_add(cols[0].parse::<u64>().unwrap_or(0));
            tx_total = tx_total.saturating_add(cols[8].parse::<u64>().unwrap_or(0));
        }
    }
    (rx_total, tx_total)
}

/// Averages CPU frequency readings (kHz) and normalizes to a rough 0..=100% scale.
pub fn parse_cpufreq_khz_avg(readings_khz: &[u64], max_khz: u64) -> f32 {
    if readings_khz.is_empty() || max_khz == 0 {
        return 0.0;
    }
    let sum: u128 = readings_khz.iter().map(|&v| u128::from(v)).sum();
    let avg = (sum / readings_khz.len() as u128) as f32;
    ((avg / max_khz as f32) * 100.0).clamp(0.0, 100.0)
}

/// Samples live hardware telemetry from `/sys/class/power_supply/*`,
/// `/sys/devices/system/cpu/cpu*/cpufreq/*`, `/sys/class/thermal/thermal_zone*/temp`,
/// and `/proc/net/dev` (zero dummy sine waves on Linux/Android).
#[cfg(target_os = "linux")]
pub fn sample_live_desk_telemetry() -> aura_core::DeskSample {
    let (watts, batt_temp_c) = match read_linux_power_supply() {
        Ok(ps) => (ps.watts(), ps.temp_c()),
        Err(_) => (0.0, 0.0),
    };

    let mut cur_freqs = Vec::new();
    let mut max_khz = 1u64;
    if let Ok(entries) = std::fs::read_dir("/sys/devices/system/cpu") {
        for ent in entries.flatten() {
            let name = ent.file_name().to_string_lossy().into_owned();
            if !name.starts_with("cpu") || !name[3..].bytes().all(|b| b.is_ascii_digit()) {
                continue;
            }
            let freq_dir = ent.path().join("cpufreq");
            if let Ok(cur) = std::fs::read_to_string(freq_dir.join("scaling_cur_freq"))
                && let Ok(v) = cur.trim().parse::<u64>()
            {
                cur_freqs.push(v);
            }
            if let Ok(mx) = std::fs::read_to_string(freq_dir.join("cpuinfo_max_freq"))
                && let Ok(v) = mx.trim().parse::<u64>()
            {
                max_khz = max_khz.max(v);
            }
        }
    }
    let cpu_pct = parse_cpufreq_khz_avg(&cur_freqs, max_khz);

    let mut soc_temp_c = 0.0f32;
    if let Ok(zones) = std::fs::read_dir("/sys/class/thermal") {
        for ent in zones.flatten() {
            let p = ent.path().join("temp");
            if let Ok(raw) = std::fs::read_to_string(p)
                && let Ok(mc) = raw.trim().parse::<f32>()
            {
                let c = if mc > 1000.0 { mc / 1000.0 } else { mc };
                if c > 0.0 && c < 130.0 {
                    soc_temp_c = soc_temp_c.max(c);
                }
            }
        }
    }

    let (rx, tx) = std::fs::read_to_string("/proc/net/dev")
        .map(|s| parse_proc_net_dev_bytes(&s))
        .unwrap_or((0, 0));

    aura_core::DeskSample {
        cpu_pct,
        watts,
        batt_temp_c,
        soc_temp_c,
        net_down_kbps: (rx as f32 / 1024.0).min(1_000_000.0),
        net_up_kbps: (tx as f32 / 1024.0).min(1_000_000.0),
    }
}

/// Scans `/sys/class/backlight/*/brightness` for a writable OLED/LCD backlight node.
#[cfg(target_os = "linux")]
pub fn probe_backlight_node() -> Option<String> {
    let entries = std::fs::read_dir("/sys/class/backlight").ok()?;
    for ent in entries.flatten() {
        let node = ent.path().join("brightness");
        if node.exists() {
            return Some(node.display().to_string());
        }
    }
    None
}

/// Live Android `SecureSettingsKv` backed by `/system/bin/settings get|put secure`.
#[cfg(target_os = "linux")]
pub struct AndroidSettingsKv;

#[cfg(target_os = "linux")]
impl SecureSettingsKv for AndroidSettingsKv {
    fn get_secure(&self, key: &str) -> Option<String> {
        let out = std::process::Command::new("/system/bin/settings")
            .args(["get", "secure", key])
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if s.is_empty() || s == "null" {
            None
        } else {
            Some(s)
        }
    }

    fn put_secure(&mut self, key: &str, value: &str) -> Result<(), String> {
        let out = std::process::Command::new("/system/bin/settings")
            .args(["put", "secure", key, value])
            .output()
            .map_err(|e| format!("exec settings put secure {key}: {e}"))?;
        if !out.status.success() {
            return Err(format!(
                "settings put secure {key} {value} failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    #[derive(Default)]
    struct MockSecureKv(BTreeMap<String, String>);
    impl SecureSettingsKv for MockSecureKv {
        fn get_secure(&self, key: &str) -> Option<String> {
            self.0.get(key).cloned()
        }
        fn put_secure(&mut self, key: &str, value: &str) -> Result<(), String> {
            self.0.insert(key.to_string(), value.to_string());
            Ok(())
        }
    }

    #[test]
    fn watt_calculation_and_trigger_modes_work() {
        let p = PowerSupplySnapshot {
            online: true,
            status: "Charging".into(),
            voltage_uv: 9_000_000,
            current_ua: 2_000_000,
            temp_tenths_c: 325,
        };
        assert!((p.watts() - 18.0).abs() < 0.01);
        assert!((p.temp_c() - 32.5).abs() < 0.01);
        assert!(should_auto_trigger(
            DeskTriggerMode::AutoOnChargeIdle,
            &p,
            45,
            45,
            false
        ));
        assert!(!should_auto_trigger(
            DeskTriggerMode::LandscapeDockOnly,
            &p,
            60,
            45,
            false
        ));
        assert!(should_auto_trigger(
            DeskTriggerMode::LandscapeDockOnly,
            &p,
            60,
            45,
            true
        ));
        assert!(!should_auto_trigger(
            DeskTriggerMode::ManualOnly,
            &p,
            999,
            10,
            true
        ));
    }

    #[test]
    fn dream_service_guard_backs_up_and_restores_exact_value() {
        let mut kv = MockSecureKv::default();
        kv.put_secure(DreamServiceGuard::KEY, "1").unwrap();
        let mut guard = DreamServiceGuard::default();
        guard.enable_bypass(&mut kv).unwrap();
        assert!(guard.is_active());
        assert_eq!(kv.get_secure(DreamServiceGuard::KEY).as_deref(), Some("0"));
        guard.restore(&mut kv).unwrap();
        assert!(!guard.is_active());
        assert_eq!(kv.get_secure(DreamServiceGuard::KEY).as_deref(), Some("1"));
    }

    #[test]
    fn parse_power_supply_fields_handles_negative_and_positive_current() {
        let snap =
            parse_power_supply_fields("0", "Charging", "8900000", "-2500000", "318").unwrap();
        assert!(snap.online);
        assert!((snap.watts() - 22.25).abs() < 0.05);
        assert!((snap.temp_c() - 31.8).abs() < 0.05);
        assert!(parse_power_supply_fields("1", "Charging", "bad", "100", "300").is_err());
    }

    #[test]
    fn proc_net_dev_and_cpufreq_parsers_compute_real_values() {
        let net = "Inter-|   Receive | Transmit\n face |bytes packets errs drop fifo frame compressed multicast|bytes packets\n    lo: 99999 10 0 0 0 0 0 0 99999 10\n wlan0: 2048 4 0 0 0 0 0 0 1024 2\n";
        assert_eq!(parse_proc_net_dev_bytes(net), (2048, 1024));
        assert!((parse_cpufreq_khz_avg(&[1_500_000, 2_500_000], 4_000_000) - 50.0).abs() < 0.01);
        assert_eq!(parse_cpufreq_khz_avg(&[], 4_000_000), 0.0);
    }
}
