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
}
