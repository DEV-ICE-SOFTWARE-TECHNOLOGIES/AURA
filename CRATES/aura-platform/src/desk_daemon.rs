//! OEM-/HyperOS-independent Desk Instrument trigger daemon & DreamService bypass.
//!
//! Directly monitors Linux `sysfs` `/sys/class/power_supply/*` (voltage, current, capacity, status),
//! `/proc/stat` CPU deltas, `/proc/net/dev` network throughput deltas, thermal zones, local wall
//! clock, and Android `settings secure screensaver_enabled` DreamService bypass.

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
    #[serde(default)]
    pub capacity_pct: u8,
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

    pub fn is_charging(&self) -> bool {
        self.status.eq_ignore_ascii_case("Charging")
    }

    pub fn is_full(&self) -> bool {
        self.status.eq_ignore_ascii_case("Full")
    }

    pub fn voltage_v(&self) -> f32 {
        self.voltage_uv as f32 / 1_000_000.0
    }

    pub fn current_ma(&self) -> i32 {
        (self.current_ua / 1000) as i32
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

    pub fn status_summary(&self, kv: &dyn SecureSettingsKv) -> String {
        let cur = kv.get_secure(Self::KEY).unwrap_or_else(|| "?".to_string());
        if self.bypass_active {
            let orig = self.backup_value.as_deref().unwrap_or("0");
            format!("BYPASS ON (live={cur}, orig={orig}, auto-restore)")
        } else {
            format!("BYPASS OFF (Android Dream={cur})")
        }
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
    parse_power_supply_fields_with_capacity(
        online_raw,
        status_raw,
        voltage_uv_raw,
        current_ua_raw,
        temp_tenths_raw,
        "",
    )
}

pub fn parse_power_supply_fields_with_capacity(
    online_raw: &str,
    status_raw: &str,
    voltage_uv_raw: &str,
    current_ua_raw: &str,
    temp_tenths_raw: &str,
    capacity_raw: &str,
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
    let capacity_pct = capacity_raw.trim().parse::<u8>().unwrap_or(0).min(100);
    Ok(PowerSupplySnapshot {
        online,
        status,
        voltage_uv,
        current_ua,
        temp_tenths_c,
        capacity_pct,
    })
}

/// Parses aggregate `/proc/stat` `cpu ` line into `(total_ticks, idle_plus_iowait_ticks)`.
pub fn parse_proc_stat_cpu_totals(text: &str) -> Option<(u64, u64)> {
    let line = text.lines().find(|l| l.starts_with("cpu "))?;
    let nums: Vec<u64> = line
        .split_whitespace()
        .skip(1)
        .filter_map(|t| t.parse::<u64>().ok())
        .collect();
    if nums.len() < 4 {
        return None;
    }
    let total: u64 = nums.iter().sum();
    let idle = nums[3].saturating_add(nums.get(4).copied().unwrap_or(0));
    Some((total, idle))
}

/// Computes CPU utilization percentage (0..=100) between two `/proc/stat` aggregate snapshots.
pub fn compute_cpu_delta_pct(prev: (u64, u64), cur: (u64, u64)) -> f32 {
    let dt_total = cur.0.saturating_sub(prev.0);
    if dt_total == 0 {
        return 0.0;
    }
    let dt_idle = cur.1.saturating_sub(prev.1).min(dt_total);
    let busy = dt_total - dt_idle;
    ((busy as f64 / dt_total as f64) * 100.0).clamp(0.0, 100.0) as f32
}

/// Computes throughput in KB/s from cumulative byte counters across `dt_secs`.
/// Returns `0.0` on counter wrap, zero elapsed time, or invalid delta.
pub fn compute_net_delta_kbps(prev_bytes: u64, cur_bytes: u64, dt_secs: f32) -> f32 {
    if !dt_secs.is_finite() || dt_secs <= 0.001 || cur_bytes < prev_bytes {
        return 0.0;
    }
    let delta = (cur_bytes - prev_bytes) as f64;
    ((delta / 1024.0) / dt_secs as f64).clamp(0.0, 500_000.0) as f32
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
    let capacity = read("capacity");
    parse_power_supply_fields_with_capacity(&online, &status, &voltage, &current, &temp, &capacity)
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

#[cfg(target_os = "linux")]
fn read_soc_thermal_c() -> f32 {
    let mut preferred_max = 0.0f32;
    let mut fallback_max = 0.0f32;
    if let Ok(zones) = std::fs::read_dir("/sys/class/thermal") {
        for ent in zones.flatten() {
            let dir = ent.path();
            let Ok(raw) = std::fs::read_to_string(dir.join("temp")) else {
                continue;
            };
            let Ok(mc) = raw.trim().parse::<f32>() else {
                continue;
            };
            let c = if mc > 1000.0 { mc / 1000.0 } else { mc };
            if !(1.0..120.0).contains(&c) {
                continue;
            }
            let ztype = std::fs::read_to_string(dir.join("type"))
                .unwrap_or_default()
                .trim()
                .to_ascii_lowercase();
            let is_soc = matches!(ztype.as_str(), "big" | "mid" | "little" | "cpu" | "soc")
                || ztype.contains("cpu")
                || ztype.contains("tsens")
                || ztype.contains("soc");
            if is_soc {
                preferred_max = preferred_max.max(c);
            }
            fallback_max = fallback_max.max(c);
        }
    }
    if preferred_max > 0.0 {
        preferred_max
    } else {
        fallback_max
    }
}

#[cfg(target_os = "linux")]
fn read_cpufreq_pct_fallback() -> f32 {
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
    parse_cpufreq_khz_avg(&cur_freqs, max_khz)
}

/// Stateful live hardware sampler producing true delta CPU (%) and network (KB/s) rates
/// alongside real power supply V/A/W, battery %, status, and SoC temperature.
#[cfg(target_os = "linux")]
#[derive(Debug, Default)]
pub struct LiveDeskSampler {
    prev_cpu: Option<(u64, u64)>,
    prev_net: Option<(u64, u64, std::time::Instant)>,
}

#[cfg(target_os = "linux")]
impl LiveDeskSampler {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn sample(&mut self) -> aura_core::DeskSample {
        let (watts, batt_temp_c, battery_pct, charging, full, voltage_v, current_ma) =
            match read_linux_power_supply() {
                Ok(ps) => (
                    ps.watts(),
                    ps.temp_c(),
                    ps.capacity_pct,
                    ps.is_charging(),
                    ps.is_full(),
                    ps.voltage_v(),
                    ps.current_ma(),
                ),
                Err(_) => (0.0, 0.0, 0, false, false, 0.0, 0),
            };

        let cur_cpu = std::fs::read_to_string("/proc/stat")
            .ok()
            .and_then(|s| parse_proc_stat_cpu_totals(&s));
        let cpu_pct = match (self.prev_cpu, cur_cpu) {
            (Some(prev), Some(cur)) => compute_cpu_delta_pct(prev, cur),
            _ => read_cpufreq_pct_fallback(),
        };
        if cur_cpu.is_some() {
            self.prev_cpu = cur_cpu;
        }

        let now = std::time::Instant::now();
        let (rx, tx) = std::fs::read_to_string("/proc/net/dev")
            .map(|s| parse_proc_net_dev_bytes(&s))
            .unwrap_or((0, 0));
        let (net_down_kbps, net_up_kbps) = match self.prev_net {
            Some((prx, ptx, pt)) => {
                let dt = now.duration_since(pt).as_secs_f32();
                (
                    compute_net_delta_kbps(prx, rx, dt),
                    compute_net_delta_kbps(ptx, tx, dt),
                )
            }
            None => (0.0, 0.0),
        };
        self.prev_net = Some((rx, tx, now));

        aura_core::DeskSample {
            cpu_pct,
            watts,
            batt_temp_c,
            soc_temp_c: read_soc_thermal_c(),
            net_down_kbps,
            net_up_kbps,
            battery_pct,
            charging,
            full,
            voltage_v,
            current_ma,
        }
    }
}

/// Reads the live local wall clock (`HH:MM`, `Day, DD Mon`) respecting Android's timezone.
#[cfg(target_os = "linux")]
pub fn read_local_clock_snapshot() -> (String, String) {
    let bins = ["/system/bin/date", "date"];
    for bin in bins {
        if let Ok(out) = std::process::Command::new(bin)
            .arg("+%H:%M|%a, %d %b")
            .output()
            && out.status.success()
        {
            let txt = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if let Some((hhmm, date)) = txt.split_once('|') {
                return (hhmm.to_string(), date.to_string());
            }
        }
    }
    ("--:--".to_string(), String::new())
}

/// Samples a single live hardware telemetry snapshot (used by one-shot `aura desk status` CLI).
#[cfg(target_os = "linux")]
pub fn sample_live_desk_telemetry() -> aura_core::DeskSample {
    let mut sampler = LiveDeskSampler::new();
    sampler.sample()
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
            capacity_pct: 78,
        };
        assert!((p.watts() - 18.0).abs() < 0.01);
        assert!((p.temp_c() - 32.5).abs() < 0.01);
        assert!(p.is_charging());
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
        assert!(guard.status_summary(&kv).contains("Dream=1"));
        guard.enable_bypass(&mut kv).unwrap();
        assert!(guard.is_active());
        assert_eq!(kv.get_secure(DreamServiceGuard::KEY).as_deref(), Some("0"));
        assert!(guard.status_summary(&kv).contains("orig=1"));
        guard.restore(&mut kv).unwrap();
        assert!(!guard.is_active());
        assert_eq!(kv.get_secure(DreamServiceGuard::KEY).as_deref(), Some("1"));
    }

    #[test]
    fn parse_power_supply_fields_handles_negative_and_positive_current() {
        let snap = parse_power_supply_fields_with_capacity(
            "0", "Charging", "8900000", "-2500000", "318", "88",
        )
        .unwrap();
        assert!(snap.online);
        assert_eq!(snap.capacity_pct, 88);
        assert!((snap.watts() - 22.25).abs() < 0.05);
        assert!((snap.temp_c() - 31.8).abs() < 0.05);
        assert!(parse_power_supply_fields("1", "Charging", "bad", "100", "300").is_err());
    }

    #[test]
    fn proc_stat_and_net_delta_parsers_compute_real_rates() {
        let s1 = "cpu  1000 0 500 8000 500 0 0 0 0 0\ncpu0 100 0 50 800 50\n";
        let s2 = "cpu  1200 0 600 8650 550 0 0 0 0 0\n";
        let t1 = parse_proc_stat_cpu_totals(s1).unwrap();
        let t2 = parse_proc_stat_cpu_totals(s2).unwrap();
        // total delta = 1000, idle+iowait delta = 700 -> busy = 30%
        assert!((compute_cpu_delta_pct(t1, t2) - 30.0).abs() < 0.1);

        assert!((compute_net_delta_kbps(1024, 1024 + 20_480, 2.0) - 10.0).abs() < 0.01);
        assert_eq!(compute_net_delta_kbps(5000, 1000, 1.0), 0.0);
        assert_eq!(compute_net_delta_kbps(0, 1024, 0.0), 0.0);

        let net = "Inter-|   Receive | Transmit\n face |bytes packets errs drop fifo frame compressed multicast|bytes packets\n    lo: 99999 10 0 0 0 0 0 0 99999 10\n wlan0: 2048 4 0 0 0 0 0 0 1024 2\n";
        assert_eq!(parse_proc_net_dev_bytes(net), (2048, 1024));
        assert!((parse_cpufreq_khz_avg(&[1_500_000, 2_500_000], 4_000_000) - 50.0).abs() < 0.01);
        assert_eq!(parse_cpufreq_khz_avg(&[], 4_000_000), 0.0);
    }
}
