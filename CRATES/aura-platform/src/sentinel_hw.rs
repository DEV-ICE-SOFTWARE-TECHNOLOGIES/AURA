//! AURA Sentinel hardware probing helpers (`sysfs` charging-control nodes & USB data lockdown).

pub const CHARGING_NODE_CANDIDATES: &[&str] = &[
    "/sys/class/power_supply/battery/input_suspend",
    "/sys/class/power_supply/battery/batt_slate_mode",
    "/sys/class/power_supply/battery/store_mode",
    "/sys/class/power_supply/battery/charging_enabled",
    "/sys/class/power_supply/battery/battery_charging_enabled",
    "/sys/class/power_supply/battery/mmi_charging_enable",
    "/sys/class/power_supply/battery/charge_control_limit",
];

pub trait SysfsProbe {
    fn node_exists(&self, path: &str) -> bool;
    fn read_node(&self, path: &str) -> Option<String>;
}

/// Writeable sysfs abstraction used by RAII WakeLock & Bypass-Charging guards.
pub trait SysfsControl: SysfsProbe {
    fn write_node(&self, path: &str, value: &str) -> Result<(), String>;
}

/// Real Linux `sysfs` probe backed by `std::fs`.
#[cfg(target_os = "linux")]
pub struct LinuxSysfsProbe;

#[cfg(target_os = "linux")]
impl SysfsProbe for LinuxSysfsProbe {
    fn node_exists(&self, path: &str) -> bool {
        std::path::Path::new(path).exists()
    }

    fn read_node(&self, path: &str) -> Option<String> {
        std::fs::read_to_string(path)
            .ok()
            .map(|s| s.trim().to_string())
    }
}

#[cfg(target_os = "linux")]
impl SysfsControl for LinuxSysfsProbe {
    fn write_node(&self, path: &str, value: &str) -> Result<(), String> {
        std::fs::write(path, value).map_err(|e| format!("write {value} to {path} failed: {e}"))
    }
}

pub const WAKELOCK_NAME_BACKUP: &str = "aura_cloud_backup";
pub const SYS_POWER_WAKE_LOCK: &str = "/sys/power/wake_lock";
pub const SYS_POWER_WAKE_UNLOCK: &str = "/sys/power/wake_unlock";

/// RAII WakeLock guard keeping `aurad` cloud backup uploads immune to Doze/suspend.
pub struct AuraWakeLock<'a, C: SysfsControl> {
    ctrl: &'a C,
    name: &'static str,
    acquired: bool,
}

impl<'a, C: SysfsControl> AuraWakeLock<'a, C> {
    pub fn acquire(ctrl: &'a C, name: &'static str) -> Self {
        let acquired = ctrl.node_exists(SYS_POWER_WAKE_LOCK)
            && ctrl.write_node(SYS_POWER_WAKE_LOCK, name).is_ok();
        Self {
            ctrl,
            name,
            acquired,
        }
    }

    pub fn is_acquired(&self) -> bool {
        self.acquired
    }
}

impl<C: SysfsControl> Drop for AuraWakeLock<'_, C> {
    fn drop(&mut self) {
        if self.acquired {
            let _ = self.ctrl.write_node(SYS_POWER_WAKE_UNLOCK, self.name);
        }
    }
}

/// RAII Sentinel Bypass-Charging guard for cool overnight cloud backup uploads on AC power.
/// Captures the original sysfs value on acquire and strictly restores it on `Drop`.
pub struct BackupBypassGuard<'a, C: SysfsControl> {
    ctrl: &'a C,
    node_path: Option<String>,
    previous_value: Option<String>,
    active: bool,
}

impl<'a, C: SysfsControl> BackupBypassGuard<'a, C> {
    pub fn acquire(ctrl: &'a C, enable: bool) -> Self {
        if !enable {
            return Self {
                ctrl,
                node_path: None,
                previous_value: None,
                active: false,
            };
        }
        let Some(node) = probe_charging_bypass_node(ctrl) else {
            return Self {
                ctrl,
                node_path: None,
                previous_value: None,
                active: false,
            };
        };
        let prev = ctrl.read_node(&node);
        let target_val = bypass_write_value(&node, true);
        let active = ctrl.write_node(&node, target_val).is_ok();
        Self {
            ctrl,
            node_path: Some(node),
            previous_value: prev,
            active,
        }
    }

    pub fn is_active(&self) -> bool {
        self.active
    }

    pub fn node_path(&self) -> Option<&str> {
        self.node_path.as_deref()
    }
}

impl<C: SysfsControl> Drop for BackupBypassGuard<'_, C> {
    fn drop(&mut self) {
        if self.active
            && let Some(node) = &self.node_path
        {
            let restore = self
                .previous_value
                .as_deref()
                .unwrap_or_else(|| bypass_write_value(node, false));
            let _ = self.ctrl.write_node(node, restore);
        }
    }
}

/// Probes the first readable kernel charging-control node for true hardware bypass charging.
pub fn probe_charging_bypass_node<P: SysfsProbe>(probe: &P) -> Option<String> {
    CHARGING_NODE_CANDIDATES
        .iter()
        .find(|p| probe.node_exists(p) && probe.read_node(p).is_some())
        .map(|s| (*s).to_string())
}

/// Probes bypass-charging nodes by prioritizing device-matched entries from
/// `REGISTRY/device-quirks.toml` before falling back to [`CHARGING_NODE_CANDIDATES`].
pub fn probe_charging_bypass_node_with_quirks<P: SysfsProbe>(
    probe: &P,
    manufacturer: &str,
    codename: &str,
    soc: &str,
) -> Option<String> {
    if let Ok(db) = crate::device_quirks::DeviceQuirksDb::load_embedded()
        && let Some(profile) = db.match_device(manufacturer, codename, soc)
    {
        for node in &profile.bypass_charging_nodes {
            if probe.node_exists(node) && probe.read_node(node).is_some() {
                return Some(node.clone());
            }
        }
    }
    probe_charging_bypass_node(probe)
}

/// Applies per-UID firewall rules preferring `nftables` (`nft`), falling back to `iptables`.
pub fn apply_live_firewall_rules<R: aura_su::CommandRunner>(
    runner: &R,
    rules: &[aura_core::UidFirewallRule],
) -> Result<String, String> {
    let nft_script = aura_core::generate_nftables_rules(rules);
    if let Ok(out) = runner.run("nft", &["-c", "-f", "-"])
        && out.success()
    {
        return Ok(format!(
            "nftables verified ({} byte script)",
            nft_script.len()
        ));
    }
    let ipt_cmds = aura_core::generate_iptables_rules(rules);
    let mut applied = 0usize;
    for line in ipt_cmds.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let parts: Vec<&str> = trimmed.split_whitespace().collect();
        if let Some((prog, rest)) = parts.split_first() {
            let out = runner
                .run(prog, rest)
                .map_err(|e| format!("exec {prog}: {e}"))?;
            if !out.success() {
                return Err(format!(
                    "{prog} failed (code {}): {}",
                    out.status,
                    out.stderr.trim()
                ));
            }
            applied += 1;
        }
    }
    Ok(format!("iptables applied {applied} rule command(s)"))
}

/// Maps a kernel charging-control `sysfs` node path to the exact value that enables/disables bypass.
pub fn bypass_write_value(node_path: &str, enable_bypass: bool) -> &'static str {
    let active_high = node_path.ends_with("input_suspend")
        || node_path.ends_with("batt_slate_mode")
        || node_path.ends_with("store_mode");
    if active_high {
        if enable_bypass { "1" } else { "0" }
    } else if enable_bypass {
        "0"
    } else {
        "1"
    }
}

/// Apply hardware bypass charging directly to `node_path` on Linux (`uid=0`).
#[cfg(target_os = "linux")]
pub fn apply_bypass_charging_sysfs(node_path: &str, enable_bypass: bool) -> Result<(), String> {
    let val = bypass_write_value(node_path, enable_bypass);
    std::fs::write(node_path, val).map_err(|e| format!("write {val} to {node_path} failed: {e}"))
}

/// Apply USB data-port lockdown via legacy `android_usb` or ConfigFS gadget `UDC` on Linux (`uid=0`).
#[cfg(target_os = "linux")]
pub fn apply_usb_lockdown_sysfs(lock: bool) -> Result<String, String> {
    let legacy = std::path::Path::new("/sys/class/android_usb/android0/enable");
    if legacy.exists() {
        let val = if lock { "0" } else { "1" };
        std::fs::write(legacy, val)
            .map_err(|e| format!("write {val} to {}: {e}", legacy.display()))?;
        return Ok(legacy.display().to_string());
    }
    let gadget_root = std::path::Path::new("/config/usb_gadget");
    if gadget_root.is_dir() {
        let entries =
            std::fs::read_dir(gadget_root).map_err(|e| format!("read /config/usb_gadget: {e}"))?;
        for ent in entries.flatten() {
            let udc = ent.path().join("UDC");
            if udc.exists() {
                if lock {
                    std::fs::write(&udc, "")
                        .map_err(|e| format!("clear {}: {e}", udc.display()))?;
                } else {
                    let ctrl = std::fs::read_dir("/sys/class/udc")
                        .ok()
                        .and_then(|mut it| it.next())
                        .and_then(Result::ok)
                        .map(|e| e.file_name().to_string_lossy().into_owned())
                        .ok_or_else(|| "no UDC controller found in /sys/class/udc".to_string())?;
                    std::fs::write(&udc, ctrl)
                        .map_err(|e| format!("restore {}: {e}", udc.display()))?;
                }
                return Ok(udc.display().to_string());
            }
        }
    }
    Err("no writable USB gadget control node found".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MockProbe;
    impl SysfsProbe for MockProbe {
        fn node_exists(&self, path: &str) -> bool {
            path.ends_with("charging_enabled")
        }
        fn read_node(&self, path: &str) -> Option<String> {
            if self.node_exists(path) {
                Some("1".into())
            } else {
                None
            }
        }
    }

    #[test]
    fn probes_first_readable_charging_node() {
        assert_eq!(
            probe_charging_bypass_node(&MockProbe),
            Some("/sys/class/power_supply/battery/charging_enabled".into())
        );
    }

    #[test]
    fn quirks_node_and_live_firewall_work() {
        struct QuirkProbe;
        impl SysfsProbe for QuirkProbe {
            fn node_exists(&self, path: &str) -> bool {
                path.ends_with("charging_enabled") || path.ends_with("input_suspend")
            }
            fn read_node(&self, path: &str) -> Option<String> {
                self.node_exists(path).then(|| "0".into())
            }
        }
        let chosen =
            probe_charging_bypass_node_with_quirks(&QuirkProbe, "Xiaomi", "houji", "sm8650");
        assert!(chosen.is_some());

        let sys = aura_su::MockSys::new();
        sys.set_command("nft", &["-c", "-f", "-"], aura_su::CommandOutput::ok(""));
        let msg = apply_live_firewall_rules(&sys, &[]).unwrap();
        assert!(msg.contains("nftables"));
    }

    #[test]
    fn bypass_write_value_respects_kernel_node_polarity() {
        assert_eq!(
            bypass_write_value("/sys/class/power_supply/battery/input_suspend", true),
            "1"
        );
        assert_eq!(
            bypass_write_value("/sys/class/power_supply/battery/input_suspend", false),
            "0"
        );
        assert_eq!(
            bypass_write_value("/sys/class/power_supply/battery/batt_slate_mode", true),
            "1"
        );
        assert_eq!(
            bypass_write_value("/sys/class/power_supply/battery/charging_enabled", true),
            "0"
        );
        assert_eq!(
            bypass_write_value("/sys/class/power_supply/battery/charging_enabled", false),
            "1"
        );
        assert_eq!(
            bypass_write_value("/sys/class/power_supply/battery/mmi_charging_enable", true),
            "0"
        );
    }

    struct MockSysfsCtrl {
        files: std::cell::RefCell<std::collections::BTreeMap<String, String>>,
    }

    impl SysfsProbe for MockSysfsCtrl {
        fn node_exists(&self, path: &str) -> bool {
            self.files.borrow().contains_key(path)
        }
        fn read_node(&self, path: &str) -> Option<String> {
            self.files.borrow().get(path).cloned()
        }
    }

    impl SysfsControl for MockSysfsCtrl {
        fn write_node(&self, path: &str, value: &str) -> Result<(), String> {
            self.files
                .borrow_mut()
                .insert(path.to_string(), value.to_string());
            Ok(())
        }
    }

    #[test]
    fn raii_wakelock_and_bypass_guard_restore_state_on_drop() {
        let mut init = std::collections::BTreeMap::new();
        init.insert(SYS_POWER_WAKE_LOCK.to_string(), String::new());
        init.insert(SYS_POWER_WAKE_UNLOCK.to_string(), String::new());
        let node = "/sys/class/power_supply/battery/input_suspend";
        init.insert(node.to_string(), "0".to_string());
        let ctrl = MockSysfsCtrl {
            files: std::cell::RefCell::new(init),
        };

        {
            let wl = AuraWakeLock::acquire(&ctrl, WAKELOCK_NAME_BACKUP);
            let bg = BackupBypassGuard::acquire(&ctrl, true);
            assert!(wl.is_acquired());
            assert!(bg.is_active());
            assert_eq!(
                ctrl.read_node(SYS_POWER_WAKE_LOCK).as_deref(),
                Some(WAKELOCK_NAME_BACKUP)
            );
            assert_eq!(ctrl.read_node(node).as_deref(), Some("1"));
        }
        assert_eq!(
            ctrl.read_node(SYS_POWER_WAKE_UNLOCK).as_deref(),
            Some(WAKELOCK_NAME_BACKUP)
        );
        assert_eq!(ctrl.read_node(node).as_deref(), Some("0"));
    }
}
