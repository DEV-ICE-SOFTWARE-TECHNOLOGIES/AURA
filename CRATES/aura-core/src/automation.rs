//! „If This Then Kernel“ — OS-free declarative TOML Event-Condition-Action rule engine
//! with strict cycle/loop protection and zero arbitrary shell execution in Hub rules.

use serde::{Deserialize, Serialize};

pub const MAX_AUTOMATION_CHAIN_DEPTH: u8 = 4;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum AutomationTrigger {
    UsbCDisplayConnected,
    ChargerConnected,
    BatteryLevel { op: String, percent: u8 },
    ScreenLocked,
    WifiSsid { ssid: String },
    BootCompleted,
    SlotActive { slot: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum AutomationAction {
    DeskInstrumentStart,
    SentinelBypassCharging { enabled: bool },
    LinuxStart { profile_id: String },
    FirewallProfile { name: String },
    RootModuleToggle { module_id: String, enabled: bool },
    SysfsThermalProfile { profile: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AutomationRule {
    pub id: String,
    pub enabled: bool,
    pub cooldown_secs: u32,
    pub trigger: AutomationTrigger,
    pub actions: Vec<AutomationAction>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AutomationConfig {
    pub rules: Vec<AutomationRule>,
}

impl AutomationConfig {
    /// Parses and sandbox-validates a declarative TOML automation file.
    /// Rejects unknown action tags (including any attempted `shell`/`exec` fields).
    pub fn from_toml_strict(toml_str: &str) -> Result<Self, String> {
        let low = toml_str.to_ascii_lowercase();
        if low.contains("shell_exec")
            || low.contains("kind = \"exec\"")
            || low.contains("kind = \"shell\"")
        {
            return Err(
                "sandbox violation: arbitrary shell execution is forbidden in ITTK rules".into(),
            );
        }
        if let Ok(value) = toml::from_str::<toml::Value>(toml_str)
            && let Some(rules) = value.get("rules").and_then(toml::Value::as_array)
        {
            for rule in rules {
                if let Some(trig) = rule.get("trigger").and_then(toml::Value::as_table) {
                    let allowed: &[&str] = match trig.get("kind").and_then(toml::Value::as_str) {
                        Some("battery_level") => &["kind", "op", "percent"],
                        Some("wifi_ssid") => &["kind", "ssid"],
                        Some("slot_active") => &["kind", "slot"],
                        Some(_) => &["kind"],
                        None => &[],
                    };
                    for k in trig.keys() {
                        if !allowed.contains(&k.as_str()) {
                            return Err(format!(
                                "sandbox violation: unexpected trigger field '{k}'"
                            ));
                        }
                    }
                }
                if let Some(actions) = rule.get("actions").and_then(toml::Value::as_array) {
                    for act in actions {
                        if let Some(tbl) = act.as_table() {
                            let allowed: &[&str] =
                                match tbl.get("kind").and_then(toml::Value::as_str) {
                                    Some("sentinel_bypass_charging") => &["kind", "enabled"],
                                    Some("linux_start") => &["kind", "profile_id"],
                                    Some("firewall_profile") => &["kind", "name"],
                                    Some("root_module_toggle") => &["kind", "module_id", "enabled"],
                                    Some("sysfs_thermal_profile") => &["kind", "profile"],
                                    Some("desk_instrument_start") => &["kind"],
                                    Some(_) => &[],
                                    None => &[],
                                };
                            for k in tbl.keys() {
                                if !allowed.contains(&k.as_str()) {
                                    return Err(format!(
                                        "sandbox violation: unexpected action field '{k}'"
                                    ));
                                }
                            }
                        }
                    }
                }
            }
        }
        toml::from_str::<Self>(toml_str).map_err(|e| format!("invalid automation TOML: {e}"))
    }

    /// Evaluates rules matching `event` with a hard chain-depth cycle guard.
    pub fn evaluate_event(
        &self,
        event: &AutomationTrigger,
        chain_depth: u8,
    ) -> Result<Vec<(String, Vec<AutomationAction>)>, String> {
        if chain_depth >= MAX_AUTOMATION_CHAIN_DEPTH {
            return Err(format!(
                "automation cycle guard triggered at chain_depth={chain_depth}"
            ));
        }
        let mut fired = Vec::new();
        for rule in &self.rules {
            if !rule.enabled {
                continue;
            }
            let matched = match (&rule.trigger, event) {
                (
                    AutomationTrigger::BatteryLevel {
                        op,
                        percent: target,
                    },
                    AutomationTrigger::BatteryLevel { percent: cur, .. },
                ) => match op.trim() {
                    "<=" => cur <= target,
                    "<" => cur < target,
                    ">=" => cur >= target,
                    ">" => cur > target,
                    "==" | "=" => cur == target,
                    "!=" => cur != target,
                    _ => false,
                },
                (a, b) => a == b,
            };
            if matched {
                fired.push((rule.id.clone(), rule.actions.clone()));
            }
        }
        Ok(fired)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_evaluates_guards_cycles_and_blocks_shell_exec() {
        let sample = r#"
[[rules]]
id = "dock_sway"
enabled = true
cooldown_secs = 15

[rules.trigger]
kind = "usb_c_display_connected"

[[rules.actions]]
kind = "sentinel_bypass_charging"
enabled = true

[[rules.actions]]
kind = "linux_start"
profile_id = "arch-arm-sway"
"#;
        let cfg = AutomationConfig::from_toml_strict(sample).expect("parse");
        let fired = cfg
            .evaluate_event(&AutomationTrigger::UsbCDisplayConnected, 0)
            .expect("eval");
        assert_eq!(fired.len(), 1);
        assert_eq!(fired[0].1.len(), 2);

        // Cycle guard blocks deep recursion.
        assert!(
            cfg.evaluate_event(
                &AutomationTrigger::UsbCDisplayConnected,
                MAX_AUTOMATION_CHAIN_DEPTH
            )
            .is_err()
        );

        // Sandbox rejects shell execution attempts and unknown fields.
        let bad = r#"
[[rules]]
id = "evil"
enabled = true
cooldown_secs = 0
[rules.trigger]
kind = "boot_completed"
[[rules.actions]]
kind = "shell"
cmd = "rm -rf /"
"#;
        assert!(AutomationConfig::from_toml_strict(bad).is_err());

        let unknown_field = r#"
[[rules]]
id = "sneaky"
enabled = true
cooldown_secs = 0
[rules.trigger]
kind = "boot_completed"
[[rules.actions]]
kind = "desk_instrument_start"
cmd = "whoami"
"#;
        assert!(AutomationConfig::from_toml_strict(unknown_field).is_err());

        // BatteryLevel operator evaluation.
        let batt_cfg = AutomationConfig::from_toml_strict(
            r#"
[[rules]]
id = "low_batt"
enabled = true
cooldown_secs = 60
[rules.trigger]
kind = "battery_level"
op = "<="
percent = 20
[[rules.actions]]
kind = "sentinel_bypass_charging"
enabled = false
"#,
        )
        .expect("batt parse");
        assert_eq!(
            batt_cfg
                .evaluate_event(
                    &AutomationTrigger::BatteryLevel {
                        op: "==".into(),
                        percent: 15,
                    },
                    0
                )
                .unwrap()
                .len(),
            1
        );
        assert!(
            batt_cfg
                .evaluate_event(
                    &AutomationTrigger::BatteryLevel {
                        op: "==".into(),
                        percent: 50,
                    },
                    0
                )
                .unwrap()
                .is_empty()
        );
    }
}
