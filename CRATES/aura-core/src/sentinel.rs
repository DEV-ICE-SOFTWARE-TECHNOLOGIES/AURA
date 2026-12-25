//! AURA Sentinel — OS-free Hardware Bypass-Charging, Zero-VPN Early-Boot Firewall,
//! Lockscreen USB Data Killswitch, and Hardware-Duress-Boot state machines.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BypassMode {
    #[default]
    Off,
    Manual,
    SmartLimit {
        stop_pct: u8,
        resume_pct: u8,
    },
    AutoDeskDesktopGaming,
}

/// Evaluates whether charging bypass should be active using hysteresis (prevents rapid toggling).
pub fn evaluate_bypass_hysteresis(
    mode: BypassMode,
    battery_pct: u8,
    currently_bypassed: bool,
    dock_or_desktop_active: bool,
) -> bool {
    match mode {
        BypassMode::Off => false,
        BypassMode::Manual => true,
        BypassMode::AutoDeskDesktopGaming => dock_or_desktop_active,
        BypassMode::SmartLimit {
            stop_pct,
            resume_pct,
        } => {
            if battery_pct >= stop_pct {
                true
            } else if battery_pct <= resume_pct {
                false
            } else {
                currently_bypassed
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FirewallPolicy {
    #[default]
    Allow,
    WifiOnly,
    MobileOnly,
    Block,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UidFirewallRule {
    pub uid: u32,
    pub package: String,
    pub policy: FirewallPolicy,
}

/// Generates an atomic `nftables` early-boot ruleset (0% Android VPN slot usage).
fn sanitize_nft_comment(raw: &str) -> String {
    raw.chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | ':'))
        .take(64)
        .collect()
}

pub fn generate_nftables_rules(rules: &[UidFirewallRule]) -> String {
    let mut out = String::from(
        "#!/usr/sbin/nft -f\n\
         # AURA Sentinel Early-Boot Firewall (loaded in post-fs-data.sh)\n\
         table inet aura_sentinel {\n\
           chain output {\n\
             type filter hook output priority 0; policy accept;\n\
             oifname \"lo\" accept\n",
    );
    for r in rules {
        let pkg = sanitize_nft_comment(&r.package);
        match r.policy {
            FirewallPolicy::Allow => {}
            FirewallPolicy::Block => {
                out.push_str(&format!(
                    "     meta skuid {} drop comment \"{}\"\n",
                    r.uid, pkg
                ));
            }
            FirewallPolicy::WifiOnly => {
                out.push_str(&format!(
                    "     meta skuid {} oifname != \"wlan*\" drop comment \"{}\"\n",
                    r.uid, pkg
                ));
            }
            FirewallPolicy::MobileOnly => {
                out.push_str(&format!(
                    "     meta skuid {} oifname \"wlan*\" drop comment \"{}\"\n",
                    r.uid, pkg
                ));
            }
        }
    }
    out.push_str("  }\n}\n");
    out.push_str("# Note: Run `nft delete table inet aura_sentinel 2>/dev/null || true` before reload to avoid duplicate rules.\n");
    out
}

/// Generates an `iptables` + `ip6tables` fallback ruleset with loopback exemption.
pub fn generate_iptables_rules(rules: &[UidFirewallRule]) -> String {
    let mut out = String::from(
        "# AURA Sentinel iptables + ip6tables fallback (loopback exempt)\n\
         iptables -N AURA_SENTINEL 2>/dev/null || iptables -F AURA_SENTINEL\n\
         iptables -C OUTPUT -j AURA_SENTINEL 2>/dev/null || iptables -I OUTPUT 1 -j AURA_SENTINEL\n\
         iptables -A AURA_SENTINEL -o lo -j RETURN\n\
         if command -v ip6tables >/dev/null 2>&1; then\n\
           ip6tables -N AURA_SENTINEL 2>/dev/null || ip6tables -F AURA_SENTINEL\n\
           ip6tables -C OUTPUT -j AURA_SENTINEL 2>/dev/null || ip6tables -I OUTPUT 1 -j AURA_SENTINEL\n\
           ip6tables -A AURA_SENTINEL -o lo -j RETURN\n\
         fi\n",
    );
    for r in rules {
        match r.policy {
            FirewallPolicy::Allow => {}
            FirewallPolicy::Block => {
                out.push_str(&format!(
                    "iptables -A AURA_SENTINEL -m owner --uid-owner {} -j DROP\n\
                     ip6tables -A AURA_SENTINEL -m owner --uid-owner {} -j DROP 2>/dev/null || true\n",
                    r.uid, r.uid
                ));
            }
            FirewallPolicy::WifiOnly => {
                out.push_str(&format!(
                    "iptables -A AURA_SENTINEL -m owner --uid-owner {} ! -o wlan+ -j DROP\n\
                     ip6tables -A AURA_SENTINEL -m owner --uid-owner {} ! -o wlan+ -j DROP 2>/dev/null || true\n",
                    r.uid, r.uid
                ));
            }
            FirewallPolicy::MobileOnly => {
                out.push_str(&format!(
                    "iptables -A AURA_SENTINEL -m owner --uid-owner {} -o wlan+ -j DROP\n\
                     ip6tables -A AURA_SENTINEL -m owner --uid-owner {} -o wlan+ -j DROP 2>/dev/null || true\n",
                    r.uid, r.uid
                ));
            }
        }
    }
    out
}

/// Lockscreen-triggered USB Data Killswitch state (charging stays active; Recovery exempt).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct UsbLockdownState {
    pub enabled: bool,
    pub screen_locked: bool,
    pub in_recovery: bool,
}

impl UsbLockdownState {
    pub fn should_kill_usb_data(&self) -> bool {
        self.enabled && self.screen_locked && !self.in_recovery
    }
}

/// Secret hardware key combo configuration for stealth clean-slot Duress Boot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DuressBootConfig {
    pub enabled: bool,
    pub clean_slot_suffix: String,
    pub hide_work_slot: bool,
    pub hide_luks2_linux: bool,
    /// Required PhysicalInputGate confirmation digest before activating duress mode.
    pub confirm_digest: Option<String>,
}

impl Default for DuressBootConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            clean_slot_suffix: "_a".into(),
            hide_work_slot: true,
            hide_luks2_linux: true,
            confirm_digest: None,
        }
    }
}

impl DuressBootConfig {
    pub fn is_valid_to_enable(&self) -> bool {
        self.confirm_digest
            .as_deref()
            .map(|d| d.len() >= 16)
            .unwrap_or(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bypass_hysteresis_prevents_flapping() {
        let mode = BypassMode::SmartLimit {
            stop_pct: 80,
            resume_pct: 75,
        };
        assert!(evaluate_bypass_hysteresis(mode, 80, false, false));
        assert!(evaluate_bypass_hysteresis(mode, 78, true, false));
        assert!(!evaluate_bypass_hysteresis(mode, 78, false, false));
        assert!(!evaluate_bypass_hysteresis(mode, 75, true, false));
    }

    #[test]
    fn nftables_and_iptables_emit_expected_rules() {
        let rules = vec![
            UidFirewallRule {
                uid: 10123,
                package: "com.telemetry.app\" drop; #inject".into(),
                policy: FirewallPolicy::Block,
            },
            UidFirewallRule {
                uid: 10200,
                package: "com.sync.app".into(),
                policy: FirewallPolicy::WifiOnly,
            },
        ];
        let nft = generate_nftables_rules(&rules);
        assert!(nft.contains("oifname \"lo\" accept"));
        assert!(nft.contains("meta skuid 10123 drop"));
        assert!(nft.contains("oifname != \"wlan*\" drop"));
        assert!(!nft.contains("#inject"));
        let ipt = generate_iptables_rules(&rules);
        assert!(ipt.contains("iptables -A AURA_SENTINEL -o lo -j RETURN"));
        assert!(ipt.contains("--uid-owner 10123 -j DROP"));
        assert!(ipt.contains("ip6tables -A AURA_SENTINEL -m owner --uid-owner 10123 -j DROP"));
    }

    #[test]
    fn usb_lockdown_exempts_recovery_and_duress_requires_confirm() {
        let locked = UsbLockdownState {
            enabled: true,
            screen_locked: true,
            in_recovery: false,
        };
        assert!(locked.should_kill_usb_data());
        let rec = UsbLockdownState {
            in_recovery: true,
            ..locked
        };
        assert!(!rec.should_kill_usb_data());

        let mut cfg = DuressBootConfig::default();
        assert!(!cfg.is_valid_to_enable());
        cfg.confirm_digest = Some("0123456789abcdef".into());
        assert!(cfg.is_valid_to_enable());
    }
}
