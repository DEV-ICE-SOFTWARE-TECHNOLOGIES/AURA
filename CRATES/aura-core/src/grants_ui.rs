//! OS-free IBM Carbon UI state model for AURA-SU Per-UID Grant Management.
//!
//! Strictly `#![forbid(unsafe_code)]` and `wasm32-unknown-unknown`-compatible.
//! Mirrors the role & flag bitmasks from `aura-su::uapi` without introducing a crate dependency.

#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};

/// Role bitmask mirroring `aura_su::uapi::ROLE_SYSFS_HARDWARE`.
pub const GRANT_ROLE_SYSFS_HARDWARE: u32 = 1 << 0;
/// Role bitmask mirroring `aura_su::uapi::ROLE_NETWORK_GUARD`.
pub const GRANT_ROLE_NETWORK_GUARD: u32 = 1 << 1;
/// Role bitmask mirroring `aura_su::uapi::ROLE_ONE_SHOT`.
pub const GRANT_ROLE_ONE_SHOT: u32 = 1 << 2;
/// Role bitmask mirroring `aura_su::uapi::ROLE_FULL_ROOT` (requires physical `evdev` gate).
pub const GRANT_ROLE_FULL_ROOT: u32 = 1 << 3;

/// Flag bitmask mirroring `aura_su::uapi::FLAG_EXPOSE_LEGACY_SU_SHIM`.
pub const GRANT_FLAG_LEGACY_SU_SHIM: u32 = 1 << 0;
/// Flag bitmask mirroring `aura_su::uapi::FLAG_LANDLOCK_ENFORCE`.
pub const GRANT_FLAG_LANDLOCK_ENFORCE: u32 = 1 << 1;

/// Default TTL in seconds for `ROLE_ONE_SHOT` grants issued from the 120-Hz UI.
pub const DEFAULT_ONESHOT_TTL_SECS: u32 = 300;

/// Active sub-tab inside the `Root` navigation route.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RootSubtab {
    #[default]
    Controls,
    Grants,
    Tune,
    Vault,
}

impl RootSubtab {
    pub const ALL: [Self; 4] = [Self::Controls, Self::Grants, Self::Tune, Self::Vault];

    pub const fn index(self) -> usize {
        match self {
            Self::Controls => 0,
            Self::Grants => 1,
            Self::Tune => 2,
            Self::Vault => 3,
        }
    }

    pub const fn from_index(idx: usize) -> Self {
        match idx {
            1 => Self::Grants,
            2 => Self::Tune,
            3 => Self::Vault,
            _ => Self::Controls,
        }
    }

    pub fn from_slug(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "controls" | "root" | "0" => Some(Self::Controls),
            "grants" | "apps" | "1" => Some(Self::Grants),
            "tune" | "aura-tune" | "aura_tune" | "2" => Some(Self::Tune),
            "vault" | "avb" | "3" => Some(Self::Vault),
            _ => None,
        }
    }
}

/// Filter chips for the Grants app list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GrantFilterMode {
    #[default]
    All,
    GrantedOnly,
    UserApps,
}

impl GrantFilterMode {
    pub const ALL: [Self; 3] = [Self::All, Self::GrantedOnly, Self::UserApps];

    pub const fn next(self) -> Self {
        match self {
            Self::All => Self::GrantedOnly,
            Self::GrantedOnly => Self::UserApps,
            Self::UserApps => Self::All,
        }
    }
}

/// Single installed app entry merged with its live AURA-SU kernel grant status.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrantAppEntry {
    pub uid: u32,
    pub package_name: String,
    pub label: String,
    pub is_system: bool,
    pub granted: bool,
    pub roles_mask: u32,
    pub flags_mask: u32,
    pub ttl_secs: u32,
}

impl GrantAppEntry {
    pub fn has_role(&self, bit: u32) -> bool {
        self.granted && (self.roles_mask & bit) != 0
    }

    pub fn has_su_shim(&self) -> bool {
        self.granted && (self.flags_mask & GRANT_FLAG_LEGACY_SU_SHIM) != 0
    }

    pub fn badge_label(&self) -> &'static str {
        if !self.granted || self.roles_mask == 0 {
            return "ZERO-TOUCH";
        }
        role_badge_label(self.roles_mask)
    }
}

/// Returns a compact IBM Carbon badge string for a grant role bitmask.
pub const fn role_badge_label(roles_mask: u32) -> &'static str {
    if (roles_mask & GRANT_ROLE_FULL_ROOT) != 0 {
        "FULL ROOT"
    } else if (roles_mask & GRANT_ROLE_ONE_SHOT) != 0 {
        "1-SHOT"
    } else if (roles_mask & GRANT_ROLE_NETWORK_GUARD) != 0 {
        "NET"
    } else if (roles_mask & GRANT_ROLE_SYSFS_HARDWARE) != 0 {
        "SYSFS"
    } else {
        "ZERO-TOUCH"
    }
}

/// Pending `ROLE_FULL_ROOT` grant waiting for physical `evdev` Volume-Up confirmation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingHwGateGrant {
    pub uid: u32,
    pub package_name: String,
    pub roles_mask: u32,
    pub flags_mask: u32,
    pub ttl_secs: u32,
}

/// State of the `Root -> Grants` IBM Carbon management view.
///
/// Always initialized empty in production (`AuraApp::new`) — demo entries are injected
/// strictly in `aura-wasm` or unit tests.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrantsUiState {
    pub entries: Vec<GrantAppEntry>,
    pub filter: GrantFilterMode,
    pub search_query: String,
    pub selected_uid: Option<u32>,
    pub pending_hw_gate: Option<PendingHwGateGrant>,
    pub uapi_connected: bool,
    pub default_oneshot_ttl_secs: u32,
    pub live_loaded: bool,
}

impl Default for GrantsUiState {
    fn default() -> Self {
        Self {
            entries: Vec::new(),
            filter: GrantFilterMode::All,
            search_query: String::new(),
            selected_uid: None,
            pending_hw_gate: None,
            uapi_connected: false,
            default_oneshot_ttl_secs: DEFAULT_ONESHOT_TTL_SECS,
            live_loaded: false,
        }
    }
}

impl GrantsUiState {
    pub fn active_grant_count(&self) -> usize {
        self.entries.iter().filter(|e| e.granted).count()
    }

    pub fn cycle_filter(&mut self) {
        self.filter = self.filter.next();
    }

    pub fn filtered_entries(&self) -> Vec<&GrantAppEntry> {
        let q = self.search_query.trim().to_ascii_lowercase();
        self.entries
            .iter()
            .filter(|e| match self.filter {
                GrantFilterMode::All => true,
                GrantFilterMode::GrantedOnly => e.granted,
                GrantFilterMode::UserApps => !e.is_system,
            })
            .filter(|e| {
                if q.is_empty() {
                    true
                } else {
                    e.package_name.to_ascii_lowercase().contains(&q)
                        || e.label.to_ascii_lowercase().contains(&q)
                        || e.uid.to_string().contains(&q)
                }
            })
            .collect()
    }

    pub fn find_mut(&mut self, uid: u32) -> Option<&mut GrantAppEntry> {
        self.entries.iter_mut().find(|e| e.uid == uid)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_entries() -> Vec<GrantAppEntry> {
        vec![
            GrantAppEntry {
                uid: 10309,
                package_name: "org.adaway".into(),
                label: "AdAway".into(),
                is_system: false,
                granted: true,
                roles_mask: GRANT_ROLE_FULL_ROOT,
                flags_mask: GRANT_FLAG_LEGACY_SU_SHIM,
                ttl_secs: 0,
            },
            GrantAppEntry {
                uid: 1000,
                package_name: "android".into(),
                label: "Android System".into(),
                is_system: true,
                granted: false,
                roles_mask: 0,
                flags_mask: 0,
                ttl_secs: 0,
            },
            GrantAppEntry {
                uid: 10240,
                package_name: "com.termux".into(),
                label: "Termux".into(),
                is_system: false,
                granted: false,
                roles_mask: 0,
                flags_mask: 0,
                ttl_secs: 0,
            },
        ]
    }

    #[test]
    fn filters_and_badges_work_cleanly() {
        let mut st = GrantsUiState {
            entries: sample_entries(),
            ..Default::default()
        };
        assert_eq!(st.active_grant_count(), 1);
        assert_eq!(st.filtered_entries().len(), 3);

        st.filter = GrantFilterMode::GrantedOnly;
        let granted = st.filtered_entries();
        assert_eq!(granted.len(), 1);
        assert_eq!(granted[0].badge_label(), "FULL ROOT");
        assert!(granted[0].has_su_shim());

        st.filter = GrantFilterMode::UserApps;
        assert_eq!(st.filtered_entries().len(), 2);

        st.search_query = "10240".into();
        let found = st.filtered_entries();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].package_name, "com.termux");
        assert_eq!(found[0].badge_label(), "ZERO-TOUCH");
    }

    #[test]
    fn subtab_parsing_and_role_badges_match_contract() {
        assert_eq!(RootSubtab::from_slug("grants"), Some(RootSubtab::Grants));
        assert_eq!(RootSubtab::from_slug("tune"), Some(RootSubtab::Tune));
        assert_eq!(RootSubtab::from_slug("vault"), Some(RootSubtab::Vault));
        assert_eq!(
            RootSubtab::from_slug("controls"),
            Some(RootSubtab::Controls)
        );
        assert_eq!(role_badge_label(GRANT_ROLE_SYSFS_HARDWARE), "SYSFS");
        assert_eq!(role_badge_label(GRANT_ROLE_NETWORK_GUARD), "NET");
        assert_eq!(role_badge_label(GRANT_ROLE_ONE_SHOT), "1-SHOT");
        assert_eq!(role_badge_label(GRANT_ROLE_FULL_ROOT), "FULL ROOT");
        assert_eq!(role_badge_label(0), "ZERO-TOUCH");
    }
}
