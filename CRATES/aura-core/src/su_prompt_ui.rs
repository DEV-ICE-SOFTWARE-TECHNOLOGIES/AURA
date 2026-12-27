//! OS-free IBM Carbon v11 UI state model for interactive AURA-SU root permission prompts.
//!
//! Strictly `#![forbid(unsafe_code)]` and `wasm32-unknown-unknown`-compatible.

#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};

/// Mirror of `aura_su::uapi::PromptMode` (keeps `aura-core` free of `aura-su` dependency).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SuPromptModeUi {
    StrictZeroTouch,
    #[default]
    Interactive,
}

impl SuPromptModeUi {
    pub fn from_slug(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "strict" | "strict_zero_touch" | "zero_touch" | "0" => Self::StrictZeroTouch,
            _ => Self::Interactive,
        }
    }

    pub const fn slug(self) -> &'static str {
        match self {
            Self::StrictZeroTouch => "strict_zero_touch",
            Self::Interactive => "interactive",
        }
    }
}

/// Mirror of `aura_su::uapi::PromptDecisionKind`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SuPromptDecisionUi {
    DenyOnce,
    DenyPerm,
    AllowOneShot,
    AllowScopedSysfs,
    AllowScopedNet,
    AllowFull,
}

impl SuPromptDecisionUi {
    pub const fn slug(self) -> &'static str {
        match self {
            Self::DenyOnce => "deny_once",
            Self::DenyPerm => "deny_perm",
            Self::AllowOneShot => "allow_oneshot",
            Self::AllowScopedSysfs => "allow_scoped_sysfs",
            Self::AllowScopedNet => "allow_scoped_net",
            Self::AllowFull => "allow_full",
        }
    }
}

/// Active root prompt request displayed in the 120-Hz Carbon overlay modal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingSuPromptUi {
    pub request_id: u64,
    pub uid: u32,
    pub pid: u32,
    pub package_name: String,
    pub app_label: String,
    pub comm: String,
    pub argv_preview: String,
    pub timeout_secs: u32,
    pub remaining_secs: u32,
}

/// Missed/locked-screen prompt entry displayed in `Root -> Grants`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MissedSuPromptUi {
    pub uid: u32,
    pub package_name: String,
    pub argv_preview: String,
    pub reason: String,
}

/// Full interactive root prompt UI state stored in `AuraApp`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SuPromptUiState {
    pub mode: SuPromptModeUi,
    pub require_hw_gate: bool,
    pub zero_touch_count: usize,
    pub denied_uids: Vec<u32>,
    pub active_prompt: Option<PendingSuPromptUi>,
    pub missed_prompts: Vec<MissedSuPromptUi>,
    pub prompt_only_mode: bool,
}

impl Default for SuPromptUiState {
    fn default() -> Self {
        Self {
            mode: SuPromptModeUi::Interactive,
            require_hw_gate: false,
            zero_touch_count: 0,
            denied_uids: Vec::new(),
            active_prompt: None,
            missed_prompts: Vec::new(),
            prompt_only_mode: false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_prompt_mode_is_interactive_and_slug_roundtrips() {
        let st = SuPromptUiState::default();
        assert_eq!(st.mode, SuPromptModeUi::Interactive);
        assert_eq!(
            SuPromptModeUi::from_slug(SuPromptModeUi::StrictZeroTouch.slug()),
            SuPromptModeUi::StrictZeroTouch
        );
        assert_eq!(
            SuPromptModeUi::from_slug("interactive"),
            SuPromptModeUi::Interactive
        );
    }
}
