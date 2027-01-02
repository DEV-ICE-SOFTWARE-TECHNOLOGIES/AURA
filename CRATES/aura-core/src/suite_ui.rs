//! OS-free IBM Carbon UI state models for Security & Hardware (Sentinel/Ghost),
//! Slots & Storage (DNA/Super), Recovery Tools (Blackbox/Medic/Donor), and ITTK Automation.
//!
//! Strictly `#![forbid(unsafe_code)]` and `wasm32-unknown-unknown`-compatible.

#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct SecurityHwUiState {
    pub bypass_node: Option<String>,
    pub bypass_enabled: bool,
    pub firewall_active: bool,
    pub usb_lockdown_active: bool,
    pub duress_armed: bool,
    pub ghost_last_summary: Option<String>,
    pub ghost_leak_count: usize,
    pub live_probed: bool,
    pub last_message: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlotsStorageUiState {
    pub slot_a_active: bool,
    pub active_slot_label: String,
    pub vab_status: String,
    pub dna_last_qr: Option<String>,
    pub dna_last_export_summary: Option<String>,
    pub super_summary: Option<String>,
    pub live_probed: bool,
}

impl Default for SlotsStorageUiState {
    fn default() -> Self {
        Self {
            slot_a_active: true,
            active_slot_label: "unknown".into(),
            vab_status: "unknown".into(),
            dna_last_qr: None,
            dna_last_export_summary: None,
            super_summary: None,
            live_probed: false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecoveryDestructiveOp {
    FactoryResetPreserveMedia,
    FormatData,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryZipItemUi {
    pub path: String,
    pub filename: String,
    pub kind_badge: String,
    pub summary: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct RecoveryToolsUiState {
    pub blackbox_event_count: usize,
    pub blackbox_summary: Vec<String>,
    pub rescue_stream_status: String,
    pub medic_probe_status: String,
    pub donor_status: String,
    pub live_probed: bool,
    #[serde(default)]
    pub recovery_engine_mode: String,
    #[serde(default)]
    pub touch_hydration_status: String,
    #[serde(default)]
    pub fbe_status: Option<bool>,
    #[serde(default)]
    pub fbe_reason: String,
    #[serde(default)]
    pub fbe_pin_input: String,
    #[serde(default)]
    pub fbe_pin_visible: bool,
    #[serde(default)]
    pub available_zips: Vec<RecoveryZipItemUi>,
    #[serde(default)]
    pub selected_zip_idx: Option<usize>,
    #[serde(default)]
    pub pending_destructive_confirm: Option<RecoveryDestructiveOp>,
    #[serde(default)]
    pub last_op_status: String,
    #[serde(default)]
    pub last_op_log: Vec<String>,
}

impl RecoveryToolsUiState {
    pub fn push_fbe_pin_char(&mut self, ch: char) {
        if self.fbe_pin_input.len() < 128 && !ch.is_control() {
            self.fbe_pin_input.push(ch);
        }
    }

    pub fn pop_fbe_pin_char(&mut self) {
        self.fbe_pin_input.pop();
    }

    pub fn clear_fbe_pin(&mut self) {
        self.fbe_pin_input.clear();
        self.fbe_pin_visible = false;
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct AutomationUiState {
    pub rules_count: usize,
    pub rule_names: Vec<String>,
    pub last_reload_status: String,
    pub live_loaded: bool,
}
