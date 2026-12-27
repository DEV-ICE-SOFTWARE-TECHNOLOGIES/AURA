//! OS-free IBM Carbon UI state model for AURA Vault (`AVB Yellow` Relock & 5-Step Setup Wizard).
//!
//! Strictly `#![forbid(unsafe_code)]` and `wasm32-unknown-unknown`-compatible.
//! Initialized honestly to unverified/false on production builds — never spoofs `AVB GREEN`.

#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};

/// Key custody model for AURA Vault OTA resigning.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VaultKeyMode {
    #[default]
    OnDeviceEncrypted,
    ZeroKeyOnDevice,
}

impl VaultKeyMode {
    pub const fn toggle(self) -> Self {
        match self {
            Self::OnDeviceEncrypted => Self::ZeroKeyOnDevice,
            Self::ZeroKeyOnDevice => Self::OnDeviceEncrypted,
        }
    }
}

/// Current stage of the On-Device Auto-OTA resign & loopback pipeline.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VaultOtaStage {
    #[default]
    Idle,
    Checking,
    Resigning,
    LoopbackStreaming,
    ReadyToReboot,
}

/// Guided 5-step In-App Setup Wizard step for AURA Vault (`AVB Yellow`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VaultWizardStep {
    #[default]
    Step1Key = 1,
    Step2DryRun = 2,
    Step3Verify = 3,
    Step4Handoff = 4,
    Step5ActiveYellow = 5,
}

impl VaultWizardStep {
    pub const fn index(self) -> u8 {
        self as u8
    }

    pub const fn from_index(idx: u8) -> Self {
        match idx {
            2 => Self::Step2DryRun,
            3 => Self::Step3Verify,
            4 => Self::Step4Handoff,
            5 => Self::Step5ActiveYellow,
            _ => Self::Step1Key,
        }
    }

    pub fn from_stage_slug(slug: &str) -> Self {
        match slug {
            "key_ready" => Self::Step2DryRun,
            "dry_run_flashed" => Self::Step3Verify,
            "dry_run_verified" => Self::Step4Handoff,
            "vault_locked_yellow" => Self::Step5ActiveYellow,
            _ => Self::Step1Key,
        }
    }
}

/// UI state displayed inside `Root -> Vault`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultUiState {
    pub avb_yellow_active: bool,
    pub dm_verity_flags_zero: bool,
    pub frp_guard_active: bool,
    pub otacerts_vfs_active: bool,
    pub vab_merge_clean: bool,
    pub key_mode: VaultKeyMode,
    pub ota_stage: VaultOtaStage,
    pub pkmd_fingerprint: Option<String>,
    pub last_chain_verified: bool,
    pub live_probed: bool,
    #[serde(default)]
    pub verified_boot_state: String,
    #[serde(default)]
    pub bootloader_locked: Option<bool>,
    #[serde(default = "default_idle_slug")]
    pub stage_slug: String,
    #[serde(default)]
    pub wizard_step: VaultWizardStep,
    #[serde(default)]
    pub selinux_enforcing: bool,
    #[serde(default)]
    pub oem_unlock_allowed: bool,
    #[serde(default)]
    pub init_boot_budget_ok: bool,
    #[serde(default)]
    pub boot_id_changed: bool,
    #[serde(default)]
    pub aura_su_live: bool,
    #[serde(default)]
    pub vbmeta_key_matched: bool,
    #[serde(default)]
    pub has_stock_backup: bool,
    #[serde(default)]
    pub has_vault_keys: bool,
    #[serde(default)]
    pub handoff_ready: bool,
    #[serde(default)]
    pub device_codename: String,
    #[serde(default)]
    pub active_slot: String,
    #[serde(skip)]
    pub passphrase_input: String,
    #[serde(skip)]
    pub passphrase_focused: bool,
    #[serde(skip)]
    pub passphrase_visible: bool,
    #[serde(default)]
    pub last_notice: Option<String>,
}

fn default_idle_slug() -> String {
    "idle".to_string()
}

impl Default for VaultUiState {
    fn default() -> Self {
        Self {
            avb_yellow_active: false,
            dm_verity_flags_zero: false,
            frp_guard_active: false,
            otacerts_vfs_active: false,
            vab_merge_clean: false,
            key_mode: VaultKeyMode::default(),
            ota_stage: VaultOtaStage::default(),
            pkmd_fingerprint: None,
            last_chain_verified: false,
            live_probed: false,
            verified_boot_state: String::new(),
            bootloader_locked: None,
            stage_slug: default_idle_slug(),
            wizard_step: VaultWizardStep::Step1Key,
            selinux_enforcing: false,
            oem_unlock_allowed: false,
            init_boot_budget_ok: false,
            boot_id_changed: false,
            aura_su_live: false,
            vbmeta_key_matched: false,
            has_stock_backup: false,
            has_vault_keys: false,
            handoff_ready: false,
            device_codename: String::new(),
            active_slot: String::new(),
            passphrase_input: String::new(),
            passphrase_focused: false,
            passphrase_visible: false,
            last_notice: None,
        }
    }
}

impl core::fmt::Debug for VaultUiState {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("VaultUiState")
            .field("stage_slug", &self.stage_slug)
            .field("wizard_step", &self.wizard_step)
            .field("avb_yellow_active", &self.avb_yellow_active)
            .field("handoff_ready", &self.handoff_ready)
            .field("passphrase_len", &self.passphrase_input.len())
            .finish()
    }
}

impl VaultUiState {
    pub fn ready_for_lock(&self) -> bool {
        self.dm_verity_flags_zero && self.last_chain_verified && self.pkmd_fingerprint.is_some()
    }

    pub fn apply_stage_slug(&mut self, slug: &str) {
        self.stage_slug = slug.to_string();
        self.wizard_step = VaultWizardStep::from_stage_slug(slug);
        match slug {
            "dry_run_verified" => {
                self.handoff_ready = true;
                self.last_chain_verified = true;
                self.dm_verity_flags_zero = true;
            }
            "vault_locked_yellow" => {
                self.avb_yellow_active = true;
                self.handoff_ready = false;
                self.last_chain_verified = true;
                self.dm_verity_flags_zero = true;
                self.bootloader_locked = Some(true);
                self.verified_boot_state = "yellow".to_string();
            }
            _ => {
                self.handoff_ready = false;
            }
        }
    }

    pub fn select_step(&mut self, idx: u8) {
        self.wizard_step = VaultWizardStep::from_index(idx);
    }

    pub fn push_passphrase_char(&mut self, ch: char) {
        if !ch.is_control() && self.passphrase_input.chars().count() < 128 {
            self.passphrase_input.push(ch);
        }
    }

    pub fn pop_passphrase_char(&mut self) {
        self.passphrase_input.pop();
    }

    pub fn take_passphrase(&mut self) -> String {
        self.passphrase_visible = false;
        core::mem::take(&mut self.passphrase_input)
    }

    pub fn clear_passphrase(&mut self) {
        self.passphrase_input.clear();
        self.passphrase_visible = false;
        self.passphrase_focused = false;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vault_wizard_transitions_and_passphrase_masking_work() {
        let mut st = VaultUiState::default();
        assert_eq!(st.wizard_step, VaultWizardStep::Step1Key);
        assert!(!st.handoff_ready);

        st.apply_stage_slug("key_ready");
        assert_eq!(st.wizard_step, VaultWizardStep::Step2DryRun);

        st.apply_stage_slug("dry_run_flashed");
        assert_eq!(st.wizard_step, VaultWizardStep::Step3Verify);
        assert!(!st.handoff_ready);

        st.apply_stage_slug("dry_run_verified");
        assert_eq!(st.wizard_step, VaultWizardStep::Step4Handoff);
        assert!(st.handoff_ready);
        assert!(st.last_chain_verified);

        st.apply_stage_slug("vault_locked_yellow");
        assert_eq!(st.wizard_step, VaultWizardStep::Step5ActiveYellow);
        assert!(st.avb_yellow_active);

        st.push_passphrase_char('S');
        st.push_passphrase_char('e');
        st.push_passphrase_char('c');
        st.pop_passphrase_char();
        assert!(!format!("{st:?}").contains("Se"));
        assert_eq!(st.take_passphrase(), "Se");
        assert!(st.passphrase_input.is_empty());
    }
}
