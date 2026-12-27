//! OS-free IBM Carbon UI state model for AURA Vault (`AVB Yellow` Relock & On-Device Auto-OTA).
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

/// UI state displayed inside `Root -> Vault`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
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
}

impl VaultUiState {
    pub fn ready_for_lock(&self) -> bool {
        self.dm_verity_flags_zero && self.last_chain_verified && self.pkmd_fingerprint.is_some()
    }
}
