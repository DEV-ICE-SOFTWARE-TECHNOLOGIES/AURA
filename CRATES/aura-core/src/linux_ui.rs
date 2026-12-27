//! OS-free IBM Carbon UI state model for AURA Linux capability probe & distro lifecycle.
//!
//! Strictly `#![forbid(unsafe_code)]` and `wasm32-unknown-unknown`-compatible.

#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinuxProbeRowUi {
    pub label: String,
    pub status: String,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinuxProfileUi {
    pub id: String,
    pub name: String,
    pub arch: String,
    pub init_system: String,
    pub min_storage_mb: u32,
    pub installed: bool,
    pub running: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinuxUiState {
    pub probed: bool,
    pub probe_rows: Vec<LinuxProbeRowUi>,
    pub profiles: Vec<LinuxProfileUi>,
    pub selected_profile_idx: usize,
    pub active_instance: Option<String>,
    pub status_detail: String,
    pub busy: bool,
}

impl LinuxUiState {
    pub fn selected_profile(&self) -> Option<&LinuxProfileUi> {
        self.profiles.get(self.selected_profile_idx)
    }
}
