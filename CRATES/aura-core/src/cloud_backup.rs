//! OS-free UI state model for `Files -> Cloud Backup` & Pre-Unlock backup workflow.
//!
//! Strictly `#![forbid(unsafe_code)]` and `wasm32-unknown-unknown`-compatible.

#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};

use crate::i18n::Language;

/// Sub-tabs inside AURA's `Files` route.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FilesSubtab {
    #[default]
    StorageWorlds,
    CloudBackup,
}

/// Top-level mode inside the `Cloud Backup` sub-tab.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackupUiMode {
    #[default]
    CreateWizard,
    RestoreWizard,
}

/// Three ordered steps of the Cloud Backup Create Wizard.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackupWizardStep {
    #[default]
    TargetAndName,
    PresetAndOptions,
    LiveProgress,
}

impl BackupWizardStep {
    pub const ALL: [Self; 3] = [
        Self::TargetAndName,
        Self::PresetAndOptions,
        Self::LiveProgress,
    ];

    pub const fn index(self) -> usize {
        match self {
            Self::TargetAndName => 0,
            Self::PresetAndOptions => 1,
            Self::LiveProgress => 2,
        }
    }

    pub const fn next(self) -> Self {
        match self {
            Self::TargetAndName => Self::PresetAndOptions,
            Self::PresetAndOptions => Self::LiveProgress,
            Self::LiveProgress => Self::LiveProgress,
        }
    }

    pub const fn prev(self) -> Self {
        match self {
            Self::TargetAndName => Self::TargetAndName,
            Self::PresetAndOptions => Self::TargetAndName,
            Self::LiveProgress => Self::PresetAndOptions,
        }
    }
}

/// Backup preset shown in Step 2 of the Create Wizard.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CloudBackupPreset {
    #[default]
    PreUnlockEssentials,
    FullDevice,
    RawUserdata,
}

impl CloudBackupPreset {
    pub const ALL: [Self; 3] = [
        Self::PreUnlockEssentials,
        Self::FullDevice,
        Self::RawUserdata,
    ];

    pub const fn slug(self) -> &'static str {
        match self {
            Self::PreUnlockEssentials => "pre_unlock_essentials",
            Self::FullDevice => "full_device",
            Self::RawUserdata => "raw_userdata",
        }
    }

    pub fn from_slug(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "pre_unlock_essentials" | "pre-unlock" | "pre_unlock" => {
                Some(Self::PreUnlockEssentials)
            }
            "full_device" | "full" => Some(Self::FullDevice),
            "raw_userdata" | "raw" => Some(Self::RawUserdata),
            _ => None,
        }
    }

    pub const fn label(self, lang: Language) -> &'static str {
        match (self, lang) {
            (Self::PreUnlockEssentials, Language::En) => "Pre-Unlock Essentials",
            (Self::PreUnlockEssentials, Language::De) => "Pre-Unlock Basis",
            (Self::FullDevice, Language::En) => "Full Device (+AppData)",
            (Self::FullDevice, Language::De) => "Vollgerät (+App-Daten)",
            (Self::RawUserdata, Language::En) => "Raw Userdata",
            (Self::RawUserdata, Language::De) => "Rohdaten Userdata",
        }
    }

    pub const fn description(self, lang: Language) -> &'static str {
        match (self, lang) {
            (Self::PreUnlockEssentials, Language::En) => {
                "/data/media/0 (FUSE bypass) + AURA DNA + stock boot metadata"
            }
            (Self::PreUnlockEssentials, Language::De) => {
                "/data/media/0 (FUSE-Bypass) + AURA DNA + Stock-Boot-Metadaten"
            }
            (Self::FullDevice, Language::En) => {
                "Essentials + APKs & /data/data (uid/gid/mode/SELinux)"
            }
            (Self::FullDevice, Language::De) => "Basis + APKs & /data/data (uid/gid/mode/SELinux)",
            (Self::RawUserdata, Language::En) => {
                "Full internal storage stream (zero local scratch)"
            }
            (Self::RawUserdata, Language::De) => {
                "Kompletter Speicher-Stream (0 Bytes Zwischenspeicher)"
            }
        }
    }
}

/// Summary of a discovered backup folder on Google Drive.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveredBackupSummary {
    pub backup_name: String,
    pub device_codename: String,
    pub total_mb: u64,
    pub verified_safe_to_unlock: bool,
    pub encrypted: bool,
    pub has_dna: bool,
    pub has_appdata: bool,
}

/// Complete IBM Carbon v11 Cloud Backup UI state held on `AuraApp`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudBackupUiState {
    pub mode: BackupUiMode,
    pub wizard_step: BackupWizardStep,
    pub account_label: String,
    pub account_connected: bool,
    pub auto_backup_name: String,
    pub incomplete_resume_available: bool,
    pub preset: CloudBackupPreset,
    pub hybrid_mode: bool,
    pub encrypt_zero_knowledge: bool,
    pub sentinel_bypass_charging: bool,
    pub running: bool,
    pub progress_pct: u8,
    pub uploaded_bytes: u64,
    pub total_bytes: u64,
    pub bundles_done: usize,
    pub direct_files_done: usize,
    pub verified_safe_to_unlock: bool,
    pub status_line: String,
    pub discovered: Vec<DiscoveredBackupSummary>,
    pub selected_restore_idx: usize,
    pub restore_dna: bool,
    pub restore_appdata: bool,
    pub restore_verified: bool,
}

impl Default for CloudBackupUiState {
    fn default() -> Self {
        Self {
            mode: BackupUiMode::CreateWizard,
            wizard_step: BackupWizardStep::TargetAndName,
            account_label: "gdrive-primary".to_string(),
            account_connected: false,
            auto_backup_name: "MYRON-BACKUP-261220".to_string(),
            incomplete_resume_available: false,
            preset: CloudBackupPreset::PreUnlockEssentials,
            hybrid_mode: true,
            encrypt_zero_knowledge: false,
            sentinel_bypass_charging: true,
            running: false,
            progress_pct: 0,
            uploaded_bytes: 0,
            total_bytes: 0,
            bundles_done: 0,
            direct_files_done: 0,
            verified_safe_to_unlock: false,
            status_line: "Ready — 0 bytes local scratch".to_string(),
            discovered: vec![DiscoveredBackupSummary {
                backup_name: "MYRON-BACKUP-261220".to_string(),
                device_codename: "MYRON".to_string(),
                total_mb: 14_820,
                verified_safe_to_unlock: true,
                encrypted: false,
                has_dna: true,
                has_appdata: true,
            }],
            selected_restore_idx: 0,
            restore_dna: true,
            restore_appdata: false,
            restore_verified: false,
        }
    }
}
