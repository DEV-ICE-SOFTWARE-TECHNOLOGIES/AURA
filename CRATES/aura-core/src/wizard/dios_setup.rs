//! OS-free 4-Step DIOS Kiosk Setup Wizard state machine.
//! Deliberately omits `serde` derives to keep `aura_wasm.wasm` compact.

#![forbid(unsafe_code)]

use crate::i18n::Language;

/// Ordered steps of the 4-Step DIOS Kiosk Installer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DiosStep {
    #[default]
    Preflight,
    Options,
    Review,
    Flashing,
}

impl DiosStep {
    pub const fn index(self) -> usize {
        match self {
            Self::Preflight => 0,
            Self::Options => 1,
            Self::Review => 2,
            Self::Flashing => 3,
        }
    }

    pub const fn next(self) -> Self {
        match self {
            Self::Preflight => Self::Options,
            Self::Options => Self::Review,
            Self::Review => Self::Flashing,
            Self::Flashing => Self::Flashing,
        }
    }

    pub const fn prev(self) -> Self {
        match self {
            Self::Preflight => Self::Preflight,
            Self::Options => Self::Preflight,
            Self::Review => Self::Options,
            Self::Flashing => Self::Flashing,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DiosInstallMode {
    #[default]
    CleanInstall,
    DirtyUpdate,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DiosSuMode {
    #[default]
    Vanilla,
    AuraFull,
    AuraVault,
}

impl DiosSuMode {
    pub const fn label(self, lang: Language) -> &'static str {
        match (self, lang) {
            (Self::Vanilla, Language::De) => "Vanilla (Kein Root)",
            (Self::Vanilla, Language::En) => "Vanilla (No Root)",
            (Self::AuraFull, _) => "AURA Full (aura_su.ko + aurad)",
            (Self::AuraVault, _) => "AURA Vault (AVB Yellow)",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DiosGappsPreset {
    Vanilla,
    MicroG,
    Core,
    #[default]
    DiosPixelGemini,
    Custom,
}

impl DiosGappsPreset {
    pub const ALL: [Self; 5] = [
        Self::Vanilla,
        Self::MicroG,
        Self::Core,
        Self::DiosPixelGemini,
        Self::Custom,
    ];

    pub const fn label(self, lang: Language) -> &'static str {
        match (self, lang) {
            (Self::Vanilla, _) => "Vanilla (0 MB)",
            (Self::MicroG, _) => "MicroG",
            (Self::Core, _) => "Core",
            (Self::DiosPixelGemini, _) => "DIOS Pixel + Gemini Nano",
            (Self::Custom, Language::De) => "Benutzerdefiniert",
            (Self::Custom, Language::En) => "Custom",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiosGappsModuleUi {
    pub id: String,
    pub label: String,
    pub size_mb: u32,
    pub selected: bool,
    pub depends: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DiosLaunchPath {
    #[default]
    LiveInactiveSlot,
    RecoveryHandoff,
}

/// Verified DIOS release summary surfaced in the AURA Online Hub (no `serde` for WASM compactness).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiosHubCard {
    pub device_key: String,
    pub device_name: String,
    pub soc_platform: String,
    pub version: String,
    pub release_tag: String,
    pub total_size_mb: u64,
    pub avb_yellow_supported: bool,
    pub default_gapps_profile: String,
    pub gapps_repo: String,
    pub manifest_url: String,
    pub manifest_sig_url: String,
    pub recovery_url: String,
    pub recovery_sha256: String,
    pub chunk_count: usize,
}

impl DiosHubCard {
    /// Preview fixture strictly for `--dios-hub-card` visual renders and unit tests.
    pub fn preview_myron() -> Self {
        Self {
            device_key: "myron".into(),
            device_name: "POCO F8 Ultra".into(),
            soc_platform: "sm8850".into(),
            version: "17.0-20261229-BETA".into(),
            release_tag: "myron-20261229".into(),
            total_size_mb: 2840,
            avb_yellow_supported: false,
            default_gapps_profile: "profile_dios_snapdragon".into(),
            gapps_repo: "DEV-ICE-SOFTWARE-TECHNOLOGIES/AURA-GApps".into(),
            manifest_url: "https://github.com/DEV-ICE-SOFTWARE-TECHNOLOGIES/DIOS-Releases/releases/download/myron-20261229/dios-myron-manifest.toml".into(),
            manifest_sig_url: "https://github.com/DEV-ICE-SOFTWARE-TECHNOLOGIES/DIOS-Releases/releases/download/myron-20261229/dios-myron-manifest.toml.sig".into(),
            recovery_url: "https://github.com/DEV-ICE-SOFTWARE-TECHNOLOGIES/DIOS-Releases/releases/download/myron-20261229/aura-recovery-myron.img".into(),
            recovery_sha256: "bb".repeat(32),
            chunk_count: 2,
        }
    }
}

/// Complete state of the unified 4-Step DIOS Kiosk Setup Wizard.
#[derive(Debug, Clone)]
pub struct DiosSetupState {
    pub step: DiosStep,
    pub launch_path: DiosLaunchPath,
    // Step 1: Pre-Flight
    pub device_id: String,
    pub device_name: String,
    pub soc_platform: String,
    pub device_verified: bool,
    pub device_mismatch_reason: Option<String>,
    pub active_slot: String,
    pub target_slot: String,
    pub free_storage_mb: u64,
    pub rom_size_mb: u32,
    pub online_mode: bool,
    pub gapps_source_badge: String,
    // Step 2: Interactive Options
    pub existing_dios_detected: bool,
    pub install_mode: DiosInstallMode,
    pub avb_yellow_supported: bool,
    pub su_mode: DiosSuMode,
    pub anchor_partition_enabled: bool,
    pub gapps_preset: DiosGappsPreset,
    pub gapps_modules: Vec<DiosGappsModuleUi>,
    // Step 3: Review & Hardware Confirmation
    pub hw_confirmed: bool,
    // Step 4: Flashing
    pub running: bool,
    pub completed: bool,
    pub succeeded: bool,
    pub progress: f32,
    pub phase_label: String,
    pub logs: Vec<String>,
}

impl DiosSetupState {
    /// Returns true if Step 1 passed the authoritative hardware device-ID gate.
    pub fn can_advance_preflight(&self) -> bool {
        self.device_verified
    }

    /// Destructive Clean Install (data format) requires physical hardware-key confirmation.
    pub fn hw_confirm_required(&self) -> bool {
        self.install_mode == DiosInstallMode::CleanInstall
    }

    pub fn can_start_flash(&self) -> bool {
        self.device_verified && (!self.hw_confirm_required() || self.hw_confirmed)
    }

    pub fn set_install_mode(&mut self, mode: DiosInstallMode) {
        if mode == DiosInstallMode::DirtyUpdate && !self.existing_dios_detected {
            return;
        }
        self.install_mode = mode;
        self.hw_confirmed = false;
    }

    pub fn set_su_mode(&mut self, mode: DiosSuMode) -> bool {
        if mode == DiosSuMode::AuraVault && !self.avb_yellow_supported {
            return false;
        }
        self.su_mode = mode;
        true
    }

    pub fn select_gapps_preset(&mut self, preset: DiosGappsPreset) {
        self.gapps_preset = preset;
        if preset == DiosGappsPreset::Custom {
            return;
        }
        for m in &mut self.gapps_modules {
            let id = m.id.to_ascii_lowercase();
            m.selected = match preset {
                DiosGappsPreset::Vanilla => false,
                DiosGappsPreset::MicroG => id.contains("microg"),
                DiosGappsPreset::Core => id.contains("core") && !id.contains("microg"),
                DiosGappsPreset::DiosPixelGemini => !id.contains("microg"),
                DiosGappsPreset::Custom => m.selected,
            };
        }
    }

    /// Toggles one GApps module, enforcing transitive dependencies and switching preset to `Custom`.
    pub fn toggle_gapps_module(&mut self, idx: usize) {
        let Some(target) = self.gapps_modules.get(idx).cloned() else {
            return;
        };
        self.gapps_preset = DiosGappsPreset::Custom;
        let new_val = !target.selected;
        self.gapps_modules[idx].selected = new_val;
        if new_val {
            // Auto-select required dependencies
            for dep in &target.depends {
                if let Some(d) = self.gapps_modules.iter_mut().find(|m| m.id == *dep) {
                    d.selected = true;
                }
            }
        } else {
            // Deselect dependents that require the deselected module
            for m in &mut self.gapps_modules {
                if m.depends.iter().any(|d| d == &target.id) {
                    m.selected = false;
                }
            }
        }
    }

    pub fn selected_gapps_mb(&self) -> u32 {
        self.gapps_modules
            .iter()
            .filter(|m| m.selected)
            .map(|m| m.size_mb)
            .sum()
    }

    pub fn total_install_mb(&self) -> u32 {
        self.rom_size_mb.saturating_add(self.selected_gapps_mb())
    }

    pub fn begin_flash(&mut self) {
        self.step = DiosStep::Flashing;
        self.running = true;
        self.completed = false;
        self.succeeded = false;
        self.progress = 0.05;
        self.phase_label = "Streaming DIOS payload...".into();
        self.logs.clear();
        self.logs.push(format!(
            "[DIOS] {} -> slot {}",
            self.device_id, self.target_slot
        ));
    }

    pub fn from_hub_card(
        card: &DiosHubCard,
        active_slot: &str,
        target_slot: &str,
        free_storage_mb: u64,
        existing_dios_detected: bool,
        launch_path: DiosLaunchPath,
    ) -> Self {
        let mut st = Self::preview_fixture(true, card.avb_yellow_supported);
        st.launch_path = launch_path;
        st.device_id = card.device_key.clone();
        st.device_name = card.device_name.clone();
        st.soc_platform = card.soc_platform.clone();
        st.device_verified = true;
        st.device_mismatch_reason = None;
        st.active_slot = active_slot.to_string();
        st.target_slot = target_slot.to_string();
        st.free_storage_mb = free_storage_mb;
        st.rom_size_mb = u32::try_from(card.total_size_mb).unwrap_or(u32::MAX);
        st.online_mode = true;
        st.gapps_source_badge = "ONLINE · STREAM".into();
        st.existing_dios_detected = existing_dios_detected;
        st.install_mode = if existing_dios_detected {
            DiosInstallMode::DirtyUpdate
        } else {
            DiosInstallMode::CleanInstall
        };
        let prof = card.default_gapps_profile.to_ascii_lowercase();
        let preset = if prof.contains("microg") {
            DiosGappsPreset::MicroG
        } else if prof.contains("vanilla") || prof == "none" {
            DiosGappsPreset::Vanilla
        } else if prof.contains("core") {
            DiosGappsPreset::Core
        } else {
            DiosGappsPreset::DiosPixelGemini
        };
        st.select_gapps_preset(preset);
        st
    }

    pub fn preview_fixture(device_verified: bool, avb_yellow: bool) -> Self {
        Self {
            step: DiosStep::Preflight,
            launch_path: DiosLaunchPath::LiveInactiveSlot,
            device_id: if device_verified {
                "myron".into()
            } else {
                "unknown_dev".into()
            },
            device_name: "POCO F8 Ultra".into(),
            soc_platform: "sm8850".into(),
            device_verified,
            device_mismatch_reason: (!device_verified)
                .then(|| "device 'unknown_dev' not in allowed_devices [myron]".into()),
            active_slot: "_a".into(),
            target_slot: "_b".into(),
            free_storage_mb: 98_400,
            rom_size_mb: 2840,
            online_mode: true,
            gapps_source_badge: "ONLINE · STREAM".into(),
            existing_dios_detected: true,
            install_mode: DiosInstallMode::CleanInstall,
            avb_yellow_supported: avb_yellow,
            su_mode: DiosSuMode::AuraFull,
            anchor_partition_enabled: true,
            gapps_preset: DiosGappsPreset::DiosPixelGemini,
            gapps_modules: vec![
                DiosGappsModuleUi {
                    id: "core_gms".into(),
                    label: "Core GMS & Play Store".into(),
                    size_mb: 240,
                    selected: true,
                    depends: vec![],
                },
                DiosGappsModuleUi {
                    id: "core_microg".into(),
                    label: "MicroG (FOSS)".into(),
                    size_mb: 58,
                    selected: false,
                    depends: vec![],
                },
                DiosGappsModuleUi {
                    id: "pixel_gemini".into(),
                    label: "DIOS Pixel + Gemini Nano".into(),
                    size_mb: 620,
                    selected: true,
                    depends: vec!["core_gms".into()],
                },
                DiosGappsModuleUi {
                    id: "google_apps".into(),
                    label: "Google Dialer / Keyboard".into(),
                    size_mb: 160,
                    selected: true,
                    depends: vec!["core_gms".into()],
                },
            ],
            hw_confirmed: false,
            running: false,
            completed: false,
            succeeded: false,
            progress: 0.0,
            phase_label: String::new(),
            logs: Vec::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mismatch_locks_preflight_and_vault_hidden_without_yellow() {
        let bad = DiosSetupState::preview_fixture(false, false);
        assert!(!bad.can_advance_preflight());
        assert!(!bad.can_start_flash());

        let mut ok = DiosSetupState::preview_fixture(true, false);
        assert!(ok.can_advance_preflight());
        assert!(!ok.set_su_mode(DiosSuMode::AuraVault));
        assert_eq!(ok.su_mode, DiosSuMode::AuraFull);

        let mut yellow = DiosSetupState::preview_fixture(true, true);
        assert!(yellow.set_su_mode(DiosSuMode::AuraVault));
        assert_eq!(yellow.su_mode, DiosSuMode::AuraVault);

        // Clean install requires hardware key confirmation
        assert!(yellow.hw_confirm_required());
        assert!(!yellow.can_start_flash());
        yellow.hw_confirmed = true;
        assert!(yellow.can_start_flash());

        // Dirty update skips format confirmation
        yellow.set_install_mode(DiosInstallMode::DirtyUpdate);
        assert!(!yellow.hw_confirm_required());
        assert!(yellow.can_start_flash());
    }

    #[test]
    fn gapps_presets_dependencies_and_live_mb_calc() {
        let mut st = DiosSetupState::preview_fixture(true, false);
        assert_eq!(st.selected_gapps_mb(), 240 + 620 + 160);
        assert_eq!(st.total_install_mb(), 2840 + 1020);

        st.select_gapps_preset(DiosGappsPreset::Vanilla);
        assert_eq!(st.selected_gapps_mb(), 0);

        // Enabling pixel_gemini auto-selects core_gms dependency
        st.toggle_gapps_module(2);
        assert_eq!(st.gapps_preset, DiosGappsPreset::Custom);
        assert!(st.gapps_modules[0].selected);
        assert_eq!(st.selected_gapps_mb(), 240 + 620);

        // Disabling core_gms cascades to dependent pixel_gemini
        st.toggle_gapps_module(0);
        assert!(!st.gapps_modules[2].selected);
        assert_eq!(st.selected_gapps_mb(), 0);

        st.select_gapps_preset(DiosGappsPreset::MicroG);
        assert_eq!(st.selected_gapps_mb(), 58);
    }
}
