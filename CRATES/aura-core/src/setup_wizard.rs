//! 4-Step Focused Kiosk Setup Wizard (`aura setup` / `ui_mode = "setup-wizard"`).
//!
//! Strictly OS-free (`wasm32`-compatible, `#![forbid(unsafe_code)]`) so `aura-cli`
//! (both Android SurfaceControl & Custom Recovery DRM) and `aura-wasm` share the
//! exact same state machine and review output.

use serde::{Deserialize, Serialize};

use crate::i18n::Language;

/// Preset camouflage launcher labels selectable in Step 2 of the Setup Wizard.
pub const SETUP_TRIGGER_LABELS: &[&str] = &[
    "AURA",
    "System Service",
    "Device Health",
    "Settings Helper",
    "System Update",
];

/// Ordered steps of the 4-Step Kiosk Setup Wizard.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SetupStep {
    #[default]
    Preflight,
    Configure,
    Review,
    Execute,
}

impl SetupStep {
    pub const fn index(self) -> usize {
        match self {
            SetupStep::Preflight => 0,
            SetupStep::Configure => 1,
            SetupStep::Review => 2,
            SetupStep::Execute => 3,
        }
    }

    pub const fn next(self) -> Self {
        match self {
            SetupStep::Preflight => SetupStep::Configure,
            SetupStep::Configure => SetupStep::Review,
            SetupStep::Review => SetupStep::Execute,
            SetupStep::Execute => SetupStep::Execute,
        }
    }

    pub const fn prev(self) -> Self {
        match self {
            SetupStep::Preflight => SetupStep::Preflight,
            SetupStep::Configure => SetupStep::Preflight,
            SetupStep::Review => SetupStep::Configure,
            SetupStep::Execute => SetupStep::Review,
        }
    }
}

/// Primary installation mode selected in Step 2.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SetupInstallMode {
    /// Permanent module-free runtime in `/data/adb/aura/` + native hooks (`99-aura.sh`) + Stealth Trigger.
    #[default]
    PermanentModuleFree,
    /// Ephemeral one-shot Live Session without writing persistent hooks or trigger APK.
    LiveSessionOnly,
}

/// Root method action selected in Step 2 (gated with `LOCKED BL` when bootloader is locked).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SetupRootChoice {
    #[default]
    KeepCurrent,
    AuraSu,
    Magisk,
    Kitsune,
    KernelSuLkm,
    SukiSuSusfs,
    APatch,
}

impl SetupRootChoice {
    pub const ALL: [SetupRootChoice; 7] = [
        SetupRootChoice::KeepCurrent,
        SetupRootChoice::AuraSu,
        SetupRootChoice::Magisk,
        SetupRootChoice::Kitsune,
        SetupRootChoice::KernelSuLkm,
        SetupRootChoice::SukiSuSusfs,
        SetupRootChoice::APatch,
    ];

    pub const fn requires_unlocked_bl(self) -> bool {
        !matches!(self, SetupRootChoice::KeepCurrent)
    }

    /// Matching method ID inside `REGISTRY/sources.json` (if root patching is selected).
    pub const fn source_method_id(self) -> Option<&'static str> {
        match self {
            SetupRootChoice::KeepCurrent => None,
            SetupRootChoice::AuraSu => Some("aura_su"),
            SetupRootChoice::Magisk => Some("magisk"),
            SetupRootChoice::Kitsune => Some("kitsune"),
            SetupRootChoice::KernelSuLkm => Some("ksu"),
            SetupRootChoice::SukiSuSusfs => Some("sukisu"),
            SetupRootChoice::APatch => Some("apatch"),
        }
    }

    pub const fn label(self, lang: Language) -> &'static str {
        match (self, lang) {
            (SetupRootChoice::KeepCurrent, Language::En) => "Keep Current Root",
            (SetupRootChoice::KeepCurrent, Language::De) => "Aktuelles Root behalten",
            (SetupRootChoice::AuraSu, Language::En) => "AURA-SU (Native GKI 2.0 · Zero-Touch)",
            (SetupRootChoice::AuraSu, Language::De) => "AURA-SU (Nativ GKI 2.0 · Zero-Touch)",
            (SetupRootChoice::Magisk, _) => "Magisk (boot_patch)",
            (SetupRootChoice::Kitsune, _) => "Kitsune Mask (SuList)",
            (SetupRootChoice::KernelSuLkm, _) => "KernelSU (GKI LKM)",
            (SetupRootChoice::SukiSuSusfs, _) => "SukiSU Ultra + SUSFS",
            (SetupRootChoice::APatch, _) => "APatch (boot ONLY)",
        }
    }
}

/// Origin of root payloads detected during Pre-Flight.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SetupPayloadSource {
    /// Embedded verified payloads inside `AURA-OFFLINE-SETUP-VXXXXXX.zip`.
    OfflineBundle { methods: Vec<String> },
    /// Slim `AURA-ONLINE-SETUP-VXXXXXX.zip` with reachable network + `REGISTRY/sources.json` (SHA-256).
    #[default]
    OnlineSourcesJson,
    /// Slim `AURA-ONLINE-SETUP-VXXXXXX.zip` with no network connectivity.
    OfflineNoNetwork,
}

impl SetupPayloadSource {
    pub fn badge(&self) -> &'static str {
        match self {
            SetupPayloadSource::OfflineBundle { .. } => "OFFLINE BUNDLE",
            SetupPayloadSource::OnlineSourcesJson => "ONLINE · SHA-256",
            SetupPayloadSource::OfflineNoNetwork => "OFFLINE",
        }
    }

    pub fn summary(&self, lang: Language) -> String {
        match (self, lang) {
            (SetupPayloadSource::OfflineBundle { methods }, Language::De) => format!(
                "AURA-OFFLINE-SETUP ({} Root-Payloads eingebettet, Lazy-Extraction)",
                methods.len()
            ),
            (SetupPayloadSource::OfflineBundle { methods }, Language::En) => format!(
                "AURA-OFFLINE-SETUP ({} embedded root payload(s), lazy-extracted)",
                methods.len()
            ),
            (SetupPayloadSource::OnlineSourcesJson, Language::De) => {
                "AURA-ONLINE-SETUP (SHA-256-verifizierter Download via sources.json)".into()
            }
            (SetupPayloadSource::OnlineSourcesJson, Language::En) => {
                "AURA-ONLINE-SETUP (SHA-256 verified download via sources.json)".into()
            }
            (SetupPayloadSource::OfflineNoNetwork, Language::De) => {
                "OFFLINE — kein Netzwerk (nur aktuelles Root oder OFFLINE-SETUP nutzen)".into()
            }
            (SetupPayloadSource::OfflineNoNetwork, Language::En) => {
                "OFFLINE — no network (keep current root or flash OFFLINE-SETUP)".into()
            }
        }
    }
}

/// Result row of one gate in the Step 4 4-Gate Self-Test.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetupGateStatus {
    pub gate: u8,
    pub name: String,
    pub passed: bool,
    pub detail: String,
}

/// Concrete typed execution plan handed off from `aura-core` to `aura-cli` when Step 4 runs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetupWizardPlan {
    pub install_mode: SetupInstallMode,
    pub root_choice: SetupRootChoice,
    pub randomize_package: bool,
    pub trigger_label: String,
    pub self_heal: bool,
    pub system_app: bool,
    pub zip_path: Option<String>,
}

/// Complete state of the 4-Step Kiosk Setup Wizard.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SetupWizardState {
    pub step: SetupStep,
    // Step 1: Pre-Flight telemetry
    pub device_model: String,
    pub device_codename: String,
    pub active_slot: String,
    pub bootloader_locked: bool,
    pub temp_root_active: bool,
    pub active_root_backend: String,
    pub payload_source: SetupPayloadSource,
    pub free_storage_mb: u64,
    pub total_storage_mb: u64,
    pub zip_path: Option<String>,
    // Step 2: Install & Root Mode + Stealth-Trigger options
    pub install_mode: SetupInstallMode,
    pub root_choice: SetupRootChoice,
    pub randomize_package: bool,
    pub label_index: usize,
    pub self_heal: bool,
    pub system_app: bool,
    // Step 4: Execution & 4-Gate Self-Test
    pub running: bool,
    pub completed: bool,
    pub succeeded: bool,
    pub progress: f32,
    pub logs: Vec<String>,
    pub gates: Vec<SetupGateStatus>,
    pub provisioned_package: Option<String>,
    pub provisioned_socket: Option<String>,
}

impl Default for SetupWizardState {
    fn default() -> Self {
        Self {
            step: SetupStep::Preflight,
            device_model: "Android Device".into(),
            device_codename: "arm64".into(),
            active_slot: "_a".into(),
            bootloader_locked: false,
            temp_root_active: false,
            active_root_backend: "Unknown".into(),
            payload_source: SetupPayloadSource::OnlineSourcesJson,
            free_storage_mb: 0,
            total_storage_mb: 0,
            zip_path: None,
            install_mode: SetupInstallMode::PermanentModuleFree,
            root_choice: SetupRootChoice::KeepCurrent,
            randomize_package: true,
            label_index: 0,
            self_heal: true,
            system_app: false,
            running: false,
            completed: false,
            succeeded: false,
            progress: 0.0,
            logs: Vec::new(),
            gates: Vec::new(),
            provisioned_package: None,
            provisioned_socket: None,
        }
    }
}

impl SetupWizardState {
    /// Deterministic preview fixture for desktop `aura render --setup-wizard` & tests.
    pub fn preview_fixture(locked_bl: bool, offline_bundle: bool) -> Self {
        Self {
            step: SetupStep::Preflight,
            device_model: if locked_bl {
                "Poco F8 Ultra (HyperOS 4)".into()
            } else {
                "Pixel 9 Pro".into()
            },
            device_codename: if locked_bl {
                "rodin".into()
            } else {
                "caiman".into()
            },
            active_slot: "_a".into(),
            bootloader_locked: locked_bl,
            temp_root_active: locked_bl,
            active_root_backend: if locked_bl {
                "KernelSU LKM (late-load)".into()
            } else {
                "SukiSU Ultra · SUSFS".into()
            },
            payload_source: if offline_bundle {
                SetupPayloadSource::OfflineBundle {
                    methods: vec![
                        "aura_su".into(),
                        "magisk".into(),
                        "kitsune".into(),
                        "ksu".into(),
                        "sukisu".into(),
                        "apatch".into(),
                    ],
                }
            } else {
                SetupPayloadSource::OnlineSourcesJson
            },
            free_storage_mb: 148_200,
            total_storage_mb: 256_000,
            zip_path: Some(if offline_bundle {
                "/sdcard/Download/AURA-OFFLINE-SETUP-V261201.zip".into()
            } else {
                "/sdcard/Download/AURA-ONLINE-SETUP-V261201.zip".into()
            }),
            ..Self::default()
        }
    }

    pub fn is_write_locked(&self) -> bool {
        self.bootloader_locked || self.temp_root_active
    }

    pub fn trigger_label(&self) -> &'static str {
        SETUP_TRIGGER_LABELS[self.label_index % SETUP_TRIGGER_LABELS.len()]
    }

    pub fn cycle_trigger_label(&mut self) {
        self.label_index = (self.label_index + 1) % SETUP_TRIGGER_LABELS.len();
    }

    /// Returns whether a root method option can be selected right now.
    pub fn can_select_root(&self, choice: SetupRootChoice) -> bool {
        if !choice.requires_unlocked_bl() {
            return true;
        }
        if self.is_write_locked() {
            return false;
        }
        match &self.payload_source {
            SetupPayloadSource::OfflineBundle { methods } => choice
                .source_method_id()
                .is_some_and(|id| methods.iter().any(|m| m == id)),
            SetupPayloadSource::OnlineSourcesJson => true,
            SetupPayloadSource::OfflineNoNetwork => false,
        }
    }

    pub fn set_root_choice(&mut self, choice: SetupRootChoice) -> bool {
        if self.can_select_root(choice) {
            self.root_choice = choice;
            true
        } else {
            false
        }
    }

    pub fn toggle_system_app(&mut self) -> bool {
        if self.is_write_locked() {
            self.system_app = false;
            return false;
        }
        self.system_app = !self.system_app;
        true
    }

    pub fn to_plan(&self) -> SetupWizardPlan {
        SetupWizardPlan {
            install_mode: self.install_mode,
            root_choice: if self.is_write_locked() {
                SetupRootChoice::KeepCurrent
            } else {
                self.root_choice
            },
            randomize_package: self.randomize_package,
            trigger_label: self.trigger_label().to_string(),
            self_heal: self.self_heal,
            system_app: !self.is_write_locked() && self.system_app,
            zip_path: self.zip_path.clone(),
        }
    }

    /// Generates transparent human-readable change summary lines for Step 3 (Review).
    pub fn review_lines(&self, lang: Language) -> Vec<String> {
        let mut lines = Vec::new();
        match (self.install_mode, lang) {
            (SetupInstallMode::LiveSessionOnly, Language::De) => {
                lines.push(
                    "Modus: Nur einmalig starten (Live-Session — keine permanenten Dateien)".into(),
                );
                lines.push("Es werden keine Hooks in /data/adb/service.d/ und keine Trigger-APK geschrieben.".into());
            }
            (SetupInstallMode::LiveSessionOnly, Language::En) => {
                lines.push("Mode: One-shot Live Session (zero persistent files written)".into());
                lines.push(
                    "No /data/adb/service.d/ hooks and no trigger APK will be installed.".into(),
                );
            }
            (SetupInstallMode::PermanentModuleFree, Language::De) => {
                lines.push("Laufzeit: Modul-frei in /data/adb/aura/ (0700/0600, kein /data/adb/modules/aura)".into());
                lines.push("Autostart-Hooks: /data/adb/service.d/99-aura.sh (+ ksu/late-load.d bei KSU/Temp-Root)".into());
                lines.push("CLI-Symlink: /data/adb/ksu/bin/aura, /data/adb/ap/bin/aura bzw. /data/adb/magisk/aura".into());
                lines.push(format!(
                    "Stealth-Trigger: {} · Label \"{}\" · Self-Heal {} · System-App {}",
                    if self.randomize_package {
                        "com.<rand8>.<rand6> + @<rand12> + V2-Keypair"
                    } else {
                        "com.aura.trigger + @<rand12> + V2-Keypair"
                    },
                    self.trigger_label(),
                    if self.self_heal { "EIN" } else { "AUS" },
                    if self.system_app && !self.is_write_locked() {
                        "EIN (reduzierte Tarnung)"
                    } else {
                        "AUS (Standard)"
                    }
                ));
            }
            (SetupInstallMode::PermanentModuleFree, Language::En) => {
                lines.push("Runtime: Module-free under /data/adb/aura/ (0700/0600, no /data/adb/modules/aura)".into());
                lines.push("Autostart hooks: /data/adb/service.d/99-aura.sh (+ ksu/late-load.d on KSU/Temp-Root)".into());
                lines.push("CLI symlink: /data/adb/ksu/bin/aura, /data/adb/ap/bin/aura, or /data/adb/magisk/aura".into());
                lines.push(format!(
                    "Stealth Trigger: {} · Label \"{}\" · Self-Heal {} · System-App {}",
                    if self.randomize_package {
                        "com.<rand8>.<rand6> + @<rand12> + V2 keypair"
                    } else {
                        "com.aura.trigger + @<rand12> + V2 keypair"
                    },
                    self.trigger_label(),
                    if self.self_heal { "ON" } else { "OFF" },
                    if self.system_app && !self.is_write_locked() {
                        "ON (reduced stealth)"
                    } else {
                        "OFF (default)"
                    }
                ));
            }
        }

        let root_line = match (self.root_choice, lang) {
            (SetupRootChoice::KeepCurrent, Language::De) => format!(
                "Root-Methode: Aktuelles Root behalten ({})",
                self.active_root_backend
            ),
            (SetupRootChoice::KeepCurrent, Language::En) => format!(
                "Root Method: Keep current root ({})",
                self.active_root_backend
            ),
            (SetupRootChoice::AuraSu, Language::De) => format!(
                "Root-Methode: {} via init_boot KMI-Pool + Ed25519-Pinning ({})",
                SetupRootChoice::AuraSu.label(lang),
                self.payload_source.badge()
            ),
            (SetupRootChoice::AuraSu, Language::En) => format!(
                "Root Method: {} via init_boot KMI pool + Ed25519 pinning ({})",
                SetupRootChoice::AuraSu.label(lang),
                self.payload_source.badge()
            ),
            (choice, Language::De) => format!(
                "Root-Methode: {} via aura-su::boot_patch ({})",
                choice.label(lang),
                self.payload_source.badge()
            ),
            (choice, Language::En) => format!(
                "Root Method: {} via aura-su::boot_patch ({})",
                choice.label(lang),
                self.payload_source.badge()
            ),
        };
        lines.push(root_line);
        lines
    }

    pub fn begin_execution(&mut self) {
        self.step = SetupStep::Execute;
        self.running = true;
        self.completed = false;
        self.succeeded = false;
        self.progress = 0.15;
        self.logs.clear();
        self.gates.clear();
        self.logs
            .push("Initializing AURA Setup execution...".into());
    }

    pub fn finish_execution(
        &mut self,
        succeeded: bool,
        gates: Vec<SetupGateStatus>,
        provisioned_package: Option<String>,
        provisioned_socket: Option<String>,
        extra_logs: Vec<String>,
    ) {
        self.running = false;
        self.completed = true;
        self.succeeded = succeeded;
        self.progress = 1.0;
        self.gates = gates;
        self.provisioned_package = provisioned_package;
        self.provisioned_socket = provisioned_socket;
        self.logs.extend(extra_logs);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn locked_bootloader_gates_root_methods_and_system_app_toggle() {
        let mut st = SetupWizardState::preview_fixture(true, true);
        assert!(st.is_write_locked());
        assert!(st.can_select_root(SetupRootChoice::KeepCurrent));
        assert!(!st.can_select_root(SetupRootChoice::AuraSu));
        assert!(!st.can_select_root(SetupRootChoice::Magisk));
        assert!(!st.can_select_root(SetupRootChoice::APatch));
        assert!(!st.set_root_choice(SetupRootChoice::KernelSuLkm));
        assert_eq!(st.root_choice, SetupRootChoice::KeepCurrent);
        assert!(!st.toggle_system_app());
        assert!(!st.system_app);
    }

    #[test]
    fn aura_su_native_choice_gated_by_lock_and_bundle_presence() {
        let mut st = SetupWizardState::preview_fixture(false, true);
        assert!(st.can_select_root(SetupRootChoice::AuraSu));
        assert!(st.set_root_choice(SetupRootChoice::AuraSu));
        let lines_en = st.review_lines(Language::En);
        assert!(lines_en.iter().any(|l| l.contains("Ed25519")));

        // Locked bootloader blocks AURA-SU init_boot write
        let locked = SetupWizardState::preview_fixture(true, true);
        assert!(!locked.can_select_root(SetupRootChoice::AuraSu));
    }

    #[test]
    fn unlocked_online_and_offline_modes_produce_transparent_review_and_plan() {
        let mut st = SetupWizardState::preview_fixture(false, true);
        assert!(st.set_root_choice(SetupRootChoice::SukiSuSusfs));
        st.cycle_trigger_label();
        assert_eq!(st.trigger_label(), "System Service");
        assert!(st.toggle_system_app());

        let plan = st.to_plan();
        assert_eq!(plan.root_choice, SetupRootChoice::SukiSuSusfs);
        assert_eq!(plan.trigger_label, "System Service");
        assert!(plan.randomize_package);
        assert!(plan.self_heal);
        assert!(plan.system_app);

        let lines_de = st.review_lines(Language::De);
        assert!(lines_de.iter().any(|l| l.contains("/data/adb/aura/")));
        assert!(lines_de.iter().any(|l| l.contains("99-aura.sh")));

        // Offline with no network blocks new root patching
        st.payload_source = SetupPayloadSource::OfflineNoNetwork;
        assert!(!st.can_select_root(SetupRootChoice::Magisk));
        assert!(st.can_select_root(SetupRootChoice::KeepCurrent));
    }
}
