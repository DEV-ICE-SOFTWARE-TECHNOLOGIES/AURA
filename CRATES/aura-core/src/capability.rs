//! OS-free capability & UI gating model for Temporary Root, Locked Bootloaders (AVB),
//! and external KernelSU Manager (`throne_uid`) ownership.
//!
//! Pure clean-room Rust with `#![forbid(unsafe_code)]` and zero OS dependencies
//! (`wasm32-unknown-unknown`-compatible).

#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};

use crate::app::NavTab;
use crate::i18n::Language;
use crate::settings::{ExecutionContext, RuntimeControlState};

/// Single source of truth for UI availability derived from live `SessionStatus`
/// (`LockedBootloaderGuard`, `write_guard_active`, `is_temp_root`, `strict_mode`,
/// KernelSU `throne_uid`, `ksud`, and Recovery context).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SessionCapabilities {
    pub write_guard_active: bool,
    pub is_temp_root: bool,
    pub strict_mode: bool,
    pub ksu_throne_external: bool,
    pub has_ksud: bool,
    pub is_recovery: bool,
}

impl SessionCapabilities {
    /// Permanent unlocked root session — every gated capability is available.
    pub const fn permanent_unlocked() -> Self {
        Self {
            write_guard_active: false,
            is_temp_root: false,
            strict_mode: false,
            ksu_throne_external: false,
            has_ksud: true,
            is_recovery: false,
        }
    }

    /// Temporary Root (e.g. `ksud late-load`) on a locked bootloader with external KSU manager.
    pub const fn temp_root_locked_bl() -> Self {
        Self {
            write_guard_active: true,
            is_temp_root: true,
            strict_mode: true,
            ksu_throne_external: true,
            has_ksud: true,
            is_recovery: false,
        }
    }

    /// Custom Recovery context (with optional bootloader write guard).
    pub const fn recovery(write_guard_active: bool) -> Self {
        Self {
            write_guard_active,
            is_temp_root: false,
            strict_mode: write_guard_active,
            ksu_throne_external: false,
            has_ksud: false,
            is_recovery: true,
        }
    }

    /// Derives `SessionCapabilities` directly from `RuntimeControlState` and `ExecutionContext`.
    pub const fn from_runtime(rt: &RuntimeControlState, ctx: ExecutionContext) -> Self {
        Self {
            write_guard_active: rt.write_guard_active,
            is_temp_root: rt.is_temp_root,
            strict_mode: rt.strict_mode,
            ksu_throne_external: rt.ksu_throne_external,
            has_ksud: rt.has_ksud,
            is_recovery: matches!(ctx, ExecutionContext::CustomRecovery),
        }
    }
}

/// Compact IBM Carbon reason tag displayed on disabled UI controls.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CapabilityReasonBadge {
    LockedBl,
    TempRoot,
    KsuThrone,
}

impl CapabilityReasonBadge {
    pub const fn label(self) -> &'static str {
        match self {
            Self::LockedBl => "LOCKED BL",
            Self::TempRoot => "TEMP ROOT",
            Self::KsuThrone => "KSU THRONE",
        }
    }
}

/// Result of evaluating a capability against the current [`SessionCapabilities`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum CapabilityAvailability {
    Available,
    Unavailable {
        badge: CapabilityReasonBadge,
        reason_en: &'static str,
        reason_de: &'static str,
    },
}

impl CapabilityAvailability {
    pub const fn is_available(self) -> bool {
        matches!(self, Self::Available)
    }

    pub const fn badge(self) -> Option<CapabilityReasonBadge> {
        match self {
            Self::Available => None,
            Self::Unavailable { badge, .. } => Some(badge),
        }
    }

    pub const fn reason(self, lang: Language) -> Option<&'static str> {
        match self {
            Self::Available => None,
            Self::Unavailable {
                reason_en,
                reason_de,
                ..
            } => Some(match lang {
                Language::En => reason_en,
                Language::De => reason_de,
            }),
        }
    }

    /// Formats a compact inline notice for the UI status banner when a user taps a gated control.
    pub fn inline_notice(self, control_label: &str, lang: Language) -> Option<String> {
        match self {
            Self::Available => None,
            Self::Unavailable {
                badge,
                reason_en,
                reason_de,
            } => {
                let reason = match lang {
                    Language::En => reason_en,
                    Language::De => reason_de,
                };
                Some(format!("[{}] {control_label}: {reason}", badge.label()))
            }
        }
    }
}

/// Typed identifier for every capability in the Temp-Root & Locked-BL UI Gating Matrix.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CapabilityId {
    // Root
    BootPatchLiveWrite,
    BootInspectReadOnly,
    KernelSuFeatureToggles,
    KsudSoftReboot,
    LegacyManagerCleanup,
    KernelAppProfiles,
    // Installer
    CustomRomKernelGsiInstall,
    SystemlessModuleInstall,
    // Slots & Storage
    SuperRo2RwDirectFlash,
    SlotSwitchAndCloning,
    SlotAndSuperInspectReadOnly,
    // Recovery & Seamless
    RecoveryLiveFlash,
    SeamlessPathALiveAbFlash,
    SeamlessPathBRamRecovery,
    SeamlessPathCNativeRecovery,
    RecoveryInspectReadOnly,
    // Linux
    LinuxStage1Namespaces,
    LinuxStage2SoftBoot,
    LinuxStage3ColdBoot,
    // Security & Hardware
    EarlyBootFirewall,
    HardwareDuressBoot,
    LiveSecurityControls,
    // System
    EarlyBootloopGuard,
    SystemSessionAndUi,
    // Files
    RawBlockWriteAndErofsRw,
    FilesReadOnlyAndOverlay,
    CloudBackupReadOnly,
}

impl CapabilityId {
    pub const ALL: [CapabilityId; 27] = [
        Self::BootPatchLiveWrite,
        Self::BootInspectReadOnly,
        Self::KernelSuFeatureToggles,
        Self::KsudSoftReboot,
        Self::LegacyManagerCleanup,
        Self::KernelAppProfiles,
        Self::CustomRomKernelGsiInstall,
        Self::SystemlessModuleInstall,
        Self::SuperRo2RwDirectFlash,
        Self::SlotSwitchAndCloning,
        Self::SlotAndSuperInspectReadOnly,
        Self::RecoveryLiveFlash,
        Self::SeamlessPathALiveAbFlash,
        Self::SeamlessPathBRamRecovery,
        Self::SeamlessPathCNativeRecovery,
        Self::RecoveryInspectReadOnly,
        Self::LinuxStage1Namespaces,
        Self::LinuxStage2SoftBoot,
        Self::LinuxStage3ColdBoot,
        Self::EarlyBootFirewall,
        Self::HardwareDuressBoot,
        Self::LiveSecurityControls,
        Self::EarlyBootloopGuard,
        Self::SystemSessionAndUi,
        Self::RawBlockWriteAndErofsRw,
        Self::FilesReadOnlyAndOverlay,
        Self::CloudBackupReadOnly,
    ];
}

const fn locked_bl_unavailable() -> CapabilityAvailability {
    CapabilityAvailability::Unavailable {
        badge: CapabilityReasonBadge::LockedBl,
        reason_en: "Blocked by AVB Write-Guard (bootloader locked)",
        reason_de: "Gesperrt durch AVB Write-Guard (Bootloader locked)",
    }
}

const fn temp_root_unavailable() -> CapabilityAvailability {
    CapabilityAvailability::Unavailable {
        badge: CapabilityReasonBadge::TempRoot,
        reason_en: "Requires persistent root (early-boot)",
        reason_de: "Benötigt dauerhaftes Root (Early-Boot)",
    }
}

const fn ksu_throne_unavailable() -> CapabilityAvailability {
    CapabilityAvailability::Unavailable {
        badge: CapabilityReasonBadge::KsuThrone,
        reason_en: "Reserved for KernelSU Manager (throne_uid)",
        reason_de: "Reserviert für KernelSU-Manager (throne_uid)",
    }
}

/// Pure gating evaluator mapping `(SessionCapabilities, CapabilityId)` to [`CapabilityAvailability`].
pub const fn evaluate_capability(
    caps: &SessionCapabilities,
    id: CapabilityId,
) -> CapabilityAvailability {
    match id {
        // Locked-BL gated partition/flash/block writes
        CapabilityId::BootPatchLiveWrite
        | CapabilityId::CustomRomKernelGsiInstall
        | CapabilityId::SuperRo2RwDirectFlash
        | CapabilityId::SlotSwitchAndCloning
        | CapabilityId::RecoveryLiveFlash
        | CapabilityId::SeamlessPathALiveAbFlash
        | CapabilityId::LinuxStage3ColdBoot
        | CapabilityId::RawBlockWriteAndErofsRw => {
            if caps.write_guard_active {
                locked_bl_unavailable()
            } else {
                CapabilityAvailability::Available
            }
        }

        // Temp-Root gated early-boot / persistent / Path-B features
        CapabilityId::LegacyManagerCleanup
        | CapabilityId::SeamlessPathBRamRecovery
        | CapabilityId::LinuxStage2SoftBoot
        | CapabilityId::EarlyBootFirewall
        | CapabilityId::HardwareDuressBoot
        | CapabilityId::EarlyBootloopGuard => {
            if caps.is_temp_root {
                temp_root_unavailable()
            } else {
                CapabilityAvailability::Available
            }
        }

        // Seamless Path C requires persistent root (or unlocked bootloader)
        CapabilityId::SeamlessPathCNativeRecovery => {
            if caps.is_temp_root {
                temp_root_unavailable()
            } else if caps.write_guard_active {
                locked_bl_unavailable()
            } else {
                CapabilityAvailability::Available
            }
        }

        // KernelSU manager-only app profiles (KSU_IOCTL_SET_APP_PROFILE)
        CapabilityId::KernelAppProfiles => {
            if caps.ksu_throne_external {
                ksu_throne_unavailable()
            } else {
                CapabilityAvailability::Available
            }
        }

        // Read-only inspectors & userspace/LKM features stay unconditionally available
        CapabilityId::BootInspectReadOnly
        | CapabilityId::KernelSuFeatureToggles
        | CapabilityId::KsudSoftReboot
        | CapabilityId::SystemlessModuleInstall
        | CapabilityId::SlotAndSuperInspectReadOnly
        | CapabilityId::RecoveryInspectReadOnly
        | CapabilityId::LinuxStage1Namespaces
        | CapabilityId::LiveSecurityControls
        | CapabilityId::SystemSessionAndUi
        | CapabilityId::FilesReadOnlyAndOverlay
        | CapabilityId::CloudBackupReadOnly => CapabilityAvailability::Available,
    }
}

/// Maps a `SettingSchema` item key to its corresponding [`CapabilityId`], if gated.
pub fn capability_for_setting_key(key: &str) -> Option<CapabilityId> {
    match key {
        "root.boot_patch.launch"
        | "root.install.execute"
        | "apatch.install"
        | "root.webfastboot.flash" => Some(CapabilityId::BootPatchLiveWrite),
        "aura.takeover.replace_managers" => Some(CapabilityId::LegacyManagerCleanup),
        "ksu.app_profiles" => Some(CapabilityId::KernelAppProfiles),
        _ => None,
    }
}

/// Lists all gated capabilities surfaced on a given SideNav route.
pub const fn route_capabilities(tab: NavTab) -> &'static [CapabilityId] {
    match tab {
        NavTab::Root => &[
            CapabilityId::BootPatchLiveWrite,
            CapabilityId::LegacyManagerCleanup,
            CapabilityId::KernelAppProfiles,
        ],
        NavTab::Rescue => &[CapabilityId::CustomRomKernelGsiInstall],
        NavTab::SlotsAndStorage => &[
            CapabilityId::SlotSwitchAndCloning,
            CapabilityId::SuperRo2RwDirectFlash,
        ],
        NavTab::RecoveryAndSeamless => &[
            CapabilityId::RecoveryLiveFlash,
            CapabilityId::SeamlessPathALiveAbFlash,
            CapabilityId::SeamlessPathBRamRecovery,
            CapabilityId::SeamlessPathCNativeRecovery,
        ],
        NavTab::Linux => &[
            CapabilityId::LinuxStage2SoftBoot,
            CapabilityId::LinuxStage3ColdBoot,
        ],
        NavTab::SecurityAndHardware => &[
            CapabilityId::EarlyBootFirewall,
            CapabilityId::HardwareDuressBoot,
        ],
        NavTab::System => &[CapabilityId::EarlyBootloopGuard],
        NavTab::Files => &[CapabilityId::RawBlockWriteAndErofsRw],
        NavTab::Overview | NavTab::Modules | NavTab::Terminal | NavTab::DeskInstrument => &[],
    }
}

/// Returns `true` when at least one capability belonging to `tab` is currently unavailable.
pub fn route_is_limited(caps: &SessionCapabilities, tab: NavTab) -> bool {
    route_capabilities(tab)
        .iter()
        .any(|&id| !evaluate_capability(caps, id).is_available())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn permanent_unlocked_enables_all_capabilities_and_no_limited_routes() {
        let caps = SessionCapabilities::permanent_unlocked();
        for id in CapabilityId::ALL {
            assert_eq!(
                evaluate_capability(&caps, id),
                CapabilityAvailability::Available,
                "expected {id:?} to be Available under PermanentUnlocked"
            );
        }
        for tab in NavTab::ALL {
            assert!(
                !route_is_limited(&caps, tab),
                "expected {tab:?} not to be LIMITED under PermanentUnlocked"
            );
        }
    }

    #[test]
    fn temp_root_locked_bl_with_ksu_throne_matches_full_gating_matrix() {
        let caps = SessionCapabilities::temp_root_locked_bl();

        // LOCKED BL
        for id in [
            CapabilityId::BootPatchLiveWrite,
            CapabilityId::CustomRomKernelGsiInstall,
            CapabilityId::SuperRo2RwDirectFlash,
            CapabilityId::SlotSwitchAndCloning,
            CapabilityId::RecoveryLiveFlash,
            CapabilityId::SeamlessPathALiveAbFlash,
            CapabilityId::LinuxStage3ColdBoot,
            CapabilityId::RawBlockWriteAndErofsRw,
        ] {
            let av = evaluate_capability(&caps, id);
            assert_eq!(av.badge(), Some(CapabilityReasonBadge::LockedBl), "{id:?}");
            assert!(av.reason(Language::En).is_some());
            assert!(av.reason(Language::De).is_some());
        }

        // TEMP ROOT
        for id in [
            CapabilityId::LegacyManagerCleanup,
            CapabilityId::SeamlessPathBRamRecovery,
            CapabilityId::SeamlessPathCNativeRecovery,
            CapabilityId::LinuxStage2SoftBoot,
            CapabilityId::EarlyBootFirewall,
            CapabilityId::HardwareDuressBoot,
            CapabilityId::EarlyBootloopGuard,
        ] {
            let av = evaluate_capability(&caps, id);
            assert_eq!(av.badge(), Some(CapabilityReasonBadge::TempRoot), "{id:?}");
            assert!(av.reason(Language::En).is_some());
            assert!(av.reason(Language::De).is_some());
        }

        // KSU THRONE
        assert_eq!(
            evaluate_capability(&caps, CapabilityId::KernelAppProfiles).badge(),
            Some(CapabilityReasonBadge::KsuThrone)
        );

        // Must stay Available
        for id in [
            CapabilityId::BootInspectReadOnly,
            CapabilityId::KernelSuFeatureToggles,
            CapabilityId::KsudSoftReboot,
            CapabilityId::SystemlessModuleInstall,
            CapabilityId::SlotAndSuperInspectReadOnly,
            CapabilityId::RecoveryInspectReadOnly,
            CapabilityId::LinuxStage1Namespaces,
            CapabilityId::LiveSecurityControls,
            CapabilityId::SystemSessionAndUi,
            CapabilityId::FilesReadOnlyAndOverlay,
            CapabilityId::CloudBackupReadOnly,
        ] {
            assert_eq!(
                evaluate_capability(&caps, id),
                CapabilityAvailability::Available,
                "expected {id:?} to stay Available"
            );
        }

        // Limited routes
        for tab in [
            NavTab::Root,
            NavTab::Rescue,
            NavTab::SlotsAndStorage,
            NavTab::RecoveryAndSeamless,
            NavTab::Linux,
            NavTab::SecurityAndHardware,
            NavTab::System,
            NavTab::Files,
        ] {
            assert!(route_is_limited(&caps, tab), "expected {tab:?} LIMITED");
        }
        for tab in [
            NavTab::Overview,
            NavTab::Modules,
            NavTab::Terminal,
            NavTab::DeskInstrument,
        ] {
            assert!(
                !route_is_limited(&caps, tab),
                "expected {tab:?} not LIMITED"
            );
        }
    }

    #[test]
    fn recovery_matrix_respects_write_guard() {
        let unlocked = SessionCapabilities::recovery(false);
        assert!(evaluate_capability(&unlocked, CapabilityId::RecoveryLiveFlash).is_available());
        assert!(evaluate_capability(&unlocked, CapabilityId::LegacyManagerCleanup).is_available());

        let locked = SessionCapabilities::recovery(true);
        assert_eq!(
            evaluate_capability(&locked, CapabilityId::RecoveryLiveFlash).badge(),
            Some(CapabilityReasonBadge::LockedBl)
        );
        assert_eq!(
            evaluate_capability(&locked, CapabilityId::SeamlessPathCNativeRecovery).badge(),
            Some(CapabilityReasonBadge::LockedBl)
        );
        // Recovery is not Temp Root, so early-boot features are not tagged TEMP ROOT.
        assert!(evaluate_capability(&locked, CapabilityId::EarlyBootFirewall).is_available());
    }

    #[test]
    fn setting_key_mapping_leaves_ksu_v7_toggles_ungated() {
        assert_eq!(
            capability_for_setting_key("root.boot_patch.launch"),
            Some(CapabilityId::BootPatchLiveWrite)
        );
        assert_eq!(
            capability_for_setting_key("root.install.execute"),
            Some(CapabilityId::BootPatchLiveWrite)
        );
        assert_eq!(
            capability_for_setting_key("aura.takeover.replace_managers"),
            Some(CapabilityId::LegacyManagerCleanup)
        );
        assert_eq!(
            capability_for_setting_key("ksu.app_profiles"),
            Some(CapabilityId::KernelAppProfiles)
        );
        for toggle in [
            "ksu.default_unmount",
            "ksu.su_compat",
            "ksu.sulog",
            "ksu.adb_root",
            "ksu.selinux_hide",
            "ksu.shell_su_adb_only",
            "ksu.mount_mode",
        ] {
            assert_eq!(capability_for_setting_key(toggle), None, "{toggle}");
        }
    }
}
