//! Platform-independent typed settings schema and root capability models for AURA.
//!
//! Strictly OS-free (`wasm32`-compatible) so `aura-core`, `aura-root`, `aura-cli`,
//! and `aura-wasm` share identical types without conditional compilation.

use serde::{Deserialize, Serialize};

pub const SETTINGS_SCHEMA_VERSION: u32 = 1;

/// Execution environment — drives recovery filtering and context-aware availability.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionContext {
    BootedAndroid,
    CustomRecovery,
    LocalhostWebUi,
    DesktopSimulator,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RootFamily {
    Magisk,
    KernelSu,
    APatch,
    None,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RootVariant {
    MagiskOfficial,
    MagiskCanary,
    MagiskAlpha,
    KitsuneMask,
    KernelSuOfficial,
    KernelSuNext,
    SukiSuUltra,
    APatch,
    RecoveryOffline,
    Unrooted,
}

/// Runtime capabilities of the detected root backend.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct RootCapabilities {
    pub family: Option<RootFamily>,
    pub variant: Option<RootVariant>,
    pub version_name: String,
    pub version_code: u64,
    // Magisk-specific
    pub supports_zygisk: bool,
    pub supports_denylist: bool,
    /// Only true when Kitsune Mask is detected.
    pub supports_sulist_magiskhide: bool,
    pub supports_boot_backup_sha1: bool,
    // KernelSU-specific
    pub supports_default_unmount: bool,
    pub supports_app_profiles: bool,
    pub supports_metamodule_mount_mode: bool,
    /// Only true when an active kernel/ksud SUSFS probe succeeds.
    pub susfs_detected: bool,
    pub susfs_version: Option<String>,
    // APatch-specific
    pub supports_superkey: bool,
    pub supports_kpm: bool,
    pub supports_apatch_exclude: bool,
    // Boot & system capabilities
    pub supports_live_boot_patch: bool,
    pub supports_ab_inactive_slot: bool,
    pub kmi_string: Option<String>,
    pub is_gki2: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SettingAvailability {
    /// Fully usable in the current execution context.
    Available,
    /// Not applicable in Custom Recovery — hidden or marked `BOOTMODE ONLY`.
    BootmodeOnly,
    /// Only meaningful/safe in Custom Recovery mode.
    RecoveryOnly,
}

impl SettingAvailability {
    /// Returns whether a setting with this availability can be interactively modified
    /// in the given execution context.
    pub fn is_interactive_in(self, ctx: ExecutionContext) -> bool {
        match self {
            Self::Available => true,
            Self::BootmodeOnly => !matches!(ctx, ExecutionContext::CustomRecovery),
            Self::RecoveryOnly => matches!(ctx, ExecutionContext::CustomRecovery),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RebootRequirement {
    None,
    Recommended,
    Required,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelectOption {
    pub id: String,
    pub label: String,
    pub description: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppEntry {
    pub package_name: String,
    pub uid: u32,
    pub label: String,
    pub is_system: bool,
    pub selected: bool,
    /// Optional summary for KernelSU App Profiles (UID/GID/Caps/SELinux/Namespace).
    pub profile_summary: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KpmModuleInfo {
    pub name: String,
    pub version: String,
    pub author: String,
    pub description: String,
    pub loaded: bool,
    pub embedded_in_boot: bool,
}

/// Typed control model rendered 1:1 with AURA's IBM Carbon UI components.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SettingControl {
    Toggle {
        value: bool,
    },
    Select {
        value: String,
        options: Vec<SelectOption>,
    },
    Action {
        button_label: String,
        destructive: bool,
        confirm_prompt: Option<String>,
    },
    Secret {
        configured: bool,
        /// Masked preview (e.g. `"Ab****9K (0600 FBE)"`) — never plaintext.
        masked_preview: String,
        allow_generate: bool,
    },
    AppList {
        mode: AppListMode,
        selected_count: usize,
        entries: Vec<AppEntry>,
    },
    ReadOnlyBadge {
        value: String,
        tone: BadgeTone,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppListMode {
    MagiskDenyList,
    MagiskSuList,
    KernelSuAppProfiles,
    APatchExcludeList,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BadgeTone {
    Neutral,
    Info,
    Success,
    Warning,
    Danger,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SettingItem {
    pub key: String,
    pub title: String,
    pub description: String,
    pub control: SettingControl,
    pub availability: SettingAvailability,
    pub reboot: RebootRequirement,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SettingGroup {
    pub id: String,
    pub title: String,
    pub eyebrow: String,
    pub items: Vec<SettingItem>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SettingSchema {
    pub schema_version: u32,
    pub context: ExecutionContext,
    pub capabilities: RootCapabilities,
    pub pending_reboot: bool,
    pub groups: Vec<SettingGroup>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", content = "value", rename_all = "snake_case")]
pub enum SettingValue {
    Bool(bool),
    String(String),
    Trigger,
    SecretRotate {
        new_secret: String,
    },
    AppToggle {
        package_name: String,
        enabled: bool,
    },
    AppProfileUpdate {
        package_name: String,
        uid: u32,
        gid: u32,
        groups: Vec<u32>,
        capabilities: Vec<String>,
        selinux_context: String,
        mount_namespace: String,
    },
    KpmAction {
        action: String,
        path_or_name: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SettingApplyResult {
    pub key: String,
    pub applied: bool,
    pub requires_reboot: bool,
    pub message: String,
    pub updated_schema: Option<SettingSchema>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn setting_schema_roundtrips_json_cleanly() {
        let schema = SettingSchema {
            schema_version: SETTINGS_SCHEMA_VERSION,
            context: ExecutionContext::BootedAndroid,
            capabilities: RootCapabilities {
                family: Some(RootFamily::KernelSu),
                variant: Some(RootVariant::SukiSuUltra),
                version_name: "v1.0.5".into(),
                version_code: 10500,
                supports_default_unmount: true,
                supports_app_profiles: true,
                supports_metamodule_mount_mode: true,
                susfs_detected: true,
                susfs_version: Some("1.5.5".into()),
                supports_live_boot_patch: true,
                supports_ab_inactive_slot: true,
                kmi_string: Some("android14-6.1".into()),
                is_gki2: true,
                ..RootCapabilities::default()
            },
            pending_reboot: false,
            groups: vec![SettingGroup {
                id: "root.susfs".into(),
                title: "SUSFS Stealth".into(),
                eyebrow: "KERNELSU · SUSFS".into(),
                items: vec![
                    SettingItem {
                        key: "ksu.susfs.version".into(),
                        title: "SUSFS Kernel Hook".into(),
                        description: "Detected SUSFS kernel interface version.".into(),
                        control: SettingControl::ReadOnlyBadge {
                            value: "1.5.5".into(),
                            tone: BadgeTone::Success,
                        },
                        availability: SettingAvailability::Available,
                        reboot: RebootRequirement::None,
                    },
                    SettingItem {
                        key: "ksu.susfs.hide_mounts".into(),
                        title: "Hide Mounts".into(),
                        description: "Hide systemless mount entries via SUSFS.".into(),
                        control: SettingControl::Toggle { value: true },
                        availability: SettingAvailability::BootmodeOnly,
                        reboot: RebootRequirement::None,
                    },
                ],
            }],
        };

        let json = serde_json::to_string(&schema).unwrap();
        let decoded: SettingSchema = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, schema);
    }

    #[test]
    fn setting_value_and_apply_result_roundtrip_json() {
        let values = vec![
            SettingValue::Bool(true),
            SettingValue::String("isolated".into()),
            SettingValue::Trigger,
            SettingValue::SecretRotate {
                new_secret: "Ab3456789K".into(),
            },
            SettingValue::AppToggle {
                package_name: "com.example.bank".into(),
                enabled: true,
            },
            SettingValue::AppProfileUpdate {
                package_name: "com.termux".into(),
                uid: 0,
                gid: 0,
                groups: vec![0, 3003],
                capabilities: vec!["CAP_NET_RAW".into()],
                selinux_context: "u:r:su:s0".into(),
                mount_namespace: "inherited".into(),
            },
            SettingValue::KpmAction {
                action: "load".into(),
                path_or_name: "/data/adb/aura/kpm/hide.kpm".into(),
            },
        ];

        for val in values {
            let encoded = serde_json::to_string(&val).unwrap();
            let decoded: SettingValue = serde_json::from_str(&encoded).unwrap();
            assert_eq!(decoded, val);
        }

        let res = SettingApplyResult {
            key: "magisk.zygisk".into(),
            applied: true,
            requires_reboot: true,
            message: "Zygisk enabled".into(),
            updated_schema: None,
        };
        let encoded = serde_json::to_string(&res).unwrap();
        let decoded: SettingApplyResult = serde_json::from_str(&encoded).unwrap();
        assert_eq!(decoded, res);
    }

    #[test]
    fn availability_respects_execution_context() {
        assert!(SettingAvailability::Available.is_interactive_in(ExecutionContext::BootedAndroid));
        assert!(SettingAvailability::Available.is_interactive_in(ExecutionContext::CustomRecovery));

        assert!(
            SettingAvailability::BootmodeOnly.is_interactive_in(ExecutionContext::BootedAndroid)
        );
        assert!(
            SettingAvailability::BootmodeOnly.is_interactive_in(ExecutionContext::LocalhostWebUi)
        );
        assert!(
            SettingAvailability::BootmodeOnly.is_interactive_in(ExecutionContext::DesktopSimulator)
        );
        assert!(
            !SettingAvailability::BootmodeOnly.is_interactive_in(ExecutionContext::CustomRecovery)
        );

        assert!(
            !SettingAvailability::RecoveryOnly.is_interactive_in(ExecutionContext::BootedAndroid)
        );
        assert!(
            SettingAvailability::RecoveryOnly.is_interactive_in(ExecutionContext::CustomRecovery)
        );
    }
}
