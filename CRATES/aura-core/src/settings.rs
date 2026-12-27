//! Platform-independent typed settings schema and root capability models for AURA.
//!
//! Strictly OS-free (`wasm32`-compatible) so `aura-core`, `aura-su`, `aura-cli`,
//! and `aura-wasm` share identical types without conditional compilation.

use serde::{Deserialize, Serialize};

use crate::seamless::{AuditEntrySummary, TrustBarMode};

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
    AuraSu,
    Magisk,
    KernelSu,
    APatch,
    None,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RootVariant {
    AuraSuNative,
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

impl RootCapabilities {
    /// Human-readable name of the active root method (e.g. `"KernelSU-Next"`, `"Magisk"`).
    pub fn display_root_method(&self) -> &'static str {
        match self.variant {
            Some(RootVariant::AuraSuNative) => "AURA-SU",
            Some(RootVariant::KernelSuNext) => "KernelSU-Next",
            Some(RootVariant::SukiSuUltra) => "SukiSU Ultra",
            Some(RootVariant::KernelSuOfficial) => "KernelSU",
            Some(RootVariant::KitsuneMask) => "Kitsune Mask",
            Some(RootVariant::MagiskCanary) => "Magisk Canary",
            Some(RootVariant::MagiskAlpha) => "Magisk Alpha",
            Some(RootVariant::MagiskOfficial) => "Magisk",
            Some(RootVariant::APatch) => "APatch",
            Some(RootVariant::RecoveryOffline) => "Recovery",
            Some(RootVariant::Unrooted) | None => match self.family {
                Some(RootFamily::AuraSu) => "AURA-SU",
                Some(RootFamily::KernelSu) => "KernelSU",
                Some(RootFamily::Magisk) => "Magisk",
                Some(RootFamily::APatch) => "APatch",
                Some(RootFamily::None) | None => "Root",
            },
        }
    }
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

/// Live runtime & daemon control state displayed in the universal `System` tab.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeControlState {
    pub daemon_connected: bool,
    pub daemon_uid: Option<u32>,
    pub daemon_socket: String,
    pub daemon_uptime_secs: u64,
    pub backend_label: String,
    pub bootguard_fail_count: u32,
    pub bootguard_safe_mode: bool,
    pub snapshot_count: usize,
    pub latest_snapshot_id: Option<String>,
    pub webui_enabled: bool,
    pub webui_port: u16,
    pub webui_token_preview: String,
    /// True once AURA is the active sole SU manager (legacy root manager apps replaced).
    #[serde(default)]
    pub aura_su_manager_active: bool,
    /// Zero-Trust Strict Mode (`aura.seamless.strict_mode`): disables Path B RAM Soft-Recovery.
    #[serde(default)]
    pub strict_mode: bool,
    /// Active permanent Trust Bar mode (`ANDROID · 120 HZ` | `RAM-RECOVERY · ISOLATED` | `NATIVE RECOVERY · OFFLINE`).
    #[serde(default)]
    pub trust_mode: TrustBarMode,
    /// True when `/data/adb/aura/seamless.key` is paired with the recovery Ed25519 public key.
    #[serde(default)]
    pub seamless_key_paired: bool,
    /// Monotonic anti-replay nonce counter for signed recovery handoffs.
    #[serde(default)]
    pub seamless_nonce_counter: u64,
    /// Number of typed offline jobs queued in `/metadata/aura/queue.toml`.
    #[serde(default)]
    pub pending_offline_jobs: usize,
    /// Most recent append-only audit entries from `/data/adb/aura/audit.jsonl`.
    #[serde(default)]
    pub recent_audit_entries: Vec<AuditEntrySummary>,
    /// True when running Temporary Root (e.g. `ksud late-load` after userspace boot).
    #[serde(default)]
    pub is_temp_root: bool,
    /// True when `LockedBootloaderGuard` blocks all partition-modifying operations.
    #[serde(default)]
    pub write_guard_active: bool,
    /// True once Zygote `starttime` ticks increased after `late-load` (modules active in Zygote).
    #[serde(default)]
    pub zygote_synced: bool,
    /// Number of soft-reboots performed in the current `boot_id` session.
    #[serde(default)]
    pub soft_reboot_count: u32,
    /// Human-readable reason explaining why the bootloader write guard is active.
    #[serde(default)]
    pub bootloader_lock_reason: Option<String>,
    /// True when an external KernelSU Manager holds `throne_uid` (app-profile ioctl reserved).
    #[serde(default)]
    pub ksu_throne_external: bool,
    /// True when a `ksud` userspace binary is available for live KernelSU toggles & soft-reboot.
    #[serde(default)]
    pub has_ksud: bool,
    /// Active randomized Stealth-Trigger Android package name (`com.<rand8>.<rand6>`).
    #[serde(default)]
    pub trigger_package: Option<String>,
    /// Active randomized Stealth-Trigger abstract socket name (`@<rand12>`).
    #[serde(default)]
    pub trigger_socket: Option<String>,
    /// Active Stealth-Trigger launcher label.
    #[serde(default)]
    pub trigger_label: Option<String>,
    /// True when AURA runs module-free from `/data/adb/aura/`.
    #[serde(default)]
    pub module_free_runtime: bool,
    /// Optional active AURA trust mode badge (`GHOST SESSION` | `AURA VAULT` | `AURA FULL` | `CUSTOM ATTESTATION · DEV`).
    #[serde(default)]
    pub trust_mode_badge: Option<String>,
    /// True when connected to the native `"aura_su_v1"` Generic Netlink kernel interface.
    #[serde(default)]
    pub uapi_connected: bool,
    /// Number of active RCU VFS redirect rules loaded in the kernel.
    #[serde(default)]
    pub uapi_active_vfs_rules: u32,
    /// Number of active per-UID granular capability grants loaded in the kernel.
    #[serde(default)]
    pub uapi_active_grants: u32,
    /// Active AURA release version string (e.g. `"V261250"`). Empty in simulated golden renders.
    #[serde(default)]
    pub aura_version: String,
}

impl Default for RuntimeControlState {
    fn default() -> Self {
        Self {
            daemon_connected: false,
            daemon_uid: None,
            daemon_socket: "/data/adb/aura/aurad.sock".into(),
            daemon_uptime_secs: 0,
            backend_label: "Unknown".into(),
            bootguard_fail_count: 0,
            bootguard_safe_mode: false,
            snapshot_count: 0,
            latest_snapshot_id: None,
            webui_enabled: false,
            webui_port: 8484,
            webui_token_preview: "Not generated (0600 FBE)".into(),
            aura_su_manager_active: false,
            strict_mode: false,
            trust_mode: TrustBarMode::Android120Hz,
            seamless_key_paired: false,
            seamless_nonce_counter: 0,
            pending_offline_jobs: 0,
            recent_audit_entries: Vec::new(),
            is_temp_root: false,
            write_guard_active: false,
            zygote_synced: false,
            soft_reboot_count: 0,
            bootloader_lock_reason: None,
            ksu_throne_external: false,
            has_ksud: false,
            trigger_package: None,
            trigger_socket: None,
            trigger_label: None,
            module_free_runtime: false,
            trust_mode_badge: None,
            uapi_connected: false,
            uapi_active_vfs_rules: 0,
            uapi_active_grants: 0,
            aura_version: crate::aura_build_version().to_string(),
        }
    }
}

impl RuntimeControlState {
    /// Simulated desktop/WASM runtime state for previews and tests.
    ///
    /// Keeps `is_temp_root = false` and `write_guard_active = false` to preserve
    /// all 28 deterministic visual-regression golden hashes.
    pub fn simulated() -> Self {
        Self {
            daemon_connected: true,
            daemon_uid: Some(0),
            daemon_socket: "/data/adb/aura/aurad.sock".into(),
            daemon_uptime_secs: 1482,
            backend_label: "SukiSU Ultra · SUSFS 1.5.5".into(),
            bootguard_fail_count: 0,
            bootguard_safe_mode: false,
            snapshot_count: 2,
            latest_snapshot_id: Some("snap-20261214-01".into()),
            webui_enabled: false,
            webui_port: 8484,
            webui_token_preview: "A9****F2 (0600 FBE)".into(),
            aura_su_manager_active: true,
            strict_mode: false,
            trust_mode: TrustBarMode::Android120Hz,
            seamless_key_paired: true,
            seamless_nonce_counter: 4,
            pending_offline_jobs: 0,
            recent_audit_entries: vec![
                AuditEntrySummary {
                    timestamp_s: 1_766_188_200,
                    event: "handoff_key_verified".into(),
                    tier: "live_ab".into(),
                    outcome: "ok".into(),
                    detail: "Ed25519 seamless.pub pinned".into(),
                },
                AuditEntrySummary {
                    timestamp_s: 1_766_188_420,
                    event: "strict_mode_policy".into(),
                    tier: "live_ab".into(),
                    outcome: "ok".into(),
                    detail: "strict_mode=false (Path B enabled)".into(),
                },
            ],
            is_temp_root: false,
            write_guard_active: false,
            zygote_synced: false,
            soft_reboot_count: 0,
            bootloader_lock_reason: None,
            ksu_throne_external: false,
            has_ksud: true,
            trigger_package: Some("com.qxzmplka.vbnrty".into()),
            trigger_socket: Some("k9m2x7p4q1w8".into()),
            trigger_label: Some("AURA".into()),
            module_free_runtime: true,
            trust_mode_badge: None,
            uapi_connected: false,
            uapi_active_vfs_rules: 0,
            uapi_active_grants: 0,
            aura_version: String::new(),
        }
    }

    /// Simulated Temporary-Root Locked-Bootloader preset (Poco F8 Ultra / HyperOS 4).
    pub fn simulated_temp_root_locked_bl() -> Self {
        Self {
            backend_label: "KernelSU LKM (late-load) · android16-6.12-4k".into(),
            strict_mode: true,
            trust_mode: TrustBarMode::TempRootLockedBl,
            is_temp_root: true,
            write_guard_active: true,
            zygote_synced: false,
            soft_reboot_count: 0,
            bootloader_lock_reason: Some(
                "AVB locked (ro.boot.flash.locked=1 / green); partition writes blocked".into(),
            ),
            ksu_throne_external: true,
            has_ksud: true,
            ..Self::simulated()
        }
    }
}

impl SettingSchema {
    /// Simulated desktop/WASM schema showcasing dynamic Root controls across all control kinds.
    pub fn simulated_demo() -> Self {
        Self {
            schema_version: SETTINGS_SCHEMA_VERSION,
            context: ExecutionContext::DesktopSimulator,
            capabilities: RootCapabilities {
                family: Some(RootFamily::KernelSu),
                variant: Some(RootVariant::SukiSuUltra),
                version_name: "v1.0.5-gki".into(),
                version_code: 10500,
                supports_default_unmount: true,
                supports_app_profiles: true,
                supports_metamodule_mount_mode: true,
                susfs_detected: true,
                susfs_version: Some("1.5.5".into()),
                supports_superkey: false,
                supports_kpm: false,
                supports_apatch_exclude: false,
                supports_live_boot_patch: true,
                supports_ab_inactive_slot: true,
                kmi_string: Some("android14-6.1".into()),
                is_gki2: true,
                ..RootCapabilities::default()
            },
            pending_reboot: false,
            groups: vec![
                SettingGroup {
                    id: "root.core".into(),
                    title: "KernelSU & App Profiles".into(),
                    eyebrow: "SUKISU ULTRA · SUSFS".into(),
                    items: vec![
                        SettingItem {
                            key: "ksu.default_unmount".into(),
                            title: "Default Module Unmount".into(),
                            description:
                                "Automatically unmount systemless overlays for non-root apps."
                                    .into(),
                            control: SettingControl::Toggle { value: true },
                            availability: SettingAvailability::BootmodeOnly,
                            reboot: RebootRequirement::None,
                        },
                        SettingItem {
                            key: "ksu.mount_mode".into(),
                            title: "Overlay Mount Mode".into(),
                            description:
                                "Choose kernel OverlayFS, MagicMount, or Metamodule strategy."
                                    .into(),
                            control: SettingControl::Select {
                                value: "overlayfs".into(),
                                options: vec![
                                    SelectOption {
                                        id: "overlayfs".into(),
                                        label: "OverlayFS".into(),
                                        description: Some("Native kernel overlayfs".into()),
                                    },
                                    SelectOption {
                                        id: "magic_mount".into(),
                                        label: "MagicMount".into(),
                                        description: Some("Bind-mount fallback".into()),
                                    },
                                    SelectOption {
                                        id: "metamodule".into(),
                                        label: "Metamodule".into(),
                                        description: Some("Delegated mount module".into()),
                                    },
                                ],
                            },
                            availability: SettingAvailability::BootmodeOnly,
                            reboot: RebootRequirement::Recommended,
                        },
                        SettingItem {
                            key: "ksu.app_profiles".into(),
                            title: "Superuser App Profiles".into(),
                            description:
                                "Grant root or customize UID/GID/SELinux profiles per app.".into(),
                            control: SettingControl::AppList {
                                mode: AppListMode::KernelSuAppProfiles,
                                selected_count: 1,
                                entries: vec![
                                    AppEntry {
                                        package_name: "com.termux".into(),
                                        uid: 10241,
                                        label: "Termux".into(),
                                        is_system: false,
                                        selected: true,
                                        profile_summary: Some("uid=0 gid=0 · u:r:su:s0".into()),
                                    },
                                    AppEntry {
                                        package_name: "org.fdroid.fdroid".into(),
                                        uid: 10255,
                                        label: "F-Droid".into(),
                                        is_system: false,
                                        selected: false,
                                        profile_summary: None,
                                    },
                                ],
                            },
                            availability: SettingAvailability::BootmodeOnly,
                            reboot: RebootRequirement::None,
                        },
                        SettingItem {
                            key: "apatch.superkey".into(),
                            title: "FBE Guarded Secret Preview".into(),
                            description: "Demonstrates 0600 FBE masked secret rotation controls."
                                .into(),
                            control: SettingControl::Secret {
                                configured: true,
                                masked_preview: "Ab****9K (0600 FBE)".into(),
                                allow_generate: true,
                            },
                            availability: SettingAvailability::Available,
                            reboot: RebootRequirement::None,
                        },
                    ],
                },
                SettingGroup {
                    id: "root.susfs".into(),
                    title: "SUSFS Kernel Stealth".into(),
                    eyebrow: "KERNELSU · SUSFS 1.5.5".into(),
                    items: vec![
                        SettingItem {
                            key: "ksu.susfs.version".into(),
                            title: "SUSFS Kernel Hook".into(),
                            description: "Detected SUSFS kernel interface version.".into(),
                            control: SettingControl::ReadOnlyBadge {
                                value: "1.5.5 ACTIVE".into(),
                                tone: BadgeTone::Success,
                            },
                            availability: SettingAvailability::Available,
                            reboot: RebootRequirement::None,
                        },
                        SettingItem {
                            key: "ksu.susfs.hide_mounts".into(),
                            title: "Hide Systemless Mounts".into(),
                            description:
                                "Hide mount entries from /proc/mounts and /proc/mountinfo.".into(),
                            control: SettingControl::Toggle { value: true },
                            availability: SettingAvailability::BootmodeOnly,
                            reboot: RebootRequirement::None,
                        },
                    ],
                },
                SettingGroup {
                    id: "root.boot_patch".into(),
                    title: "Boot Image Patcher & Slot".into(),
                    eyebrow: "PARTITION DISPATCH".into(),
                    items: vec![
                        SettingItem {
                            key: "root.slot.active".into(),
                            title: "Active A/B Slot".into(),
                            description: "Current boot slot resolved from kernel cmdline.".into(),
                            control: SettingControl::ReadOnlyBadge {
                                value: "_a".into(),
                                tone: BadgeTone::Info,
                            },
                            availability: SettingAvailability::Available,
                            reboot: RebootRequirement::None,
                        },
                        SettingItem {
                            key: "root.kmi".into(),
                            title: "Authoritative KMI".into(),
                            description: "Kernel Module Interface extracted from boot partition."
                                .into(),
                            control: SettingControl::ReadOnlyBadge {
                                value: "android14-6.1 (GKI 2.0)".into(),
                                tone: BadgeTone::Success,
                            },
                            availability: SettingAvailability::Available,
                            reboot: RebootRequirement::None,
                        },
                        SettingItem {
                            key: "root.boot_patch.launch".into(),
                            title: "Patch Inactive OTA Slot".into(),
                            description:
                                "Stage root & AURA bootstrap on inactive slot before reboot.".into(),
                            control: SettingControl::Action {
                                button_label: "Inspect & Patch Slot".into(),
                                destructive: false,
                                confirm_prompt: Some(
                                    "Inspect boot target and prepare inactive slot patch?".into(),
                                ),
                            },
                            availability: SettingAvailability::Available,
                            reboot: RebootRequirement::Required,
                        },
                        SettingItem {
                            key: "root.install.execute".into(),
                            title: "Install / Flash Root via AURA".into(),
                            description:
                                "Patch boot image, embed AURA runtime, install AURA Launcher Icon & replace other root manager apps.".into(),
                            control: SettingControl::Action {
                                button_label: "Install Root & Activate AURA".into(),
                                destructive: true,
                                confirm_prompt: Some(
                                    "Patch boot image, place AURA Launcher Icon, and replace other root manager apps?".into(),
                                ),
                            },
                            availability: SettingAvailability::Available,
                            reboot: RebootRequirement::Required,
                        },
                    ],
                },
                SettingGroup {
                    id: "root.manager_takeover".into(),
                    title: "Standalone Root Manager & Launcher".into(),
                    eyebrow: "AURA MANAGER TAKEOVER".into(),
                    items: vec![
                        SettingItem {
                            key: "aura.takeover.status".into(),
                            title: "AURA Manager Status".into(),
                            description:
                                "Shows whether AURA runs as companion or sole root manager with Launcher Icon.".into(),
                            control: SettingControl::ReadOnlyBadge {
                                value: "Companion Mode (No Launcher Icon)".into(),
                                tone: BadgeTone::Neutral,
                            },
                            availability: SettingAvailability::Available,
                            reboot: RebootRequirement::None,
                        },
                        SettingItem {
                            key: "aura.takeover.replace_managers".into(),
                            title: "Replace Android Root Manager Apps".into(),
                            description:
                                "Uninstalls Magisk/KernelSU/Next/SukiSU/APatch apps, verifies aurad, and installs the AURA Launcher Icon.".into(),
                            control: SettingControl::Action {
                                button_label: "Replace Root Apps & Add Icon".into(),
                                destructive: true,
                                confirm_prompt: Some(
                                    "Uninstall all other root manager apps (Magisk/KSU/APatch) and install the AURA Launcher Icon?".into(),
                                ),
                            },
                            availability: SettingAvailability::BootmodeOnly,
                            reboot: RebootRequirement::Recommended,
                        },
                    ],
                },
            ],
        }
    }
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
