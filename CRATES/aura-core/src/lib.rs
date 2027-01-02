//! AURA Core — Platform-independent pure-Rust UI engine adhering strictly to the IBM Design Language.
//!
//! Inspired by amarullz's AROMA Installer. Clean-room Rust implementation (MIT OR Apache-2.0).

pub mod app;
pub mod audio;
pub mod automation;
pub mod blackbox;
pub mod capability;
pub mod cloud_backup;
pub mod command_palette;
pub mod damage;
pub mod desk_instrument;
pub mod dios_ipc;
pub mod display_list;
pub mod dna;
pub mod files_ui;
pub mod ghost;
pub mod grants_ui;
pub mod haptics;
pub mod i18n;
pub mod icons;
pub mod input;
pub mod installer;
pub mod kinetic_bg;
pub mod layout;
pub mod linux_ui;
pub mod motion;
pub mod nav;
pub mod onboarding;
pub mod options;
pub mod osk;
pub mod registry;
pub mod renderer;
pub mod renderer_root_su;
pub mod renderer_su_prompt;
pub mod resolver;
pub mod schema;
pub mod seamless;
pub mod sentinel;
pub mod settings;
pub mod setup_wizard;
pub mod su_prompt_ui;
pub mod suite_ui;
pub mod telemetry;
pub mod terminal_ui;
pub mod theme;
pub mod tiles;
pub mod tune_ui;
pub mod typography;
pub mod vault_ui;
pub mod wifi_ui;
pub mod wizard;

pub use app::{
    AuraApp, AvailableUpdateInfo, FrameOutcome, NavTab, PostOtaBootStatus, PostOtaPromptState,
    UiAction,
};
pub use audio::{AudioSettings, SAMPLE_RATE, SoundCategory, SoundCue, synthesize_cue_pcm16_le};
pub use automation::{
    AutomationAction, AutomationConfig, AutomationRule, AutomationTrigger,
    MAX_AUTOMATION_CHAIN_DEPTH,
};
pub use blackbox::{
    CrashTimeline, TimelineEvent, build_crash_timeline, format_bug_report_markdown, scrub_privacy,
};
pub use capability::{
    CapabilityAvailability, CapabilityId, CapabilityReasonBadge, SessionCapabilities,
    capability_for_setting_key, evaluate_capability, route_capabilities, route_is_limited,
};
pub use cloud_backup::{
    BackupUiMode, BackupWizardStep, CloudBackupPreset, CloudBackupUiState, DiscoveredBackupSummary,
    FilesSubtab,
};
pub use command_palette::{
    CommandPaletteState, PaletteAction, PaletteItem, QUICK_FILTER_CHIPS, build_command_catalog,
    fuzzy_score, search_commands,
};
pub use damage::{
    DEFAULT_TILE_SIZE, DamageRect, DamageTracker, FrameBudgetTelemetry, TRIPLE_BUFFER_HISTORY,
};
pub use desk_instrument::{
    DEFAULT_IDLE_TIMEOUT_SECS, DEFAULT_RING_CAPACITY, DeskInstrumentState, DeskLayout, DeskSample,
    DeskTriggerMode, ScreensaverStyle, TelemetryRingBuffer, compute_night_dim_factor,
    compute_pixel_shift, compute_watt_scale_max, format_net_rate, format_watt_status,
};
pub use dios_ipc::{
    DIOS_THEME_TOML_PATH, DiosAuthError, DiosDisplayPolicy, DiosHwCapabilities, DiosPowerPolicy,
    DiosRecoveryHandoffRequest, DiosThemeConfig,
};
pub use display_list::{DisplayList, TerminalGridSpan, encode_terminal_grid_rows};
pub use dna::{
    AuraDnaLockfile, DnaDiff, DnaModuleRef, build_restore_plan, decode_dna_qr_payload,
    diff_dna_states, encode_dna_qr_payload,
};
pub use files_ui::{FileEntryUi, FilePreviewUi, FilesUiState, FilesWorld};
pub use ghost::{FindingSeverity, GhostAuditReport, GhostFinding, map_remediation};
pub use grants_ui::{
    DEFAULT_ONESHOT_TTL_SECS, GRANT_FLAG_LANDLOCK_ENFORCE, GRANT_FLAG_LEGACY_SU_SHIM,
    GRANT_ROLE_FULL_ROOT, GRANT_ROLE_NETWORK_GUARD, GRANT_ROLE_ONE_SHOT, GRANT_ROLE_SYSFS_HARDWARE,
    GrantAppEntry, GrantFilterMode, GrantsUiState, PendingHwGateGrant, RootSubtab,
    role_badge_label,
};
pub use haptics::{HapticCategory, HapticCue, HapticPulse, HapticSettings, HapticStrength};
pub use i18n::{Language, Strings};
pub use icons::CarbonIcon;
pub use input::{InputEvent, KeyCode, RemoteCommand};
pub use installer::{CheckStatus, InstallerSession, InstallerStep, PreflightCheck};
pub use kinetic_bg::{KineticCanvas, KineticImpulse};
pub use layout::{NavPlacement, Rect, Rotation, ShellMetrics, ViewportClass};
pub use linux_ui::{LinuxProbeRowUi, LinuxProfileUi, LinuxUiState};
pub use motion::{IbmCurve, KineticScroll, SplashState, TouchPulse, Tween, stagger_progress};
pub use nav::{NavAnimationMode, NavGroup, NavTransitionEngine, SideNavState, TransitionFrame};
pub use onboarding::{OnboardingPreferences, OnboardingState, OnboardingStep, WorkspaceProfile};
pub use options::{AURA_OPTIONS_SCHEMA_VERSION, AuraOptions};
pub use osk::{OskKey, OskLayer, OskShift, OskState, OskTarget, osk_panel_rect};
pub use registry::{
    EMBEDDED_REGISTRY_TSV, EMBEDDED_STARTER_CATALOG_JSON, HubProject, ONLINE_HUB_TSV_URL,
    StarterCatalogItem, default_hub_projects, default_starter_catalog,
    is_excluded_runtime_self_entry, parse_registry_tsv, parse_starter_catalog_json,
};
pub use renderer::{render_shell, render_shell_to_display_list};
pub use resolver::{
    DeviceStorageState, InstallStrategy, PartitionBudget, PartitionFsKind, ResolutionReport,
    apply_selection_change, detect_dependency_cycles, resolve_plan,
};
pub use schema::{
    AudioDefault, CatalogConfig, CompatRequirements, DeliveryMode, InstallTarget, PackageKind,
    PageKind, PartitionSpaceGuard, SchemaError, UiMode, WizardItem, WizardManifest, WizardPage,
};
pub use seamless::{
    AuditEntrySummary, DEFAULT_MICRO_DIP_MS, HANDOVER_BUDGET_MS, KineticCheckpoint,
    KineticCurtainPhase, KineticCurtainState, SeamlessOperation, SeamlessPolicy, SeamlessTier,
    TrustBarMode,
};
pub use sentinel::{
    BypassMode, DuressBootConfig, FirewallPolicy, UidFirewallRule, UsbLockdownState,
    evaluate_bypass_hysteresis, generate_iptables_rules, generate_nftables_rules,
};
pub use settings::{
    AppEntry, AppListMode, BadgeTone, ExecutionContext, KpmModuleInfo, RebootRequirement,
    RootCapabilities, RootFamily, RootVariant, RuntimeControlState, SETTINGS_SCHEMA_VERSION,
    SelectOption, SettingApplyResult, SettingAvailability, SettingControl, SettingGroup,
    SettingItem, SettingSchema, SettingValue,
};
pub use setup_wizard::{
    SETUP_TRIGGER_LABELS, SetupGateStatus, SetupInstallMode, SetupPayloadSource, SetupRootChoice,
    SetupStep, SetupWizardPlan, SetupWizardState,
};
pub use su_prompt_ui::{
    MissedSuPromptUi, PendingSuPromptUi, SuPromptDecisionUi, SuPromptModeUi, SuPromptUiState,
};
pub use suite_ui::{
    AutomationUiState, RecoveryDestructiveOp, RecoveryToolsUiState, RecoveryZipItemUi,
    SecurityHwUiState, SlotsStorageUiState,
};
pub use telemetry::{DeviceTelemetry, DownloadArtifact, InstalledModule};
pub use terminal_ui::{TermRowUi, TermSpanUi, TerminalUiState, extra_key_bytes};
pub use theme::{Palette, Rgba, ThemeId, ibm};
pub use tiles::TileExpandState;
pub use tune_ui::{TuneProfileUi, TuneUiState, TuneUiStatus, cycle_optional_profile};
pub use typography::{FontFace, embedded_font_bytes};
pub use vault_ui::{VaultKeyMode, VaultOtaStage, VaultUiState, VaultWizardStep};
pub use wifi_ui::{RecoveryWifiUiState, WifiNetworkUi, WifiSecurityUi, WifiUiStatus};
pub use wizard::{
    DiosGappsModuleUi, DiosGappsPreset, DiosHubCard, DiosInstallMode, DiosLaunchPath,
    DiosSetupState, DiosStep, DiosSuMode,
};

/// Returns the compile-time AURA release tag (`AURA_RELEASE_TAG`, e.g. `"V261250"`)
/// or falls back to `CARGO_PKG_VERSION` for local dev builds.
pub fn aura_build_version() -> &'static str {
    match option_env!("AURA_RELEASE_TAG") {
        Some(tag) if !tag.is_empty() => tag,
        _ => env!("CARGO_PKG_VERSION"),
    }
}

/// Formats an AURA version string cleanly (`"V261250"` stays `"V261250"`, `"0.1.0"` becomes `"v0.1.0"`).
pub fn format_aura_version(ver: &str) -> String {
    let clean = ver.trim();
    if clean.is_empty() {
        return aura_build_version().to_string();
    }
    if clean.starts_with('V') || clean.starts_with('v') {
        clean.to_string()
    } else {
        format!("v{clean}")
    }
}
