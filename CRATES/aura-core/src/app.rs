use std::collections::BTreeMap;

use crate::audio::{AudioSettings, SoundCategory, SoundCue};
use crate::capability::{
    CapabilityAvailability, CapabilityId, CapabilityReasonBadge, SessionCapabilities,
    capability_for_setting_key, evaluate_capability,
};
use crate::cloud_backup::{BackupUiMode, CloudBackupPreset, CloudBackupUiState, FilesSubtab};
use crate::command_palette::{CommandPaletteState, PaletteAction, search_commands};
use crate::display_list::DisplayList;
use crate::files_ui::{FilesUiState, FilesWorld};
use crate::grants_ui::{
    GRANT_FLAG_LEGACY_SU_SHIM, GRANT_ROLE_FULL_ROOT, GRANT_ROLE_ONE_SHOT, GrantFilterMode,
    GrantsUiState, PendingHwGateGrant, RootSubtab,
};
use crate::haptics::{HapticCategory, HapticCue, HapticPulse, HapticSettings, HapticStrength};
use crate::i18n::{Language, Strings};
use crate::input::{InputEvent, KeyCode};
use crate::installer::{InstallerSession, InstallerStep};
use crate::kinetic_bg::KineticCanvas;
use crate::layout::{NavPlacement, Rect, Rotation, ShellMetrics};
use crate::linux_ui::LinuxUiState;
use crate::motion::{IbmCurve, KineticScroll, SplashState, TouchPulse, Tween};
use crate::nav::{NavAnimationMode, NavGroup, NavTransitionEngine, SideNavState};
use crate::onboarding::{OnboardingState, WorkspaceProfile};
use crate::options::AuraOptions;
use crate::osk::{OskKey, OskState, OskTarget};
use crate::registry::{
    HubProject, StarterCatalogItem, default_hub_projects, default_starter_catalog,
};
use crate::renderer::render_shell_to_display_list;
use crate::resolver::{DeviceStorageState, InstallStrategy};
use crate::schema::{AudioDefault, PackageKind, UiMode, WizardManifest};
use crate::seamless::{
    AuditEntrySummary, KineticCheckpoint, KineticCurtainPhase, KineticCurtainState, SeamlessPolicy,
    SeamlessTier, TrustBarMode,
};
use crate::settings::{
    ExecutionContext, RebootRequirement, RuntimeControlState, SettingApplyResult, SettingControl,
    SettingSchema, SettingValue,
};
use crate::setup_wizard::{
    SetupInstallMode, SetupRootChoice, SetupStep, SetupWizardPlan, SetupWizardState,
};
use crate::su_prompt_ui::{SuPromptDecisionUi, SuPromptModeUi, SuPromptUiState};
use crate::suite_ui::{
    AutomationUiState, RecoveryDestructiveOp, RecoveryToolsUiState, SecurityHwUiState,
    SlotsStorageUiState,
};
use crate::telemetry::DeviceTelemetry;
use crate::terminal_ui::{TerminalUiState, extra_key_bytes};
use crate::theme::{Palette, ThemeId, ibm};
use crate::tiles::TileExpandState;
use crate::tune_ui::{TuneProfileUi, TuneUiState, cycle_optional_profile};
use crate::vault_ui::VaultUiState;
use crate::wifi_ui::{RecoveryWifiUiState, WifiSecurityUi, WifiUiStatus};
use crate::wizard::{
    DiosGappsPreset, DiosHubCard, DiosInstallMode, DiosLaunchPath, DiosSetupState, DiosStep,
    DiosSuMode,
};
use tiny_skia::Pixmap;

/// Primary navigation routes inside AURA's grouped IBM Carbon SideNav shell.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum NavTab {
    #[default]
    Overview,
    Rescue,
    Root,
    Modules,
    Terminal,
    Linux,
    Files,
    DeskInstrument,
    SlotsAndStorage,
    RecoveryAndSeamless,
    SecurityAndHardware,
    System,
}

impl NavTab {
    /// All routes in grouped SideNav order (`System` pinned at the bottom).
    pub const ALL: [NavTab; 12] = [
        NavTab::Overview,
        NavTab::Rescue,
        NavTab::Root,
        NavTab::Modules,
        NavTab::Terminal,
        NavTab::Linux,
        NavTab::Files,
        NavTab::DeskInstrument,
        NavTab::SlotsAndStorage,
        NavTab::RecoveryAndSeamless,
        NavTab::SecurityAndHardware,
        NavTab::System,
    ];

    /// The five foundational screens preserved pixel-identically.
    pub const CORE_FIVE: [NavTab; 5] = [
        NavTab::Overview,
        NavTab::Root,
        NavTab::Modules,
        NavTab::Rescue,
        NavTab::System,
    ];

    /// All 12 AURA routes enabled in the UI.
    /// Secondary workstation routes live behind `[+] More` by default under
    /// `WorkspaceProfile::RootEssentials` and can be surfaced via `System -> Workspace Profile`.
    pub const ENABLED: [NavTab; 12] = Self::ALL;

    pub const fn is_enabled_in_ui(self) -> bool {
        true
    }

    pub fn index(self) -> usize {
        match self {
            NavTab::Overview => 0,
            NavTab::Rescue => 1,
            NavTab::Root => 2,
            NavTab::Modules => 3,
            NavTab::Terminal => 4,
            NavTab::Linux => 5,
            NavTab::Files => 6,
            NavTab::DeskInstrument => 7,
            NavTab::SlotsAndStorage => 8,
            NavTab::RecoveryAndSeamless => 9,
            NavTab::SecurityAndHardware => 10,
            NavTab::System => 11,
        }
    }

    pub fn from_index(i: usize) -> Self {
        Self::ALL[i % Self::ALL.len()]
    }

    /// Returns the SideNav section group (`None` for the bottom-pinned `System` route).
    pub fn group(self) -> Option<NavGroup> {
        match self {
            NavTab::Overview | NavTab::Rescue => Some(NavGroup::Core),
            NavTab::Root | NavTab::Modules => Some(NavGroup::AndroidRoot),
            NavTab::Terminal | NavTab::Linux | NavTab::Files | NavTab::DeskInstrument => {
                Some(NavGroup::RuntimeWorkspace)
            }
            NavTab::SlotsAndStorage | NavTab::RecoveryAndSeamless | NavTab::SecurityAndHardware => {
                Some(NavGroup::SystemLowLevel)
            }
            NavTab::System => None,
        }
    }
}

/// Interactive action bound to a rendered IBM Carbon hit region.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InstallerSection {
    LocalPackages,
    OnlineHub,
    Templates,
}

#[derive(Debug, Clone, PartialEq)]
pub enum UiAction {
    SelectTab(NavTab),
    ToggleSideNav,
    CloseSideNav,
    SetNavAnimation(NavAnimationMode),
    CycleTheme,
    SetTheme(ThemeId),
    CycleRotation,
    SetRotation(Rotation),
    SetScale(f32),
    SetLanguage(Language),
    SetKineticBg(bool),
    ToggleShowcase,
    NextKineticChapter,
    SetScreensaverEnabled(bool),
    SetScreensaverTimeout(f32),
    SetScreensaverStyle(crate::desk_instrument::ScreensaverStyle),
    PreviewScreensaver,
    ToggleSoundCategory(SoundCategory),
    ToggleHapticCategory(HapticCategory),
    SetHapticStrength(HapticStrength),
    SelectModule(usize),
    ToggleModule(usize),
    OpenTemplate(PackageKind),
    OpenZipPackage(usize),
    ToggleInstallerSection(InstallerSection),
    RefreshOnlineHub,
    InstallHubProject(usize),
    LaunchDiosHubInstall,
    InstallerClose,
    InstallerNext,
    InstallerBack,
    InstallerToggleDryRun,
    InstallerToggleOption(usize),
    InstallerStart,
    InstallerSetStrategy(InstallStrategy),
    InstallerOpenSuperResize,
    ApplySetting {
        key: String,
        value: SettingValue,
    },
    ToggleAppListExpanded(String),
    RequestConfirmSettingAction {
        key: String,
        title: String,
        prompt: String,
    },
    CancelConfirmSettingAction,
    ConfirmSettingAction,
    ToggleWebUi,
    RotateWebUiToken,
    ToggleStrictMode,
    PreviewKineticCurtain(SeamlessTier),
    AbortKineticCurtain,
    CycleDeskLayout,
    ToggleDreamServiceBypass,
    SetSlotsSubtab(usize),
    ReplaySplash,
    RequestExit,
    CancelExit,
    ConfirmExit,
    CancelSuManagerTakeover,
    ConfirmSuManagerTakeover,
    OpenOnboarding,
    OnboardingNext,
    OnboardingBack,
    OnboardingSkip,
    OnboardingFinish,
    SetWorkspaceProfile(WorkspaceProfile),
    ToggleSideNavMore,
    ToggleCommandPalette,
    CloseCommandPalette,
    PaletteSetQuery(String),
    PaletteExecute(PaletteAction),
    CheckSelfUpdate,
    ApplySelfUpdate,
    PostOtaRestartUi,
    PostOtaRebootSystem,
    PostOtaRebootRecovery,
    PostOtaDismiss,
    OpenCloudBackup,
    SetFilesSubtab(FilesSubtab),
    SetRootSubtab(RootSubtab),
    GrantsSetFilter(GrantFilterMode),
    GrantsCycleFilter,
    GrantsSelectUid(u32),
    GrantsSetRole {
        uid: u32,
        role_bit: u32,
    },
    GrantsToggleSuShim(u32),
    GrantsRevoke(u32),
    GrantsConfirmHwGate,
    GrantsCancelHwGate,
    GrantsRefresh,
    TuneSelectProfile(TuneProfileUi),
    TuneToggleAutoSwitch,
    VaultToggleKeyMode,
    VaultRunPrelockCheck,
    VaultSelectStep(u8),
    VaultTogglePassphraseFocus,
    VaultTogglePassphraseReveal,
    VaultGenerateKey,
    VaultDryRunFlash,
    VaultDryRunRestore,
    VaultRebootUnlocked,
    VaultRefreshState,
    VaultReimportKey,
    PaletteOpenOsk,
    OskKey(OskKey),
    OskDismiss,
    OskNoop,
    WifiScan,
    WifiSelectNetwork(usize),
    WifiTogglePasswordFocus,
    WifiTogglePasswordReveal,
    WifiConnect,
    WifiContinueOffline,
    DiosNext,
    DiosBack,
    DiosClose,
    DiosSetInstallMode(DiosInstallMode),
    DiosSetSuMode(DiosSuMode),
    DiosToggleAnchor,
    DiosSetGappsPreset(DiosGappsPreset),
    DiosToggleGappsModule(usize),
    DiosConfirmHwKey,
    DiosStartFlash,
    TuneCycleAppProfile(String),
    TuneRefresh,
    SetBackupUiMode(BackupUiMode),
    BackupWizardNext,
    BackupWizardPrev,
    SetBackupPreset(CloudBackupPreset),
    ToggleBackupHybridMode,
    ToggleBackupEncrypt,
    ToggleBackupBypassCharging,
    StartCloudBackup,
    ResumeCloudBackup,
    VerifyCloudBackup,
    RefreshCloudBackups,
    SelectRestoreBackup(usize),
    ToggleRestoreDna,
    ToggleRestoreAppData,
    StartCloudRestore,
    TriggerSoftReboot,
    TriggerColdReboot,
    SetupNext,
    SetupBack,
    SetupSetInstallMode(SetupInstallMode),
    SetupSetRootChoice(SetupRootChoice),
    SetupToggleRandomPkg,
    SetupCycleTriggerLabel,
    SetupToggleSelfHeal,
    SetupToggleSystemApp,
    SetupExecute,
    SetupLaunchSuite,
    ReRandomizeTrigger,
    DisabledCapabilityTap {
        capability: CapabilityId,
        control_label: String,
    },
    TermSpawnOrAttach,
    TermExtraKey(String),
    TermToggleCtrl,
    TermToggleAlt,
    TermToggleIme,
    TermQuickCmd(String),
    TermKill,
    FilesSelectWorld(FilesWorld),
    FilesOpenEntry(usize),
    FilesGoUp,
    FilesClosePreview,
    FilesCopySelected,
    FilesPaste,
    FilesDeleteSelected,
    FilesToggleOneTapServer,
    FilesRefresh,
    LinuxRunProbe,
    LinuxSelectProfile(usize),
    LinuxInstallProfile(String),
    LinuxStartProfile(String),
    LinuxStopProfile(String),
    LinuxOpenInTerminal(String),
    SentinelRefresh,
    SentinelToggleBypass,
    SentinelApplyFirewall,
    SentinelToggleUsbLockdown,
    GhostRunScan,
    SlotsRefresh,
    DnaRunExport,
    SuperRunInspect,
    BlackboxRefresh,
    RecoveryToolsRefresh,
    RecoveryOpenFbePin,
    RecoveryToggleFbePinReveal,
    RecoverySubmitFbePin,
    RecoveryWipeCache,
    RecoveryWipeDalvik,
    RecoveryRequestDestructive(RecoveryDestructiveOp),
    RecoveryConfirmDestructive,
    RecoveryCancelDestructive,
    RecoveryScanZips,
    RecoverySelectZip(usize),
    RecoveryFlashSelectedZip,
    AutomationReload,
    SetSuPromptMode(SuPromptModeUi),
    SubmitSuPromptDecision {
        request_id: u64,
        decision: SuPromptDecisionUi,
    },
    ToggleTileExpand(String),
    DrillDown {
        tab: NavTab,
        root_subtab: Option<RootSubtab>,
        slots_subtab: Option<usize>,
        files_subtab: Option<FilesSubtab>,
    },
}

/// Side-effect emitted to the platform runtime loop after handling input or a frame tick.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FrameOutcome {
    Idle,
    Redraw,
    RotationChanged(Rotation),
    ModuleToggled {
        id: String,
        enabled: bool,
    },
    VolumeChanged(u32),
    OpenZipPackage(String),
    RefreshOnlineHub,
    DownloadHubProject(HubProject),
    PrepareDiosHubInstall(Box<DiosHubCard>),
    ExecuteLiveInstall {
        zip_path: String,
        manifest: Box<WizardManifest>,
        props: Vec<String>,
        dirs: Vec<String>,
        strategy: InstallStrategy,
        selected_ids: Vec<String>,
        replaces_aosp: Vec<String>,
    },
    ApplyRootSetting {
        key: String,
        value: SettingValue,
    },
    RestoreSnapshot {
        snapshot_id: String,
    },
    WebUiControl {
        action: String,
        port: Option<u16>,
    },
    SetStrictMode(bool),
    SeamlessEscalate {
        target: SeamlessTier,
        checkpoint: KineticCheckpoint,
    },
    CaptureScreenshot,
    HardwareKillSwitch,
    CheckSelfUpdate,
    ApplySelfUpdate,
    RelaunchUi,
    StartCloudBackup,
    ResumeCloudBackup,
    VerifyCloudBackup,
    RefreshCloudBackups,
    StartCloudRestore,
    TriggerSoftReboot {
        reason: String,
        require_preserve_root: bool,
    },
    TriggerColdReboot {
        reason: String,
    },
    ExecuteSetupWizard(SetupWizardPlan),
    ReRandomizeTrigger {
        label: Option<String>,
    },
    UapiSetGrant {
        uid: u32,
        package_name: String,
        roles: u32,
        flags: u32,
        ttl_secs: u32,
        hardware_gate_confirmed: bool,
    },
    UapiRevokeGrant {
        uid: u32,
    },
    RefreshGrants,
    TuneApplyProfile(TuneProfileUi),
    TuneSetAutoSwitch(bool),
    TuneSetAppProfile {
        package_name: String,
        profile: Option<TuneProfileUi>,
    },
    RefreshTune,
    TermSpawn {
        session_id: String,
        cols: u16,
        rows: u16,
        init_cmd: Option<String>,
    },
    TermWrite {
        session_id: String,
        data: Vec<u8>,
    },
    TermKill {
        session_id: String,
    },
    TermToggleIme(bool),
    WifiScan,
    WifiConnect {
        ssid: String,
        password: String,
        security: WifiSecurityUi,
    },
    WifiContinueOffline,
    StartDiosFlash,
    FsList {
        uri: String,
    },
    FsInspect {
        uri: String,
    },
    FsCopy {
        src_uri: String,
        dst_uri: String,
    },
    FsDelete {
        uri: String,
    },
    FsServerToggle {
        enable: bool,
    },
    LinuxProbe,
    LinuxInstallProfile {
        profile_id: String,
    },
    LinuxStartInstance {
        profile_id: String,
    },
    LinuxStopInstance {
        profile_id: String,
    },
    SentinelRefresh,
    SentinelToggleBypass {
        enable: bool,
    },
    SentinelApplyFirewall,
    SentinelToggleUsbLockdown {
        lock: bool,
    },
    GhostScan,
    SlotsRefresh,
    DnaExport,
    SuperInspect,
    BlackboxRead,
    RecoveryToolsProbe,
    RecoveryDecryptFbe(String),
    RecoveryWipeCache,
    RecoveryWipeDalvik,
    RecoveryFactoryReset,
    RecoveryFormatData,
    RecoveryScanZips,
    RecoveryFlashZip(String),
    AutomationReload,
    VaultPrelockCheck,
    VaultGenerateKey(String),
    VaultDryRunFlash(String),
    VaultDryRunRestore,
    VaultRebootUnlocked,
    VaultRefreshState,
    VaultReimportKey,
    SetDreamServiceBypass(bool),
    SetSuPromptMode(SuPromptModeUi),
    SubmitSuPromptDecision {
        request_id: u64,
        decision: SuPromptDecisionUi,
    },
    UninstallAura,
    Exit,
}

/// Information about an available GitHub OTA release shown in the `System` tab.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AvailableUpdateInfo {
    pub current_version: String,
    pub latest_version: String,
    pub asset_name: String,
    pub notes_preview: String,
}

/// Core IBM Design Language runtime state machine for AURA.
#[derive(Debug, Clone)]
pub struct AuraApp {
    pub manifest: WizardManifest,
    pub telemetry: DeviceTelemetry,
    pub active_tab: NavTab,
    pub selected_module: usize,
    pub theme: ThemeId,
    pub theme_from: Palette,
    pub theme_morph: Tween,
    /// Optional accent override loaded from `/metadata/aura/theme.toml` (defaults to `None`).
    pub accent_override: Option<crate::theme::Rgba>,
    pub language: Language,
    pub rotation: Rotation,
    pub ui_scale: f32,
    pub metrics: ShellMetrics,
    /// Playful IBM 8-Bar + AURA typography launch splashscreen.
    pub splash: SplashState,
    /// Endless procedural IBM Design Philosophy kinetic background engine.
    pub kinetic: KineticCanvas,
    /// Automatic playful IBM Kinetic Screensaver settings (default: ON, 30s timeout).
    pub screensaver_enabled: bool,
    pub screensaver_timeout_sec: f32,
    pub screensaver_style: crate::desk_instrument::ScreensaverStyle,
    pub idle_seconds: f32,
    pub screensaver_active: bool,
    /// Playful UI parting choreography (`0.0` = UI assembled, `1.0` = UI parted off-screen).
    pub screensaver_choreo: Tween,
    /// Granular Android-style IBM Sonic Brand audio toggles.
    pub audio: AudioSettings,
    /// Granular IBM Tactile Haptics settings (vibration strength & categories).
    pub haptics: HapticSettings,
    /// Dynamic hardware volume steps (e.g. 100 with system.prop module, 15/25 stock, works in Android & Recovery).
    pub volume_current: u32,
    pub volume_max: u32,
    pub volume_hud_timer: f32,
    pub volume_hud_anim: Tween,
    volume_tick_cooldown: f32,
    /// Queued sound cues for the platform audio backend to play asynchronously.
    pending_sounds: Vec<SoundCue>,
    /// Queued resolved tactile pulses for the platform haptics driver.
    pending_haptics: Vec<HapticPulse>,
    /// IBM Carbon Exit Confirmation Modal ("Sicher ist Sicher").
    pub exit_confirm_open: bool,
    pub exit_confirm_anim: Tween,
    /// IBM Carbon "USE AURA SU MANAGER?" modal when opening Root tab under another root app.
    pub su_manager_modal_open: bool,
    pub su_manager_modal_anim: Tween,
    /// Active multi-step AURA Universal Installer session (ROMs, Mods, Systemless Modules).
    pub installer: Option<InstallerSession>,
    /// Active 4-step Kiosk Setup Wizard (`aura setup` / `ui_mode = "setup-wizard"`).
    pub setup_wizard: Option<SetupWizardState>,
    /// Active 4-step DIOS Kiosk Setup Wizard.
    pub dios_setup: Option<DiosSetupState>,
    /// True when launched in focused `ui_mode = "installer-only"` or `"setup-wizard"` kiosk mode.
    pub kiosk_mode: bool,
    /// AURA Online Hub ecosystem projects (auto-synced from `REGISTRY/registry.tsv`).
    pub hub_projects: Vec<HubProject>,
    /// Verified DIOS release offer for this exact hardware identity (hidden when `None`).
    pub dios_hub_offer: Option<DiosHubCard>,
    /// Honest DIOS catalog status note (unpublished device or signature rejection; no CTA).
    pub dios_hub_status_note: Option<String>,
    /// Curated Online Hub starter catalog (templates, ITTK automations, Linux profiles).
    pub starter_catalog: Vec<StarterCatalogItem>,
    /// True once the Online Hub has been refreshed live over the network in this session.
    pub hub_synced_online: bool,
    /// Cancelable 3-step First-Run Onboarding & Workspace Profile state.
    pub onboarding: OnboardingState,
    /// Global IBM Carbon Command Palette (`⌘K`) overlay state.
    pub command_palette: CommandPaletteState,
    /// Built-in Pure-Rust IBM Carbon v11 On-Screen Keyboard (Vault, Wi-Fi, Command Palette, Terminal).
    pub osk: OskState,
    /// Recovery Wi-Fi Picker state displayed inside Kiosk Pre-Flight when enabled.
    pub wifi_ui: RecoveryWifiUiState,
    /// IBM Carbon Accordion expand/collapse state for Installer tab sections.
    pub installer_local_expanded: bool,
    pub installer_hub_expanded: bool,
    pub installer_templates_expanded: bool,
    /// Dynamic capability-driven schema rendered in the `Root` tab.
    pub root_schema: SettingSchema,
    /// Universal AURA daemon, bootguard, and localhost WebUI state in the `System` tab.
    pub runtime_state: RuntimeControlState,
    /// Currently expanded `AppList` setting key in the `Root` tab.
    pub expanded_app_list: Option<String>,
    /// Active confirmation modal state `(key, title, prompt)` for destructive/critical root actions.
    pub pending_confirm_action: Option<(String, String, String)>,
    /// IBM Carbon confirmation modal animation for root actions.
    pub root_confirm_anim: Tween,
    /// IBM Productive glide for active nav indicator (`0.0..11.0`).
    pub nav_indicator: Tween,
    /// Persistent AURA Desk Instrument state & live oscilloscope ringbuffer.
    pub desk: crate::desk_instrument::DeskInstrumentState,
    desk_anim_phase: f32,
    /// Active sub-tab in `Slots & Storage` (`0` A/B Slots, `1` DNA & Time Machine, `2` Super/RO2RW).
    pub slots_subtab: usize,
    /// IBM Carbon Hamburger SideNav overlay/docked state & KeyNav focus cursor.
    pub sidenav: SideNavState,
    /// Selected navigation transition style (`KineticFlight | CarbonPulse | DeckSwing | Instant`).
    pub nav_animation: NavAnimationMode,
    /// Deterministic 4-mode navigation transition engine.
    pub nav_transition: NavTransitionEngine,
    /// Subtle IBM Carbon flash overlay triggered on native screenshot capture.
    pub screenshot_flash: Tween,
    /// Seamless & Zero-Trust escalation policy (`strict_mode`, physical gate).
    pub seamless_policy: SeamlessPolicy,
    /// Kinetic Curtain handover state machine (`UiParting -> MicroDip -> Handover -> Resumed`).
    pub kinetic_curtain: KineticCurtainState,
    /// IBM Expressive staggered cascade for view transitions (`0.0..1.0`).
    pub view_transition: Tween,
    /// Directional slide sign (`+1.0` moving forward/right, `-1.0` moving backward/left).
    pub tab_direction: f32,
    /// Animated UI scale interpolation (`0.85..=1.20`) and user-selected target scale.
    pub scale_anim: Tween,
    pub scale_target: f32,
    /// Playful whole-UI elastic zoom kick during scale changes (`1.0` when settled).
    pub scale_visual_kick: Tween,
    /// Playful whole-UI arrival transition triggered on orientation/rotation changes (`1.0` when settled).
    pub rotation_anim: Tween,
    /// Directional sign for rotation arrival transitions (`+1.0` clockwise, `-1.0` ccw).
    pub rotation_dir: f32,
    /// Subtle elastic breathe on theme/profile switches (`1.0` when settled).
    pub shell_pulse: Tween,
    /// IBM Productive vertical glide for selected module indicator bar.
    pub module_indicator: Tween,
    /// IBM Expressive refresh pulse when changing inspected module.
    pub inspector_transition: Tween,
    /// Animated storage bar fill on Overview arrival.
    pub storage_fill: Tween,
    /// 60–120 Hz kinetic vertical scroll state.
    pub scroll: KineticScroll,
    /// Active playful geometric IBM touch pulses.
    pub pulses: Vec<TouchPulse>,
    /// Currently pressed UI action (for instant tactile `TouchDown` feedback).
    pub pressed_action: Option<UiAction>,
    /// Cached hit-test regions generated directly by the last render pass.
    pub hit_regions: Vec<(Rect, UiAction)>,
    /// Last user status feedback banner inside the shell.
    pub status_banner: Option<String>,
    /// Inline Carbon notice shown when a user taps a capability-gated (disabled) control.
    pub capability_notice: Option<(CapabilityReasonBadge, String)>,
    /// Dirty flag set whenever a user option changes so hosts persist `options.toml`.
    options_dirty: bool,
    /// Lossless extra keys preserved from newer AURA versions' `options.toml`.
    pub options_extra: BTreeMap<String, toml::Value>,
    /// Auto-check GitHub Releases for OTA updates.
    pub ota_auto_check: bool,
    /// OTA channel (`"stable"` | `"prerelease"`).
    pub ota_channel: String,
    /// Booted Android rotation preserved when saving options from Custom Recovery.
    pub android_rotation: Rotation,
    /// Optional Recovery-specific orientation override.
    pub recovery_rotation: Option<Rotation>,
    /// Populated when a newer AURA OTA release is detected.
    pub available_update: Option<AvailableUpdateInfo>,
    /// Post-OTA confirmation modal showing userspace + kernel/`init_boot` update status
    /// and offering Restart UI / Reboot System / Reboot to Recovery / Later.
    pub post_ota_prompt: PostOtaPromptState,
    /// Animation tween for the Post-OTA modal overlay (`0.0..=1.0`).
    pub post_ota_modal_anim: Tween,
    /// Active sub-tab in `Files` (`StorageWorlds` | `CloudBackup`).
    pub files_subtab: FilesSubtab,
    pub root_subtab: RootSubtab,
    pub grants_ui: GrantsUiState,
    pub tune_ui: TuneUiState,
    pub vault_ui: VaultUiState,
    pub su_prompt_ui: SuPromptUiState,
    pub tiles: TileExpandState,
    pub terminal_ui: TerminalUiState,
    pub files_ui: FilesUiState,
    pub linux_ui: LinuxUiState,
    pub security_hw_ui: SecurityHwUiState,
    pub slots_ui: SlotsStorageUiState,
    pub recovery_tools_ui: RecoveryToolsUiState,
    pub automation_ui: AutomationUiState,
    /// State for `Files -> Cloud Backup` 3-step Create & Restore Wizards.
    pub cloud_backup: CloudBackupUiState,
    /// Reusable compact binary GPU DisplayList (zero allocations per frame).
    frame_list: DisplayList,
    /// Reusable CPU framebuffer (eliminates 18 MB per-frame heap allocations in software mode).
    cached_pixmap: Option<Pixmap>,
    // Pointer gesture tracking
    touch_down_pos: Option<(i32, i32)>,
    touch_last_pos: Option<(i32, i32)>,
    touch_dragging: bool,
    last_drag_vy: f32,
    /// True if TouchDown just woke the auto-screensaver (suppresses accidental click on TouchUp).
    woke_from_screensaver: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PostOtaBootStatus {
    #[default]
    Unchanged,
    RepatchedNeedsReboot,
    PendingRecoveryOrManual,
}

#[derive(Debug, Clone, Default)]
pub struct PostOtaPromptState {
    pub open: bool,
    pub version: String,
    pub boot_status: PostOtaBootStatus,
    pub boot_detail: String,
    pub staged_zip: Option<String>,
    pub reboot_recommended: bool,
}

impl AuraApp {
    pub fn open_post_ota_modal(
        &mut self,
        version: String,
        boot_status: PostOtaBootStatus,
        boot_detail: String,
        staged_zip: Option<String>,
        reboot_recommended: bool,
    ) {
        self.post_ota_prompt = PostOtaPromptState {
            open: true,
            version,
            boot_status,
            boot_detail,
            staged_zip,
            reboot_recommended,
        };
        self.post_ota_modal_anim
            .restart(0.0, 1.0, 0.24, IbmCurve::ExpressiveEntrance);
    }

    pub fn dismiss_post_ota_modal(&mut self) {
        self.post_ota_prompt.open = false;
        self.post_ota_modal_anim.restart(
            self.post_ota_modal_anim.value(),
            0.0,
            0.16,
            IbmCurve::ProductiveStandard,
        );
    }

    pub fn new(manifest: WizardManifest, width: u32, height: u32) -> Self {
        let theme = manifest.default_theme;
        Self {
            manifest,
            telemetry: DeviceTelemetry::simulated(),
            active_tab: NavTab::Overview,
            selected_module: 0,
            theme,
            theme_from: theme.palette(),
            theme_morph: Tween::settled(1.0),
            accent_override: None,
            language: Language::En,
            rotation: Rotation::Deg0,
            ui_scale: 1.0,
            metrics: ShellMetrics::compute(width, height, 1.0),
            splash: SplashState::finished(),
            kinetic: KineticCanvas::default(),
            screensaver_enabled: true,
            screensaver_timeout_sec: 30.0,
            screensaver_style: crate::desk_instrument::ScreensaverStyle::DeskTelemetryHud,
            idle_seconds: 0.0,
            screensaver_active: false,
            screensaver_choreo: Tween::settled(0.0),
            audio: AudioSettings::default(),
            haptics: HapticSettings::default(),
            volume_current: 10,
            volume_max: 15,
            volume_hud_timer: 0.0,
            volume_hud_anim: Tween::settled(0.0),
            volume_tick_cooldown: 0.0,
            pending_sounds: Vec::new(),
            pending_haptics: Vec::new(),
            exit_confirm_open: false,
            exit_confirm_anim: Tween::settled(0.0),
            su_manager_modal_open: false,
            su_manager_modal_anim: Tween::settled(0.0),
            installer: None,
            setup_wizard: None,
            dios_setup: None,
            kiosk_mode: false,
            hub_projects: default_hub_projects(),
            dios_hub_offer: None,
            dios_hub_status_note: None,
            starter_catalog: default_starter_catalog(),
            hub_synced_online: false,
            onboarding: OnboardingState::default(),
            command_palette: CommandPaletteState::default(),
            osk: OskState::default(),
            wifi_ui: RecoveryWifiUiState::default(),
            installer_local_expanded: true,
            installer_hub_expanded: false,
            installer_templates_expanded: false,
            root_schema: SettingSchema::simulated_demo(),
            runtime_state: RuntimeControlState::simulated(),
            expanded_app_list: None,
            pending_confirm_action: None,
            root_confirm_anim: Tween::settled(0.0),
            nav_indicator: Tween::settled(0.0),
            desk: crate::desk_instrument::DeskInstrumentState::default(),
            desk_anim_phase: 0.0,
            slots_subtab: 0,
            sidenav: SideNavState::default(),
            nav_animation: NavAnimationMode::default(),
            nav_transition: NavTransitionEngine::default(),
            screenshot_flash: Tween::settled(0.0),
            seamless_policy: SeamlessPolicy::default(),
            kinetic_curtain: KineticCurtainState::default(),
            view_transition: Tween::settled(1.0),
            tab_direction: 1.0,
            scale_anim: Tween::settled(1.0),
            scale_target: 1.0,
            scale_visual_kick: Tween::settled(1.0),
            rotation_anim: Tween::settled(1.0),
            rotation_dir: 1.0,
            shell_pulse: Tween::settled(1.0),
            module_indicator: Tween::settled(0.0),
            inspector_transition: Tween::settled(1.0),
            storage_fill: Tween::settled(1.0),
            scroll: KineticScroll::default(),
            pulses: Vec::new(),
            pressed_action: None,
            hit_regions: Vec::new(),
            status_banner: None,
            capability_notice: None,
            options_dirty: false,
            options_extra: BTreeMap::new(),
            ota_auto_check: true,
            ota_channel: "stable".to_string(),
            android_rotation: Rotation::Deg0,
            recovery_rotation: None,
            available_update: None,
            post_ota_prompt: PostOtaPromptState::default(),
            post_ota_modal_anim: Tween::settled(0.0),
            files_subtab: FilesSubtab::StorageWorlds,
            root_subtab: RootSubtab::Controls,
            grants_ui: GrantsUiState::default(),
            tune_ui: TuneUiState::default(),
            vault_ui: VaultUiState::default(),
            su_prompt_ui: SuPromptUiState::default(),
            tiles: TileExpandState::default(),
            terminal_ui: TerminalUiState::default(),
            files_ui: FilesUiState::default(),
            linux_ui: LinuxUiState::default(),
            security_hw_ui: SecurityHwUiState::default(),
            slots_ui: SlotsStorageUiState::default(),
            recovery_tools_ui: RecoveryToolsUiState::default(),
            automation_ui: AutomationUiState::default(),
            cloud_backup: CloudBackupUiState::default(),
            frame_list: DisplayList::new(width, height),
            cached_pixmap: None,
            touch_down_pos: None,
            touch_last_pos: None,
            touch_dragging: false,
            last_drag_vy: 0.0,
            woke_from_screensaver: false,
        }
    }

    pub fn with_telemetry(mut self, telemetry: DeviceTelemetry) -> Self {
        self.telemetry = telemetry;
        self
    }

    /// Apply persisted `AuraOptions` to this runtime state machine without marking dirty.
    pub fn apply_options(&mut self, opts: &AuraOptions, is_recovery: bool) {
        let mut clean = opts.clone();
        clean.sanitize();
        self.theme = clean.theme;
        self.theme_from = clean.theme.palette();
        self.theme_morph = Tween::settled(1.0);
        self.language = clean.language;
        self.android_rotation = clean.rotation;
        self.rotation = clean.effective_rotation(is_recovery);
        self.recovery_rotation = clean.recovery_rotation;
        self.set_scale(clean.ui_scale);
        self.set_nav_animation(clean.nav_animation);
        self.onboarding.profile = clean.workspace_profile;
        self.onboarding.completed = clean.onboarding_completed;
        self.kinetic.enabled = clean.kinetic_bg_enabled;
        self.screensaver_enabled = clean.screensaver_enabled;
        self.screensaver_timeout_sec = clean.screensaver_timeout_sec;
        self.screensaver_style = clean.screensaver_style;
        self.desk.idle_timeout_secs = clean.screensaver_timeout_sec.round() as u32;
        self.audio = clean.audio;
        self.haptics = clean.haptics;
        self.desk.layout = clean.desk_layout;
        self.desk.trigger_mode = clean.desk_trigger_mode;
        self.desk.dream_service_bypass = clean.desk_dream_service_bypass;
        self.desk.oled_pixel_shift = clean.desk_oled_pixel_shift;
        self.ota_auto_check = clean.ota_auto_check;
        self.ota_channel = clean.ota_channel;
        if let Some(acc) = clean.backup_default_account {
            self.cloud_backup.account_label = acc;
        }
        if let Some(preset) = CloudBackupPreset::from_slug(&clean.backup_default_preset) {
            self.cloud_backup.preset = preset;
        }
        self.cloud_backup.encrypt_zero_knowledge = clean.backup_encrypt_default;
        self.cloud_backup.sentinel_bypass_charging = clean.backup_bypass_charging_default;
        self.options_extra = clean.extra;
        self.options_dirty = false;
    }

    /// Snapshot current user-configurable state as a conflict-free `AuraOptions` struct.
    pub fn export_options(&self, is_recovery: bool) -> AuraOptions {
        let mut opts = AuraOptions {
            schema_version: crate::options::AURA_OPTIONS_SCHEMA_VERSION,
            written_by_version: env!("CARGO_PKG_VERSION").to_string(),
            theme: self.theme,
            language: self.language,
            rotation: if is_recovery {
                self.android_rotation
            } else {
                self.rotation
            },
            recovery_rotation: if is_recovery {
                Some(self.rotation)
            } else {
                self.recovery_rotation
            },
            ui_scale: self.scale_target,
            nav_animation: self.nav_animation,
            workspace_profile: self.onboarding.profile,
            onboarding_completed: self.onboarding.completed,
            kinetic_bg_enabled: self.kinetic.enabled,
            screensaver_enabled: self.screensaver_enabled,
            screensaver_timeout_sec: self.screensaver_timeout_sec,
            screensaver_style: self.screensaver_style,
            audio: self.audio,
            haptics: self.haptics,
            desk_layout: self.desk.layout,
            desk_trigger_mode: self.desk.trigger_mode,
            desk_dream_service_bypass: self.desk.dream_service_bypass,
            desk_oled_pixel_shift: self.desk.oled_pixel_shift,
            ota_auto_check: self.ota_auto_check,
            ota_channel: self.ota_channel.clone(),
            backup_default_account: Some(self.cloud_backup.account_label.clone()),
            backup_default_preset: self.cloud_backup.preset.slug().to_string(),
            backup_encrypt_default: self.cloud_backup.encrypt_zero_knowledge,
            backup_bypass_charging_default: self.cloud_backup.sentinel_bypass_charging,
            extra: self.options_extra.clone(),
        };
        opts.sanitize();
        opts
    }

    /// Returns updated `AuraOptions` and clears the dirty flag if any option changed.
    pub fn take_options_if_dirty(&mut self, is_recovery: bool) -> Option<AuraOptions> {
        if self.options_dirty {
            self.options_dirty = false;
            Some(self.export_options(is_recovery))
        } else {
            None
        }
    }

    pub fn mark_options_dirty(&mut self) {
        self.options_dirty = true;
    }

    pub fn set_root_schema(&mut self, schema: SettingSchema) {
        let ram_isolated = self.runtime_state.trust_mode == TrustBarMode::RamRecoveryIsolated;
        self.runtime_state.trust_mode = TrustBarMode::from_context(schema.context, ram_isolated);
        self.root_schema = schema;
    }

    pub fn set_runtime_state(&mut self, state: RuntimeControlState) {
        self.seamless_policy.strict_mode = state.strict_mode;
        if state.write_guard_active {
            self.seamless_policy = SeamlessPolicy::from_write_guard(true);
        }
        self.runtime_state = state;
    }

    /// Toggles the simulated `TemporaryRootLockedBl` UI preset (used by CLI `render` & WASM).
    pub fn apply_temp_root_locked_bl_preset(&mut self, enabled: bool) {
        self.capability_notice = None;
        if enabled {
            let st = RuntimeControlState::simulated_temp_root_locked_bl();
            self.seamless_policy = SeamlessPolicy::from_write_guard(true);
            self.runtime_state = st;
        } else {
            let st = RuntimeControlState::simulated();
            self.seamless_policy = SeamlessPolicy::from_write_guard(false);
            self.runtime_state = st;
        }
    }

    /// Current live session capabilities derived directly from runtime state & execution context.
    pub fn session_capabilities(&self) -> SessionCapabilities {
        SessionCapabilities::from_runtime(&self.runtime_state, self.root_schema.context)
    }

    /// Evaluates availability of `id` against the current session capabilities.
    pub fn capability_availability(&self, id: CapabilityId) -> CapabilityAvailability {
        evaluate_capability(&self.session_capabilities(), id)
    }

    /// Records an honest inline notice for a disabled capability tap without dispatching IPC.
    fn reject_unavailable(&mut self, id: CapabilityId, control_label: &str) -> FrameOutcome {
        let av = self.capability_availability(id);
        if let CapabilityAvailability::Unavailable { badge, .. } = av
            && let Some(reason) = av.reason(self.language)
        {
            self.capability_notice = Some((badge, reason.to_string()));
            self.status_banner = av.inline_notice(control_label, self.language);
            self.emit_sound(SoundCue::NavBack);
        }
        FrameOutcome::Redraw
    }

    pub fn apply_setting_result(&mut self, res: SettingApplyResult) {
        if let Some(updated) = res.updated_schema {
            self.root_schema = updated;
        }
        if res.requires_reboot {
            self.root_schema.pending_reboot = true;
        }
        if !res.message.is_empty() {
            self.status_banner = Some(res.message);
        }
        if res.applied && res.key == "aura.takeover.replace_managers" {
            self.runtime_state.aura_su_manager_active = true;
            if self.active_tab != NavTab::Root {
                self.switch_tab(NavTab::Root);
            }
        }
        self.emit_sound(if res.applied {
            SoundCue::ActionConfirm
        } else {
            SoundCue::NavBack
        });
    }

    /// Configure detected hardware volume range (`max` from Android `IAudioService` or Recovery `ro.config.media_vol_steps`).
    pub fn set_volume_state(&mut self, current: u32, max: u32) {
        let m = max.clamp(1, 200);
        self.volume_max = m;
        self.volume_current = current.min(m);
    }

    /// Step volume by `delta` (`+1` / `-1`), trigger the IBM Carbon Volume HUD, and return the new index.
    pub fn adjust_volume(&mut self, delta: i32) -> u32 {
        let next = (self.volume_current as i32 + delta).clamp(0, self.volume_max as i32) as u32;
        self.volume_current = next;
        let was_hidden = self.volume_hud_timer <= 0.0;
        self.volume_hud_timer = 1.85;
        if was_hidden {
            self.volume_hud_anim
                .start(1.0, 0.16, IbmCurve::ExpressiveEntrance);
        }
        if next > 0 && self.volume_tick_cooldown <= 0.0 {
            self.emit_sound(SoundCue::VolumeTick);
            self.volume_tick_cooldown = 0.075;
        }
        next
    }

    /// Queue an IBM Sonic Brand sound cue (and its paired IBM tactile pulse) if permitted.
    pub fn emit_sound(&mut self, cue: SoundCue) {
        if self.audio.is_allowed(cue) && self.pending_sounds.len() < 8 {
            self.pending_sounds.push(cue);
        }
        self.emit_haptic(HapticCue::from_sound(cue));
    }

    /// Queue an IBM tactile vibration pulse if permitted by the user's haptics settings.
    pub fn emit_haptic(&mut self, cue: HapticCue) {
        if self.haptics.is_allowed(cue) && self.pending_haptics.len() < 8 {
            self.pending_haptics
                .push(cue.resolve(self.haptics.strength));
        }
    }

    /// Drain all queued sound cues for asynchronous playback by the platform backend.
    pub fn take_pending_sounds(&mut self) -> Vec<SoundCue> {
        std::mem::take(&mut self.pending_sounds)
    }

    /// Drain all queued tactile vibration pulses for the platform haptics backend.
    pub fn take_pending_haptics(&mut self) -> Vec<HapticPulse> {
        std::mem::take(&mut self.pending_haptics)
    }

    /// Start the playful IBM Splashscreen choreography (used on live hardware startup).
    pub fn start_splash(&mut self) {
        self.kinetic.showcase_fullscreen = false;
        self.screensaver_active = false;
        self.screensaver_choreo = Tween::settled(0.0);
        self.idle_seconds = 0.0;
        self.splash = SplashState::playing();
        self.view_transition = Tween::settled(0.0);
        self.storage_fill = Tween::settled(0.0);
        self.emit_sound(SoundCue::SplashMnemonic);
    }

    /// Playfully part the UI off-screen and bring the IBM Kinetic Canvas to the foreground.
    pub fn enter_screensaver(&mut self) {
        if self.screensaver_active || self.kinetic.showcase_fullscreen {
            return;
        }
        self.screensaver_active = true;
        self.pressed_action = None;
        self.screensaver_choreo
            .start(1.0, 0.58, IbmCurve::ExpressiveStandard);
        self.emit_sound(SoundCue::ScreensaverEnter);
    }

    /// Playfully reassemble the UI from the edges when waking from the Screensaver.
    pub fn wake_from_screensaver(&mut self, impulse_xy: Option<(f32, f32)>) {
        if !self.screensaver_active {
            return;
        }
        self.screensaver_active = false;
        self.idle_seconds = 0.0;
        self.screensaver_choreo
            .start(0.0, 0.58, IbmCurve::ExpressiveStandard);
        if let Some((x, y)) = impulse_xy {
            self.kinetic.spawn_impulse(x, y);
            self.spawn_pulse(x, y);
        }
        self.emit_sound(SoundCue::ScreensaverWake);
    }

    /// Current effective palette (smoothly interpolated during IBM theme morphs).
    pub fn active_palette(&self) -> Palette {
        let target = match self.accent_override {
            Some(accent) => self.theme.palette().with_accent(accent),
            None => self.theme.palette(),
        };
        Palette::lerp(self.theme_from, target, self.theme_morph.value())
    }

    /// Applies a validated DIOS theme sync configuration (silent fallback on invalid fields).
    pub fn apply_dios_theme(&mut self, cfg: &crate::dios_ipc::DiosThemeConfig) {
        if let Some(theme) = cfg.resolved_theme() {
            self.theme = theme;
        }
        if let Some(accent) = crate::dios_ipc::DiosThemeConfig::parse_hex_rgba(&cfg.accent_hex) {
            self.accent_override = Some(accent);
        }
        if let Some(lang) = cfg.resolved_language() {
            self.language = lang;
        }
        self.theme_from = match self.accent_override {
            Some(accent) => self.theme.palette().with_accent(accent),
            None => self.theme.palette(),
        };
        self.theme_morph = Tween::settled(1.0);
    }

    pub fn set_theme_animated(&mut self, next: ThemeId) {
        if self.theme == next {
            return;
        }
        self.theme_from = self.active_palette();
        self.theme = next;
        self.theme_morph
            .restart(0.0, 1.0, 0.24, IbmCurve::ExpressiveStandard);
        if self.nav_animation != NavAnimationMode::Instant {
            self.shell_pulse
                .restart(0.972, 1.0, 0.28, IbmCurve::ExpressiveSpring);
        }
        self.emit_sound(SoundCue::ThemeMorph);
    }

    pub fn resize(&mut self, width: u32, height: u32) {
        let old_w = self.metrics.width;
        let old_h = self.metrics.height;
        self.metrics =
            ShellMetrics::compute_with_kiosk(width, height, self.ui_scale, self.kiosk_mode);
        self.scroll.reset();
        self.cached_pixmap = None;
        let orientation_flipped = old_w > 0 && old_h > 0 && ((old_w > old_h) != (width > height));
        let large_resize = old_w > 0 && (old_w as i32 - width as i32).abs() > 80;
        if (orientation_flipped || large_resize) && self.nav_animation != NavAnimationMode::Instant
        {
            self.trigger_rotation_motion(1.0);
        } else {
            self.view_transition
                .restart(0.0, 1.0, 0.26, IbmCurve::ExpressiveEntrance);
        }
    }

    pub fn set_scale(&mut self, scale: f32) {
        let clamped = scale.clamp(0.85, 1.2);
        self.ui_scale = clamped;
        self.scale_target = clamped;
        self.scale_anim = Tween::settled(clamped);
        self.scale_visual_kick = Tween::settled(1.0);
        self.metrics = ShellMetrics::compute_with_kiosk(
            self.metrics.width,
            self.metrics.height,
            self.ui_scale,
            self.kiosk_mode,
        );
        self.scroll.reset();
        self.view_transition
            .restart(0.0, 1.0, 0.22, IbmCurve::ExpressiveEntrance);
    }

    /// Smoothly animate UI scale with a playful elastic zoom kick across the whole UI.
    pub fn set_scale_animated(&mut self, scale: f32) {
        let target = scale.clamp(0.85, 1.2);
        if self.nav_animation == NavAnimationMode::Instant
            || (self.scale_target - target).abs() < 0.001
        {
            self.set_scale(target);
            return;
        }
        let old = self.ui_scale;
        self.scale_target = target;
        self.scale_anim
            .restart(old, target, 0.30, IbmCurve::ExpressiveStandard);
        let kick_from = (old / target).clamp(0.86, 1.16);
        self.scale_visual_kick
            .restart(kick_from, 1.0, 0.38, IbmCurve::ExpressiveSpring);
        self.scroll.reset();
        self.view_transition
            .restart(0.0, 1.0, 0.32, IbmCurve::ExpressiveEntrance);
    }

    /// Trigger a playful elastic whole-UI arrival choreography on screen rotation.
    pub fn trigger_rotation_motion(&mut self, dir: f32) {
        if self.nav_animation == NavAnimationMode::Instant {
            return;
        }
        self.rotation_dir = if dir >= 0.0 { 1.0 } else { -1.0 };
        self.rotation_anim
            .restart(0.0, 1.0, 0.44, IbmCurve::ExpressiveSpring);
        self.nav_transition
            .trigger(self.nav_animation, self.rotation_dir, 0.5);
        self.view_transition
            .restart(0.0, 1.0, 0.38, IbmCurve::ExpressiveEntrance);
    }

    /// Trigger a crisp directional transition on sub-tab, mode, or wizard step changes.
    pub fn trigger_feature_transition(&mut self, dir: f32, origin_y: f32) {
        if self.nav_animation == NavAnimationMode::Instant {
            return;
        }
        self.tab_direction = if dir >= 0.0 { 1.0 } else { -1.0 };
        self.nav_transition
            .trigger_feature(self.nav_animation, self.tab_direction, origin_y);
        self.view_transition
            .restart(0.0, 1.0, 0.30, IbmCurve::ExpressiveEntrance);
    }

    pub fn strings(&self) -> Strings {
        Strings::for_lang(self.language)
    }

    pub fn is_animating(&self) -> bool {
        self.splash.active
            || self.kinetic.enabled
            || self.kinetic.showcase_fullscreen
            || self.screensaver_active
            || self.screensaver_choreo.is_active()
            || self.exit_confirm_anim.is_active()
            || self.su_manager_modal_anim.is_active()
            || self.root_confirm_anim.is_active()
            || self
                .installer
                .as_ref()
                .is_some_and(|i| i.step == InstallerStep::Executing)
            || self.volume_hud_timer > 0.0
            || self.volume_hud_anim.is_active()
            || self.theme_morph.is_active()
            || self.nav_indicator.is_active()
            || self.sidenav.is_animating()
            || self.nav_transition.is_active()
            || self.kinetic_curtain.is_active()
            || self.screenshot_flash.is_active()
            || self.view_transition.is_active()
            || self.scale_anim.is_active()
            || self.scale_visual_kick.is_active()
            || self.rotation_anim.is_active()
            || self.shell_pulse.is_active()
            || self.module_indicator.is_active()
            || self.inspector_transition.is_active()
            || self.storage_fill.is_active()
            || self.tiles.is_animating()
            || self.scroll.is_moving()
            || !self.pulses.is_empty()
    }

    /// Open the IBM Carbon Universal Installer Wizard for a loaded manifest or template.
    pub fn open_installer_session(
        &mut self,
        manifest: WizardManifest,
        source_zip: Option<String>,
        sha256_short: Option<String>,
    ) {
        if manifest.ui_mode == UiMode::InstallerOnly {
            self.enter_kiosk_install(
                manifest,
                source_zip,
                sha256_short,
                DeviceStorageState::simulated(),
            );
            return;
        }
        let session = InstallerSession::open(manifest, source_zip, sha256_short, &self.telemetry);
        self.active_tab = NavTab::Rescue;
        self.nav_indicator.start(
            NavTab::Rescue.index() as f32,
            0.16,
            IbmCurve::ProductiveStandard,
        );
        self.installer = Some(session);
        self.scroll.reset();
        self.view_transition
            .restart(0.0, 1.0, 0.28, IbmCurve::ExpressiveEntrance);
        self.emit_sound(SoundCue::NavForward);
    }

    /// Enter focused Kiosk Installer Mode (`ui_mode = "installer-only"` or `--kiosk-install`).
    /// Hides SideNav, Hamburger menu, Command Palette, and all suite tabs.
    pub fn enter_kiosk_install(
        &mut self,
        manifest: WizardManifest,
        source_zip: Option<String>,
        sha256_short: Option<String>,
        storage: DeviceStorageState,
    ) {
        self.kiosk_mode = true;
        self.metrics = ShellMetrics::compute_with_kiosk(
            self.metrics.width,
            self.metrics.height,
            self.ui_scale,
            true,
        );
        if manifest.effective_audio_default() == AudioDefault::Muted {
            self.audio.master_enabled = false;
        }
        self.theme = manifest.default_theme;
        self.theme_from = manifest.default_theme.palette();
        self.theme_morph = Tween::settled(1.0);
        self.splash = SplashState::finished();
        self.screensaver_active = false;
        self.kinetic.showcase_fullscreen = false;
        self.onboarding.active = false;
        self.command_palette.close_palette();
        self.sidenav.close_drawer(true);
        self.active_tab = NavTab::Rescue;
        self.installer = Some(InstallerSession::open_with_storage(
            manifest,
            source_zip,
            sha256_short,
            &self.telemetry,
            storage,
        ));
        self.scroll.reset();
        self.view_transition = Tween::settled(1.0);
        self.cached_pixmap = None;
        self.emit_sound(SoundCue::NavForward);
    }

    /// Enter focused 4-Step Kiosk Setup Wizard (`aura setup` / `ui_mode = "setup-wizard"`).
    /// Hides SideNav, Hamburger menu, Command Palette, and full 12-tab suite until launched.
    pub fn enter_setup_wizard(&mut self, state: SetupWizardState) {
        self.kiosk_mode = true;
        self.metrics = ShellMetrics::compute_with_kiosk(
            self.metrics.width,
            self.metrics.height,
            self.ui_scale,
            true,
        );
        self.splash = SplashState::finished();
        self.screensaver_active = false;
        self.kinetic.showcase_fullscreen = false;
        self.onboarding.active = false;
        self.command_palette.close_palette();
        self.sidenav.close_drawer(true);
        self.installer = None;
        self.setup_wizard = Some(state);
        self.scroll.reset();
        self.view_transition = Tween::settled(1.0);
        self.cached_pixmap = None;
        self.emit_sound(SoundCue::NavForward);
    }

    /// Enter focused 4-Step DIOS Kiosk Setup Wizard (hides SideNav, Hamburger, and Palette).
    pub fn enter_dios_setup(&mut self, state: DiosSetupState) {
        self.kiosk_mode = true;
        self.metrics = ShellMetrics::compute_with_kiosk(
            self.metrics.width,
            self.metrics.height,
            self.ui_scale,
            true,
        );
        self.splash = SplashState::finished();
        self.screensaver_active = false;
        self.kinetic.showcase_fullscreen = false;
        self.onboarding.active = false;
        self.command_palette.close_palette();
        self.sidenav.close_drawer(true);
        self.installer = None;
        self.setup_wizard = None;
        self.dios_setup = Some(state);
        self.scroll.reset();
        self.view_transition = Tween::settled(1.0);
        self.cached_pixmap = None;
        self.emit_sound(SoundCue::NavForward);
    }

    /// Opens the unified 4-Step DIOS Kiosk Setup Wizard directly from the verified Hub offer.
    pub fn launch_dios_hub_offer(&mut self) -> Option<DiosHubCard> {
        let card = self.dios_hub_offer.clone()?;
        let launch_path = if self.root_schema.context == ExecutionContext::CustomRecovery {
            DiosLaunchPath::LiveInactiveSlot
        } else {
            DiosLaunchPath::RecoveryHandoff
        };
        let state = DiosSetupState::from_hub_card(&card, "_a", "_b", 0, false, launch_path);
        self.enter_dios_setup(state);
        Some(card)
    }

    /// Exits the 4-Step Kiosk Setup Wizard into the full 12-tab AURA suite (Live Session or post-install).
    pub fn exit_setup_wizard_to_suite(&mut self) {
        self.setup_wizard = None;
        self.kiosk_mode = false;
        self.metrics = ShellMetrics::compute_with_kiosk(
            self.metrics.width,
            self.metrics.height,
            self.ui_scale,
            false,
        );
        self.active_tab = NavTab::Overview;
        self.scroll.reset();
        self.view_transition
            .restart(0.0, 1.0, 0.28, IbmCurve::ExpressiveEntrance);
        self.cached_pixmap = None;
        self.emit_sound(SoundCue::ActionConfirm);
    }

    /// Complete a live installation executed by `aura-pkg` and surface the result in the Wizard.
    pub fn finish_live_install(&mut self, logs: Vec<String>, ok: bool) {
        if let Some(inst) = &mut self.installer {
            inst.apply_execution_result(logs, ok);
        }
        self.emit_sound(if ok {
            SoundCue::ActionConfirm
        } else {
            SoundCue::NavBack
        });
    }

    /// Request the IBM Carbon Exit Confirmation Modal ("Sicher ist Sicher").
    pub fn request_exit_modal(&mut self) {
        if !self.exit_confirm_open {
            self.exit_confirm_open = true;
            self.pressed_action = None;
            self.exit_confirm_anim
                .start(1.0, 0.20, IbmCurve::ExpressiveEntrance);
            self.emit_sound(SoundCue::TouchPluck);
        }
    }

    /// Dismiss the Exit Confirmation Modal smoothly.
    pub fn cancel_exit_modal(&mut self) {
        if self.exit_confirm_open {
            self.exit_confirm_open = false;
            self.pressed_action = None;
            self.exit_confirm_anim
                .start(0.0, 0.16, IbmCurve::ProductiveStandard);
            self.emit_sound(SoundCue::NavBack);
        }
    }

    /// True when AURA is running in Android under another root manager app
    /// (KernelSU-Next, Magisk, APatch, etc.) and has not yet taken control as sole SU manager.
    pub fn root_requires_manager_takeover(&self) -> bool {
        if self.runtime_state.is_temp_root || self.runtime_state.write_guard_active {
            return false;
        }
        matches!(
            self.root_schema.context,
            ExecutionContext::BootedAndroid | ExecutionContext::LocalhostWebUi
        ) && !self.runtime_state.aura_su_manager_active
            && self
                .root_schema
                .capabilities
                .family
                .is_some_and(|f| !matches!(f, crate::RootFamily::None | crate::RootFamily::AuraSu))
    }

    /// Open the "USE AURA SU MANAGER?" confirmation modal before revealing Root tab controls.
    pub fn request_su_manager_modal(&mut self) {
        if !self.su_manager_modal_open {
            self.su_manager_modal_open = true;
            self.pressed_action = None;
            self.su_manager_modal_anim
                .start(1.0, 0.20, IbmCurve::ExpressiveEntrance);
            self.emit_sound(SoundCue::TouchPluck);
        }
    }

    /// Dismiss the "USE AURA SU MANAGER?" modal smoothly.
    pub fn cancel_su_manager_modal(&mut self) {
        if self.su_manager_modal_open {
            self.su_manager_modal_open = false;
            self.pressed_action = None;
            self.su_manager_modal_anim
                .start(0.0, 0.16, IbmCurve::ProductiveStandard);
            self.emit_sound(SoundCue::NavBack);
        }
    }

    /// Request the IBM Carbon Confirmation Modal for a critical root/rollback action.
    pub fn request_root_confirm_modal(&mut self, key: String, title: String, prompt: String) {
        self.pending_confirm_action = Some((key, title, prompt));
        self.pressed_action = None;
        self.root_confirm_anim
            .start(1.0, 0.20, IbmCurve::ExpressiveEntrance);
        self.emit_sound(SoundCue::TouchPluck);
    }

    /// Dismiss the root/rollback confirmation modal smoothly.
    pub fn cancel_root_confirm_modal(&mut self) {
        if self.pending_confirm_action.is_some() {
            self.pending_confirm_action = None;
            self.pressed_action = None;
            self.root_confirm_anim
                .start(0.0, 0.16, IbmCurve::ProductiveStandard);
            self.emit_sound(SoundCue::NavBack);
        }
    }

    /// Advance IBM animations, idle screensaver timer, kinetic canvas, splash, pulses, and scroll.
    pub fn tick(&mut self, dt_sec: f32) -> bool {
        let dt = dt_sec.clamp(0.001, 0.08);
        let mut changed = false;

        // Track idle time for automatic playful IBM Kinetic Screensaver
        // (Allowed over modal dialogs; only paused while splash, showcase, or an installer executes)
        let install_busy = self
            .installer
            .as_ref()
            .is_some_and(|i| i.step == InstallerStep::Executing);
        if self.screensaver_enabled
            && !self.splash.active
            && !self.screensaver_active
            && !self.kinetic.showcase_fullscreen
            && !install_busy
        {
            self.idle_seconds += dt;
            if self.idle_seconds >= self.screensaver_timeout_sec {
                self.enter_screensaver();
                changed = true;
            }
        }

        changed |= self.screensaver_choreo.advance(dt);
        changed |= self.exit_confirm_anim.advance(dt);
        changed |= self.su_manager_modal_anim.advance(dt);
        changed |= self.root_confirm_anim.advance(dt);
        changed |= self.osk.anim.advance(dt);
        changed |= self.kinetic.tick(dt, self.screensaver_choreo.value());

        if let Some(inst) = &mut self.installer {
            let was_exec = inst.step == InstallerStep::Executing;
            if inst.tick_dry_run(dt) {
                changed = true;
                if was_exec && inst.step == InstallerStep::Completed {
                    self.emit_sound(SoundCue::ActionConfirm);
                }
            }
        }

        if self.volume_tick_cooldown > 0.0 {
            self.volume_tick_cooldown = (self.volume_tick_cooldown - dt).max(0.0);
        }
        if self.volume_hud_timer > 0.0 {
            self.volume_hud_timer = (self.volume_hud_timer - dt).max(0.0);
            if self.volume_hud_timer == 0.0 {
                self.volume_hud_anim
                    .start(0.0, 0.22, IbmCurve::ProductiveStandard);
            }
            changed = true;
        }
        changed |= self.volume_hud_anim.advance(dt);

        let (splash_changed, entered_exit) = self.splash.advance(dt);
        changed |= splash_changed;
        if entered_exit {
            self.view_transition
                .restart(0.0, 1.0, 0.42, IbmCurve::ExpressiveEntrance);
            self.storage_fill
                .restart(0.0, 1.0, 0.55, IbmCurve::ExpressiveEntrance);
        }

        changed |= self.theme_morph.advance(dt);
        changed |= self.nav_indicator.advance(dt);
        changed |= self.sidenav.tick(dt);
        changed |= self.nav_transition.tick(dt);
        if self.kinetic_curtain.tick(dt) {
            changed = true;
            if let KineticCurtainPhase::Handover { target } = self.kinetic_curtain.phase
                && let Some(cp) = self.kinetic_curtain.checkpoint.clone()
            {
                self.runtime_state.trust_mode = target.trust_mode();
                self.kinetic.restore_checkpoint(&cp);
                self.kinetic_curtain.resume_from_checkpoint(cp);
                self.status_banner = Some(format!(
                    "Kinetic Curtain handed over to {}",
                    target.trust_mode().label()
                ));
            }
        }
        changed |= self.screenshot_flash.advance(dt);
        changed |= self.onboarding.anim.advance(dt);
        changed |= self.command_palette.anim.advance(dt);
        changed |= self.post_ota_modal_anim.advance(dt);
        changed |= self
            .tiles
            .tick(dt, self.nav_animation == NavAnimationMode::Instant);
        changed |= self.view_transition.advance(dt);
        if self.scale_anim.advance(dt) {
            self.ui_scale = self.scale_anim.value();
            self.metrics =
                ShellMetrics::compute(self.metrics.width, self.metrics.height, self.ui_scale);
            changed = true;
        }
        changed |= self.scale_visual_kick.advance(dt);
        changed |= self.rotation_anim.advance(dt);
        changed |= self.shell_pulse.advance(dt);
        if self.active_tab == NavTab::DeskInstrument
            && !self.splash.active
            && !self.screensaver_active
        {
            let prev_tick = (self.desk_anim_phase / 0.18) as u32;
            self.desk_anim_phase += dt;
            let next_tick = (self.desk_anim_phase / 0.18) as u32;
            if next_tick != prev_tick {
                #[cfg(any(test, target_arch = "wasm32"))]
                {
                    let t = self.desk_anim_phase;
                    let cpu =
                        (26.0 + (t * 1.4).sin() * 18.0 + (t * 3.1).cos() * 9.0).clamp(4.0, 96.0);
                    let watts = (14.5 + (t * 0.65).sin() * 5.8 + (t * 2.2).cos() * 1.2).max(1.2);
                    self.desk.buffer.push(crate::desk_instrument::DeskSample {
                        cpu_pct: cpu,
                        watts,
                        batt_temp_c: 31.2 + (t * 0.25).sin() * 0.9,
                        soc_temp_c: 38.8 + (t * 0.45).sin() * 2.8,
                        net_down_kbps: (420.0 + (t * 1.7).sin() * 260.0).max(12.0),
                        net_up_kbps: (84.0 + (t * 1.1).cos() * 48.0).max(4.0),
                        ..Default::default()
                    });
                    self.desk.elapsed_secs = self.desk_anim_phase as u64;
                    changed = true;
                }
            }
        }
        changed |= self.module_indicator.advance(dt);
        changed |= self.inspector_transition.advance(dt);
        changed |= self.storage_fill.advance(dt);
        changed |= self.scroll.tick(dt);

        if !self.pulses.is_empty() {
            for p in &mut self.pulses {
                p.elapsed += dt;
            }
            self.pulses.retain(TouchPulse::is_alive);
            changed = true;
        }
        changed
    }

    fn close_osk(&mut self) {
        let instant = self.nav_animation == NavAnimationMode::Instant;
        self.osk.close(instant);
        self.vault_ui.passphrase_focused = false;
        self.wifi_ui.password_focused = false;
        self.terminal_ui.ime_open = false;
    }

    pub fn switch_tab(&mut self, tab: NavTab) {
        if self.active_tab == tab {
            return;
        }
        if self.osk.open {
            self.close_osk();
        }
        if self.active_tab == NavTab::Root {
            self.vault_ui.clear_passphrase();
        }
        let forward = tab.index() >= self.active_tab.index();
        self.tab_direction = if forward { 1.0 } else { -1.0 };
        self.active_tab = tab;
        self.capability_notice = None;
        self.sidenav.focused_index = tab.index();
        self.scroll.reset();
        let origin_y = (tab.index() as f32 + 0.5) / NavTab::ALL.len() as f32;
        self.nav_transition
            .trigger(self.nav_animation, self.tab_direction, origin_y);
        if self.nav_animation == NavAnimationMode::Instant {
            self.nav_indicator = Tween::settled(tab.index() as f32);
            self.view_transition = Tween::settled(1.0);
        } else {
            self.nav_indicator
                .start(tab.index() as f32, 0.16, IbmCurve::ProductiveStandard);
            self.view_transition
                .restart(0.0, 1.0, 0.34, IbmCurve::ExpressiveEntrance);
        }
        if tab == NavTab::Overview {
            self.storage_fill
                .restart(0.0, 1.0, 0.48, IbmCurve::ExpressiveEntrance);
        }
        self.emit_sound(if forward {
            SoundCue::NavForward
        } else {
            SoundCue::NavBack
        });
    }

    /// Open the cancelable 3-step First-Run Onboarding flow.
    pub fn start_onboarding(&mut self) {
        self.command_palette.close_palette();
        self.onboarding.open();
        self.emit_sound(SoundCue::NavForward);
    }

    /// Update the active SideNav Workspace Profile.
    pub fn set_workspace_profile(&mut self, profile: WorkspaceProfile) {
        self.onboarding.profile = profile;
        self.onboarding.sidenav_more_expanded = false;
        self.options_dirty = true;
        self.trigger_feature_transition(1.0, 0.50);
        if self.nav_animation != NavAnimationMode::Instant {
            self.shell_pulse
                .restart(0.975, 1.0, 0.28, IbmCurve::ExpressiveSpring);
        }
        self.status_banner = Some(format!(
            "{}: {}",
            self.strings().workspace_profile_section,
            profile.label(self.language)
        ));
        self.emit_sound(SoundCue::ActionConfirm);
    }

    /// Execute a Command Palette action directly against the UI state machine.
    pub fn execute_palette_action(&mut self, action: PaletteAction) -> FrameOutcome {
        self.command_palette.close_palette();
        match action {
            PaletteAction::OpenTab(tab) => {
                if tab == NavTab::Root && self.root_requires_manager_takeover() {
                    self.request_su_manager_modal();
                } else {
                    self.switch_tab(tab);
                }
                FrameOutcome::Redraw
            }
            PaletteAction::ToggleBypassCharging => {
                self.switch_tab(NavTab::SecurityAndHardware);
                self.status_banner =
                    Some("Sentinel · Bypass Charging controls opened (hysteresis guard)".into());
                FrameOutcome::Redraw
            }
            PaletteAction::SwitchSlotB => {
                self.slots_subtab = 0;
                self.switch_tab(NavTab::SlotsAndStorage);
                self.status_banner =
                    Some("Slots & Storage · Ready for CRC32 Try-Once switch to Slot _b".into());
                FrameOutcome::Redraw
            }
            PaletteAction::RunGhostScan => {
                self.switch_tab(NavTab::Root);
                self.status_banner =
                    Some("AURA Ghost · Read-only setns mount-namespace audit ready".into());
                FrameOutcome::Redraw
            }
            PaletteAction::OpenDeskInstrument => {
                self.switch_tab(NavTab::DeskInstrument);
                FrameOutcome::Redraw
            }
            PaletteAction::OpenRo2Rw => {
                self.slots_subtab = 2;
                self.switch_tab(NavTab::SlotsAndStorage);
                self.status_banner =
                    Some("aura-super · RO2RW & DFE pipeline opened (BuildOnly default)".into());
                FrameOutcome::Redraw
            }
            PaletteAction::CaptureScreenshot => self.trigger_screenshot(),
            PaletteAction::RebootRecovery => {
                self.switch_tab(NavTab::RecoveryAndSeamless);
                self.status_banner = Some("Seamless & Recovery · 3-Tier escalation ready".into());
                FrameOutcome::Redraw
            }
            PaletteAction::ToggleStrictMode => {
                if !self
                    .capability_availability(CapabilityId::SeamlessPathBRamRecovery)
                    .is_available()
                {
                    return self
                        .reject_unavailable(CapabilityId::SeamlessPathBRamRecovery, "Strict Mode");
                }
                let next = !self.seamless_policy.strict_mode;
                self.seamless_policy.strict_mode = next;
                self.runtime_state.strict_mode = next;
                self.emit_sound(SoundCue::ActionConfirm);
                self.status_banner = Some(format!(
                    "Strict Mode: {}",
                    if next { "ON (Path B blocked)" } else { "OFF" }
                ));
                FrameOutcome::SetStrictMode(next)
            }
            PaletteAction::CycleTheme => {
                let next = self.theme.next();
                self.set_theme_animated(next);
                self.options_dirty = true;
                self.status_banner = Some(format!("IBM Carbon theme: {}", next.label()));
                FrameOutcome::Redraw
            }
            PaletteAction::OpenOnboarding => {
                self.start_onboarding();
                FrameOutcome::Redraw
            }
            PaletteAction::ToggleModule(idx) => {
                if let Some(m) = self.telemetry.modules.get_mut(idx) {
                    m.enabled = !m.enabled;
                    let id = m.id.clone();
                    let name = m.name.clone();
                    let enabled = m.enabled;
                    self.emit_sound(SoundCue::ActionConfirm);
                    self.status_banner = Some(format!(
                        "{}: {}",
                        name,
                        if enabled { "ACTIVE" } else { "DISABLED" }
                    ));
                    return FrameOutcome::ModuleToggled { id, enabled };
                }
                FrameOutcome::Idle
            }
            PaletteAction::OpenLinuxProfile(pid) => {
                self.switch_tab(NavTab::Linux);
                self.status_banner = Some(format!("AURA Linux · Selected profile '{pid}'"));
                FrameOutcome::Redraw
            }
        }
    }

    pub fn set_nav_animation(&mut self, mode: NavAnimationMode) {
        self.nav_animation = mode;
        self.nav_transition.mode = mode;
    }

    /// Triggers a native screenshot flash + sonic shutter cue and notifies the host backend.
    pub fn trigger_screenshot(&mut self) -> FrameOutcome {
        self.screenshot_flash
            .restart(1.0, 0.0, 0.24, IbmCurve::ProductiveStandard);
        self.emit_sound(SoundCue::TouchPluck);
        FrameOutcome::CaptureScreenshot
    }

    fn spawn_pulse(&mut self, x: f32, y: f32) {
        let color = if self.theme.is_dark() {
            ibm::CYAN_40
        } else {
            ibm::BLUE_60
        };
        if self.pulses.len() >= 4 {
            self.pulses.remove(0);
        }
        self.pulses.push(TouchPulse::new(x, y, color));
    }

    fn hit_test(&self, x: f32, y: f32) -> Option<UiAction> {
        self.hit_regions
            .iter()
            .rev()
            .find(|(rect, _)| rect.contains(x, y))
            .map(|(_, action)| action.clone())
    }

    pub fn handle_event(&mut self, event: InputEvent) -> FrameOutcome {
        self.idle_seconds = 0.0;

        // Hardware keys & arbitrated chords:
        // - `CaptureScreenshot` (`Power + Vol-` < 600ms) works in BOTH normal mode & KeyNavMode!
        // - `HardwareKillSwitch` (`Power + Vol-` >= 5000ms) aborts immediately!
        // - `SetKeyNavMode` (`Vol+ + Vol-` >= 1500ms or touchless Recovery) toggles hardware-key navigation!
        // - Volume Up/Down adjust real hardware volume (15/25/100 steps) in normal mode!
        // - Power button toggles the playful IBM Kinetic Screensaver in normal mode!
        match event {
            InputEvent::CaptureScreenshot => {
                return self.trigger_screenshot();
            }
            InputEvent::ToggleCommandPalette => {
                if self.splash.active {
                    self.splash.skip_to_exit();
                }
                self.onboarding.anim = Tween::settled(0.0);
                self.onboarding.active = false;
                self.command_palette.toggle();
                if !self.command_palette.open && self.osk.target == Some(OskTarget::CommandPalette)
                {
                    self.close_osk();
                }
                self.emit_sound(if self.command_palette.open {
                    SoundCue::NavForward
                } else {
                    SoundCue::NavBack
                });
                return FrameOutcome::Redraw;
            }
            InputEvent::PaletteChar(ch) => {
                if self.command_palette.open {
                    self.command_palette.push_char(ch);
                    return FrameOutcome::Redraw;
                }
                if self.active_tab == NavTab::Root
                    && self.root_subtab == RootSubtab::Vault
                    && self.vault_ui.passphrase_focused
                {
                    self.vault_ui.push_passphrase_char(ch);
                    return FrameOutcome::Redraw;
                }
            }
            InputEvent::PaletteBackspace => {
                if self.command_palette.open {
                    self.command_palette.pop_char();
                    return FrameOutcome::Redraw;
                }
                if self.active_tab == NavTab::Root
                    && self.root_subtab == RootSubtab::Vault
                    && self.vault_ui.passphrase_focused
                {
                    self.vault_ui.pop_passphrase_char();
                    return FrameOutcome::Redraw;
                }
            }
            InputEvent::PaletteMove(delta) => {
                if self.command_palette.open {
                    let count = search_commands(self, &self.command_palette.query)
                        .len()
                        .min(7);
                    self.command_palette.move_selection(delta, count);
                    return FrameOutcome::Redraw;
                }
            }
            InputEvent::PaletteConfirm => {
                if self.command_palette.open {
                    let results = search_commands(self, &self.command_palette.query);
                    let idx = self
                        .command_palette
                        .selected_index
                        .min(results.len().saturating_sub(1));
                    if let Some(item) = results.into_iter().nth(idx) {
                        return self.execute_palette_action(item.action);
                    }
                    self.command_palette.close_palette();
                    return FrameOutcome::Redraw;
                }
            }
            InputEvent::HardwareKillSwitch => {
                if self.kinetic_curtain.is_active() {
                    self.kinetic_curtain.abort();
                }
                if self.runtime_state.trust_mode == TrustBarMode::RamRecoveryIsolated {
                    self.runtime_state.trust_mode =
                        TrustBarMode::from_context(self.root_schema.context, false);
                }
                self.status_banner = Some("Hardware Kill-Switch triggered!".into());
                return FrameOutcome::HardwareKillSwitch;
            }
            InputEvent::SetKeyNavMode(active) => {
                self.sidenav.key_nav_active = active;
                if active {
                    self.sidenav.focused_index = NavTab::ENABLED
                        .iter()
                        .position(|t| *t == self.active_tab)
                        .unwrap_or(0);
                    if self.metrics.nav_placement == NavPlacement::OverlayDrawer {
                        self.sidenav
                            .open_drawer(self.nav_animation == NavAnimationMode::Instant);
                    }
                    self.status_banner = Some(self.strings().key_nav_banner.to_string());
                } else {
                    self.status_banner = Some("Key Navigation exited".into());
                }
                self.emit_sound(SoundCue::ActionConfirm);
                return FrameOutcome::Redraw;
            }
            InputEvent::KeyNavMove(delta) => {
                if self.sidenav.key_nav_active {
                    self.sidenav.move_focus(delta, NavTab::ENABLED.len());
                    if self.metrics.nav_placement == NavPlacement::OverlayDrawer
                        && !self.sidenav.open
                    {
                        self.sidenav
                            .open_drawer(self.nav_animation == NavAnimationMode::Instant);
                    }
                    self.emit_sound(SoundCue::TouchPluck);
                    return FrameOutcome::Redraw;
                }
                let next = self.adjust_volume(delta);
                return FrameOutcome::VolumeChanged(next);
            }
            InputEvent::KeyNavConfirm => {
                if self.sidenav.key_nav_active {
                    let tab = NavTab::ENABLED[self.sidenav.focused_index % NavTab::ENABLED.len()];
                    if self.metrics.nav_placement == NavPlacement::OverlayDrawer {
                        self.sidenav
                            .close_drawer(self.nav_animation == NavAnimationMode::Instant);
                    }
                    if tab == NavTab::Root && self.root_requires_manager_takeover() {
                        self.request_su_manager_modal();
                    } else {
                        self.switch_tab(tab);
                    }
                    return FrameOutcome::Redraw;
                }
            }
            InputEvent::KeyPress(KeyCode::VolumeUp) => {
                if let Some(d) = &mut self.dios_setup
                    && d.step == DiosStep::Review
                    && d.hw_confirm_required()
                    && !d.hw_confirmed
                {
                    d.hw_confirmed = true;
                    self.emit_sound(SoundCue::ActionConfirm);
                    return FrameOutcome::Redraw;
                }
                if let Some(pending) = self.grants_ui.pending_hw_gate.take() {
                    self.emit_sound(SoundCue::ActionConfirm);
                    return FrameOutcome::UapiSetGrant {
                        uid: pending.uid,
                        package_name: pending.package_name,
                        roles: pending.roles_mask,
                        flags: pending.flags_mask,
                        ttl_secs: pending.ttl_secs,
                        hardware_gate_confirmed: true,
                    };
                }
                let next = self.adjust_volume(1);
                return FrameOutcome::VolumeChanged(next);
            }
            InputEvent::KeyPress(KeyCode::VolumeDown) => {
                if self.grants_ui.pending_hw_gate.take().is_some() {
                    self.status_banner = Some("ROLE_FULL_ROOT cancelled (Hardware-Gate).".into());
                    self.emit_sound(SoundCue::NavBack);
                    return FrameOutcome::Redraw;
                }
                let next = self.adjust_volume(-1);
                return FrameOutcome::VolumeChanged(next);
            }
            InputEvent::KeyPress(KeyCode::Back) if self.grants_ui.pending_hw_gate.is_some() => {
                self.grants_ui.pending_hw_gate = None;
                self.status_banner = Some("ROLE_FULL_ROOT cancelled (Hardware-Gate).".into());
                self.emit_sound(SoundCue::NavBack);
                return FrameOutcome::Redraw;
            }
            InputEvent::KeyPress(KeyCode::Power) => {
                if let Some(d) = &mut self.dios_setup
                    && d.step == DiosStep::Review
                    && d.hw_confirm_required()
                    && !d.hw_confirmed
                {
                    d.hw_confirmed = true;
                    self.emit_sound(SoundCue::ActionConfirm);
                    return FrameOutcome::Redraw;
                }
                if self.splash.active {
                    self.splash.skip_to_exit();
                    return FrameOutcome::Redraw;
                }
                if self.screensaver_active {
                    self.wake_from_screensaver(None);
                } else if self.kinetic.showcase_fullscreen {
                    self.kinetic.showcase_fullscreen = false;
                    self.screensaver_choreo
                        .start(0.0, 0.58, IbmCurve::ExpressiveStandard);
                    self.emit_sound(SoundCue::ScreensaverWake);
                } else {
                    self.enter_screensaver();
                }
                return FrameOutcome::Redraw;
            }
            _ => {}
        }

        // Any tap or key during splash skips smoothly into the exit curtain!
        if self.splash.active {
            if matches!(event, InputEvent::TouchUp { .. } | InputEvent::KeyPress(_)) {
                self.splash.skip_to_exit();
                self.view_transition
                    .restart(0.0, 1.0, 0.38, IbmCurve::ExpressiveEntrance);
                self.storage_fill
                    .restart(0.0, 1.0, 0.50, IbmCurve::ExpressiveEntrance);
                self.emit_sound(SoundCue::TouchPluck);
                return FrameOutcome::Redraw;
            }
            return FrameOutcome::Idle;
        }

        // Auto-Screensaver: ANY touch or key immediately wakes with a playful orbital ripple & UI reassembly!
        if self.screensaver_active {
            match event {
                InputEvent::TouchDown { x, y } => {
                    self.woke_from_screensaver = true;
                    self.wake_from_screensaver(Some((x as f32, y as f32)));
                    return FrameOutcome::Redraw;
                }
                InputEvent::TouchUp { x, y } => {
                    // Remote FIFO single-shot tap sends TouchDown+TouchUp or TouchUp directly
                    if !self.woke_from_screensaver {
                        self.wake_from_screensaver(Some((x as f32, y as f32)));
                    }
                    self.woke_from_screensaver = false;
                    return FrameOutcome::Redraw;
                }
                InputEvent::KeyPress(_) => {
                    self.wake_from_screensaver(None);
                    return FrameOutcome::Redraw;
                }
                _ => return FrameOutcome::Idle,
            }
        }

        match event {
            InputEvent::TouchDown { x, y } => {
                self.woke_from_screensaver = false;
                self.touch_down_pos = Some((x, y));
                self.touch_last_pos = Some((x, y));
                self.touch_dragging = false;
                self.last_drag_vy = 0.0;
                self.scroll.velocity = 0.0;
                self.pressed_action = self.hit_test(x as f32, y as f32);
                if self.kinetic.showcase_fullscreen && self.pressed_action.is_none() {
                    self.kinetic.spawn_impulse(x as f32, y as f32);
                    self.emit_sound(SoundCue::RipplePing);
                    return FrameOutcome::Redraw;
                }
                if self.pressed_action.is_some() {
                    FrameOutcome::Redraw
                } else {
                    FrameOutcome::Idle
                }
            }
            InputEvent::TouchMove { x, y } => {
                let Some((sx, sy)) = self.touch_down_pos else {
                    return FrameOutcome::Idle;
                };
                if self.kinetic.showcase_fullscreen {
                    let (lx, ly) = self.touch_last_pos.unwrap_or((sx, sy));
                    if ((x - lx) as f32).hypot((y - ly) as f32) > 48.0 * self.metrics.dp {
                        self.kinetic.spawn_impulse(x as f32, y as f32);
                        self.touch_last_pos = Some((x, y));
                        return FrameOutcome::Redraw;
                    }
                    return FrameOutcome::Idle;
                }
                let (_lx, ly) = self.touch_last_pos.unwrap_or((sx, sy));
                let dx_total = (x - sx) as f32;
                let dy_total = (y - sy) as f32;
                let total_dist = dx_total.hypot(dy_total);
                let drag_threshold = (12.0 * self.metrics.dp).max(10.0);
                if total_dist >= drag_threshold {
                    if !self.touch_dragging
                        && !self.kiosk_mode
                        && self.metrics.nav_placement == NavPlacement::OverlayDrawer
                        && !self.exit_confirm_open
                        && !self.su_manager_modal_open
                        && self.pending_confirm_action.is_none()
                        && dx_total.abs() > dy_total.abs() * 1.15
                    {
                        let edge_zone = (32.0 * self.metrics.dp).max(24.0);
                        let _ = self.sidenav.begin_edge_swipe(
                            sx as f32,
                            edge_zone,
                            self.metrics.nav_bar.w,
                        );
                    }
                    self.touch_dragging = true;
                    self.pressed_action = None;
                }
                self.touch_last_pos = Some((x, y));
                if self.exit_confirm_open
                    || self.su_manager_modal_open
                    || self.pending_confirm_action.is_some()
                {
                    return FrameOutcome::Idle;
                }
                if self.osk.is_visible()
                    && crate::osk::osk_panel_rect(self.metrics).contains(sx as f32, sy as f32)
                {
                    return FrameOutcome::Idle;
                }
                if self.sidenav.edge_swiping {
                    if self
                        .sidenav
                        .update_edge_swipe(x as f32, self.metrics.nav_bar.w)
                    {
                        return FrameOutcome::Redraw;
                    }
                    return FrameOutcome::Idle;
                }
                let in_sidenav = (self.metrics.nav_placement == NavPlacement::DockedSideNav
                    || self.sidenav.open)
                    && self.metrics.nav_bar.contains(sx as f32, sy as f32);
                if self.touch_dragging && in_sidenav {
                    let dy = (y - ly) as f32;
                    let dp = self.metrics.dp;
                    let visible_h = (self.metrics.nav_bar.h - 52.0 * dp).max(40.0);
                    let compact_h = visible_h < 520.0 * dp;
                    let content_h = if compact_h { 540.0 * dp } else { 640.0 * dp };
                    let max_nav_scroll = (content_h - visible_h).max(0.0);
                    self.sidenav.scroll_offset =
                        (self.sidenav.scroll_offset - dy).clamp(0.0, max_nav_scroll);
                    return FrameOutcome::Redraw;
                }
                if self.touch_dragging
                    && !self.sidenav.open
                    && self.metrics.content_viewport.contains(sx as f32, sy as f32)
                {
                    let dy = (y - ly) as f32;
                    self.scroll.drag_by(dy);
                    self.last_drag_vy = dy * 60.0;
                    return FrameOutcome::Redraw;
                }
                FrameOutcome::Idle
            }
            InputEvent::TouchUp { x, y } => {
                if self.woke_from_screensaver {
                    self.woke_from_screensaver = false;
                    return FrameOutcome::Idle;
                }
                let was_drag = self.touch_dragging;
                let had_press = self.pressed_action.take().is_some();
                self.touch_down_pos = None;
                self.touch_last_pos = None;
                self.touch_dragging = false;
                if self.sidenav.end_edge_swipe() {
                    self.emit_sound(if self.sidenav.open {
                        SoundCue::NavForward
                    } else {
                        SoundCue::NavBack
                    });
                    return FrameOutcome::Redraw;
                }
                if was_drag {
                    self.scroll.fling(self.last_drag_vy);
                    return FrameOutcome::Redraw;
                }
                let res = self.handle_tap(x as f32, y as f32);
                if res == FrameOutcome::Idle && had_press {
                    FrameOutcome::Redraw
                } else {
                    res
                }
            }
            InputEvent::KeyPress(KeyCode::Back) => {
                if self.exit_confirm_open {
                    self.cancel_exit_modal();
                    FrameOutcome::Redraw
                } else if self.osk.open {
                    self.close_osk();
                    self.emit_sound(SoundCue::NavBack);
                    FrameOutcome::Redraw
                } else if self.command_palette.open {
                    self.command_palette.close_palette();
                    self.emit_sound(SoundCue::NavBack);
                    FrameOutcome::Redraw
                } else if self.onboarding.active {
                    if !self.onboarding.prev_step() {
                        self.onboarding.skip();
                    }
                    self.emit_sound(SoundCue::NavBack);
                    FrameOutcome::Redraw
                } else if self.su_manager_modal_open {
                    self.cancel_su_manager_modal();
                    FrameOutcome::Redraw
                } else if self.pending_confirm_action.is_some() {
                    self.cancel_root_confirm_modal();
                    FrameOutcome::Redraw
                } else if self.sidenav.open
                    && self.metrics.nav_placement == NavPlacement::OverlayDrawer
                {
                    self.sidenav
                        .close_drawer(self.nav_animation == NavAnimationMode::Instant);
                    self.emit_sound(SoundCue::NavBack);
                    FrameOutcome::Redraw
                } else if self.kinetic.showcase_fullscreen {
                    self.kinetic.showcase_fullscreen = false;
                    self.screensaver_choreo
                        .start(0.0, 0.58, IbmCurve::ExpressiveStandard);
                    self.emit_sound(SoundCue::ScreensaverWake);
                    FrameOutcome::Redraw
                } else if let Some(inst) = &self.installer {
                    if self.kiosk_mode {
                        if inst.step == InstallerStep::Completed {
                            return FrameOutcome::Exit;
                        }
                        if inst.step != InstallerStep::Executing {
                            self.request_exit_modal();
                        }
                    } else if inst.step != InstallerStep::Executing {
                        self.installer = None;
                        self.scroll.reset();
                        self.emit_sound(SoundCue::NavBack);
                    }
                    FrameOutcome::Redraw
                } else if self.active_tab != NavTab::Overview {
                    self.switch_tab(NavTab::Overview);
                    FrameOutcome::Redraw
                } else {
                    self.request_exit_modal();
                    FrameOutcome::Redraw
                }
            }
            _ => FrameOutcome::Idle,
        }
    }

    fn handle_tap(&mut self, x: f32, y: f32) -> FrameOutcome {
        if self.hit_regions.is_empty() {
            let _ = self.render_display_list();
        }
        let Some(action) = self.hit_test(x, y) else {
            if self.kinetic.enabled || self.kinetic.showcase_fullscreen {
                self.kinetic.spawn_impulse(x, y);
                self.emit_sound(if self.kinetic.showcase_fullscreen {
                    SoundCue::RipplePing
                } else {
                    SoundCue::TouchPluck
                });
                return FrameOutcome::Redraw;
            }
            return FrameOutcome::Idle;
        };

        // Playful IBM geometric touch pulse + subtle background orbital ripple
        self.spawn_pulse(x, y);
        if self.kinetic.enabled {
            self.kinetic.spawn_impulse(x, y);
        }

        match action {
            UiAction::SelectTab(tab) => {
                if self.kiosk_mode {
                    return FrameOutcome::Idle;
                }
                let instant = self.nav_animation == NavAnimationMode::Instant;
                if self.metrics.nav_placement == NavPlacement::OverlayDrawer {
                    self.sidenav.close_drawer(instant);
                }
                if tab == NavTab::Root && self.root_requires_manager_takeover() {
                    self.request_su_manager_modal();
                    return FrameOutcome::Redraw;
                }
                if self.active_tab == tab {
                    self.emit_sound(SoundCue::TouchPluck);
                    return FrameOutcome::Redraw;
                }
                self.switch_tab(tab);
                match tab {
                    NavTab::Terminal if !self.terminal_ui.active => FrameOutcome::TermSpawn {
                        session_id: self.terminal_ui.session_id.clone(),
                        cols: self.terminal_ui.cols,
                        rows: self.terminal_ui.rows,
                        init_cmd: None,
                    },
                    NavTab::Files if !self.files_ui.live_loaded => FrameOutcome::FsList {
                        uri: self.files_ui.current_uri.clone(),
                    },
                    NavTab::Linux if !self.linux_ui.probed => FrameOutcome::LinuxProbe,
                    NavTab::SecurityAndHardware if !self.security_hw_ui.live_probed => {
                        FrameOutcome::SentinelRefresh
                    }
                    NavTab::SlotsAndStorage if !self.slots_ui.live_probed => {
                        FrameOutcome::SlotsRefresh
                    }
                    NavTab::RecoveryAndSeamless if !self.recovery_tools_ui.live_probed => {
                        FrameOutcome::RecoveryToolsProbe
                    }
                    NavTab::System if !self.automation_ui.live_loaded => {
                        FrameOutcome::AutomationReload
                    }
                    _ => FrameOutcome::Redraw,
                }
            }
            UiAction::ToggleSideNav => {
                if self.kiosk_mode {
                    return FrameOutcome::Idle;
                }
                if self.metrics.nav_placement == NavPlacement::OverlayDrawer {
                    let instant = self.nav_animation == NavAnimationMode::Instant;
                    self.sidenav.toggle_drawer(instant);
                    self.emit_sound(if self.sidenav.open {
                        SoundCue::NavForward
                    } else {
                        SoundCue::NavBack
                    });
                } else {
                    self.emit_sound(SoundCue::TouchPluck);
                }
                FrameOutcome::Redraw
            }
            UiAction::CloseSideNav => {
                let instant = self.nav_animation == NavAnimationMode::Instant;
                self.sidenav.close_drawer(instant);
                self.emit_sound(SoundCue::NavBack);
                FrameOutcome::Redraw
            }
            UiAction::SetNavAnimation(mode) => {
                self.set_nav_animation(mode);
                self.options_dirty = true;
                self.nav_transition.trigger(mode, 1.0, 0.55);
                if mode != NavAnimationMode::Instant {
                    self.view_transition
                        .restart(0.0, 1.0, 0.34, IbmCurve::ExpressiveEntrance);
                }
                self.emit_sound(SoundCue::ActionConfirm);
                self.status_banner = Some(format!(
                    "{}: {}",
                    self.strings().nav_anim_section,
                    mode.label(self.language)
                ));
                FrameOutcome::Redraw
            }
            UiAction::CycleTheme => {
                let next = self.theme.next();
                self.set_theme_animated(next);
                self.options_dirty = true;
                self.status_banner = Some(format!("IBM Carbon theme: {}", next.label()));
                FrameOutcome::Redraw
            }
            UiAction::SetTheme(theme) => {
                self.set_theme_animated(theme);
                self.options_dirty = true;
                self.status_banner = Some(format!("IBM Carbon theme: {}", theme.label()));
                FrameOutcome::Redraw
            }
            UiAction::CycleRotation => {
                self.rotation = self.rotation.next();
                if self.root_schema.context != ExecutionContext::CustomRecovery {
                    self.android_rotation = self.rotation;
                }
                self.options_dirty = true;
                self.trigger_rotation_motion(1.0);
                self.emit_sound(SoundCue::NavForward);
                self.status_banner = Some(format!("Orientation: {}°", self.rotation.degrees()));
                FrameOutcome::RotationChanged(self.rotation)
            }
            UiAction::SetRotation(rot) => {
                let prev = self.rotation;
                self.rotation = rot;
                if self.root_schema.context != ExecutionContext::CustomRecovery {
                    self.android_rotation = rot;
                }
                self.options_dirty = true;
                if rot != prev {
                    let delta = ((rot.degrees() as i32 - prev.degrees() as i32) + 360) % 360;
                    let dir = if delta <= 180 { 1.0 } else { -1.0 };
                    self.trigger_rotation_motion(dir);
                }
                self.emit_sound(SoundCue::ActionConfirm);
                self.status_banner = Some(format!("Orientation: {}°", rot.degrees()));
                FrameOutcome::RotationChanged(rot)
            }
            UiAction::SetScale(scale) => {
                self.set_scale_animated(scale);
                self.options_dirty = true;
                self.emit_sound(SoundCue::TouchPluck);
                self.status_banner = Some(format!("Interface scale: {:.0}%", scale * 100.0));
                FrameOutcome::Redraw
            }
            UiAction::SetLanguage(lang) => {
                self.language = lang;
                self.options_dirty = true;
                self.emit_sound(SoundCue::TouchPluck);
                self.status_banner = Some(format!("Language: {}", lang.label()));
                FrameOutcome::Redraw
            }
            UiAction::SetKineticBg(enabled) => {
                self.kinetic.enabled = enabled;
                self.options_dirty = true;
                self.emit_sound(SoundCue::ActionConfirm);
                self.status_banner = Some(format!(
                    "IBM Kinetic Canvas: {}",
                    if enabled {
                        "Dynamic 120Hz"
                    } else {
                        "Static Carbon"
                    }
                ));
                FrameOutcome::Redraw
            }
            UiAction::ToggleShowcase => {
                self.kinetic.showcase_fullscreen = !self.kinetic.showcase_fullscreen;
                if self.kinetic.showcase_fullscreen {
                    self.screensaver_choreo
                        .start(1.0, 0.58, IbmCurve::ExpressiveStandard);
                    self.emit_sound(SoundCue::ScreensaverEnter);
                } else {
                    self.screensaver_choreo
                        .start(0.0, 0.58, IbmCurve::ExpressiveStandard);
                    self.emit_sound(SoundCue::ScreensaverWake);
                }
                FrameOutcome::Redraw
            }
            UiAction::NextKineticChapter => {
                self.kinetic.next_chapter();
                self.emit_sound(SoundCue::NavForward);
                FrameOutcome::Redraw
            }
            UiAction::SetScreensaverEnabled(enabled) => {
                self.screensaver_enabled = enabled;
                self.idle_seconds = 0.0;
                self.options_dirty = true;
                self.emit_sound(SoundCue::ActionConfirm);
                self.status_banner = Some(format!(
                    "IBM Screensaver: {}",
                    if enabled { "ON" } else { "OFF" }
                ));
                FrameOutcome::Redraw
            }
            UiAction::SetScreensaverTimeout(secs) => {
                self.screensaver_timeout_sec = secs.clamp(5.0, 600.0);
                self.desk.idle_timeout_secs = self.screensaver_timeout_sec.round() as u32;
                self.idle_seconds = 0.0;
                self.options_dirty = true;
                self.emit_sound(SoundCue::TouchPluck);
                self.status_banner = Some(format!(
                    "Screensaver / Desk timeout: {:.0}s",
                    self.screensaver_timeout_sec
                ));
                FrameOutcome::Redraw
            }
            UiAction::SetScreensaverStyle(style) => {
                self.screensaver_style = style;
                self.desk.layout = style.to_desk_layout();
                self.options_dirty = true;
                self.emit_sound(SoundCue::TouchPluck);
                self.status_banner = Some(format!("Screensaver style: {}", style.label()));
                FrameOutcome::Redraw
            }
            UiAction::PreviewScreensaver => {
                self.enter_screensaver();
                FrameOutcome::Redraw
            }
            UiAction::ToggleSoundCategory(cat) => {
                let now_on = self.audio.toggle_category(cat);
                self.options_dirty = true;
                if now_on {
                    let preview = match cat {
                        SoundCategory::Master => SoundCue::ActionConfirm,
                        SoundCategory::Splash => SoundCue::SplashMnemonic,
                        SoundCategory::Touch => SoundCue::TouchPluck,
                        SoundCategory::Transitions => SoundCue::NavForward,
                        SoundCategory::Screensaver => SoundCue::ScreensaverWake,
                    };
                    self.emit_sound(preview);
                } else {
                    self.emit_haptic(HapticCue::TouchTap);
                }
                FrameOutcome::Redraw
            }
            UiAction::ToggleHapticCategory(cat) => {
                let now_on = self.haptics.toggle_category(cat);
                self.options_dirty = true;
                if now_on {
                    let preview = match cat {
                        HapticCategory::Master => HapticCue::ActionConfirm,
                        HapticCategory::Touch => HapticCue::TouchTap,
                        HapticCategory::Confirm => HapticCue::ActionConfirm,
                        HapticCategory::Screensaver => HapticCue::SplashPulse,
                    };
                    self.emit_haptic(preview);
                }
                if self.audio.is_allowed(SoundCue::TouchPluck) && self.pending_sounds.len() < 8 {
                    self.pending_sounds.push(SoundCue::TouchPluck);
                }
                FrameOutcome::Redraw
            }
            UiAction::SetHapticStrength(strength) => {
                self.haptics.strength = strength;
                self.haptics.master_enabled = true;
                self.options_dirty = true;
                self.emit_haptic(HapticCue::ActionConfirm);
                if self.audio.is_allowed(SoundCue::TouchPluck) && self.pending_sounds.len() < 8 {
                    self.pending_sounds.push(SoundCue::TouchPluck);
                }
                FrameOutcome::Redraw
            }
            UiAction::SelectModule(idx) => {
                if idx < self.telemetry.modules.len() {
                    self.selected_module = idx;
                    self.module_indicator
                        .start(idx as f32, 0.14, IbmCurve::ProductiveStandard);
                    self.inspector_transition
                        .restart(0.0, 1.0, 0.22, IbmCurve::ExpressiveEntrance);
                    self.emit_sound(SoundCue::TouchPluck);
                }
                FrameOutcome::Redraw
            }
            UiAction::ToggleModule(idx) => {
                if let Some(m) = self.telemetry.modules.get_mut(idx) {
                    m.enabled = !m.enabled;
                    let id = m.id.clone();
                    let name = m.name.clone();
                    let enabled = m.enabled;
                    self.emit_sound(SoundCue::ActionConfirm);
                    self.status_banner = Some(format!(
                        "{}: {}",
                        name,
                        if enabled { "ACTIVE" } else { "DISABLED" }
                    ));
                    return FrameOutcome::ModuleToggled { id, enabled };
                }
                FrameOutcome::Idle
            }
            UiAction::OpenTemplate(kind) => {
                if kind == PackageKind::CustomRom
                    && !self
                        .capability_availability(CapabilityId::CustomRomKernelGsiInstall)
                        .is_available()
                {
                    return self.reject_unavailable(
                        CapabilityId::CustomRomKernelGsiInstall,
                        "Custom ROM / OTA Template",
                    );
                }
                let manifest = match kind {
                    PackageKind::SystemlessModule => WizardManifest::template_systemless_module(),
                    PackageKind::SystemMod => WizardManifest::template_system_mod(),
                    PackageKind::CustomRom => WizardManifest::template_custom_rom(),
                };
                self.open_installer_session(manifest, None, None);
                FrameOutcome::Redraw
            }
            UiAction::OpenZipPackage(idx) => {
                if let Some(path) = self.telemetry.downloads.get(idx).map(|d| d.path.clone()) {
                    self.emit_sound(SoundCue::TouchPluck);
                    return FrameOutcome::OpenZipPackage(path);
                }
                FrameOutcome::Idle
            }
            UiAction::ToggleInstallerSection(section) => {
                match section {
                    InstallerSection::LocalPackages => {
                        self.installer_local_expanded = !self.installer_local_expanded;
                    }
                    InstallerSection::OnlineHub => {
                        self.installer_hub_expanded = !self.installer_hub_expanded;
                    }
                    InstallerSection::Templates => {
                        self.installer_templates_expanded = !self.installer_templates_expanded;
                    }
                }
                self.emit_sound(SoundCue::TouchPluck);
                FrameOutcome::Redraw
            }
            UiAction::RefreshOnlineHub => {
                self.emit_sound(SoundCue::TouchPluck);
                self.status_banner = Some("Syncing AURA Online Hub registry...".into());
                FrameOutcome::RefreshOnlineHub
            }
            UiAction::InstallHubProject(idx) => {
                if let Some(proj) = self.hub_projects.get(idx).cloned() {
                    self.emit_sound(SoundCue::TouchPluck);
                    self.status_banner = Some(format!(
                        "Online Hub: {} ({} · {} MB)",
                        proj.name, proj.tag, proj.size_mb
                    ));
                    return FrameOutcome::DownloadHubProject(proj);
                }
                FrameOutcome::Idle
            }
            UiAction::LaunchDiosHubInstall => {
                if let Some(badge) = self
                    .capability_availability(CapabilityId::CustomRomKernelGsiInstall)
                    .badge()
                {
                    self.status_banner = Some(if self.language == Language::De {
                        format!("DIOS-Installation gesperrt ({})", badge.label())
                    } else {
                        format!("DIOS install blocked ({})", badge.label())
                    });
                    return FrameOutcome::Redraw;
                }
                if let Some(card) = self.launch_dios_hub_offer() {
                    return FrameOutcome::PrepareDiosHubInstall(Box::new(card));
                }
                FrameOutcome::Idle
            }
            UiAction::InstallerClose => {
                if let Some(inst) = &self.installer
                    && inst.step != InstallerStep::Executing
                {
                    if self.kiosk_mode {
                        if inst.step == InstallerStep::Completed {
                            return FrameOutcome::Exit;
                        }
                        self.request_exit_modal();
                        return FrameOutcome::Redraw;
                    }
                    self.installer = None;
                    self.wifi_ui.clear_secret();
                    self.recovery_tools_ui.clear_fbe_pin();
                    self.recovery_tools_ui.pending_destructive_confirm = None;
                    if matches!(
                        self.osk.target,
                        Some(OskTarget::WifiPassword | OskTarget::RecoveryFbePin)
                    ) {
                        self.close_osk();
                    }
                    self.scroll.reset();
                    self.view_transition
                        .restart(0.0, 1.0, 0.24, IbmCurve::ExpressiveEntrance);
                    self.emit_sound(SoundCue::NavBack);
                    return FrameOutcome::Redraw;
                }
                FrameOutcome::Idle
            }
            UiAction::InstallerNext => {
                if let Some(inst) = &mut self.installer {
                    match inst.step {
                        InstallerStep::Preflight => {
                            if !inst.has_blocking_failure() || inst.dry_run {
                                inst.step = if inst.options.is_empty() {
                                    InstallerStep::Review
                                } else {
                                    InstallerStep::Configure
                                };
                                self.scroll.reset();
                                self.trigger_feature_transition(1.0, 0.45);
                                self.emit_sound(SoundCue::NavForward);
                            }
                        }
                        InstallerStep::Configure => {
                            inst.step = InstallerStep::Review;
                            self.scroll.reset();
                            self.trigger_feature_transition(1.0, 0.45);
                            self.emit_sound(SoundCue::NavForward);
                        }
                        _ => {}
                    }
                }
                FrameOutcome::Redraw
            }
            UiAction::InstallerBack => {
                if let Some(inst) = &mut self.installer {
                    match inst.step {
                        InstallerStep::Configure => {
                            inst.step = InstallerStep::Preflight;
                            self.scroll.reset();
                            self.trigger_feature_transition(-1.0, 0.45);
                            self.emit_sound(SoundCue::NavBack);
                        }
                        InstallerStep::Review => {
                            inst.step = if inst.options.is_empty() {
                                InstallerStep::Preflight
                            } else {
                                InstallerStep::Configure
                            };
                            self.scroll.reset();
                            self.trigger_feature_transition(-1.0, 0.45);
                            self.emit_sound(SoundCue::NavBack);
                        }
                        _ => {}
                    }
                }
                FrameOutcome::Redraw
            }
            UiAction::InstallerToggleDryRun => {
                if let Some(inst) = &mut self.installer
                    && inst.source_zip.is_some()
                {
                    inst.dry_run = !inst.dry_run;
                    self.emit_sound(SoundCue::TouchPluck);
                }
                FrameOutcome::Redraw
            }
            UiAction::InstallerToggleOption(idx) => {
                if let Some(inst) = &mut self.installer {
                    inst.toggle_option(idx);
                    inst.checks = crate::installer::evaluate_preflight_with_storage(
                        &inst.manifest,
                        &self.telemetry,
                        inst.source_zip.is_some(),
                        &inst.storage,
                        &inst.resolution,
                    );
                    self.emit_sound(SoundCue::TouchPluck);
                }
                FrameOutcome::Redraw
            }
            UiAction::InstallerSetStrategy(strategy) => {
                if let Some(inst) = &mut self.installer {
                    inst.set_strategy(strategy, &self.telemetry);
                    self.status_banner = Some(format!("Install strategy: {}", strategy.label()));
                    self.emit_sound(SoundCue::ActionConfirm);
                }
                FrameOutcome::Redraw
            }
            UiAction::InstallerOpenSuperResize => {
                if let Some(inst) = &mut self.installer {
                    inst.set_strategy(InstallStrategy::SuperResizeRequired, &self.telemetry);
                    self.status_banner = Some(
                        "Handover to aura-super Smart-Resize requires mandatory super partition backup first."
                            .into(),
                    );
                    self.emit_sound(SoundCue::ActionConfirm);
                }
                FrameOutcome::Redraw
            }
            UiAction::InstallerStart => {
                if let Some(inst) = &self.installer
                    && !inst.dry_run
                    && inst.manifest.package_kind == PackageKind::CustomRom
                    && !self
                        .capability_availability(CapabilityId::CustomRomKernelGsiInstall)
                        .is_available()
                {
                    return self.reject_unavailable(
                        CapabilityId::CustomRomKernelGsiInstall,
                        "Custom ROM / Kernel Live Install",
                    );
                }
                if let Some(inst) = &mut self.installer {
                    inst.begin_execution();
                    self.scroll.reset();
                    if !inst.dry_run
                        && let Some(zip_path) = inst.source_zip.clone()
                    {
                        let manifest = Box::new(inst.manifest.clone());
                        let props = inst.selected_prop_overrides();
                        let dirs = inst.selected_extract_dirs();
                        let strategy = inst.resolution.effective_strategy;
                        let selected_ids = inst.selected_item_ids();
                        let replaces_aosp = inst.selected_replaces_aosp();
                        self.emit_sound(SoundCue::ActionConfirm);
                        return FrameOutcome::ExecuteLiveInstall {
                            zip_path,
                            manifest,
                            props,
                            dirs,
                            strategy,
                            selected_ids,
                            replaces_aosp,
                        };
                    }
                    self.emit_sound(SoundCue::ActionConfirm);
                }
                FrameOutcome::Redraw
            }
            UiAction::ApplySetting { key, value } => {
                if let Some(cap) = capability_for_setting_key(&key)
                    && !self.capability_availability(cap).is_available()
                {
                    return self.reject_unavailable(cap, &key);
                }
                let ctx = self.root_schema.context;
                let mut found_title = None;
                let mut blocked = false;
                let mut requires_reboot = false;

                for group in &mut self.root_schema.groups {
                    if let Some(item) = group.items.iter_mut().find(|i| i.key == key) {
                        if !item.availability.is_interactive_in(ctx) {
                            blocked = true;
                            found_title = Some(item.title.clone());
                            break;
                        }
                        found_title = Some(item.title.clone());
                        requires_reboot = item.reboot != RebootRequirement::None;
                        match (&mut item.control, &value) {
                            (SettingControl::Toggle { value: cur }, SettingValue::Bool(next)) => {
                                *cur = *next;
                            }
                            (
                                SettingControl::Select { value: cur, .. },
                                SettingValue::String(next),
                            ) => {
                                *cur = next.clone();
                            }
                            (
                                SettingControl::AppList {
                                    selected_count,
                                    entries,
                                    ..
                                },
                                SettingValue::AppToggle {
                                    package_name,
                                    enabled,
                                },
                            ) => {
                                for entry in entries.iter_mut() {
                                    if entry.package_name == *package_name {
                                        entry.selected = *enabled;
                                    }
                                }
                                *selected_count = entries.iter().filter(|e| e.selected).count();
                            }
                            (
                                SettingControl::Secret {
                                    configured,
                                    masked_preview,
                                    ..
                                },
                                SettingValue::SecretRotate { new_secret },
                            ) => {
                                *configured = true;
                                *masked_preview = if new_secret.len() >= 4 {
                                    let head: String = new_secret.chars().take(2).collect();
                                    let tail: String = new_secret
                                        .chars()
                                        .rev()
                                        .take(2)
                                        .collect::<String>()
                                        .chars()
                                        .rev()
                                        .collect();
                                    format!("{head}****{tail} (0600 FBE)")
                                } else {
                                    "Rotated (0600 FBE)".into()
                                };
                            }
                            _ => {}
                        }
                        break;
                    }
                }

                if blocked {
                    self.emit_sound(SoundCue::NavBack);
                    let label = found_title.unwrap_or_else(|| key.clone());
                    self.status_banner = Some(format!("{label}: BOOTMODE ONLY"));
                    return FrameOutcome::Redraw;
                }

                if requires_reboot {
                    self.root_schema.pending_reboot = true;
                }
                let label = found_title.unwrap_or_else(|| key.clone());
                self.status_banner = Some(format!("Root setting queued: {label}"));
                self.emit_sound(SoundCue::ActionConfirm);
                FrameOutcome::ApplyRootSetting { key, value }
            }
            UiAction::ToggleAppListExpanded(key) => {
                if self.expanded_app_list.as_deref() == Some(key.as_str()) {
                    self.expanded_app_list = None;
                } else {
                    self.expanded_app_list = Some(key);
                }
                self.emit_sound(SoundCue::TouchPluck);
                FrameOutcome::Redraw
            }
            UiAction::RequestConfirmSettingAction { key, title, prompt } => {
                if let Some(cap) = capability_for_setting_key(&key)
                    && !self.capability_availability(cap).is_available()
                {
                    return self.reject_unavailable(cap, &title);
                }
                self.request_root_confirm_modal(key, title, prompt);
                FrameOutcome::Redraw
            }
            UiAction::CancelConfirmSettingAction => {
                self.cancel_root_confirm_modal();
                FrameOutcome::Redraw
            }
            UiAction::ConfirmSettingAction => {
                let Some((key, title, _prompt)) = self.pending_confirm_action.take() else {
                    return FrameOutcome::Idle;
                };
                if let Some(cap) = capability_for_setting_key(&key)
                    && !self.capability_availability(cap).is_available()
                {
                    self.pressed_action = None;
                    self.root_confirm_anim
                        .start(0.0, 0.16, IbmCurve::ProductiveStandard);
                    return self.reject_unavailable(cap, &title);
                }
                self.pressed_action = None;
                self.root_confirm_anim
                    .start(0.0, 0.16, IbmCurve::ProductiveStandard);
                self.emit_sound(SoundCue::ActionConfirm);
                if key == "aura.rollback.restore" {
                    if let Some(snapshot_id) = self.runtime_state.latest_snapshot_id.clone() {
                        self.status_banner = Some(format!("Restoring snapshot {snapshot_id}..."));
                        return FrameOutcome::RestoreSnapshot { snapshot_id };
                    }
                    self.status_banner = Some("No snapshot available to restore.".into());
                    return FrameOutcome::Redraw;
                }
                if key == "aura.uninstall.complete" {
                    self.status_banner = Some(
                        if self.language == Language::De {
                            "Entferne /data/adb/aura/, 99-aura.sh-Hooks, Symlinks & Trigger-APK..."
                        } else {
                            "Removing /data/adb/aura/, 99-aura.sh hooks, symlinks & trigger APK..."
                        }
                        .into(),
                    );
                    return FrameOutcome::UninstallAura;
                }
                self.status_banner = Some(format!("Action confirmed: {title}"));
                FrameOutcome::ApplyRootSetting {
                    key,
                    value: SettingValue::Trigger,
                }
            }
            UiAction::ToggleWebUi => {
                if self.root_schema.context == ExecutionContext::CustomRecovery {
                    self.emit_sound(SoundCue::NavBack);
                    self.status_banner = Some("Localhost WebUI: BOOTMODE ONLY".into());
                    return FrameOutcome::Redraw;
                }
                self.runtime_state.webui_enabled = !self.runtime_state.webui_enabled;
                let enabled = self.runtime_state.webui_enabled;
                self.emit_sound(SoundCue::ActionConfirm);
                self.status_banner = Some(format!(
                    "Localhost WebUI (127.0.0.1:{}): {}",
                    self.runtime_state.webui_port,
                    if enabled { "ON" } else { "OFF" }
                ));
                FrameOutcome::WebUiControl {
                    action: if enabled { "start" } else { "stop" }.into(),
                    port: Some(self.runtime_state.webui_port),
                }
            }
            UiAction::RotateWebUiToken => {
                if self.root_schema.context == ExecutionContext::CustomRecovery {
                    self.emit_sound(SoundCue::NavBack);
                    self.status_banner = Some("Localhost WebUI token: BOOTMODE ONLY".into());
                    return FrameOutcome::Redraw;
                }
                self.emit_sound(SoundCue::ActionConfirm);
                self.status_banner = Some("Rotating 256-bit WebUI session token...".into());
                FrameOutcome::WebUiControl {
                    action: "rotate_token".into(),
                    port: Some(self.runtime_state.webui_port),
                }
            }
            UiAction::ToggleStrictMode => {
                if !self
                    .capability_availability(CapabilityId::SeamlessPathBRamRecovery)
                    .is_available()
                {
                    return self
                        .reject_unavailable(CapabilityId::SeamlessPathBRamRecovery, "Strict Mode");
                }
                let next = !self.seamless_policy.strict_mode;
                self.seamless_policy.strict_mode = next;
                self.runtime_state.strict_mode = next;
                self.runtime_state.recent_audit_entries.insert(
                    0,
                    AuditEntrySummary {
                        timestamp_s: 0,
                        event: "strict_mode_toggle".into(),
                        tier: if next { "native_recovery" } else { "live_ab" }.into(),
                        outcome: "ok".into(),
                        detail: format!("strict_mode={next}"),
                    },
                );
                self.runtime_state.recent_audit_entries.truncate(16);
                self.emit_sound(SoundCue::ActionConfirm);
                self.status_banner = Some(if next {
                    "Strict Mode ON — Path B disabled, forcing Native AURA Recovery.".into()
                } else {
                    "Strict Mode OFF — Path B RAM Soft-Recovery permitted.".into()
                });
                FrameOutcome::SetStrictMode(next)
            }
            UiAction::PreviewKineticCurtain(requested_tier) => {
                let cap = match requested_tier {
                    SeamlessTier::LiveAb => CapabilityId::SeamlessPathALiveAbFlash,
                    SeamlessTier::RamSoftRecovery => CapabilityId::SeamlessPathBRamRecovery,
                    SeamlessTier::NativeRecovery => CapabilityId::SeamlessPathCNativeRecovery,
                };
                if !self.capability_availability(cap).is_available() {
                    return self.reject_unavailable(cap, requested_tier.label(self.language));
                }
                let target = self.seamless_policy.enforce_tier(requested_tier);
                self.runtime_state.seamless_nonce_counter =
                    self.runtime_state.seamless_nonce_counter.saturating_add(1);
                let cp = self
                    .kinetic
                    .capture_checkpoint(target, self.runtime_state.seamless_nonce_counter);
                self.kinetic_curtain.begin(target, cp.clone());
                self.emit_sound(SoundCue::ScreensaverEnter);
                if target != requested_tier {
                    self.status_banner = Some(
                        "Strict Mode blocked Path B — escalating via Kinetic Curtain to Native Recovery."
                            .into(),
                    );
                } else {
                    self.status_banner = Some(format!(
                        "Kinetic Curtain -> {} (ch {}, {}ms)",
                        target.trust_mode().label(),
                        cp.chapter_id,
                        cp.t_phase_ms
                    ));
                }
                FrameOutcome::SeamlessEscalate {
                    target,
                    checkpoint: cp,
                }
            }
            UiAction::AbortKineticCurtain => {
                self.kinetic_curtain.abort();
                self.emit_sound(SoundCue::NavBack);
                self.status_banner = Some("Kinetic Curtain transition aborted.".into());
                FrameOutcome::Redraw
            }
            UiAction::CycleDeskLayout => {
                let all = crate::desk_instrument::DeskLayout::ALL;
                let idx = all.iter().position(|l| *l == self.desk.layout).unwrap_or(0);
                self.desk.layout = all[(idx + 1) % all.len()];
                self.screensaver_style =
                    crate::desk_instrument::ScreensaverStyle::from_desk_layout(self.desk.layout);
                self.options_dirty = true;
                self.trigger_feature_transition(1.0, 0.35);
                self.status_banner = Some(format!("Desk Layout: {}", self.desk.layout.label()));
                self.emit_sound(SoundCue::TouchPluck);
                FrameOutcome::Redraw
            }
            UiAction::ToggleDreamServiceBypass => {
                self.desk.dream_service_bypass = !self.desk.dream_service_bypass;
                self.options_dirty = true;
                self.status_banner = Some(format!(
                    "DreamService Bypass: {}",
                    if self.desk.dream_service_bypass {
                        "ON (auto-restore)"
                    } else {
                        "OFF"
                    }
                ));
                self.emit_sound(SoundCue::ActionConfirm);
                FrameOutcome::SetDreamServiceBypass(self.desk.dream_service_bypass)
            }
            UiAction::SetSlotsSubtab(idx) => {
                let next = idx.min(2);
                if next != self.slots_subtab {
                    let dir = if next >= self.slots_subtab { 1.0 } else { -1.0 };
                    self.slots_subtab = next;
                    self.trigger_feature_transition(dir, 0.22);
                }
                self.emit_sound(SoundCue::TouchPluck);
                FrameOutcome::Redraw
            }
            UiAction::ReplaySplash => {
                self.active_tab = NavTab::Overview;
                self.nav_indicator = Tween::settled(0.0);
                self.start_splash();
                FrameOutcome::Redraw
            }
            UiAction::RequestExit => {
                self.request_exit_modal();
                FrameOutcome::Redraw
            }
            UiAction::CancelExit => {
                self.cancel_exit_modal();
                FrameOutcome::Redraw
            }
            UiAction::ConfirmExit => FrameOutcome::Exit,
            UiAction::CancelSuManagerTakeover => {
                self.cancel_su_manager_modal();
                FrameOutcome::Redraw
            }
            UiAction::OpenOnboarding => {
                self.start_onboarding();
                FrameOutcome::Redraw
            }
            UiAction::OnboardingNext => {
                self.onboarding.next_step();
                self.emit_sound(SoundCue::NavForward);
                FrameOutcome::Redraw
            }
            UiAction::OnboardingBack => {
                self.onboarding.prev_step();
                self.emit_sound(SoundCue::NavBack);
                FrameOutcome::Redraw
            }
            UiAction::OnboardingSkip => {
                self.onboarding.skip();
                self.options_dirty = true;
                self.emit_sound(SoundCue::NavBack);
                FrameOutcome::Redraw
            }
            UiAction::OnboardingFinish => {
                self.onboarding.finish();
                self.options_dirty = true;
                self.emit_sound(SoundCue::ActionConfirm);
                self.status_banner = Some(format!(
                    "{}: {}",
                    self.strings().workspace_profile_section,
                    self.onboarding.profile.label(self.language)
                ));
                FrameOutcome::Redraw
            }
            UiAction::SetWorkspaceProfile(profile) => {
                self.set_workspace_profile(profile);
                FrameOutcome::Redraw
            }
            UiAction::ToggleSideNavMore => {
                self.onboarding.sidenav_more_expanded = !self.onboarding.sidenav_more_expanded;
                self.emit_sound(SoundCue::TouchPluck);
                FrameOutcome::Redraw
            }
            UiAction::ToggleCommandPalette => {
                if self.kiosk_mode {
                    return FrameOutcome::Idle;
                }
                self.command_palette.toggle();
                if !self.command_palette.open && self.osk.target == Some(OskTarget::CommandPalette)
                {
                    self.close_osk();
                }
                self.emit_sound(if self.command_palette.open {
                    SoundCue::NavForward
                } else {
                    SoundCue::NavBack
                });
                FrameOutcome::Redraw
            }
            UiAction::CloseCommandPalette => {
                if self.osk.target == Some(OskTarget::CommandPalette) {
                    self.close_osk();
                }
                self.command_palette.close_palette();
                self.emit_sound(SoundCue::NavBack);
                FrameOutcome::Redraw
            }
            UiAction::PaletteOpenOsk => {
                if self.command_palette.open {
                    let instant = self.nav_animation == NavAnimationMode::Instant;
                    self.osk.open_for(OskTarget::CommandPalette, instant);
                    self.emit_sound(SoundCue::TouchPluck);
                    return FrameOutcome::Redraw;
                }
                FrameOutcome::Idle
            }
            UiAction::PaletteSetQuery(q) => {
                self.command_palette.set_query(q);
                self.emit_sound(SoundCue::TouchPluck);
                FrameOutcome::Redraw
            }
            UiAction::PaletteExecute(act) => self.execute_palette_action(act),
            UiAction::CheckSelfUpdate => {
                self.status_banner = Some(
                    if self.language == Language::De {
                        "Self-Updater: Prüfe GitHub Releases (SHA-256 + Ed25519)..."
                    } else {
                        "Self-Updater: Checking GitHub Releases (SHA-256 + Ed25519)..."
                    }
                    .into(),
                );
                self.emit_sound(SoundCue::TouchPluck);
                FrameOutcome::CheckSelfUpdate
            }
            UiAction::ApplySelfUpdate => {
                self.status_banner = Some(
                    if self.language == Language::De {
                        "OTA-Update wird heruntergeladen, geprüft (SHA-256) & atomar installiert..."
                    } else {
                        "Downloading, verifying (SHA-256) & installing OTA update atomically..."
                    }
                    .into(),
                );
                self.emit_sound(SoundCue::ActionConfirm);
                FrameOutcome::ApplySelfUpdate
            }
            UiAction::OpenCloudBackup => {
                self.files_subtab = FilesSubtab::CloudBackup;
                self.switch_tab(NavTab::Files);
                FrameOutcome::Redraw
            }
            UiAction::SetFilesSubtab(sub) => {
                if self.files_subtab != sub {
                    let dir = if sub == FilesSubtab::CloudBackup {
                        1.0
                    } else {
                        -1.0
                    };
                    self.files_subtab = sub;
                    self.scroll.reset();
                    self.trigger_feature_transition(dir, 0.22);
                }
                self.emit_sound(SoundCue::TouchPluck);
                FrameOutcome::Redraw
            }
            UiAction::SetRootSubtab(sub) => {
                let changed = self.root_subtab != sub;
                if changed {
                    if self.osk.open {
                        self.close_osk();
                    }
                    if self.root_subtab == RootSubtab::Vault {
                        self.vault_ui.clear_passphrase();
                    }
                    let dir = if sub.index() >= self.root_subtab.index() {
                        1.0
                    } else {
                        -1.0
                    };
                    self.root_subtab = sub;
                    self.scroll.reset();
                    self.trigger_feature_transition(dir, 0.22);
                }
                self.emit_sound(SoundCue::TouchPluck);
                match sub {
                    RootSubtab::Grants if !self.grants_ui.live_loaded => {
                        FrameOutcome::RefreshGrants
                    }
                    RootSubtab::Tune if !self.tune_ui.status.live_probed => {
                        FrameOutcome::RefreshTune
                    }
                    _ => FrameOutcome::Redraw,
                }
            }
            UiAction::GrantsSetFilter(mode) => {
                self.grants_ui.filter = mode;
                self.scroll.reset();
                self.emit_sound(SoundCue::TouchPluck);
                FrameOutcome::Redraw
            }
            UiAction::GrantsCycleFilter => {
                self.grants_ui.cycle_filter();
                self.scroll.reset();
                self.emit_sound(SoundCue::TouchPluck);
                FrameOutcome::Redraw
            }
            UiAction::GrantsSelectUid(uid) => {
                if self.grants_ui.selected_uid == Some(uid) {
                    self.grants_ui.selected_uid = None;
                } else {
                    self.grants_ui.selected_uid = Some(uid);
                }
                self.emit_sound(SoundCue::TouchPluck);
                FrameOutcome::Redraw
            }
            UiAction::GrantsSetRole { uid, role_bit } => {
                let default_ttl = self.grants_ui.default_oneshot_ttl_secs;
                let Some(entry) = self.grants_ui.entries.iter().find(|e| e.uid == uid) else {
                    return FrameOutcome::Idle;
                };
                let pkg = entry.package_name.clone();
                let flags = entry.flags_mask;
                let ttl_secs = if (role_bit & GRANT_ROLE_ONE_SHOT) != 0 {
                    default_ttl.max(30)
                } else {
                    0
                };
                // ROLE_FULL_ROOT ALWAYS requires physical Volume-Up Hardware-Gate confirmation.
                if (role_bit & GRANT_ROLE_FULL_ROOT) != 0 {
                    self.grants_ui.pending_hw_gate = Some(PendingHwGateGrant {
                        uid,
                        package_name: pkg,
                        roles_mask: role_bit,
                        flags_mask: flags,
                        ttl_secs: 0,
                    });
                    self.emit_sound(SoundCue::ActionConfirm);
                    return FrameOutcome::Redraw;
                }
                self.emit_sound(SoundCue::ActionConfirm);
                FrameOutcome::UapiSetGrant {
                    uid,
                    package_name: pkg,
                    roles: role_bit,
                    flags,
                    ttl_secs,
                    hardware_gate_confirmed: false,
                }
            }
            UiAction::GrantsToggleSuShim(uid) => {
                let Some(entry) = self
                    .grants_ui
                    .entries
                    .iter()
                    .find(|e| e.uid == uid)
                    .cloned()
                else {
                    return FrameOutcome::Idle;
                };
                if !entry.granted || entry.roles_mask == 0 {
                    self.status_banner = Some("Select a role before toggling su shim.".into());
                    return FrameOutcome::Redraw;
                }
                let next_flags = entry.flags_mask ^ GRANT_FLAG_LEGACY_SU_SHIM;
                let needs_hw_gate = (entry.roles_mask & GRANT_ROLE_FULL_ROOT) != 0;
                if needs_hw_gate {
                    self.grants_ui.pending_hw_gate = Some(PendingHwGateGrant {
                        uid,
                        package_name: entry.package_name,
                        roles_mask: entry.roles_mask,
                        flags_mask: next_flags,
                        ttl_secs: entry.ttl_secs,
                    });
                    self.emit_sound(SoundCue::ActionConfirm);
                    return FrameOutcome::Redraw;
                }
                self.emit_sound(SoundCue::TouchPluck);
                FrameOutcome::UapiSetGrant {
                    uid,
                    package_name: entry.package_name,
                    roles: entry.roles_mask,
                    flags: next_flags,
                    ttl_secs: entry.ttl_secs,
                    hardware_gate_confirmed: false,
                }
            }
            UiAction::GrantsRevoke(uid) => {
                self.emit_sound(SoundCue::NavBack);
                FrameOutcome::UapiRevokeGrant { uid }
            }
            UiAction::GrantsConfirmHwGate => {
                let Some(pending) = self.grants_ui.pending_hw_gate.take() else {
                    return FrameOutcome::Idle;
                };
                self.emit_sound(SoundCue::ActionConfirm);
                FrameOutcome::UapiSetGrant {
                    uid: pending.uid,
                    package_name: pending.package_name,
                    roles: pending.roles_mask,
                    flags: pending.flags_mask,
                    ttl_secs: pending.ttl_secs,
                    hardware_gate_confirmed: true,
                }
            }
            UiAction::GrantsCancelHwGate => {
                self.grants_ui.pending_hw_gate = None;
                self.status_banner = Some("ROLE_FULL_ROOT cancelled.".into());
                self.emit_sound(SoundCue::NavBack);
                FrameOutcome::Redraw
            }
            UiAction::GrantsRefresh => {
                self.emit_sound(SoundCue::TouchPluck);
                FrameOutcome::RefreshGrants
            }
            UiAction::TuneSelectProfile(prof) => {
                self.tune_ui.applying = true;
                self.emit_sound(SoundCue::ActionConfirm);
                FrameOutcome::TuneApplyProfile(prof)
            }
            UiAction::TuneToggleAutoSwitch => {
                let next = !self.tune_ui.status.auto_switch_enabled;
                self.emit_sound(SoundCue::TouchPluck);
                FrameOutcome::TuneSetAutoSwitch(next)
            }
            UiAction::VaultToggleKeyMode => {
                self.vault_ui.key_mode = self.vault_ui.key_mode.toggle();
                self.emit_sound(SoundCue::TouchPluck);
                FrameOutcome::Redraw
            }
            UiAction::VaultRunPrelockCheck => {
                self.emit_sound(SoundCue::TouchPluck);
                FrameOutcome::VaultPrelockCheck
            }
            UiAction::VaultSelectStep(idx) => {
                if self.osk.open {
                    self.close_osk();
                }
                self.vault_ui.select_step(idx);
                self.emit_sound(SoundCue::TouchPluck);
                FrameOutcome::Redraw
            }
            UiAction::VaultTogglePassphraseFocus => {
                let instant = self.nav_animation == NavAnimationMode::Instant;
                self.vault_ui.passphrase_focused = true;
                self.osk.open_for(OskTarget::VaultPassphrase, instant);
                self.emit_sound(SoundCue::TouchPluck);
                FrameOutcome::Redraw
            }
            UiAction::VaultTogglePassphraseReveal => {
                self.vault_ui.passphrase_visible = !self.vault_ui.passphrase_visible;
                self.emit_sound(SoundCue::TouchPluck);
                FrameOutcome::Redraw
            }
            UiAction::VaultGenerateKey => {
                if self.vault_ui.passphrase_input.trim().is_empty() {
                    let instant = self.nav_animation == NavAnimationMode::Instant;
                    self.vault_ui.passphrase_focused = true;
                    self.osk.open_for(OskTarget::VaultPassphrase, instant);
                    self.status_banner = Some(
                        if self.language == Language::De {
                            "Bitte zuerst eine Vault-Passphrase eingeben."
                        } else {
                            "Enter a Vault passphrase first."
                        }
                        .into(),
                    );
                    self.emit_sound(SoundCue::TouchPluck);
                    return FrameOutcome::Redraw;
                }
                self.close_osk();
                self.vault_ui.passphrase_visible = false;
                let pw = self.vault_ui.passphrase_input.clone();
                self.emit_sound(SoundCue::ActionConfirm);
                FrameOutcome::VaultGenerateKey(pw)
            }
            UiAction::VaultDryRunFlash => {
                if self.vault_ui.passphrase_input.trim().is_empty() {
                    let instant = self.nav_animation == NavAnimationMode::Instant;
                    self.vault_ui.passphrase_focused = true;
                    self.osk.open_for(OskTarget::VaultPassphrase, instant);
                    self.status_banner = Some(
                        if self.language == Language::De {
                            "Bitte Vault-Passphrase eingeben, um vault-keys.enc zu entschlüsseln."
                        } else {
                            "Enter your Vault passphrase to unlock vault-keys.enc."
                        }
                        .into(),
                    );
                    self.emit_sound(SoundCue::TouchPluck);
                    return FrameOutcome::Redraw;
                }
                self.close_osk();
                self.vault_ui.passphrase_visible = false;
                let pw = self.vault_ui.passphrase_input.clone();
                self.emit_sound(SoundCue::ActionConfirm);
                FrameOutcome::VaultDryRunFlash(pw)
            }
            UiAction::OskDismiss => {
                self.close_osk();
                self.emit_sound(SoundCue::NavBack);
                FrameOutcome::Redraw
            }
            UiAction::OskNoop => FrameOutcome::Idle,
            UiAction::OskKey(key) => {
                let Some(target) = self.osk.target else {
                    return FrameOutcome::Idle;
                };
                match key {
                    OskKey::Shift => {
                        self.osk.toggle_shift();
                        self.emit_sound(SoundCue::TouchPluck);
                        FrameOutcome::Redraw
                    }
                    OskKey::SwitchLayer(layer) => {
                        self.osk.set_layer(layer);
                        self.emit_sound(SoundCue::TouchPluck);
                        FrameOutcome::Redraw
                    }
                    OskKey::Dismiss => {
                        self.close_osk();
                        self.emit_sound(SoundCue::NavBack);
                        FrameOutcome::Redraw
                    }
                    OskKey::Char(raw) => {
                        let ch = self.osk.resolve_char(raw);
                        self.emit_sound(SoundCue::TouchPluck);
                        match target {
                            OskTarget::VaultPassphrase => {
                                self.vault_ui.push_passphrase_char(ch);
                                FrameOutcome::Redraw
                            }
                            OskTarget::WifiPassword => {
                                self.wifi_ui.push_password_char(ch);
                                FrameOutcome::Redraw
                            }
                            OskTarget::RecoveryFbePin => {
                                self.recovery_tools_ui.push_fbe_pin_char(ch);
                                FrameOutcome::Redraw
                            }
                            OskTarget::CommandPalette => {
                                self.command_palette.push_char(ch);
                                FrameOutcome::Redraw
                            }
                            OskTarget::Terminal => {
                                let mut buf = [0u8; 4];
                                let bytes = ch.encode_utf8(&mut buf).as_bytes();
                                let data = self.terminal_ui.apply_modifiers(bytes);
                                FrameOutcome::TermWrite {
                                    session_id: self.terminal_ui.session_id.clone(),
                                    data,
                                }
                            }
                        }
                    }
                    OskKey::Space => {
                        let ch = self.osk.resolve_char(' ');
                        self.emit_sound(SoundCue::TouchPluck);
                        match target {
                            OskTarget::VaultPassphrase => {
                                self.vault_ui.push_passphrase_char(ch);
                                FrameOutcome::Redraw
                            }
                            OskTarget::WifiPassword => {
                                self.wifi_ui.push_password_char(ch);
                                FrameOutcome::Redraw
                            }
                            OskTarget::RecoveryFbePin => {
                                self.recovery_tools_ui.push_fbe_pin_char(ch);
                                FrameOutcome::Redraw
                            }
                            OskTarget::CommandPalette => {
                                self.command_palette.push_char(ch);
                                FrameOutcome::Redraw
                            }
                            OskTarget::Terminal => {
                                let data = self.terminal_ui.apply_modifiers(b" ");
                                FrameOutcome::TermWrite {
                                    session_id: self.terminal_ui.session_id.clone(),
                                    data,
                                }
                            }
                        }
                    }
                    OskKey::Backspace => {
                        self.emit_sound(SoundCue::TouchPluck);
                        match target {
                            OskTarget::VaultPassphrase => {
                                self.vault_ui.pop_passphrase_char();
                                FrameOutcome::Redraw
                            }
                            OskTarget::WifiPassword => {
                                self.wifi_ui.pop_password_char();
                                FrameOutcome::Redraw
                            }
                            OskTarget::RecoveryFbePin => {
                                self.recovery_tools_ui.pop_fbe_pin_char();
                                FrameOutcome::Redraw
                            }
                            OskTarget::CommandPalette => {
                                self.command_palette.pop_char();
                                FrameOutcome::Redraw
                            }
                            OskTarget::Terminal => FrameOutcome::TermWrite {
                                session_id: self.terminal_ui.session_id.clone(),
                                data: vec![0x7f],
                            },
                        }
                    }
                    OskKey::Enter => match target {
                        OskTarget::VaultPassphrase | OskTarget::WifiPassword => {
                            self.close_osk();
                            self.emit_sound(SoundCue::ActionConfirm);
                            FrameOutcome::Redraw
                        }
                        OskTarget::RecoveryFbePin => {
                            self.close_osk();
                            self.emit_sound(SoundCue::ActionConfirm);
                            let pin = std::mem::take(&mut self.recovery_tools_ui.fbe_pin_input);
                            self.recovery_tools_ui.fbe_pin_visible = false;
                            if pin.is_empty() {
                                FrameOutcome::Redraw
                            } else {
                                FrameOutcome::RecoveryDecryptFbe(pin)
                            }
                        }
                        OskTarget::CommandPalette => {
                            self.close_osk();
                            if self.command_palette.open {
                                let results = search_commands(self, &self.command_palette.query);
                                let idx = self
                                    .command_palette
                                    .selected_index
                                    .min(results.len().saturating_sub(1));
                                if let Some(item) = results.into_iter().nth(idx) {
                                    return self.execute_palette_action(item.action);
                                }
                                self.command_palette.close_palette();
                            }
                            FrameOutcome::Redraw
                        }
                        OskTarget::Terminal => {
                            self.emit_sound(SoundCue::TouchPluck);
                            FrameOutcome::TermWrite {
                                session_id: self.terminal_ui.session_id.clone(),
                                data: vec![b'\r'],
                            }
                        }
                    },
                }
            }
            UiAction::VaultDryRunRestore => {
                self.emit_sound(SoundCue::ActionConfirm);
                FrameOutcome::VaultDryRunRestore
            }
            UiAction::WifiScan => {
                self.wifi_ui.status = WifiUiStatus::Scanning;
                self.wifi_ui.offline_selected = false;
                self.wifi_ui.status_note = None;
                self.emit_sound(SoundCue::TouchPluck);
                FrameOutcome::WifiScan
            }
            UiAction::WifiSelectNetwork(idx) => {
                self.wifi_ui.select_network(idx);
                self.emit_sound(SoundCue::TouchPluck);
                FrameOutcome::Redraw
            }
            UiAction::WifiTogglePasswordFocus => {
                let instant = self.nav_animation == NavAnimationMode::Instant;
                if self.osk.open && self.osk.target == Some(OskTarget::WifiPassword) {
                    self.close_osk();
                } else {
                    self.wifi_ui.password_focused = true;
                    self.osk.open_for(OskTarget::WifiPassword, instant);
                }
                self.emit_sound(SoundCue::TouchPluck);
                FrameOutcome::Redraw
            }
            UiAction::WifiTogglePasswordReveal => {
                self.wifi_ui.password_visible = !self.wifi_ui.password_visible;
                self.emit_sound(SoundCue::TouchPluck);
                FrameOutcome::Redraw
            }
            UiAction::WifiConnect => {
                let Some(net) = self.wifi_ui.selected_network().cloned() else {
                    return FrameOutcome::Redraw;
                };
                if net.security != WifiSecurityUi::Open && self.wifi_ui.password_input.is_empty() {
                    let instant = self.nav_animation == NavAnimationMode::Instant;
                    self.wifi_ui.password_focused = true;
                    self.osk.open_for(OskTarget::WifiPassword, instant);
                    self.wifi_ui.status_note = Some(if self.language == Language::De {
                        "Bitte WLAN-Passwort eingeben".into()
                    } else {
                        "Enter Wi-Fi password".into()
                    });
                    return FrameOutcome::Redraw;
                }
                self.close_osk();
                self.wifi_ui.status = WifiUiStatus::Connecting;
                self.wifi_ui.offline_selected = false;
                self.wifi_ui.password_visible = false;
                self.wifi_ui.status_note = None;
                let password = std::mem::take(&mut self.wifi_ui.password_input);
                self.emit_sound(SoundCue::ActionConfirm);
                FrameOutcome::WifiConnect {
                    ssid: net.ssid,
                    password,
                    security: net.security,
                }
            }
            UiAction::WifiContinueOffline => {
                self.close_osk();
                self.wifi_ui.clear_secret();
                self.wifi_ui.offline_selected = true;
                self.wifi_ui.status = WifiUiStatus::Offline;
                self.wifi_ui.status_note = None;
                self.emit_sound(SoundCue::ActionConfirm);
                FrameOutcome::WifiContinueOffline
            }
            UiAction::DiosNext => {
                if let Some(d) = &mut self.dios_setup {
                    if d.step == DiosStep::Preflight && !d.can_advance_preflight() {
                        return FrameOutcome::Redraw;
                    }
                    d.step = d.step.next();
                    self.scroll.reset();
                    self.trigger_feature_transition(1.0, 0.45);
                    self.emit_sound(SoundCue::NavForward);
                }
                FrameOutcome::Redraw
            }
            UiAction::DiosBack => {
                if let Some(d) = &mut self.dios_setup {
                    d.step = d.step.prev();
                    self.scroll.reset();
                    self.trigger_feature_transition(-1.0, 0.45);
                    self.emit_sound(SoundCue::NavBack);
                }
                FrameOutcome::Redraw
            }
            UiAction::DiosClose => {
                self.close_osk();
                self.wifi_ui.clear_secret();
                if let Some(d) = &self.dios_setup
                    && !d.running
                {
                    if d.completed {
                        return FrameOutcome::Exit;
                    }
                    self.request_exit_modal();
                }
                FrameOutcome::Redraw
            }
            UiAction::DiosSetInstallMode(mode) => {
                if let Some(d) = &mut self.dios_setup {
                    d.set_install_mode(mode);
                    self.emit_sound(SoundCue::TouchPluck);
                }
                FrameOutcome::Redraw
            }
            UiAction::DiosSetSuMode(mode) => {
                if let Some(d) = &mut self.dios_setup {
                    let _ = d.set_su_mode(mode);
                    self.emit_sound(SoundCue::TouchPluck);
                }
                FrameOutcome::Redraw
            }
            UiAction::DiosToggleAnchor => {
                if let Some(d) = &mut self.dios_setup {
                    d.anchor_partition_enabled = !d.anchor_partition_enabled;
                    self.emit_sound(SoundCue::TouchPluck);
                }
                FrameOutcome::Redraw
            }
            UiAction::DiosSetGappsPreset(preset) => {
                if let Some(d) = &mut self.dios_setup {
                    d.select_gapps_preset(preset);
                    self.emit_sound(SoundCue::TouchPluck);
                }
                FrameOutcome::Redraw
            }
            UiAction::DiosToggleGappsModule(idx) => {
                if let Some(d) = &mut self.dios_setup {
                    d.toggle_gapps_module(idx);
                    self.emit_sound(SoundCue::TouchPluck);
                }
                FrameOutcome::Redraw
            }
            UiAction::DiosConfirmHwKey => {
                if let Some(d) = &mut self.dios_setup {
                    d.hw_confirmed = true;
                    self.emit_sound(SoundCue::ActionConfirm);
                }
                FrameOutcome::Redraw
            }
            UiAction::DiosStartFlash => {
                if let Some(d) = &mut self.dios_setup
                    && d.can_start_flash()
                {
                    d.begin_flash();
                    self.scroll.reset();
                    self.emit_sound(SoundCue::ActionConfirm);
                    return FrameOutcome::StartDiosFlash;
                }
                FrameOutcome::Redraw
            }
            UiAction::VaultRebootUnlocked => {
                self.emit_sound(SoundCue::ActionConfirm);
                FrameOutcome::VaultRebootUnlocked
            }
            UiAction::VaultRefreshState => {
                self.emit_sound(SoundCue::TouchPluck);
                FrameOutcome::VaultRefreshState
            }
            UiAction::VaultReimportKey => {
                self.emit_sound(SoundCue::ActionConfirm);
                FrameOutcome::VaultReimportKey
            }
            UiAction::PostOtaRestartUi => {
                self.dismiss_post_ota_modal();
                self.emit_sound(SoundCue::ActionConfirm);
                FrameOutcome::RelaunchUi
            }
            UiAction::PostOtaRebootSystem => {
                self.dismiss_post_ota_modal();
                self.emit_sound(SoundCue::ActionConfirm);
                FrameOutcome::TriggerColdReboot {
                    reason: "system".to_string(),
                }
            }
            UiAction::PostOtaRebootRecovery => {
                self.dismiss_post_ota_modal();
                self.emit_sound(SoundCue::ActionConfirm);
                FrameOutcome::TriggerColdReboot {
                    reason: "recovery".to_string(),
                }
            }
            UiAction::PostOtaDismiss => {
                self.dismiss_post_ota_modal();
                self.emit_sound(SoundCue::TouchPluck);
                FrameOutcome::Redraw
            }
            UiAction::TuneCycleAppProfile(pkg) => {
                let cur = self.tune_ui.status.app_profiles.get(&pkg).copied();
                let next = cycle_optional_profile(cur);
                self.emit_sound(SoundCue::TouchPluck);
                FrameOutcome::TuneSetAppProfile {
                    package_name: pkg,
                    profile: next,
                }
            }
            UiAction::TuneRefresh => {
                self.emit_sound(SoundCue::TouchPluck);
                FrameOutcome::RefreshTune
            }
            UiAction::SetBackupUiMode(mode) => {
                if self.cloud_backup.mode != mode {
                    let dir = if mode == BackupUiMode::RestoreWizard {
                        1.0
                    } else {
                        -1.0
                    };
                    self.cloud_backup.mode = mode;
                    self.scroll.reset();
                    self.trigger_feature_transition(dir, 0.30);
                }
                self.emit_sound(SoundCue::TouchPluck);
                FrameOutcome::Redraw
            }
            UiAction::BackupWizardNext => {
                self.cloud_backup.wizard_step = self.cloud_backup.wizard_step.next();
                self.trigger_feature_transition(1.0, 0.45);
                self.emit_sound(SoundCue::NavForward);
                FrameOutcome::Redraw
            }
            UiAction::BackupWizardPrev => {
                self.cloud_backup.wizard_step = self.cloud_backup.wizard_step.prev();
                self.trigger_feature_transition(-1.0, 0.45);
                self.emit_sound(SoundCue::NavBack);
                FrameOutcome::Redraw
            }
            UiAction::SetBackupPreset(preset) => {
                self.cloud_backup.preset = preset;
                self.options_dirty = true;
                self.emit_sound(SoundCue::ActionConfirm);
                FrameOutcome::Redraw
            }
            UiAction::ToggleBackupHybridMode => {
                self.cloud_backup.hybrid_mode = !self.cloud_backup.hybrid_mode;
                self.emit_sound(SoundCue::TouchPluck);
                FrameOutcome::Redraw
            }
            UiAction::ToggleBackupEncrypt => {
                self.cloud_backup.encrypt_zero_knowledge =
                    !self.cloud_backup.encrypt_zero_knowledge;
                self.options_dirty = true;
                self.emit_sound(SoundCue::TouchPluck);
                FrameOutcome::Redraw
            }
            UiAction::ToggleBackupBypassCharging => {
                self.cloud_backup.sentinel_bypass_charging =
                    !self.cloud_backup.sentinel_bypass_charging;
                self.options_dirty = true;
                self.emit_sound(SoundCue::TouchPluck);
                FrameOutcome::Redraw
            }
            UiAction::StartCloudBackup => {
                self.cloud_backup.wizard_step = crate::cloud_backup::BackupWizardStep::LiveProgress;
                self.cloud_backup.running = true;
                self.cloud_backup.verified_safe_to_unlock = false;
                self.cloud_backup.status_line = "Starting zero-scratch hybrid stream...".into();
                self.emit_sound(SoundCue::ActionConfirm);
                FrameOutcome::StartCloudBackup
            }
            UiAction::ResumeCloudBackup => {
                self.cloud_backup.wizard_step = crate::cloud_backup::BackupWizardStep::LiveProgress;
                self.cloud_backup.running = true;
                self.cloud_backup.status_line = "Resuming from checkpoint offset...".into();
                self.emit_sound(SoundCue::ActionConfirm);
                FrameOutcome::ResumeCloudBackup
            }
            UiAction::VerifyCloudBackup => {
                self.cloud_backup.status_line =
                    "Verifying remote_id, sizes & md5Checksum...".into();
                self.emit_sound(SoundCue::ActionConfirm);
                FrameOutcome::VerifyCloudBackup
            }
            UiAction::RefreshCloudBackups => {
                self.emit_sound(SoundCue::TouchPluck);
                FrameOutcome::RefreshCloudBackups
            }
            UiAction::SelectRestoreBackup(idx) => {
                if idx < self.cloud_backup.discovered.len() {
                    self.cloud_backup.selected_restore_idx = idx;
                }
                self.emit_sound(SoundCue::TouchPluck);
                FrameOutcome::Redraw
            }
            UiAction::ToggleRestoreDna => {
                self.cloud_backup.restore_dna = !self.cloud_backup.restore_dna;
                self.emit_sound(SoundCue::TouchPluck);
                FrameOutcome::Redraw
            }
            UiAction::ToggleRestoreAppData => {
                self.cloud_backup.restore_appdata = !self.cloud_backup.restore_appdata;
                self.emit_sound(SoundCue::TouchPluck);
                FrameOutcome::Redraw
            }
            UiAction::StartCloudRestore => {
                self.emit_sound(SoundCue::ActionConfirm);
                FrameOutcome::StartCloudRestore
            }
            UiAction::TriggerSoftReboot => {
                self.status_banner = Some(
                    if self.language == Language::De {
                        "Soft-Reboot via ksud angefordert (Temporary Root bleibt erhalten)..."
                    } else {
                        "Soft-Reboot requested via ksud (Temporary Root preserved)..."
                    }
                    .into(),
                );
                self.emit_sound(SoundCue::ActionConfirm);
                FrameOutcome::TriggerSoftReboot {
                    reason: "ui_zygote_sync".into(),
                    require_preserve_root: true,
                }
            }
            UiAction::TriggerColdReboot => {
                self.status_banner = Some(
                    if self.language == Language::De {
                        "Kaltstart angefordert — beendet Temporary Root."
                    } else {
                        "Cold reboot requested — ends Temporary Root."
                    }
                    .into(),
                );
                self.emit_sound(SoundCue::ActionConfirm);
                FrameOutcome::TriggerColdReboot {
                    reason: "ui_cold_reboot".into(),
                }
            }
            UiAction::ConfirmSuManagerTakeover => {
                self.su_manager_modal_open = false;
                self.pressed_action = None;
                self.su_manager_modal_anim
                    .start(0.0, 0.16, IbmCurve::ProductiveStandard);
                if !self
                    .capability_availability(CapabilityId::LegacyManagerCleanup)
                    .is_available()
                {
                    return self.reject_unavailable(
                        CapabilityId::LegacyManagerCleanup,
                        "Manager Takeover",
                    );
                }
                self.emit_sound(SoundCue::ActionConfirm);
                let method = self.root_schema.capabilities.display_root_method();
                self.status_banner = Some(format!("Taking control over {method}..."));
                FrameOutcome::ApplyRootSetting {
                    key: "aura.takeover.replace_managers".into(),
                    value: SettingValue::Trigger,
                }
            }
            UiAction::SetupNext => {
                let moved = if let Some(w) = &mut self.setup_wizard {
                    if w.step != SetupStep::Execute {
                        w.step = w.step.next();
                        true
                    } else {
                        false
                    }
                } else {
                    false
                };
                if moved {
                    self.scroll.reset();
                    self.emit_sound(SoundCue::NavForward);
                }
                FrameOutcome::Redraw
            }
            UiAction::SetupBack => {
                let moved = if let Some(w) = &mut self.setup_wizard {
                    if !w.running && w.step != SetupStep::Preflight {
                        w.step = w.step.prev();
                        true
                    } else {
                        false
                    }
                } else {
                    false
                };
                if moved {
                    self.scroll.reset();
                    self.emit_sound(SoundCue::NavBack);
                }
                FrameOutcome::Redraw
            }
            UiAction::SetupSetInstallMode(mode) => {
                if let Some(w) = &mut self.setup_wizard {
                    w.install_mode = mode;
                }
                self.emit_sound(SoundCue::TouchPluck);
                FrameOutcome::Redraw
            }
            UiAction::SetupSetRootChoice(choice) => {
                let result = self
                    .setup_wizard
                    .as_mut()
                    .map(|w| (w.set_root_choice(choice), w.is_write_locked()));
                if let Some((ok, locked)) = result {
                    if ok {
                        self.emit_sound(SoundCue::TouchPluck);
                    } else {
                        self.emit_sound(SoundCue::NavBack);
                        self.status_banner = Some(
                            if locked {
                                "LOCKED BL: Boot-Patching ist bei gesperrtem Bootloader gesperrt."
                            } else {
                                "OFFLINE: Kein AURA-SU KMI-Pool gefunden (AURA-VXXXXXX.zip nutzen)."
                            }
                            .into(),
                        );
                    }
                }
                FrameOutcome::Redraw
            }
            UiAction::SetupToggleRandomPkg => {
                if let Some(w) = &mut self.setup_wizard {
                    w.randomize_package = !w.randomize_package;
                }
                self.emit_sound(SoundCue::TouchPluck);
                FrameOutcome::Redraw
            }
            UiAction::SetupCycleTriggerLabel => {
                if let Some(w) = &mut self.setup_wizard {
                    w.cycle_trigger_label();
                }
                self.emit_sound(SoundCue::TouchPluck);
                FrameOutcome::Redraw
            }
            UiAction::SetupToggleSelfHeal => {
                if let Some(w) = &mut self.setup_wizard {
                    w.self_heal = !w.self_heal;
                }
                self.emit_sound(SoundCue::TouchPluck);
                FrameOutcome::Redraw
            }
            UiAction::SetupToggleSystemApp => {
                let toggled = self.setup_wizard.as_mut().map(|w| w.toggle_system_app());
                if let Some(ok) = toggled {
                    if ok {
                        self.emit_sound(SoundCue::TouchPluck);
                    } else {
                        self.emit_sound(SoundCue::NavBack);
                        self.status_banner = Some(
                            "LOCKED BL: System-App-Overlay ist bei gesperrtem Bootloader gesperrt."
                                .into(),
                        );
                    }
                }
                FrameOutcome::Redraw
            }
            UiAction::SetupExecute => {
                let plan_opt = self.setup_wizard.as_ref().map(|w| w.to_plan());
                if let Some(plan) = plan_opt {
                    if plan.install_mode == SetupInstallMode::LiveSessionOnly
                        && plan.root_choice == SetupRootChoice::KeepCurrent
                    {
                        self.exit_setup_wizard_to_suite();
                        return FrameOutcome::Redraw;
                    }
                    if let Some(w) = &mut self.setup_wizard {
                        w.begin_execution();
                    }
                    self.scroll.reset();
                    self.emit_sound(SoundCue::ActionConfirm);
                    return FrameOutcome::ExecuteSetupWizard(plan);
                }
                FrameOutcome::Idle
            }
            UiAction::SetupLaunchSuite => {
                self.exit_setup_wizard_to_suite();
                FrameOutcome::Redraw
            }
            UiAction::ReRandomizeTrigger => {
                self.status_banner = Some(
                    if self.language == Language::De {
                        "Generiere neuen Stealth-Trigger (Paketname, Socket & V2-Keypair)..."
                    } else {
                        "Re-randomizing Stealth Trigger (package, socket & V2 keypair)..."
                    }
                    .into(),
                );
                self.emit_sound(SoundCue::ActionConfirm);
                FrameOutcome::ReRandomizeTrigger {
                    label: self.runtime_state.trigger_label.clone(),
                }
            }
            UiAction::DisabledCapabilityTap {
                capability,
                control_label,
            } => self.reject_unavailable(capability, &control_label),
            UiAction::TermSpawnOrAttach => {
                self.emit_sound(SoundCue::ActionConfirm);
                FrameOutcome::TermSpawn {
                    session_id: self.terminal_ui.session_id.clone(),
                    cols: self.terminal_ui.cols,
                    rows: self.terminal_ui.rows,
                    init_cmd: None,
                }
            }
            UiAction::TermExtraKey(label) => {
                self.emit_sound(SoundCue::TouchPluck);
                let raw = extra_key_bytes(&label);
                let data = self.terminal_ui.apply_modifiers(raw);
                FrameOutcome::TermWrite {
                    session_id: self.terminal_ui.session_id.clone(),
                    data,
                }
            }
            UiAction::TermToggleCtrl => {
                self.terminal_ui.ctrl_latched = !self.terminal_ui.ctrl_latched;
                self.emit_sound(SoundCue::TouchPluck);
                FrameOutcome::Redraw
            }
            UiAction::TermToggleAlt => {
                self.terminal_ui.alt_latched = !self.terminal_ui.alt_latched;
                self.emit_sound(SoundCue::TouchPluck);
                FrameOutcome::Redraw
            }
            UiAction::TermToggleIme => {
                let instant = self.nav_animation == NavAnimationMode::Instant;
                self.terminal_ui.ime_open = !self.terminal_ui.ime_open;
                if self.terminal_ui.ime_open {
                    self.osk.open_for(OskTarget::Terminal, instant);
                } else {
                    self.osk.close(instant);
                }
                self.emit_sound(SoundCue::TouchPluck);
                FrameOutcome::TermToggleIme(self.terminal_ui.ime_open)
            }
            UiAction::TermQuickCmd(cmd) => {
                self.emit_sound(SoundCue::TouchPluck);
                let mut data = cmd.into_bytes();
                if !data.ends_with(b"\n") {
                    data.push(b'\n');
                }
                FrameOutcome::TermWrite {
                    session_id: self.terminal_ui.session_id.clone(),
                    data,
                }
            }
            UiAction::TermKill => {
                self.terminal_ui.active = false;
                self.terminal_ui.alive = false;
                self.terminal_ui.grid_rows.clear();
                self.emit_sound(SoundCue::ActionConfirm);
                FrameOutcome::TermKill {
                    session_id: self.terminal_ui.session_id.clone(),
                }
            }
            UiAction::FilesSelectWorld(world) => {
                self.files_ui.select_world(world);
                self.emit_sound(SoundCue::TouchPluck);
                FrameOutcome::FsList {
                    uri: self.files_ui.current_uri.clone(),
                }
            }
            UiAction::FilesOpenEntry(idx) => {
                self.emit_sound(SoundCue::TouchPluck);
                if let Some(entry) = self.files_ui.entries.get(idx).cloned() {
                    self.files_ui.selected_idx = Some(idx);
                    if entry.is_dir {
                        self.files_ui.push_and_navigate(entry.uri.clone());
                        FrameOutcome::FsList { uri: entry.uri }
                    } else {
                        FrameOutcome::FsInspect { uri: entry.uri }
                    }
                } else {
                    FrameOutcome::Idle
                }
            }
            UiAction::FilesGoUp => {
                self.emit_sound(SoundCue::NavBack);
                if let Some(prev) = self.files_ui.pop_history() {
                    FrameOutcome::FsList { uri: prev }
                } else {
                    FrameOutcome::FsList {
                        uri: self.files_ui.current_uri.clone(),
                    }
                }
            }
            UiAction::FilesClosePreview => {
                self.files_ui.preview = None;
                self.emit_sound(SoundCue::NavBack);
                FrameOutcome::Redraw
            }
            UiAction::FilesCopySelected => {
                if let Some((uri, name)) = self
                    .files_ui
                    .selected_entry()
                    .map(|e| (e.uri.clone(), e.name.clone()))
                {
                    self.files_ui.clipboard_copy_uri = Some(uri);
                    self.status_banner = Some(format!("Copied URI: {name}"));
                }
                self.emit_sound(SoundCue::TouchPluck);
                FrameOutcome::Redraw
            }
            UiAction::FilesPaste => {
                if let Some(src_uri) = self.files_ui.clipboard_copy_uri.clone() {
                    let name = src_uri.rsplit('/').next().unwrap_or("copy.bin");
                    let base = self.files_ui.current_uri.trim_end_matches('/');
                    let dst_uri = format!("{base}/{name}");
                    self.emit_sound(SoundCue::ActionConfirm);
                    FrameOutcome::FsCopy { src_uri, dst_uri }
                } else {
                    FrameOutcome::Idle
                }
            }
            UiAction::FilesDeleteSelected => {
                if let Some(entry) = self.files_ui.selected_entry() {
                    let uri = entry.uri.clone();
                    self.emit_sound(SoundCue::ActionConfirm);
                    FrameOutcome::FsDelete { uri }
                } else {
                    FrameOutcome::Idle
                }
            }
            UiAction::FilesToggleOneTapServer => {
                self.emit_sound(SoundCue::ActionConfirm);
                FrameOutcome::FsServerToggle {
                    enable: !self.files_ui.one_tap_server_running,
                }
            }
            UiAction::FilesRefresh => {
                self.emit_sound(SoundCue::TouchPluck);
                FrameOutcome::FsList {
                    uri: self.files_ui.current_uri.clone(),
                }
            }
            UiAction::LinuxRunProbe => {
                self.emit_sound(SoundCue::TouchPluck);
                FrameOutcome::LinuxProbe
            }
            UiAction::LinuxSelectProfile(idx) => {
                if idx < self.linux_ui.profiles.len() {
                    self.linux_ui.selected_profile_idx = idx;
                }
                self.emit_sound(SoundCue::TouchPluck);
                FrameOutcome::Redraw
            }
            UiAction::LinuxInstallProfile(profile_id) => {
                self.linux_ui.busy = true;
                self.emit_sound(SoundCue::ActionConfirm);
                FrameOutcome::LinuxInstallProfile { profile_id }
            }
            UiAction::LinuxStartProfile(profile_id) => {
                self.emit_sound(SoundCue::ActionConfirm);
                FrameOutcome::LinuxStartInstance { profile_id }
            }
            UiAction::LinuxStopProfile(profile_id) => {
                self.emit_sound(SoundCue::ActionConfirm);
                FrameOutcome::LinuxStopInstance { profile_id }
            }
            UiAction::LinuxOpenInTerminal(profile_id) => {
                self.switch_tab(NavTab::Terminal);
                self.terminal_ui.session_id = format!("linux-{profile_id}");
                self.emit_sound(SoundCue::NavForward);
                FrameOutcome::TermSpawn {
                    session_id: self.terminal_ui.session_id.clone(),
                    cols: self.terminal_ui.cols,
                    rows: self.terminal_ui.rows,
                    init_cmd: Some(format!(
                        "chroot /data/adb/aura/linux/{profile_id} /bin/sh || ls -la /data/adb/aura/linux/{profile_id}"
                    )),
                }
            }
            UiAction::SentinelRefresh => {
                self.emit_sound(SoundCue::TouchPluck);
                FrameOutcome::SentinelRefresh
            }
            UiAction::SentinelToggleBypass => {
                self.emit_sound(SoundCue::ActionConfirm);
                FrameOutcome::SentinelToggleBypass {
                    enable: !self.security_hw_ui.bypass_enabled,
                }
            }
            UiAction::SentinelApplyFirewall => {
                self.emit_sound(SoundCue::ActionConfirm);
                FrameOutcome::SentinelApplyFirewall
            }
            UiAction::SentinelToggleUsbLockdown => {
                self.emit_sound(SoundCue::ActionConfirm);
                FrameOutcome::SentinelToggleUsbLockdown {
                    lock: !self.security_hw_ui.usb_lockdown_active,
                }
            }
            UiAction::GhostRunScan => {
                self.emit_sound(SoundCue::TouchPluck);
                FrameOutcome::GhostScan
            }
            UiAction::SlotsRefresh => {
                self.emit_sound(SoundCue::TouchPluck);
                FrameOutcome::SlotsRefresh
            }
            UiAction::DnaRunExport => {
                self.emit_sound(SoundCue::ActionConfirm);
                FrameOutcome::DnaExport
            }
            UiAction::SuperRunInspect => {
                self.emit_sound(SoundCue::TouchPluck);
                FrameOutcome::SuperInspect
            }
            UiAction::BlackboxRefresh => {
                self.emit_sound(SoundCue::TouchPluck);
                FrameOutcome::BlackboxRead
            }
            UiAction::RecoveryToolsRefresh => {
                self.emit_sound(SoundCue::TouchPluck);
                FrameOutcome::RecoveryToolsProbe
            }
            UiAction::RecoveryOpenFbePin => {
                let instant = self.nav_animation == NavAnimationMode::Instant;
                self.osk.open_for(OskTarget::RecoveryFbePin, instant);
                self.emit_sound(SoundCue::TouchPluck);
                FrameOutcome::Redraw
            }
            UiAction::RecoveryToggleFbePinReveal => {
                self.recovery_tools_ui.fbe_pin_visible = !self.recovery_tools_ui.fbe_pin_visible;
                self.emit_sound(SoundCue::TouchPluck);
                FrameOutcome::Redraw
            }
            UiAction::RecoverySubmitFbePin => {
                self.close_osk();
                self.emit_sound(SoundCue::ActionConfirm);
                let pin = std::mem::take(&mut self.recovery_tools_ui.fbe_pin_input);
                self.recovery_tools_ui.fbe_pin_visible = false;
                if pin.is_empty() {
                    FrameOutcome::Redraw
                } else {
                    FrameOutcome::RecoveryDecryptFbe(pin)
                }
            }
            UiAction::RecoveryWipeCache => {
                self.recovery_tools_ui.pending_destructive_confirm = None;
                self.emit_sound(SoundCue::ActionConfirm);
                FrameOutcome::RecoveryWipeCache
            }
            UiAction::RecoveryWipeDalvik => {
                self.recovery_tools_ui.pending_destructive_confirm = None;
                self.emit_sound(SoundCue::ActionConfirm);
                FrameOutcome::RecoveryWipeDalvik
            }
            UiAction::RecoveryRequestDestructive(op) => {
                self.recovery_tools_ui.pending_destructive_confirm = Some(op);
                self.emit_sound(SoundCue::TouchPluck);
                FrameOutcome::Redraw
            }
            UiAction::RecoveryCancelDestructive => {
                self.recovery_tools_ui.pending_destructive_confirm = None;
                self.emit_sound(SoundCue::NavBack);
                FrameOutcome::Redraw
            }
            UiAction::RecoveryConfirmDestructive => {
                self.emit_sound(SoundCue::ActionConfirm);
                match self.recovery_tools_ui.pending_destructive_confirm.take() {
                    Some(RecoveryDestructiveOp::FactoryResetPreserveMedia) => {
                        FrameOutcome::RecoveryFactoryReset
                    }
                    Some(RecoveryDestructiveOp::FormatData) => FrameOutcome::RecoveryFormatData,
                    None => FrameOutcome::Redraw,
                }
            }
            UiAction::RecoveryScanZips => {
                self.emit_sound(SoundCue::TouchPluck);
                FrameOutcome::RecoveryScanZips
            }
            UiAction::RecoverySelectZip(idx) => {
                if idx < self.recovery_tools_ui.available_zips.len() {
                    self.recovery_tools_ui.selected_zip_idx = Some(idx);
                }
                self.emit_sound(SoundCue::TouchPluck);
                FrameOutcome::Redraw
            }
            UiAction::RecoveryFlashSelectedZip => {
                self.emit_sound(SoundCue::ActionConfirm);
                if let Some(idx) = self.recovery_tools_ui.selected_zip_idx
                    && let Some(item) = self.recovery_tools_ui.available_zips.get(idx)
                {
                    FrameOutcome::RecoveryFlashZip(item.path.clone())
                } else {
                    FrameOutcome::Redraw
                }
            }
            UiAction::AutomationReload => {
                self.emit_sound(SoundCue::TouchPluck);
                FrameOutcome::AutomationReload
            }
            UiAction::SetSuPromptMode(mode) => {
                self.su_prompt_ui.mode = mode;
                self.emit_sound(SoundCue::ActionConfirm);
                FrameOutcome::SetSuPromptMode(mode)
            }
            UiAction::SubmitSuPromptDecision {
                request_id,
                decision,
            } => {
                self.su_prompt_ui.active_prompt = None;
                self.emit_sound(SoundCue::ActionConfirm);
                FrameOutcome::SubmitSuPromptDecision {
                    request_id,
                    decision,
                }
            }
            UiAction::ToggleTileExpand(id) => {
                let instant = self.nav_animation == NavAnimationMode::Instant;
                self.tiles.toggle(&id, instant);
                self.emit_sound(SoundCue::TouchPluck);
                FrameOutcome::Redraw
            }
            UiAction::DrillDown {
                tab,
                root_subtab,
                slots_subtab,
                files_subtab,
            } => {
                if let Some(rs) = root_subtab {
                    self.root_subtab = rs;
                }
                if let Some(ss) = slots_subtab {
                    self.slots_subtab = ss;
                }
                if let Some(fs) = files_subtab {
                    self.files_subtab = fs;
                }
                if tab == NavTab::Root && self.root_requires_manager_takeover() {
                    self.request_su_manager_modal();
                    return FrameOutcome::Redraw;
                }
                self.switch_tab(tab);
                self.emit_sound(SoundCue::NavForward);
                match tab {
                    NavTab::Terminal if !self.terminal_ui.active => FrameOutcome::TermSpawn {
                        session_id: self.terminal_ui.session_id.clone(),
                        cols: self.terminal_ui.cols,
                        rows: self.terminal_ui.rows,
                        init_cmd: None,
                    },
                    NavTab::Files if !self.files_ui.live_loaded => FrameOutcome::FsList {
                        uri: self.files_ui.current_uri.clone(),
                    },
                    NavTab::Linux if !self.linux_ui.probed => FrameOutcome::LinuxProbe,
                    NavTab::SecurityAndHardware if !self.security_hw_ui.live_probed => {
                        FrameOutcome::SentinelRefresh
                    }
                    NavTab::SlotsAndStorage if !self.slots_ui.live_probed => {
                        FrameOutcome::SlotsRefresh
                    }
                    NavTab::RecoveryAndSeamless if !self.recovery_tools_ui.live_probed => {
                        FrameOutcome::RecoveryToolsProbe
                    }
                    _ => FrameOutcome::Redraw,
                }
            }
        }
    }

    /// Build the compact binary GPU `DisplayList` (~1-10 KB/frame) and update exact hit regions.
    pub fn render_display_list(&mut self) -> &DisplayList {
        let mut dl = std::mem::take(&mut self.frame_list);
        let (hits, max_scroll) = render_shell_to_display_list(self, &mut dl);
        self.hit_regions = hits;
        self.scroll.set_bounds(max_scroll);
        self.frame_list = dl;
        &self.frame_list
    }

    /// Render via the Turbo-CPU software rasterizer into a reused internal `Pixmap`
    /// (zero 18 MB per-frame reallocations for Recovery / Headless / WASM).
    pub fn render_into_cached(&mut self) -> Option<&Pixmap> {
        let w = self.metrics.width;
        let h = self.metrics.height;
        let _ = self.render_display_list();
        let needs_alloc = self
            .cached_pixmap
            .as_ref()
            .is_none_or(|p| p.width() != w || p.height() != h);
        if needs_alloc {
            self.cached_pixmap = Pixmap::new(w, h);
        }
        let pix = self.cached_pixmap.as_mut()?;
        self.frame_list.rasterize_into(pix);
        self.cached_pixmap.as_ref()
    }

    /// Render a standalone owned `Pixmap` (used by `aura render` CLI & tests).
    pub fn render(&mut self) -> Option<Pixmap> {
        let _ = self.render_display_list();
        let mut pix = Pixmap::new(self.metrics.width, self.metrics.height)?;
        self.frame_list.rasterize_into(&mut pix);
        Some(pix)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_splash_showcase_screensaver_and_audio_cues() {
        let mut app = AuraApp::new(WizardManifest::builtin_demo(), 1440, 3120);
        assert!(app.screensaver_enabled);
        assert!((app.screensaver_timeout_sec - 30.0).abs() < 0.01);

        app.start_splash();
        assert!(
            app.take_pending_sounds()
                .contains(&SoundCue::SplashMnemonic)
        );
        app.tick(0.75);
        assert!(app.splash.active);
        assert!(!app.render_display_list().is_empty());

        // Complete splash into Overview
        for _ in 0..45 {
            app.tick(0.05);
        }
        assert!(!app.splash.active);
        let pix0 = app.render().expect("render overview");
        assert_eq!(pix0.width(), 1440);
        assert_eq!(pix0.height(), 3120);

        // Idle for 30s -> automatic playful IBM Screensaver triggers with sound!
        app.idle_seconds = 29.96;
        app.tick(0.05);
        assert!(app.screensaver_active);
        assert!(
            app.take_pending_sounds()
                .contains(&SoundCue::ScreensaverEnter)
        );

        // Mid-choreography parting frame renders cleanly
        app.tick(0.30);
        assert!(app.render_into_cached().is_some());

        // Touch wakes screensaver cleanly with wake sound & consumes tap
        assert_eq!(
            app.handle_event(InputEvent::TouchDown { x: 700, y: 1400 }),
            FrameOutcome::Redraw
        );
        assert!(!app.screensaver_active);
        assert!(
            app.take_pending_sounds()
                .contains(&SoundCue::ScreensaverWake)
        );
        assert_eq!(
            app.handle_event(InputEvent::TouchUp { x: 700, y: 1400 }),
            FrameOutcome::Idle
        );

        // Tap top IBM theme toggle -> smooth theme morph + ThemeMorph sound
        let tx = (app.metrics.top_theme_btn.x + 20.0) as i32;
        let ty = (app.metrics.top_theme_btn.y + 20.0) as i32;
        assert_eq!(
            app.handle_event(InputEvent::TouchUp { x: tx, y: ty }),
            FrameOutcome::Redraw
        );
        assert_eq!(app.theme, ThemeId::Gray90);
        assert!(app.take_pending_sounds().contains(&SoundCue::ThemeMorph));

        // All tabs render cleanly
        for tab in NavTab::ALL {
            app.switch_tab(tab);
            app.tick(0.4);
            assert!(app.render_into_cached().is_some());
        }
    }

    #[test]
    fn power_toggles_screensaver_and_exit_requires_confirmation() {
        let mut app = AuraApp::new(WizardManifest::builtin_demo(), 1440, 3120);
        let _ = app.render_display_list();

        // Power button starts Screensaver (never exits AURA!)
        assert_eq!(
            app.handle_event(InputEvent::KeyPress(KeyCode::Power)),
            FrameOutcome::Redraw
        );
        assert!(app.screensaver_active);

        // Power button again wakes Screensaver cleanly
        assert_eq!(
            app.handle_event(InputEvent::KeyPress(KeyCode::Power)),
            FrameOutcome::Redraw
        );
        assert!(!app.screensaver_active);

        // Tap top-right Exit button -> opens Confirmation Modal (NOT immediate Exit!)
        let ex = (app.metrics.top_exit_btn.x + 20.0) as i32;
        let ey = (app.metrics.top_exit_btn.y + 20.0) as i32;
        assert_eq!(
            app.handle_event(InputEvent::TouchUp { x: ex, y: ey }),
            FrameOutcome::Redraw
        );
        assert!(app.exit_confirm_open);

        // Render modal & verify Cancel / Confirm hit regions exist and underlying hits are blocked
        for _ in 0..8 {
            app.tick(0.04);
        }
        let _ = app.render_display_list();
        let cancel_rect = app
            .hit_regions
            .iter()
            .find(|(_, a)| *a == UiAction::CancelExit)
            .expect("cancel hit region")
            .0;
        let confirm_rect = app
            .hit_regions
            .iter()
            .find(|(_, a)| *a == UiAction::ConfirmExit)
            .expect("confirm hit region")
            .0;

        // Cancel dismisses modal cleanly
        assert_eq!(
            app.handle_event(InputEvent::TouchUp {
                x: (cancel_rect.x + cancel_rect.w * 0.5) as i32,
                y: (cancel_rect.y + cancel_rect.h * 0.5) as i32,
            }),
            FrameOutcome::Redraw
        );
        assert!(!app.exit_confirm_open);

        // Re-open & confirm exit
        app.request_exit_modal();
        for _ in 0..8 {
            app.tick(0.04);
        }
        let _ = app.render_display_list();
        assert_eq!(
            app.handle_event(InputEvent::TouchUp {
                x: (confirm_rect.x + confirm_rect.w * 0.5) as i32,
                y: (confirm_rect.y + confirm_rect.h * 0.5) as i32,
            }),
            FrameOutcome::Exit
        );
    }

    #[test]
    fn installer_template_wizard_end_to_end() {
        let mut app = AuraApp::new(WizardManifest::builtin_demo(), 1440, 3120);
        app.open_installer_session(WizardManifest::template_systemless_module(), None, None);
        assert_eq!(app.active_tab, NavTab::Rescue);
        assert_eq!(
            app.installer.as_ref().unwrap().step,
            InstallerStep::Preflight
        );
        assert!(app.render_into_cached().is_some());

        // Preflight -> Configure (checkbox toggle on systemless module template)
        app.installer.as_mut().unwrap().step = InstallerStep::Configure;
        let _ = app.render_display_list();
        let before = app.installer.as_ref().unwrap().options[0].selected;
        app.installer.as_mut().unwrap().toggle_option(0);
        assert_ne!(app.installer.as_ref().unwrap().options[0].selected, before);

        // Radio group exclusivity on Custom ROM template
        app.open_installer_session(WizardManifest::template_custom_rom(), None, None);
        app.installer.as_mut().unwrap().step = InstallerStep::Configure;
        let _ = app.render_display_list();
        let radio_indices: Vec<usize> = app
            .installer
            .as_ref()
            .unwrap()
            .options
            .iter()
            .enumerate()
            .filter_map(|(i, o)| o.radio_group.is_some().then_some(i))
            .collect();
        assert!(radio_indices.len() >= 2);
        app.installer
            .as_mut()
            .unwrap()
            .toggle_option(radio_indices[1]);
        assert!(app.installer.as_ref().unwrap().options[radio_indices[1]].selected);
        assert!(!app.installer.as_ref().unwrap().options[radio_indices[0]].selected);

        // Review -> Executing -> Completed via tick_dry_run
        app.installer.as_mut().unwrap().begin_execution();
        assert!(app.render_into_cached().is_some());
        for _ in 0..90 {
            app.tick(0.05);
        }
        let inst = app.installer.as_ref().unwrap();
        assert_eq!(inst.step, InstallerStep::Completed);
        assert!(inst.succeeded);
        assert!(app.render_into_cached().is_some());
    }

    #[test]
    fn root_tab_prompts_su_manager_modal_under_other_root_app_and_unlocks_on_confirm() {
        let mut app = AuraApp::new(WizardManifest::builtin_demo(), 1440, 3120);
        app.root_schema.context = ExecutionContext::BootedAndroid;
        app.root_schema.capabilities.family = Some(crate::RootFamily::KernelSu);
        app.root_schema.capabilities.variant = Some(crate::RootVariant::KernelSuNext);
        app.runtime_state.aura_su_manager_active = false;
        assert!(app.root_requires_manager_takeover());
        assert_eq!(
            app.root_schema.capabilities.display_root_method(),
            "KernelSU-Next"
        );

        // Render initial overview and open Hamburger SideNav drawer in portrait mode
        let _ = app.render_display_list();
        let menu_btn = app.metrics.top_menu_btn;
        app.handle_event(InputEvent::TouchUp {
            x: (menu_btn.x + menu_btn.w * 0.5) as i32,
            y: (menu_btn.y + menu_btn.h * 0.5) as i32,
        });
        assert!(app.sidenav.open);
        for _ in 0..16 {
            app.tick(0.03);
        }
        let _ = app.render_display_list();
        let root_nav = app
            .hit_regions
            .iter()
            .find(|(_, a)| *a == UiAction::SelectTab(NavTab::Root))
            .expect("Root tab hit region inside open SideNav")
            .0;

        // Tapping Root tab opens USE AURA SU MANAGER? modal without switching to Root tab
        app.handle_event(InputEvent::TouchUp {
            x: (root_nav.x + root_nav.w * 0.5) as i32,
            y: (root_nav.y + root_nav.h * 0.5) as i32,
        });
        assert!(app.su_manager_modal_open);
        assert_eq!(app.active_tab, NavTab::Overview);

        for _ in 0..8 {
            app.tick(0.04);
        }
        let _ = app.render_display_list();
        let cancel_rect = app
            .hit_regions
            .iter()
            .find(|(_, a)| *a == UiAction::CancelSuManagerTakeover)
            .expect("cancel hit region")
            .0;
        let confirm_rect = app
            .hit_regions
            .iter()
            .find(|(_, a)| *a == UiAction::ConfirmSuManagerTakeover)
            .expect("confirm hit region")
            .0;

        // Cancel dismisses modal cleanly and stays on Overview
        app.handle_event(InputEvent::TouchUp {
            x: (cancel_rect.x + cancel_rect.w * 0.5) as i32,
            y: (cancel_rect.y + cancel_rect.h * 0.5) as i32,
        });
        assert!(!app.su_manager_modal_open);
        assert_eq!(app.active_tab, NavTab::Overview);

        // Re-open and confirm -> triggers aura.takeover.replace_managers
        app.request_su_manager_modal();
        for _ in 0..8 {
            app.tick(0.04);
        }
        let _ = app.render_display_list();
        let outcome = app.handle_event(InputEvent::TouchUp {
            x: (confirm_rect.x + confirm_rect.w * 0.5) as i32,
            y: (confirm_rect.y + confirm_rect.h * 0.5) as i32,
        });
        assert_eq!(
            outcome,
            FrameOutcome::ApplyRootSetting {
                key: "aura.takeover.replace_managers".into(),
                value: SettingValue::Trigger,
            }
        );
        assert!(!app.su_manager_modal_open);

        // Applying successful takeover unlocks Root tab and switches to it
        app.apply_setting_result(SettingApplyResult {
            key: "aura.takeover.replace_managers".into(),
            applied: true,
            requires_reboot: false,
            message: "AURA is now sole root manager".into(),
            updated_schema: None,
        });
        assert!(app.runtime_state.aura_su_manager_active);
        assert!(!app.root_requires_manager_takeover());
        assert_eq!(app.active_tab, NavTab::Root);
    }

    #[test]
    fn root_tab_skips_takeover_modal_for_native_aura_su() {
        let mut app = AuraApp::new(WizardManifest::builtin_demo(), 1440, 3120);
        app.root_schema.context = ExecutionContext::BootedAndroid;
        app.root_schema.capabilities.family = Some(crate::RootFamily::AuraSu);
        app.root_schema.capabilities.variant = Some(crate::RootVariant::AuraSuNative);
        app.runtime_state.aura_su_manager_active = false;
        assert!(!app.root_requires_manager_takeover());

        let _ = app.execute_palette_action(PaletteAction::OpenTab(NavTab::Root));
        assert!(!app.su_manager_modal_open);
        assert_eq!(app.active_tab, NavTab::Root);
    }

    #[test]
    fn root_tab_in_recovery_renders_boot_into_android_and_aurasu_notice() {
        let mut app = AuraApp::new(WizardManifest::builtin_demo(), 1440, 3120);
        app.root_schema.context = ExecutionContext::CustomRecovery;
        app.runtime_state.aura_su_manager_active = false;
        assert!(!app.root_requires_manager_takeover());

        app.switch_tab(NavTab::Root);
        assert_eq!(app.active_tab, NavTab::Root);
        assert!(!app.su_manager_modal_open);
        for _ in 0..12 {
            app.tick(0.04);
        }
        let _ = app.render_display_list();
        // Should have an Installer CTA button inside the content viewport
        let open_installer = app
            .hit_regions
            .iter()
            .find(|(rect, a)| {
                *a == UiAction::SelectTab(NavTab::Rescue)
                    && app
                        .metrics
                        .content_viewport
                        .contains(rect.x + rect.w * 0.5, rect.y + rect.h * 0.5)
            })
            .expect("Open Installer CTA in Recovery Root tab")
            .0;
        app.handle_event(InputEvent::TouchUp {
            x: (open_installer.x + open_installer.w * 0.5) as i32,
            y: (open_installer.y + open_installer.h * 0.5) as i32,
        });
        assert_eq!(app.active_tab, NavTab::Rescue);
        assert!(app.render_into_cached().is_some());
    }

    #[test]
    fn installer_sections_expand_collapse_with_templates_at_bottom() {
        let mut app = AuraApp::new(WizardManifest::builtin_demo(), 1440, 3120);
        app.switch_tab(NavTab::Rescue);
        assert!(!app.installer_hub_expanded);
        assert!(app.installer_local_expanded);
        assert!(!app.installer_templates_expanded);

        let _ = app.render_display_list();
        let hub_y = app
            .hit_regions
            .iter()
            .find(|(_, a)| *a == UiAction::ToggleInstallerSection(InstallerSection::OnlineHub))
            .expect("Online Hub accordion header")
            .0
            .y;
        let local_y = app
            .hit_regions
            .iter()
            .find(|(_, a)| *a == UiAction::ToggleInstallerSection(InstallerSection::LocalPackages))
            .expect("Local Packages accordion header")
            .0
            .y;
        let tpl_rect = app
            .hit_regions
            .iter()
            .find(|(_, a)| *a == UiAction::ToggleInstallerSection(InstallerSection::Templates))
            .expect("Templates accordion header")
            .0;
        assert!(hub_y < local_y);
        assert!(local_y < tpl_rect.y);

        // Expand Templates section via tap
        app.handle_event(InputEvent::TouchUp {
            x: (tpl_rect.x + tpl_rect.w * 0.5) as i32,
            y: (tpl_rect.y + tpl_rect.h * 0.5) as i32,
        });
        assert!(app.installer_templates_expanded);
        assert!(app.render_into_cached().is_some());

        // Expand Online Hub & collapse Local Packages via tap
        let _ = app.render_display_list();
        let hub_rect = app
            .hit_regions
            .iter()
            .find(|(_, a)| *a == UiAction::ToggleInstallerSection(InstallerSection::OnlineHub))
            .unwrap()
            .0;
        app.handle_event(InputEvent::TouchUp {
            x: (hub_rect.x + hub_rect.w * 0.25) as i32,
            y: (hub_rect.y + hub_rect.h * 0.5) as i32,
        });
        assert!(app.installer_hub_expanded);
    }

    #[test]
    fn dios_hub_card_hidden_when_none_and_launches_kiosk_when_verified() {
        let mut app = AuraApp::new(WizardManifest::builtin_demo(), 1440, 3120);
        app.switch_tab(NavTab::Rescue);
        app.installer_hub_expanded = true;

        // Default None -> zero LaunchDiosHubInstall hit targets (Zero-Noise)
        let _ = app.render_display_list();
        assert!(
            !app.hit_regions
                .iter()
                .any(|(_, a)| *a == UiAction::LaunchDiosHubInstall)
        );

        // Verified matching offer -> card visible and launches DIOS Kiosk Setup
        app.dios_hub_offer = Some(DiosHubCard::preview_myron());
        app.cached_pixmap = None;
        let _ = app.render_display_list();
        let launch_rect = app
            .hit_regions
            .iter()
            .find(|(_, a)| *a == UiAction::LaunchDiosHubInstall)
            .expect("DIOS Hub install CTA")
            .0;

        let outcome = app.handle_event(InputEvent::TouchUp {
            x: (launch_rect.x + launch_rect.w * 0.5) as i32,
            y: (launch_rect.y + launch_rect.h * 0.5) as i32,
        });
        assert!(matches!(outcome, FrameOutcome::PrepareDiosHubInstall(_)));
        let dios = app.dios_setup.as_ref().expect("dios_setup opened");
        assert!(dios.device_verified);
        assert!(dios.online_mode);
        assert_eq!(dios.device_id, "myron");
        assert_eq!(dios.gapps_preset, DiosGappsPreset::DiosPixelGemini);
    }

    #[test]
    fn screensaver_activates_while_exit_or_su_manager_modal_is_open() {
        let mut app = AuraApp::new(WizardManifest::builtin_demo(), 1440, 3120);
        app.screensaver_enabled = true;
        app.screensaver_timeout_sec = 5.0;

        // Open CONFIRM EXIT modal and let idle timer elapse -> screensaver activates!
        app.request_exit_modal();
        assert!(app.exit_confirm_open);
        for _ in 0..80 {
            app.tick(0.08);
        }
        assert!(app.screensaver_active);
        assert!(app.exit_confirm_open);
        assert!(app.render_into_cached().is_some());

        // Waking restores UI with modal still intact
        app.handle_event(InputEvent::TouchDown { x: 400, y: 800 });
        assert!(!app.screensaver_active);
        assert!(app.exit_confirm_open);

        // Same for USE AURA SU MANAGER? modal
        app.cancel_exit_modal();
        app.request_su_manager_modal();
        assert!(app.su_manager_modal_open);
        for _ in 0..80 {
            app.tick(0.08);
        }
        assert!(app.screensaver_active);
        assert!(app.su_manager_modal_open);
        assert!(app.render_into_cached().is_some());
    }

    #[test]
    fn hamburger_sidenav_edge_swipe_animations_keynav_and_screenshot_work() {
        // 1. Portrait: zero bottom bar, Hamburger menu opens overlay drawer with Carbon Scrim
        let mut app = AuraApp::new(WizardManifest::builtin_demo(), 1080, 2340);
        assert_eq!(app.metrics.nav_placement, NavPlacement::OverlayDrawer);
        assert_eq!(
            (app.metrics.content_viewport.y + app.metrics.content_viewport.h).round() as u32,
            2340
        );
        let _ = app.render_display_list();
        assert!(!app.sidenav.open);

        // Tap Hamburger icon (`☰`) -> opens SideNav drawer
        let mbtn = app.metrics.top_menu_btn;
        app.handle_event(InputEvent::TouchUp {
            x: (mbtn.x + mbtn.w * 0.5) as i32,
            y: (mbtn.y + mbtn.h * 0.5) as i32,
        });
        assert!(app.sidenav.open);
        for _ in 0..20 {
            app.tick(0.02);
        }
        let _ = app.render_display_list();
        // Scrim tap closes drawer
        let scrim_rect = app
            .hit_regions
            .iter()
            .find(|(_, a)| *a == UiAction::CloseSideNav)
            .expect("scrim CloseSideNav hit region")
            .0;
        app.handle_event(InputEvent::TouchUp {
            x: (scrim_rect.x + scrim_rect.w - 20.0) as i32,
            y: (scrim_rect.y + 400.0) as i32,
        });
        assert!(!app.sidenav.open);
        for _ in 0..20 {
            app.tick(0.02);
        }

        // Left-edge swipe opens drawer
        app.handle_event(InputEvent::TouchDown { x: 10, y: 1000 });
        app.handle_event(InputEvent::TouchMove { x: 120, y: 1005 });
        app.handle_event(InputEvent::TouchMove { x: 420, y: 1008 });
        app.handle_event(InputEvent::TouchUp { x: 420, y: 1008 });
        assert!(app.sidenav.open);

        // Test all 4 NavAnimationMode transitions across routes
        for mode in NavAnimationMode::ALL {
            app.set_nav_animation(mode);
            app.switch_tab(NavTab::Terminal);
            assert!(app.render_into_cached().is_some());
            for _ in 0..20 {
                app.tick(0.02);
            }
            app.switch_tab(NavTab::Overview);
        }

        // KeyNavMode activates banner, moves focus, and confirms target tab
        assert_eq!(
            app.handle_event(InputEvent::SetKeyNavMode(true)),
            FrameOutcome::Redraw
        );
        assert!(app.sidenav.key_nav_active);
        assert_eq!(
            app.handle_event(InputEvent::KeyNavMove(1)),
            FrameOutcome::Redraw
        );
        assert_eq!(
            app.handle_event(InputEvent::KeyNavConfirm),
            FrameOutcome::Redraw
        );
        assert_eq!(app.active_tab, NavTab::Rescue);
        assert!(app.render_into_cached().is_some());

        // CaptureScreenshot emits outcome + flash
        assert_eq!(
            app.handle_event(InputEvent::CaptureScreenshot),
            FrameOutcome::CaptureScreenshot
        );
        assert!(app.screenshot_flash.is_active());
        assert!(app.render_into_cached().is_some());

        // Landscape: automatically docks SideNav on the left and renders all 10 routes cleanly
        let mut land = AuraApp::new(WizardManifest::builtin_demo(), 2340, 1080);
        assert_eq!(land.metrics.nav_placement, NavPlacement::DockedSideNav);
        for tab in NavTab::ALL {
            land.switch_tab(tab);
            for _ in 0..10 {
                land.tick(0.03);
            }
            assert!(land.render_into_cached().is_some());
        }
    }

    #[test]
    fn disabled_capability_tap_emits_no_ipc_and_sets_en_de_inline_notice() {
        let mut app = AuraApp::new(WizardManifest::builtin_demo(), 720, 1560);
        app.apply_temp_root_locked_bl_preset(true);
        app.switch_tab(NavTab::RecoveryAndSeamless);
        for _ in 0..15 {
            app.tick(0.03);
        }
        let _ = app.render_display_list();

        // Tap a disabled Escalation button (Path A -> LOCKED BL)
        let locked_hit = app
            .hit_regions
            .iter()
            .find(|(_, act)| {
                matches!(
                    act,
                    UiAction::DisabledCapabilityTap {
                        capability: CapabilityId::SeamlessPathALiveAbFlash,
                        ..
                    }
                )
            })
            .map(|(r, _)| *r)
            .expect("expected disabled Path A hit region");

        let outcome = app.handle_event(InputEvent::TouchUp {
            x: (locked_hit.x + locked_hit.w * 0.5) as i32,
            y: (locked_hit.y + locked_hit.h * 0.5) as i32,
        });
        assert_eq!(outcome, FrameOutcome::Redraw);
        let (badge, msg_en) = app.capability_notice.clone().expect("EN capability_notice");
        assert_eq!(badge, CapabilityReasonBadge::LockedBl);
        assert!(msg_en.contains("AVB Write-Guard"), "got: {msg_en}");

        // Switch to DE and tap disabled Path B (TEMP ROOT)
        app.language = Language::De;
        let temp_hit = app
            .hit_regions
            .iter()
            .find(|(_, act)| {
                matches!(
                    act,
                    UiAction::DisabledCapabilityTap {
                        capability: CapabilityId::SeamlessPathBRamRecovery,
                        ..
                    }
                )
            })
            .map(|(r, _)| *r)
            .expect("expected disabled Path B hit region");

        let outcome_de = app.handle_event(InputEvent::TouchUp {
            x: (temp_hit.x + temp_hit.w * 0.5) as i32,
            y: (temp_hit.y + temp_hit.h * 0.5) as i32,
        });
        assert_eq!(outcome_de, FrameOutcome::Redraw);
        let (badge_de, msg_de) = app.capability_notice.clone().expect("DE capability_notice");
        assert_eq!(badge_de, CapabilityReasonBadge::TempRoot);
        assert!(msg_de.contains("Early-Boot"), "got: {msg_de}");

        // Defense-in-depth: even synthetic direct events cannot trigger privileged outcomes
        assert_eq!(
            app.reject_unavailable(CapabilityId::KernelAppProfiles, "App Profiles"),
            FrameOutcome::Redraw
        );
        assert_eq!(
            app.capability_notice.as_ref().map(|(b, _)| *b),
            Some(CapabilityReasonBadge::KsuThrone)
        );
    }

    #[test]
    fn set_scale_animated_interpolates_ui_scale_and_settles_cleanly() {
        let mut app = AuraApp::new(WizardManifest::builtin_demo(), 720, 1560);
        assert_eq!(app.ui_scale, 1.0);
        app.set_scale_animated(1.15);
        assert!(app.scale_anim.is_active());
        assert!(app.scale_visual_kick.is_active());
        assert!(app.is_animating());

        app.tick(0.06);
        assert!(app.ui_scale > 1.0 && app.ui_scale < 1.15);
        assert!((app.scale_visual_kick.value() - 1.0).abs() > 0.005);

        for _ in 0..25 {
            app.tick(0.03);
        }
        assert!(!app.scale_anim.is_active());
        assert!(!app.scale_visual_kick.is_active());
        assert!((app.ui_scale - 1.15).abs() < 0.001);
        assert!((app.scale_visual_kick.value() - 1.0).abs() < 0.001);
    }

    #[test]
    fn rotation_and_feature_switches_activate_and_settle_motion() {
        let mut app = AuraApp::new(WizardManifest::builtin_demo(), 720, 1560);
        app.trigger_rotation_motion(1.0);
        assert!(app.rotation_anim.is_active());
        assert!(app.nav_transition.is_active());
        app.tick(0.06);
        assert!(app.rotation_anim.raw_progress() > 0.0);

        for _ in 0..25 {
            app.tick(0.03);
        }
        assert!(!app.rotation_anim.is_active());
        assert!(!app.nav_transition.is_active());
        assert!((app.rotation_anim.value() - 1.0).abs() < 0.001);

        // Feature switch via SetFilesSubtab
        app.files_subtab = FilesSubtab::StorageWorlds;
        app.trigger_feature_transition(1.0, 0.22);
        assert!(app.nav_transition.is_active());
        for _ in 0..20 {
            app.tick(0.03);
        }
        assert!(!app.nav_transition.is_active());
    }

    #[test]
    fn screensaver_signature_is_monochrome_and_omits_wake_hint() {
        let mut app = AuraApp::new(WizardManifest::builtin_demo(), 720, 1560);
        app.enter_screensaver();
        for _ in 0..30 {
            app.tick(0.04);
        }
        assert!(app.screensaver_active);
        assert!(app.screensaver_choreo.value() > 0.99);

        let dl = app.render_display_list();
        let bytes = dl.as_bytes();
        let mut pos = 0usize;
        let mut found_aura_caption = false;
        while pos < bytes.len() {
            let op = bytes[pos];
            pos += 1;
            match op {
                crate::display_list::OP_CLEAR => pos += 4,
                crate::display_list::OP_PUSH_CLIP | crate::display_list::OP_FILL_RECT => {
                    pos += if op == crate::display_list::OP_PUSH_CLIP {
                        16
                    } else {
                        20
                    };
                }
                crate::display_list::OP_POP_CLIP => {}
                crate::display_list::OP_STROKE_RECT | crate::display_list::OP_STROKE_LINE => {
                    pos += 24;
                }
                crate::display_list::OP_FILL_CIRCLE => pos += 16,
                crate::display_list::OP_STROKE_CIRCLE => pos += 20,
                crate::display_list::OP_STROKE_ARC => pos += 28,
                crate::display_list::OP_DRAW_TEXT => {
                    if pos + 19 > bytes.len() {
                        break;
                    }
                    let r = bytes[pos + 13];
                    let g = bytes[pos + 14];
                    let b = bytes[pos + 15];
                    let len = u16::from_le_bytes([bytes[pos + 17], bytes[pos + 18]]) as usize;
                    pos += 19;
                    if pos + len > bytes.len() {
                        break;
                    }
                    let text = std::str::from_utf8(&bytes[pos..pos + len]).unwrap_or("");
                    pos += len;
                    let upper = text.to_uppercase();
                    assert!(
                        !upper.contains("TOUCH")
                            && !upper.contains("WAKE")
                            && !upper.contains("BERÜHREN")
                            && !upper.contains("AUFWECKEN"),
                        "unexpected wake hint in screensaver: {text}"
                    );
                    if text.starts_with("AURA ·") {
                        found_aura_caption = true;
                        assert!(
                            r == g && g == b,
                            "screensaver caption must be monochrome B/W, got rgb=({r},{g},{b})"
                        );
                    }
                }
                crate::display_list::OP_STROKE_POLYLINE => {
                    if pos + 11 > bytes.len() {
                        break;
                    }
                    let count = u16::from_le_bytes([bytes[pos + 9], bytes[pos + 10]]) as usize;
                    pos += 11 + count * 8;
                }
                crate::display_list::OP_DRAW_TERMINAL_GRID => {
                    if pos + 18 > bytes.len() {
                        break;
                    }
                    let len = u16::from_le_bytes([bytes[pos + 16], bytes[pos + 17]]) as usize;
                    pos += 18 + len;
                }
                _ => break,
            }
        }
        assert!(found_aura_caption, "expected monochrome AURA caption text");
    }

    #[test]
    fn kiosk_mode_hides_sidenav_palette_and_suite_tabs() {
        let toml = r#"
schema_version = 2
id = "dev.ice.aura.kiosk_test"
name = "AURA GApps Kiosk"
version = "1.0.0"
ui_mode = "installer-only"

[compat]
min_api = 34
max_api = 37
check_first_boot_gms = true
check_signature_spoofing = true
partition_space_guard = { product_min_mb = 64, system_ext_min_mb = 32, data_min_mb = 256 }

[[pages]]
id = "core"
kind = "checklist"
title = "Core"

[[pages.items]]
id = "tier_core"
title = "Google Core"
radio_group = "tier"
selected = true
size_mb = 180

[[pages.items]]
id = "tier_microg"
title = "MicroG Core"
radio_group = "tier"
selected = false
requires_signature_spoofing = true
size_mb = 45
"#;
        let manifest = WizardManifest::from_toml(toml).unwrap();
        let mut app = AuraApp::new(manifest.clone(), 1440, 3120);
        app.open_installer_session(manifest, None, None);

        assert!(app.kiosk_mode);
        assert!(
            !app.audio.master_enabled,
            "installer-only defaults to muted"
        );
        assert_eq!(app.metrics.nav_bar.w, 0.0);
        assert_eq!(app.metrics.top_menu_btn.w, 0.0);

        let (_, hits, _) = crate::renderer::render_shell(&app).expect("render kiosk");
        assert!(
            !hits.iter().any(|(_, a)| matches!(
                a,
                UiAction::ToggleSideNav | UiAction::ToggleCommandPalette
            )),
            "kiosk mode must hide SideNav and Command Palette"
        );
        assert!(
            !hits
                .iter()
                .any(|(_, a)| matches!(a, UiAction::SelectTab(_))),
            "kiosk mode must hide suite tab navigation"
        );
        // Landscape kiosk also hides docked SideNav
        app.resize(3120, 1440);
        assert_eq!(app.metrics.nav_bar.w, 0.0);
        let (_, hits_l, _) = crate::renderer::render_shell(&app).expect("render kiosk landscape");
        assert!(
            !hits_l
                .iter()
                .any(|(_, a)| matches!(a, UiAction::SelectTab(_)))
        );
        // Back/Close on Step 1 opens exit confirmation modal instead of returning to suite
        let out = app.handle_event(InputEvent::KeyPress(KeyCode::Back));
        assert_eq!(out, FrameOutcome::Redraw);
        assert!(app.exit_confirm_open);
    }

    #[test]
    fn interactive_tile_ignores_scroll_drag_and_expands_on_tap() {
        let mut app = AuraApp::new(WizardManifest::builtin_demo(), 540, 960);
        let _ = app.render_display_list();
        let (rect, _) = app
            .hit_regions
            .iter()
            .find(|(_, a)| matches!(a, UiAction::ToggleTileExpand(id) if id == "ov_tile_0"))
            .expect("ov_tile_0 hit region")
            .clone();
        let cx = (rect.x + rect.w * 0.5) as i32;
        let cy = (rect.y + rect.h * 0.5) as i32;

        // Dragging vertically (scroll gesture) must NOT expand tile.
        app.handle_event(InputEvent::TouchDown { x: cx, y: cy });
        app.handle_event(InputEvent::TouchMove { x: cx, y: cy - 80 });
        app.handle_event(InputEvent::TouchUp { x: cx, y: cy - 80 });
        assert!(!app.tiles.is_expanded("ov_tile_0"));

        // Clean tap expands tile cleanly.
        app.handle_event(InputEvent::TouchDown { x: cx, y: cy });
        app.handle_event(InputEvent::TouchUp { x: cx, y: cy });
        assert!(app.tiles.is_expanded("ov_tile_0"));
    }
}
