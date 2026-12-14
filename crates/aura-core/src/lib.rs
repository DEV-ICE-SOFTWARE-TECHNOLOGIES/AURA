//! AURA Core — Platform-independent pure-Rust UI engine adhering strictly to the IBM Design Language.
//!
//! Inspired by amarullz's AROMA Installer. Clean-room Rust implementation (MIT OR Apache-2.0).

pub mod app;
pub mod audio;
pub mod display_list;
pub mod haptics;
pub mod i18n;
pub mod icons;
pub mod input;
pub mod installer;
pub mod kinetic_bg;
pub mod layout;
pub mod motion;
pub mod registry;
pub mod renderer;
pub mod schema;
pub mod settings;
pub mod telemetry;
pub mod theme;
pub mod typography;

pub use app::{AuraApp, FrameOutcome, NavTab, UiAction};
pub use audio::{AudioSettings, SAMPLE_RATE, SoundCategory, SoundCue, synthesize_cue_pcm16_le};
pub use display_list::DisplayList;
pub use haptics::{HapticCategory, HapticCue, HapticPulse, HapticSettings, HapticStrength};
pub use i18n::{Language, Strings};
pub use icons::CarbonIcon;
pub use input::{InputEvent, KeyCode, RemoteCommand};
pub use installer::{CheckStatus, InstallerSession, InstallerStep, PreflightCheck};
pub use kinetic_bg::{KineticCanvas, KineticImpulse};
pub use layout::{NavPlacement, Rect, Rotation, ShellMetrics, ViewportClass};
pub use motion::{IbmCurve, KineticScroll, SplashState, TouchPulse, Tween, stagger_progress};
pub use registry::{
    EMBEDDED_REGISTRY_TSV, HubProject, ONLINE_HUB_TSV_URL, default_hub_projects, parse_registry_tsv,
};
pub use renderer::{render_shell, render_shell_to_display_list};
pub use schema::{
    CompatRequirements, PackageKind, PageKind, WizardItem, WizardManifest, WizardPage,
};
pub use settings::{
    AppEntry, AppListMode, BadgeTone, ExecutionContext, KpmModuleInfo, RebootRequirement,
    RootCapabilities, RootFamily, RootVariant, RuntimeControlState, SETTINGS_SCHEMA_VERSION,
    SelectOption, SettingApplyResult, SettingAvailability, SettingControl, SettingGroup,
    SettingItem, SettingSchema, SettingValue,
};
pub use telemetry::{DeviceTelemetry, DownloadArtifact, InstalledModule};
pub use theme::{Palette, Rgba, ThemeId, ibm};
pub use typography::{FontFace, embedded_font_bytes};
