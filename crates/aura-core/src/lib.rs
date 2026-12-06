//! AURA Core — Platform-independent pure-Rust UI engine adhering strictly to the IBM Design Language.
//!
//! Inspired by amarullz's AROMA Installer. Clean-room Rust implementation (MIT OR Apache-2.0).

pub mod app;
pub mod i18n;
pub mod icons;
pub mod input;
pub mod layout;
pub mod motion;
pub mod renderer;
pub mod schema;
pub mod telemetry;
pub mod theme;
pub mod typography;

pub use app::{AuraApp, FrameOutcome, NavTab, UiAction};
pub use i18n::{Language, Strings};
pub use icons::CarbonIcon;
pub use input::{InputEvent, KeyCode, RemoteCommand};
pub use layout::{NavPlacement, Rect, Rotation, ShellMetrics, ViewportClass};
pub use motion::{IbmCurve, KineticScroll, SplashState, TouchPulse, Tween, stagger_progress};
pub use renderer::render_shell;
pub use schema::{PageKind, WizardItem, WizardManifest, WizardPage};
pub use telemetry::{DeviceTelemetry, DownloadArtifact, InstalledModule};
pub use theme::{Palette, Rgba, ThemeId, ibm};
pub use typography::FontFace;
