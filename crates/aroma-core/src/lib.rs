//! AROMA Core — Platform-independent pure-Rust UI, rendering, theming, and wizard engine.
//!
//! Inspired by amarullz's AROMA Installer. Clean-room Rust implementation.

pub mod app;
pub mod i18n;
pub mod input;
pub mod layout;
pub mod renderer;
pub mod schema;
pub mod theme;

pub use app::{AromaApp, FrameOutcome};
pub use i18n::{Language, Strings};
pub use input::{InputEvent, KeyCode, RemoteCommand};
pub use layout::{DeviceClass, Rect, UiMetrics};
pub use renderer::render_app;
pub use schema::{PageKind, WizardItem, WizardManifest, WizardPage};
pub use theme::{Palette, Rgba, ThemeId};
