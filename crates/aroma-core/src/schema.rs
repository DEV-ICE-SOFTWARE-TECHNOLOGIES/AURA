use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::theme::ThemeId;

#[derive(Debug, Error)]
pub enum SchemaError {
    #[error("JSON parse error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("TOML parse error: {0}")]
    Toml(#[from] toml::de::Error),
    #[error("unsupported schema_version {0} (expected 2)")]
    UnsupportedVersion(u32),
    #[error("wizard manifest must contain at least one page")]
    EmptyPages,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PageKind {
    Welcome,
    Menu,
    Checklist,
    Install,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WizardItem {
    pub id: String,
    pub title: String,
    #[serde(default)]
    pub subtitle: String,
    #[serde(default)]
    pub badge: Option<String>,
    #[serde(default)]
    pub selected: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WizardPage {
    pub id: String,
    pub kind: PageKind,
    pub title: String,
    #[serde(default)]
    pub subtitle: String,
    #[serde(default)]
    pub body: Vec<String>,
    #[serde(default)]
    pub items: Vec<WizardItem>,
    #[serde(default)]
    pub phases: Vec<String>,
    #[serde(default)]
    pub primary_action: Option<String>,
    #[serde(default)]
    pub secondary_action: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WizardManifest {
    pub schema_version: u32,
    pub id: String,
    pub name: String,
    pub version: String,
    #[serde(default)]
    pub author: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub default_theme: ThemeId,
    #[serde(default)]
    pub ed25519_public_key: Option<String>,
    pub pages: Vec<WizardPage>,
}

impl WizardManifest {
    pub fn from_json(input: &str) -> Result<Self, SchemaError> {
        let manifest: Self = serde_json::from_str(input)?;
        manifest.validate()?;
        Ok(manifest)
    }

    pub fn from_toml(input: &str) -> Result<Self, SchemaError> {
        let manifest: Self = toml::from_str(input)?;
        manifest.validate()?;
        Ok(manifest)
    }

    pub fn validate(&self) -> Result<(), SchemaError> {
        if self.schema_version != 2 {
            return Err(SchemaError::UnsupportedVersion(self.schema_version));
        }
        if self.pages.is_empty() {
            return Err(SchemaError::EmptyPages);
        }
        Ok(())
    }

    /// Built-in default manifest used when launched standalone without an external package.
    pub fn builtin_demo() -> Self {
        Self {
            schema_version: 2,
            id: "dev.ice.aroma.builtin".into(),
            name: "AROMA 2.0".into(),
            version: env!("CARGO_PKG_VERSION").into(),
            author: "DEV-ICE SOFTWARE TECHNOLOGIES".into(),
            description: "Android Rust OS Modification Architecture".into(),
            default_theme: ThemeId::CarbonDark,
            ed25519_public_key: None,
            pages: vec![
                WizardPage {
                    id: "welcome".into(),
                    kind: PageKind::Welcome,
                    title: "AROMA 2.0".into(),
                    subtitle: "Android Rust OS Modification Architecture".into(),
                    body: vec![
                        "Pure Rust engine — memory-safe, zero C legacy, static musl binary.".into(),
                        "Anti-aliased tiny-skia vector UI with 6 built-in themes.".into(),
                        "Unified Recovery, Root Android, Desktop & WASM architecture.".into(),
                    ],
                    items: vec![],
                    phases: vec![],
                    primary_action: Some("Continue".into()),
                    secondary_action: None,
                },
                WizardPage {
                    id: "hub".into(),
                    kind: PageKind::Menu,
                    title: "Modification Hub".into(),
                    subtitle: "Select an operation:".into(),
                    body: vec![],
                    items: vec![
                        WizardItem {
                            id: "install".into(),
                            title: "Systemless Module Installer".into(),
                            subtitle: "Verify SHA-256 / Ed25519 & install cleanly".into(),
                            badge: Some("CORE".into()),
                            selected: true,
                        },
                        WizardItem {
                            id: "rescue".into(),
                            title: "Rescue & Module Manager".into(),
                            subtitle: "Inspect active overlays & rollback boot slot".into(),
                            badge: Some("SAFE".into()),
                            selected: false,
                        },
                    ],
                    phases: vec![],
                    primary_action: Some("Next".into()),
                    secondary_action: Some("Back".into()),
                },
                WizardPage {
                    id: "install".into(),
                    kind: PageKind::Install,
                    title: "Installing".into(),
                    subtitle: "Running verified 5-phase pipeline...".into(),
                    body: vec![],
                    items: vec![],
                    phases: vec![
                        "Preflight Slot & Environment Guard".into(),
                        "SHA-256 & Ed25519 Verification".into(),
                        "Safe Archive Extraction".into(),
                        "Systemless Overlay Deployment".into(),
                        "SELinux Sync & Cleanup".into(),
                    ],
                    primary_action: Some("Finish".into()),
                    secondary_action: None,
                },
            ],
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_invalid_schema_version() {
        let mut m = WizardManifest::builtin_demo();
        m.schema_version = 1;
        assert!(matches!(
            m.validate(),
            Err(SchemaError::UnsupportedVersion(1))
        ));
    }

    #[test]
    fn roundtrips_json_manifest() {
        let m = WizardManifest::builtin_demo();
        let json = serde_json::to_string_pretty(&m).expect("serialize");
        let parsed = WizardManifest::from_json(&json).expect("deserialize");
        assert_eq!(m, parsed);
    }
}
