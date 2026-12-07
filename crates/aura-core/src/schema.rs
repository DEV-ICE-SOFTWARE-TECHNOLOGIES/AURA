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

/// Target modification architecture for an AURA installable package.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PackageKind {
    /// Magisk / KernelSU / APatch systemless module (`/data/adb/modules/<id>`).
    #[default]
    SystemlessModule,
    /// Selective system/overlay modification pack (Booted root or Recovery).
    SystemMod,
    /// Full Android ROM / OTA image with A/B slot safety & wipe options.
    CustomRom,
}

impl PackageKind {
    pub const fn badge(self) -> &'static str {
        match self {
            PackageKind::SystemlessModule => "MODULE",
            PackageKind::SystemMod => "MOD PACK",
            PackageKind::CustomRom => "ROM",
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            PackageKind::SystemlessModule => "Systemless Module",
            PackageKind::SystemMod => "System Mod Package",
            PackageKind::CustomRom => "Custom ROM Installer",
        }
    }
}

/// Hardware & runtime compatibility constraints evaluated during Pre-Flight.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct CompatRequirements {
    #[serde(default)]
    pub min_api: Option<u32>,
    #[serde(default)]
    pub max_api: Option<u32>,
    /// Allowed device codenames (e.g. `["cheetah", "panther"]`); empty = universal.
    #[serde(default)]
    pub allowed_devices: Vec<String>,
    /// Allowed ABIs (e.g. `["arm64-v8a"]`); empty = any.
    #[serde(default)]
    pub allowed_abis: Vec<String>,
    #[serde(default)]
    pub requires_root: bool,
    #[serde(default)]
    pub requires_recovery: bool,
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
    /// If set, this item acts as an exclusive IBM Carbon Radio option within the named group.
    #[serde(default)]
    pub radio_group: Option<String>,
    /// Optional `key=value` `system.prop` line written when this option is selected.
    #[serde(default)]
    pub prop_override: Option<String>,
    /// Optional archive subfolder extracted when this option is selected.
    #[serde(default)]
    pub extract_dir: Option<String>,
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
    pub package_kind: PackageKind,
    #[serde(default)]
    pub compat: CompatRequirements,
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

    /// Wrap any standard Magisk / KernelSU / APatch `module.prop` ZIP into a native IBM Carbon Wizard.
    pub fn from_magisk_module_prop(fallback_name: &str, prop_text: &str) -> Self {
        let mut id = fallback_name
            .trim_end_matches(".zip")
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                    c
                } else {
                    '_'
                }
            })
            .collect::<String>();
        let mut name = fallback_name.to_string();
        let mut version = "1.0".to_string();
        let mut author = "Community".to_string();
        let mut description = "Standard Magisk / KernelSU / APatch systemless module.".to_string();

        for line in prop_text.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            if let Some((k, v)) = trimmed.split_once('=') {
                let val = v.trim();
                match k.trim() {
                    "id" if !val.is_empty() => id = val.to_string(),
                    "name" if !val.is_empty() => name = val.to_string(),
                    "version" if !val.is_empty() => version = val.to_string(),
                    "author" if !val.is_empty() => author = val.to_string(),
                    "description" if !val.is_empty() => description = val.to_string(),
                    _ => {}
                }
            }
        }

        Self {
            schema_version: 2,
            id,
            name,
            version,
            author,
            description,
            package_kind: PackageKind::SystemlessModule,
            compat: CompatRequirements {
                min_api: Some(29),
                max_api: None,
                allowed_devices: vec![],
                allowed_abis: vec!["arm64-v8a".into()],
                requires_root: true,
                requires_recovery: false,
            },
            default_theme: ThemeId::Gray100,
            ed25519_public_key: None,
            pages: vec![
                WizardPage {
                    id: "options".into(),
                    kind: PageKind::Checklist,
                    title: "Module Deployment Options".into(),
                    subtitle: "Auto-detected standard systemless module archive.".into(),
                    body: vec![],
                    items: vec![
                        WizardItem {
                            id: "deploy_module".into(),
                            title: "Deploy systemless module payload".into(),
                            subtitle:
                                "Extracts verified module files into /data/adb/modules_update"
                                    .into(),
                            badge: Some("CORE".into()),
                            selected: true,
                            radio_group: None,
                            prop_override: None,
                            extract_dir: Some(".".into()),
                        },
                        WizardItem {
                            id: "backup_prev".into(),
                            title: "Create atomic rollback snapshot".into(),
                            subtitle: "Preserves existing module version before replacing files"
                                .into(),
                            badge: Some("SAFE".into()),
                            selected: true,
                            radio_group: None,
                            prop_override: None,
                            extract_dir: None,
                        },
                    ],
                    phases: vec![],
                    primary_action: Some("Review".into()),
                    secondary_action: None,
                },
                WizardPage {
                    id: "install".into(),
                    kind: PageKind::Install,
                    title: "Installing Module".into(),
                    subtitle: "Executing safe systemless deployment...".into(),
                    body: vec![],
                    items: vec![],
                    phases: vec![
                        "Pre-Flight Environment & Root Check".into(),
                        "ZIP Integrity & Zip-Slip Guard".into(),
                        "Atomic Rollback Backup".into(),
                        "Systemless Payload Extraction".into(),
                        "Permissions & SELinux Context Sync".into(),
                    ],
                    primary_action: Some("Done".into()),
                    secondary_action: None,
                },
            ],
        }
    }

    /// Built-in default manifest used when launched standalone without an external package.
    pub fn builtin_demo() -> Self {
        Self::template_systemless_module()
    }

    /// Template 1: Systemless Module (Magisk / KernelSU / APatch) with real `system.prop` toggles.
    pub fn template_systemless_module() -> Self {
        Self {
            schema_version: 2,
            id: "dev.ice.aura.audio_tuning".into(),
            name: "AURA Audio & Systemless Tuning".into(),
            version: "1.0.0".into(),
            author: "DEV-ICE SOFTWARE TECHNOLOGIES".into(),
            description: "Declarative systemless module template with fine-grained system.prop options and atomic rollback.".into(),
            package_kind: PackageKind::SystemlessModule,
            compat: CompatRequirements {
                min_api: Some(30),
                max_api: None,
                allowed_devices: vec![],
                allowed_abis: vec!["arm64-v8a".into()],
                requires_root: true,
                requires_recovery: false,
            },
            default_theme: ThemeId::Gray100,
            ed25519_public_key: None,
            pages: vec![
                WizardPage {
                    id: "config".into(),
                    kind: PageKind::Checklist,
                    title: "Systemless Module Options".into(),
                    subtitle: "Select system.prop rules & overlays to deploy cleanly.".into(),
                    body: vec![],
                    items: vec![
                        WizardItem {
                            id: "vol_steps_100".into(),
                            title: "100-Step Precision Media Volume".into(),
                            subtitle: "Sets ro.config.media_vol_steps=100 in module system.prop".into(),
                            badge: Some("PROP".into()),
                            selected: true,
                            radio_group: None,
                            prop_override: Some("ro.config.media_vol_steps=100".into()),
                            extract_dir: None,
                        },
                        WizardItem {
                            id: "fine_vol_flag".into(),
                            title: "Enable Fine Volume Stepping".into(),
                            subtitle: "Sets persist.audio.finemediavolume=1 for smooth stepping".into(),
                            badge: Some("PROP".into()),
                            selected: true,
                            radio_group: None,
                            prop_override: Some("persist.audio.finemediavolume=1".into()),
                            extract_dir: None,
                        },
                        WizardItem {
                            id: "hires_audio".into(),
                            title: "High-Res 48kHz Audio Routing".into(),
                            subtitle: "Enables low-latency mixer path without resampling overhead".into(),
                            badge: Some("AUDIO".into()),
                            selected: false,
                            radio_group: None,
                            prop_override: Some("persist.vendor.audio.hifi=true".into()),
                            extract_dir: Some("system/vendor/etc".into()),
                        },
                        WizardItem {
                            id: "atomic_backup".into(),
                            title: "Keep Atomic Rollback Snapshot".into(),
                            subtitle: "Saves previous module state for one-tap recovery".into(),
                            badge: Some("SAFE".into()),
                            selected: true,
                            radio_group: None,
                            prop_override: None,
                            extract_dir: None,
                        },
                    ],
                    phases: vec![],
                    primary_action: Some("Review".into()),
                    secondary_action: None,
                },
                WizardPage {
                    id: "install".into(),
                    kind: PageKind::Install,
                    title: "Installing Systemless Module".into(),
                    subtitle: "Staging verified systemless module...".into(),
                    body: vec![],
                    items: vec![],
                    phases: vec![
                        "Pre-Flight Environment & Root Check".into(),
                        "SHA-256 & Archive Verification".into(),
                        "Write Declarative system.prop & module.prop".into(),
                        "Stage Payload to /data/adb/modules_update".into(),
                        "Sync Permissions & Verify Rollback Guard".into(),
                    ],
                    primary_action: Some("Finish".into()),
                    secondary_action: None,
                },
            ],
        }
    }

    /// Template 2: Modular System Mod Pack with exclusive Radio profiles + Checkboxes.
    pub fn template_system_mod() -> Self {
        Self {
            schema_version: 2,
            id: "dev.ice.aura.modular_mod".into(),
            name: "DEV-ICE Modular System Pack".into(),
            version: "2.1.0".into(),
            author: "DEV-ICE SOFTWARE TECHNOLOGIES".into(),
            description: "Selective UI, thermal & performance mod template using IBM Carbon radio profiles and modular components.".into(),
            package_kind: PackageKind::SystemMod,
            compat: CompatRequirements {
                min_api: Some(31),
                max_api: None,
                allowed_devices: vec![],
                allowed_abis: vec!["arm64-v8a".into()],
                requires_root: true,
                requires_recovery: false,
            },
            default_theme: ThemeId::Gray100,
            ed25519_public_key: None,
            pages: vec![
                WizardPage {
                    id: "mod_options".into(),
                    kind: PageKind::Checklist,
                    title: "Mod Profile & Components".into(),
                    subtitle: "Choose one tuning profile (radio) and optional overlays.".into(),
                    body: vec![],
                    items: vec![
                        WizardItem {
                            id: "profile_balanced".into(),
                            title: "Balanced Daily Profile".into(),
                            subtitle: "Smooth 120Hz responsiveness with stock thermal headroom".into(),
                            badge: Some("RADIO".into()),
                            selected: true,
                            radio_group: Some("profile".into()),
                            prop_override: Some("persist.aura.profile=balanced".into()),
                            extract_dir: Some("profiles/balanced".into()),
                        },
                        WizardItem {
                            id: "profile_performance".into(),
                            title: "Performance Sustained Profile".into(),
                            subtitle: "Prioritizes sustained GPU/CPU clocks for heavy workloads".into(),
                            badge: Some("RADIO".into()),
                            selected: false,
                            radio_group: Some("profile".into()),
                            prop_override: Some("persist.aura.profile=performance".into()),
                            extract_dir: Some("profiles/performance".into()),
                        },
                        WizardItem {
                            id: "profile_battery".into(),
                            title: "Endurance Battery Profile".into(),
                            subtitle: "Aggressive idle power gating & background throttling".into(),
                            badge: Some("RADIO".into()),
                            selected: false,
                            radio_group: Some("profile".into()),
                            prop_override: Some("persist.aura.profile=battery".into()),
                            extract_dir: Some("profiles/battery".into()),
                        },
                        WizardItem {
                            id: "ibm_plex_font".into(),
                            title: "IBM Plex System Typography Overlay".into(),
                            subtitle: "Applies clean IBM Plex Sans & Mono systemless font overlay".into(),
                            badge: Some("MOD".into()),
                            selected: true,
                            radio_group: None,
                            prop_override: None,
                            extract_dir: Some("mods/ibm_plex".into()),
                        },
                        WizardItem {
                            id: "haptics_crisp".into(),
                            title: "Crisp Tactile Haptics Calibration".into(),
                            subtitle: "Refines click waveform curves for linear actuators".into(),
                            badge: Some("MOD".into()),
                            selected: false,
                            radio_group: None,
                            prop_override: Some("persist.aura.haptics=crisp".into()),
                            extract_dir: Some("mods/haptics".into()),
                        },
                    ],
                    phases: vec![],
                    primary_action: Some("Review".into()),
                    secondary_action: None,
                },
                WizardPage {
                    id: "install".into(),
                    kind: PageKind::Install,
                    title: "Applying Mod Pack".into(),
                    subtitle: "Deploying selected components atomically...".into(),
                    body: vec![],
                    items: vec![],
                    phases: vec![
                        "Pre-Flight Compatibility Verification".into(),
                        "Validate Selected Radio Profile & Overlays".into(),
                        "Extract Selected Component Trees".into(),
                        "Generate Unified system.prop".into(),
                        "Verify Overlay Mount Integrity".into(),
                    ],
                    primary_action: Some("Finish".into()),
                    secondary_action: None,
                },
            ],
        }
    }

    /// Template 3: Custom ROM Installer with strict A/B Slot Guard, GApps radio & Wipe options.
    pub fn template_custom_rom() -> Self {
        Self {
            schema_version: 2,
            id: "dev.ice.aura.aosp17_rom".into(),
            name: "AOSP 17 Clean-Room ROM Template".into(),
            version: "17.0-2026.12".into(),
            author: "DEV-ICE SOFTWARE TECHNOLOGIES".into(),
            description: "A/B slot-aware Custom ROM installer template with device codename guard, GApps/MicroG choice, and safe wipe controls.".into(),
            package_kind: PackageKind::CustomRom,
            compat: CompatRequirements {
                min_api: Some(34),
                max_api: None,
                allowed_devices: vec!["cheetah".into(), "panther".into()],
                allowed_abis: vec!["arm64-v8a".into()],
                requires_root: false,
                requires_recovery: true,
            },
            default_theme: ThemeId::Gray100,
            ed25519_public_key: None,
            pages: vec![
                WizardPage {
                    id: "rom_options".into(),
                    kind: PageKind::Checklist,
                    title: "ROM Configuration & Slot Safety".into(),
                    subtitle: "Targets the INACTIVE A/B slot automatically for zero-brick safety.".into(),
                    body: vec![],
                    items: vec![
                        WizardItem {
                            id: "suite_vanilla".into(),
                            title: "Vanilla AOSP (No Google Apps)".into(),
                            subtitle: "Minimal clean-room base without proprietary GMS".into(),
                            badge: Some("RADIO".into()),
                            selected: true,
                            radio_group: Some("suite".into()),
                            prop_override: None,
                            extract_dir: Some("suite/vanilla".into()),
                        },
                        WizardItem {
                            id: "suite_microg".into(),
                            title: "MicroG Core + Signature Spoofing".into(),
                            subtitle: "Privacy-first open-source GMS compatibility layer".into(),
                            badge: Some("RADIO".into()),
                            selected: false,
                            radio_group: Some("suite".into()),
                            prop_override: None,
                            extract_dir: Some("suite/microg".into()),
                        },
                        WizardItem {
                            id: "suite_gapps".into(),
                            title: "Core Google Services Package".into(),
                            subtitle: "Play Store & core framework libraries".into(),
                            badge: Some("RADIO".into()),
                            selected: false,
                            radio_group: Some("suite".into()),
                            prop_override: None,
                            extract_dir: Some("suite/gapps".into()),
                        },
                        WizardItem {
                            id: "preserve_root".into(),
                            title: "Preserve Root Boot Patch on Target Slot".into(),
                            subtitle: "Keeps Magisk / KernelSU / APatch active after A/B switch".into(),
                            badge: Some("SAFE".into()),
                            selected: true,
                            radio_group: None,
                            prop_override: None,
                            extract_dir: None,
                        },
                        WizardItem {
                            id: "wipe_cache".into(),
                            title: "Wipe Dalvik / ART Package Cache".into(),
                            subtitle: "Recommended clean cache rebuild on first boot".into(),
                            badge: Some("CLEAN".into()),
                            selected: true,
                            radio_group: None,
                            prop_override: None,
                            extract_dir: None,
                        },
                    ],
                    phases: vec![],
                    primary_action: Some("Review".into()),
                    secondary_action: None,
                },
                WizardPage {
                    id: "install".into(),
                    kind: PageKind::Install,
                    title: "Flashing Inactive A/B Slot".into(),
                    subtitle: "Verifying payload & streaming to inactive slot...".into(),
                    body: vec![],
                    items: vec![],
                    phases: vec![
                        "Verify Device Codename & Inactive A/B Slot".into(),
                        "Ed25519 Signature & Payload SHA-256 Check".into(),
                        "Stream Partition Images to Inactive Slot".into(),
                        "Apply Selected Suite & Preserve Root Patch".into(),
                        "Mark Inactive Slot Bootable & Sync".into(),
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

    #[test]
    fn builds_all_three_templates_and_wraps_magisk_prop() {
        assert_eq!(
            WizardManifest::template_systemless_module().package_kind,
            PackageKind::SystemlessModule
        );
        assert_eq!(
            WizardManifest::template_system_mod().package_kind,
            PackageKind::SystemMod
        );
        assert_eq!(
            WizardManifest::template_custom_rom().package_kind,
            PackageKind::CustomRom
        );
        let wrapped = WizardManifest::from_magisk_module_prop(
            "demo.zip",
            "id=my_mod\nname=My Mod\nversion=v2.0\nauthor=Marius\ndescription=Test\n",
        );
        assert_eq!(wrapped.id, "my_mod");
        assert_eq!(wrapped.name, "My Mod");
        assert!(wrapped.validate().is_ok());
    }
}
