//! Conflict-free, forward/backward-compatible persistent AURA options schema.
//!
//! Strictly OS-free (`#![forbid(unsafe_code)]`, `wasm32-unknown-unknown`-compatible).
//! Designed so options survive restarts, Android <-> Recovery mode switches, OTA updates,
//! and downgrades/rollbacks without schema conflicts:
//! - Every field carries `#[serde(default)]` so older files load cleanly after an update.
//! - `#[serde(flatten)] pub extra: BTreeMap<String, toml::Value>` preserves unknown keys
//!   written by newer AURA versions across downgrades or rollbacks.
//! - `recovery_rotation` lets Custom Recovery remember its own orientation independently
//!   from booted Android.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::audio::AudioSettings;
use crate::desk_instrument::{DeskLayout, DeskTriggerMode, ScreensaverStyle};
use crate::haptics::{HapticSettings, HapticStrength};
use crate::i18n::Language;
use crate::layout::Rotation;
use crate::nav::NavAnimationMode;
use crate::onboarding::WorkspaceProfile;
use crate::theme::ThemeId;

pub const AURA_OPTIONS_SCHEMA_VERSION: u32 = 1;

fn default_schema_version() -> u32 {
    AURA_OPTIONS_SCHEMA_VERSION
}

fn default_ui_scale() -> f32 {
    1.0
}

fn default_true() -> bool {
    true
}

fn default_screensaver_timeout() -> f32 {
    30.0
}

fn default_ota_channel() -> String {
    "stable".to_string()
}

fn default_backup_preset() -> String {
    "pre_unlock_essentials".to_string()
}

/// Persistent user-configurable AURA preferences stored in `/data/adb/aura/options.toml`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AuraOptions {
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    #[serde(default)]
    pub written_by_version: String,
    #[serde(default)]
    pub theme: ThemeId,
    #[serde(default)]
    pub language: Language,
    #[serde(default)]
    pub rotation: Rotation,
    #[serde(default)]
    pub recovery_rotation: Option<Rotation>,
    #[serde(default = "default_ui_scale")]
    pub ui_scale: f32,
    #[serde(default)]
    pub nav_animation: NavAnimationMode,
    #[serde(default)]
    pub workspace_profile: WorkspaceProfile,
    #[serde(default)]
    pub onboarding_completed: bool,
    #[serde(default = "default_true")]
    pub kinetic_bg_enabled: bool,
    #[serde(default = "default_true")]
    pub screensaver_enabled: bool,
    #[serde(default = "default_screensaver_timeout")]
    pub screensaver_timeout_sec: f32,
    #[serde(default)]
    pub screensaver_style: ScreensaverStyle,
    #[serde(default)]
    pub audio: AudioSettings,
    #[serde(default)]
    pub haptics: HapticSettings,
    #[serde(default)]
    pub desk_layout: DeskLayout,
    #[serde(default)]
    pub desk_trigger_mode: DeskTriggerMode,
    #[serde(default = "default_true")]
    pub desk_dream_service_bypass: bool,
    #[serde(default = "default_true")]
    pub desk_oled_pixel_shift: bool,
    #[serde(default = "default_true")]
    pub ota_auto_check: bool,
    #[serde(default = "default_ota_channel")]
    pub ota_channel: String,
    #[serde(default)]
    pub backup_default_account: Option<String>,
    #[serde(default = "default_backup_preset")]
    pub backup_default_preset: String,
    #[serde(default)]
    pub backup_encrypt_default: bool,
    #[serde(default = "default_true")]
    pub backup_bypass_charging_default: bool,
    /// Lossless bag preserving unknown keys written by newer AURA versions.
    #[serde(flatten)]
    pub extra: BTreeMap<String, toml::Value>,
}

impl Default for AuraOptions {
    fn default() -> Self {
        Self {
            schema_version: AURA_OPTIONS_SCHEMA_VERSION,
            written_by_version: env!("CARGO_PKG_VERSION").to_string(),
            theme: ThemeId::Gray100,
            language: Language::En,
            rotation: Rotation::Deg0,
            recovery_rotation: None,
            ui_scale: 1.0,
            nav_animation: NavAnimationMode::KineticFlight,
            workspace_profile: WorkspaceProfile::RootEssentials,
            onboarding_completed: false,
            kinetic_bg_enabled: true,
            screensaver_enabled: true,
            screensaver_timeout_sec: 30.0,
            screensaver_style: ScreensaverStyle::DeskTelemetryHud,
            audio: AudioSettings::default(),
            haptics: HapticSettings::default(),
            desk_layout: DeskLayout::TelemetryDeck,
            desk_trigger_mode: DeskTriggerMode::AutoOnChargeIdle,
            desk_dream_service_bypass: true,
            desk_oled_pixel_shift: true,
            ota_auto_check: true,
            ota_channel: default_ota_channel(),
            backup_default_account: None,
            backup_default_preset: default_backup_preset(),
            backup_encrypt_default: false,
            backup_bypass_charging_default: true,
            extra: BTreeMap::new(),
        }
    }
}

impl AuraOptions {
    /// Clamp numeric values, normalize enums/strings, and upgrade older `schema_version`s cleanly.
    pub fn sanitize(&mut self) {
        if self.schema_version < AURA_OPTIONS_SCHEMA_VERSION {
            self.schema_version = AURA_OPTIONS_SCHEMA_VERSION;
        }
        if !self.ui_scale.is_finite() {
            self.ui_scale = 1.0;
        } else {
            self.ui_scale = self.ui_scale.clamp(0.85, 1.15);
        }
        if !self.screensaver_timeout_sec.is_finite() {
            self.screensaver_timeout_sec = 30.0;
        } else {
            self.screensaver_timeout_sec = self.screensaver_timeout_sec.clamp(10.0, 300.0);
        }
        self.ota_channel = match self.ota_channel.trim().to_ascii_lowercase().as_str() {
            "prerelease" | "pre" | "beta" | "canary" => "prerelease".to_string(),
            _ => "stable".to_string(),
        };
        self.backup_default_preset = match self
            .backup_default_preset
            .trim()
            .to_ascii_lowercase()
            .as_str()
        {
            "full_device" | "full" => "full_device".to_string(),
            "raw_userdata" | "raw" => "raw_userdata".to_string(),
            _ => "pre_unlock_essentials".to_string(),
        };
        if let Some(acc) = &self.backup_default_account {
            let trimmed = acc.trim();
            if trimmed.is_empty() {
                self.backup_default_account = None;
            }
        }
    }

    /// Parse TOML leniently (filling missing fields from defaults and retaining unknown keys).
    pub fn from_toml_lenient(raw: &str) -> Result<Self, String> {
        let mut opts: Self = toml::from_str(raw).map_err(|e| format!("parse options.toml: {e}"))?;
        opts.sanitize();
        Ok(opts)
    }

    /// Serialize to canonical pretty TOML after sanitization.
    pub fn to_toml_pretty(&self) -> Result<String, String> {
        let mut normalized = self.clone();
        normalized.sanitize();
        if normalized.written_by_version.is_empty() {
            normalized.written_by_version = env!("CARGO_PKG_VERSION").to_string();
        }
        toml::to_string_pretty(&normalized).map_err(|e| format!("serialize options.toml: {e}"))
    }

    /// Merge `self` over `existing_on_disk` without losing unknown future keys or
    /// mode-specific `recovery_rotation` when saving from Android mode.
    pub fn merge_preserving_unknown(&self, existing_on_disk: &Self) -> Self {
        let mut merged = self.clone();
        for (k, v) in &existing_on_disk.extra {
            merged.extra.entry(k.clone()).or_insert_with(|| v.clone());
        }
        if merged.recovery_rotation.is_none() {
            merged.recovery_rotation = existing_on_disk.recovery_rotation;
        }
        merged.schema_version = merged
            .schema_version
            .max(existing_on_disk.schema_version)
            .max(AURA_OPTIONS_SCHEMA_VERSION);
        merged.sanitize();
        merged
    }

    /// Return the effective orientation for the requested mode.
    pub fn effective_rotation(&self, is_recovery: bool) -> Rotation {
        if is_recovery {
            self.recovery_rotation.unwrap_or(self.rotation)
        } else {
            self.rotation
        }
    }

    /// Read a typed option value by dotted key name (for `aura config get`).
    pub fn get_key(&self, key: &str) -> Option<String> {
        let k = key.trim().to_ascii_lowercase();
        let val = match k.as_str() {
            "schema_version" => self.schema_version.to_string(),
            "written_by_version" => self.written_by_version.clone(),
            "theme" => self.theme.code().to_string(),
            "language" => self.language.code().to_ascii_lowercase(),
            "rotation" => self.rotation.degrees().to_string(),
            "recovery_rotation" => self
                .recovery_rotation
                .map(|r| r.degrees().to_string())
                .unwrap_or_else(|| "inherit".to_string()),
            "ui_scale" => format!("{:.2}", self.ui_scale),
            "nav_animation" => self.nav_animation.slug().to_string(),
            "workspace_profile" => match self.workspace_profile {
                WorkspaceProfile::RootEssentials => "root_essentials",
                WorkspaceProfile::PowerModder => "power_modder",
                WorkspaceProfile::FullWorkstation => "full_workstation",
            }
            .to_string(),
            "onboarding_completed" => self.onboarding_completed.to_string(),
            "kinetic_bg_enabled" => self.kinetic_bg_enabled.to_string(),
            "screensaver_enabled" => self.screensaver_enabled.to_string(),
            "screensaver_timeout_sec" => format!("{:.0}", self.screensaver_timeout_sec),
            "audio.master" => self.audio.master_enabled.to_string(),
            "haptics.master" => self.haptics.master_enabled.to_string(),
            "haptics.strength" => match self.haptics.strength {
                HapticStrength::Subtle => "subtle",
                HapticStrength::Balanced => "balanced",
                HapticStrength::Strong => "strong",
            }
            .to_string(),
            "desk.layout" => match self.desk_layout {
                DeskLayout::TelemetryDeck => "telemetry_deck",
                DeskLayout::MinimalistClockWatt => "minimalist_clock_watt",
                DeskLayout::KineticArtStrip => "kinetic_art_strip",
            }
            .to_string(),
            "desk.dream_service_bypass" => self.desk_dream_service_bypass.to_string(),
            "ota.auto_check" => self.ota_auto_check.to_string(),
            "ota.channel" => self.ota_channel.clone(),
            "backup.account" => self
                .backup_default_account
                .clone()
                .unwrap_or_else(|| "none".to_string()),
            "backup.preset" => self.backup_default_preset.clone(),
            "backup.encrypt" => self.backup_encrypt_default.to_string(),
            "backup.bypass_charging" => self.backup_bypass_charging_default.to_string(),
            _ => return self.extra.get(key).map(|v| v.to_string()),
        };
        Some(val)
    }

    /// Update a typed option value by dotted key name (for `aura config set`).
    pub fn set_key(&mut self, key: &str, value: &str) -> Result<(), String> {
        let parse_bool = |v: &str| -> Result<bool, String> {
            match v.trim().to_ascii_lowercase().as_str() {
                "true" | "1" | "on" | "yes" => Ok(true),
                "false" | "0" | "off" | "no" => Ok(false),
                _ => Err(format!(
                    "invalid boolean '{v}' (expected true|false|on|off)"
                )),
            }
        };
        let k = key.trim().to_ascii_lowercase();
        match k.as_str() {
            "theme" => {
                self.theme = ThemeId::from_slug(value)
                    .ok_or_else(|| format!("unknown theme '{value}' (use g100|g90|g10|white)"))?;
            }
            "language" => {
                self.language = match value.trim().to_ascii_lowercase().as_str() {
                    "en" | "english" => Language::En,
                    "de" | "deutsch" | "german" => Language::De,
                    _ => return Err(format!("unknown language '{value}' (use en|de)")),
                };
            }
            "rotation" => {
                let deg: u16 = value
                    .trim()
                    .parse()
                    .map_err(|_| format!("invalid rotation '{value}'"))?;
                self.rotation = Rotation::from_degrees(deg)
                    .ok_or_else(|| format!("unsupported rotation {deg} (use 0|90|180|270)"))?;
            }
            "recovery_rotation" => {
                let low = value.trim().to_ascii_lowercase();
                if matches!(low.as_str(), "inherit" | "none" | "auto") {
                    self.recovery_rotation = None;
                } else {
                    let deg: u16 = low
                        .parse()
                        .map_err(|_| format!("invalid recovery_rotation '{value}'"))?;
                    self.recovery_rotation =
                        Some(Rotation::from_degrees(deg).ok_or_else(|| {
                            format!(
                                "unsupported recovery_rotation {deg} (use 0|90|180|270|inherit)"
                            )
                        })?);
                }
            }
            "ui_scale" => {
                let s: f32 = value
                    .trim()
                    .parse()
                    .map_err(|_| format!("invalid ui_scale '{value}'"))?;
                if !s.is_finite() {
                    return Err("ui_scale must be finite".into());
                }
                self.ui_scale = s.clamp(0.85, 1.15);
            }
            "nav_animation" => {
                self.nav_animation = NavAnimationMode::from_slug(value).ok_or_else(|| {
                    format!(
                        "unknown nav_animation '{value}' (use kinetic_flight|carbon_pulse|deck_swing|instant)"
                    )
                })?;
            }
            "workspace_profile" => {
                self.workspace_profile = match value.trim().to_ascii_lowercase().as_str() {
                    "root_essentials" | "essentials" | "0" => WorkspaceProfile::RootEssentials,
                    "power_modder" | "modder" | "1" => WorkspaceProfile::PowerModder,
                    "full_workstation" | "full" | "2" => WorkspaceProfile::FullWorkstation,
                    _ => {
                        return Err(format!(
                            "unknown workspace_profile '{value}' (use root_essentials|power_modder|full_workstation)"
                        ));
                    }
                };
            }
            "onboarding_completed" => self.onboarding_completed = parse_bool(value)?,
            "kinetic_bg_enabled" => self.kinetic_bg_enabled = parse_bool(value)?,
            "screensaver_enabled" => self.screensaver_enabled = parse_bool(value)?,
            "screensaver_timeout_sec" => {
                let t: f32 = value
                    .trim()
                    .parse()
                    .map_err(|_| format!("invalid screensaver_timeout_sec '{value}'"))?;
                if !t.is_finite() {
                    return Err("screensaver_timeout_sec must be finite".into());
                }
                self.screensaver_timeout_sec = t.clamp(10.0, 300.0);
            }
            "audio.master" => self.audio.master_enabled = parse_bool(value)?,
            "haptics.master" => self.haptics.master_enabled = parse_bool(value)?,
            "haptics.strength" => {
                self.haptics.strength = match value.trim().to_ascii_lowercase().as_str() {
                    "subtle" | "0" => HapticStrength::Subtle,
                    "balanced" | "1" => HapticStrength::Balanced,
                    "strong" | "2" => HapticStrength::Strong,
                    _ => {
                        return Err(format!(
                            "unknown haptics.strength '{value}' (use subtle|balanced|strong)"
                        ));
                    }
                };
            }
            "desk.layout" => {
                self.desk_layout = match value.trim().to_ascii_lowercase().as_str() {
                    "telemetry_deck" | "telemetry" | "0" => DeskLayout::TelemetryDeck,
                    "minimalist_clock_watt" | "minimal" | "clock" | "1" => {
                        DeskLayout::MinimalistClockWatt
                    }
                    "kinetic_art_strip" | "kinetic" | "2" => DeskLayout::KineticArtStrip,
                    _ => {
                        return Err(format!(
                            "unknown desk.layout '{value}' (use telemetry_deck|minimalist_clock_watt|kinetic_art_strip)"
                        ));
                    }
                };
            }
            "desk.dream_service_bypass" => self.desk_dream_service_bypass = parse_bool(value)?,
            "ota.auto_check" => self.ota_auto_check = parse_bool(value)?,
            "ota.channel" => {
                self.ota_channel = match value.trim().to_ascii_lowercase().as_str() {
                    "stable" => "stable".to_string(),
                    "prerelease" | "pre" | "beta" | "canary" => "prerelease".to_string(),
                    _ => {
                        return Err(format!(
                            "unknown ota.channel '{value}' (use stable|prerelease)"
                        ));
                    }
                };
            }
            "backup.account" => {
                let low = value.trim();
                self.backup_default_account = if low.is_empty() || low.eq_ignore_ascii_case("none")
                {
                    None
                } else {
                    Some(low.to_string())
                };
            }
            "backup.preset" => {
                self.backup_default_preset = match value.trim().to_ascii_lowercase().as_str() {
                    "pre_unlock_essentials" | "pre-unlock" | "pre_unlock" => {
                        "pre_unlock_essentials".to_string()
                    }
                    "full_device" | "full" => "full_device".to_string(),
                    "raw_userdata" | "raw" => "raw_userdata".to_string(),
                    _ => {
                        return Err(format!(
                            "unknown backup.preset '{value}' (use pre_unlock_essentials|full_device|raw_userdata)"
                        ));
                    }
                };
            }
            "backup.encrypt" => self.backup_encrypt_default = parse_bool(value)?,
            "backup.bypass_charging" => self.backup_bypass_charging_default = parse_bool(value)?,
            _ => return Err(format!("unknown option key '{key}'")),
        }
        self.sanitize();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn options_roundtrip_toml_and_preserve_unknown_future_keys() {
        let raw = r#"
schema_version = 99
written_by_version = "9.0.0"
theme = "white"
language = "de"
rotation = "Deg90"
recovery_rotation = "Deg180"
ui_scale = 2.5
future_flag = true
future_label = "aura-next"
"#;
        let parsed = AuraOptions::from_toml_lenient(raw).unwrap();
        assert_eq!(parsed.theme, ThemeId::White);
        assert_eq!(parsed.language, Language::De);
        assert_eq!(parsed.rotation, Rotation::Deg90);
        assert_eq!(parsed.recovery_rotation, Some(Rotation::Deg180));
        // Sanitized into allowed range
        assert!((parsed.ui_scale - 1.15).abs() < f32::EPSILON);
        assert_eq!(
            parsed.extra.get("future_flag").and_then(|v| v.as_bool()),
            Some(true)
        );
        assert_eq!(
            parsed.extra.get("future_label").and_then(|v| v.as_str()),
            Some("aura-next")
        );

        let older_save = AuraOptions {
            theme: ThemeId::Gray90,
            ..Default::default()
        };
        let merged = older_save.merge_preserving_unknown(&parsed);
        assert_eq!(merged.theme, ThemeId::Gray90);
        assert_eq!(merged.recovery_rotation, Some(Rotation::Deg180));
        assert_eq!(merged.schema_version, 99);
        assert_eq!(
            merged.extra.get("future_label").and_then(|v| v.as_str()),
            Some("aura-next")
        );

        let encoded = merged.to_toml_pretty().unwrap();
        let reparsed = AuraOptions::from_toml_lenient(&encoded).unwrap();
        assert_eq!(reparsed.theme, ThemeId::Gray90);
        assert_eq!(
            reparsed.extra.get("future_flag").and_then(|v| v.as_bool()),
            Some(true)
        );
    }

    #[test]
    fn options_get_and_set_key_validate_inputs() {
        let mut opts = AuraOptions::default();
        opts.set_key("theme", "g10").unwrap();
        opts.set_key("language", "de").unwrap();
        opts.set_key("recovery_rotation", "270").unwrap();
        opts.set_key("ota.channel", "prerelease").unwrap();
        opts.set_key("backup.preset", "full").unwrap();
        opts.set_key("backup.encrypt", "on").unwrap();

        assert_eq!(opts.get_key("theme").as_deref(), Some("g10"));
        assert_eq!(opts.get_key("language").as_deref(), Some("de"));
        assert_eq!(opts.get_key("recovery_rotation").as_deref(), Some("270"));
        assert_eq!(opts.effective_rotation(true), Rotation::Deg270);
        assert_eq!(opts.effective_rotation(false), Rotation::Deg0);
        assert_eq!(opts.get_key("ota.channel").as_deref(), Some("prerelease"));
        assert_eq!(
            opts.get_key("backup.preset").as_deref(),
            Some("full_device")
        );
        assert_eq!(opts.get_key("backup.encrypt").as_deref(), Some("true"));

        assert!(opts.set_key("theme", "invalid").is_err());
        assert!(opts.set_key("ota.channel", "nightly").is_err());
        assert!(opts.set_key("nonexistent.key", "1").is_err());
    }
}
