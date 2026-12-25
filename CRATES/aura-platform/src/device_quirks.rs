//! Declarative device-quirks database loaded from `REGISTRY/device-quirks.toml`.

use serde::{Deserialize, Serialize};

pub const EMBEDDED_DEVICE_QUIRKS_TOML: &str = include_str!("../../../REGISTRY/device-quirks.toml");

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceQuirksDb {
    pub schema_version: u32,
    pub profiles: Vec<DeviceQuirkProfile>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceQuirkProfile {
    pub id: String,
    pub family: String,
    #[serde(default)]
    pub manufacturers: Vec<String>,
    #[serde(default)]
    pub codenames: Vec<String>,
    #[serde(default)]
    pub soc_prefixes: Vec<String>,
    #[serde(default)]
    pub bypass_charging_nodes: Vec<String>,
    #[serde(default)]
    pub backlight_paths: Vec<String>,
    pub drm_panel_mode: String,
    #[serde(default)]
    pub turnip_capable: bool,
    #[serde(default)]
    pub hyperos_dream_bypass: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kmi_hint: Option<String>,
    #[serde(default)]
    pub pm_install_hyperos_fallback: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub soft_reboot_wait_surfaceflinger_ms: Option<u64>,
    #[serde(default)]
    pub notes: String,
}

impl DeviceQuirksDb {
    pub fn load_embedded() -> Result<Self, String> {
        Self::from_toml(EMBEDDED_DEVICE_QUIRKS_TOML)
    }

    pub fn from_toml(raw: &str) -> Result<Self, String> {
        let db: Self = toml::from_str(raw).map_err(|e| format!("parse device-quirks.toml: {e}"))?;
        if db.schema_version != 1 {
            return Err(format!(
                "unsupported device-quirks schema_version {} (expected 1)",
                db.schema_version
            ));
        }
        Ok(db)
    }

    /// Match a device by codename first (most specific), then SoC prefix, then manufacturer.
    pub fn match_device(
        &self,
        manufacturer: &str,
        codename: &str,
        soc: &str,
    ) -> Option<&DeviceQuirkProfile> {
        let code_low = codename.trim().to_ascii_lowercase();
        let soc_low = soc.trim().to_ascii_lowercase();
        let mfg_low = manufacturer.trim().to_ascii_lowercase();

        if !code_low.is_empty()
            && let Some(p) = self.profiles.iter().find(|p| {
                p.codenames
                    .iter()
                    .any(|c| c.eq_ignore_ascii_case(&code_low))
            })
        {
            return Some(p);
        }
        if !soc_low.is_empty()
            && let Some(p) = self.profiles.iter().find(|p| {
                p.soc_prefixes
                    .iter()
                    .any(|pref| soc_low.starts_with(&pref.to_ascii_lowercase()))
            })
        {
            return Some(p);
        }
        if !mfg_low.is_empty()
            && let Some(p) = self.profiles.iter().find(|p| {
                p.manufacturers
                    .iter()
                    .any(|m| m.eq_ignore_ascii_case(&mfg_low))
            })
        {
            return Some(p);
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_quirks_db_loads_and_matches_all_five_families() {
        let db = DeviceQuirksDb::load_embedded().expect("device-quirks.toml");
        assert!(db.profiles.len() >= 5);

        assert_eq!(
            db.match_device("Google", "cheetah", "gs201")
                .map(|p| p.id.as_str()),
            Some("google-pixel-tensor")
        );
        let xiaomi = db.match_device("Xiaomi", "houji", "sm8650").unwrap();
        assert_eq!(xiaomi.id, "xiaomi-hyperos-snapdragon");
        assert!(xiaomi.hyperos_dream_bypass);
        assert!(xiaomi.turnip_capable);

        assert_eq!(
            db.match_device("Samsung", "dm3q", "sm8550")
                .map(|p| p.id.as_str()),
            Some("samsung-exynos-snapdragon")
        );
        assert_eq!(
            db.match_device("Nothing", "Pong", "sm8475")
                .map(|p| p.id.as_str()),
            Some("oneplus-nothing-snapdragon")
        );
        assert_eq!(
            db.match_device("Xiaomi", "unknown_mtk", "mt6989")
                .map(|p| p.id.as_str()),
            Some("mediatek-dimensity")
        );

        let poco = db.match_device("POCO", "myron", "sm8850").unwrap();
        assert_eq!(poco.id, "xiaomi-hyperos4-poco-f8-ultra");
        assert_eq!(poco.kmi_hint.as_deref(), Some("android16-6.12-4k"));
        assert!(poco.pm_install_hyperos_fallback);
        assert_eq!(poco.soft_reboot_wait_surfaceflinger_ms, Some(2500));
    }
}
