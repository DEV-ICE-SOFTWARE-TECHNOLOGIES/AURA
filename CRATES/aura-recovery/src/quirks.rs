//! OS-free declarative recovery quirks matcher for `REGISTRY/device-quirks.toml` (`[[device]]`).

#![forbid(unsafe_code)]

use serde::Deserialize;

use crate::model::QuirkProfile;

pub const EMBEDDED_RECOVERY_QUIRKS_TOML: &str =
    include_str!("../../../REGISTRY/device-quirks.toml");

#[derive(Debug, Default, Deserialize)]
struct RecoveryQuirksFile {
    #[serde(default)]
    device: Vec<QuirkProfile>,
}

/// Collection of device-specific recovery hydration quirks.
#[derive(Debug, Clone, Default)]
pub struct RecoveryQuirksDb {
    pub devices: Vec<QuirkProfile>,
}

impl RecoveryQuirksDb {
    /// Loads the embedded `REGISTRY/device-quirks.toml` recovery `[[device]]` entries.
    pub fn load_embedded() -> Result<Self, String> {
        Self::from_toml(EMBEDDED_RECOVERY_QUIRKS_TOML)
    }

    /// Parses recovery `[[device]]` entries from any TOML string (ignoring unrelated `[[profiles]]`).
    pub fn from_toml(raw: &str) -> Result<Self, String> {
        let parsed: RecoveryQuirksFile =
            toml::from_str(raw).map_err(|e| format!("parse recovery quirks TOML: {e}"))?;
        Ok(Self {
            devices: parsed.device,
        })
    }

    /// Matches the most specific quirk profile (`match_device` > `match_platform` > `match_brand`).
    pub fn match_profile(
        &self,
        platform: &str,
        brand: &str,
        device: &str,
    ) -> Option<&QuirkProfile> {
        let dev_lc = device.trim().to_ascii_lowercase();
        let plat_lc = platform.trim().to_ascii_lowercase();
        let brand_lc = brand.trim().to_ascii_lowercase();

        if !dev_lc.is_empty()
            && let Some(p) = self.devices.iter().find(|p| {
                p.match_device
                    .iter()
                    .any(|d| d.eq_ignore_ascii_case(&dev_lc))
            })
        {
            return Some(p);
        }
        if !plat_lc.is_empty()
            && let Some(p) = self.devices.iter().find(|p| {
                p.match_platform.iter().any(|m| {
                    let ml = m.to_ascii_lowercase();
                    plat_lc == ml || plat_lc.starts_with(&ml)
                })
            })
        {
            return Some(p);
        }
        if !brand_lc.is_empty()
            && let Some(p) = self.devices.iter().find(|p| {
                p.match_brand
                    .iter()
                    .any(|b| b.eq_ignore_ascii_case(&brand_lc))
            })
        {
            return Some(p);
        }
        None
    }
}
