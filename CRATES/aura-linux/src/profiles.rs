//! Declarative `REGISTRY/linux-profiles.json` manifest loader and validator.

use serde::{Deserialize, Serialize};

pub const EMBEDDED_LINUX_PROFILES_JSON: &str =
    include_str!("../../../REGISTRY/linux-profiles.json");

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LinuxBootMode {
    SideBySide,
    SeamlessSoftBoot,
    AbSlotColdBoot,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinuxProfileEntry {
    pub id: String,
    pub name: String,
    pub arch: String,
    pub init_system: String,
    pub recommended_mode: LinuxBootMode,
    pub rootfs_url: String,
    pub sha256: String,
    pub min_storage_mb: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinuxProfilesManifest {
    pub schema_version: u32,
    pub profiles: Vec<LinuxProfileEntry>,
}

impl LinuxProfilesManifest {
    pub fn load_embedded() -> Result<Self, String> {
        let m: Self = serde_json::from_str(EMBEDDED_LINUX_PROFILES_JSON)
            .map_err(|e| format!("parse linux-profiles.json: {e}"))?;
        if m.schema_version != 1 {
            return Err(format!("unsupported schema_version {}", m.schema_version));
        }
        for p in &m.profiles {
            if !p.rootfs_url.starts_with("https://") {
                return Err(format!("profile '{}' URL must be HTTPS", p.id));
            }
            if p.sha256.len() != 64 || !p.sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(format!("profile '{}' has invalid SHA-256", p.id));
            }
        }
        Ok(m)
    }
}
