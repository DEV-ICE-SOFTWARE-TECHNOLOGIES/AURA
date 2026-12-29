//! OS-free Schema-v2 DIOS package manifest (`dios-{device}-manifest.toml`) parser & validator.
//! Strictly `#![forbid(unsafe_code)]` and `wasm32-unknown-unknown`-compatible.

#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::chunks::validate_safe_chunk_path;
use crate::device_compat::{DIOS_MANIFEST_DOMAIN, verify_domain_ed25519};
use crate::verify::VerifyError;

#[derive(Debug, Error)]
pub enum DiosManifestError {
    #[error("signature verification failed: {0}")]
    Verify(#[from] VerifyError),
    #[error("TOML parse error: {0}")]
    Toml(#[from] toml::de::Error),
    #[error("invalid DIOS manifest: {0}")]
    Invalid(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiosCompatSection {
    pub allowed_devices: Vec<String>,
    pub soc_platform: String,
    pub avb_lock_mode: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct DiosAuraSuSection {
    #[serde(default)]
    pub supported_modes: Vec<String>,
    #[serde(default)]
    pub auto_reattach: bool,
    #[serde(default)]
    pub anchor_partition_supported: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiosGappsMode {
    #[default]
    DynamicOnline,
    EmbeddedOffline,
    None,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiosGappsAddonSection {
    #[serde(default)]
    pub mode: DiosGappsMode,
    #[serde(default)]
    pub default_profile: String,
    #[serde(default)]
    pub catalog_url: String,
    #[serde(default)]
    pub catalog_sig_url: String,
    #[serde(default)]
    pub public_key_hex: String,
    #[serde(default = "default_embedded_dir")]
    pub embedded_dir: String,
    #[serde(default)]
    pub sidecar_glob: String,
}

fn default_embedded_dir() -> String {
    "addons/aura-gapps".to_string()
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct DiosAddonsSection {
    #[serde(default)]
    pub gapps: Option<DiosGappsAddonSection>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiosPayloadEntry {
    pub name: String,
    pub partition: String,
    pub size_bytes: u64,
    pub sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiosPackageManifest {
    pub schema_version: u32,
    pub ui_mode: String,
    pub package_kind: String,
    pub version: String,
    pub android_api: u32,
    pub compat: DiosCompatSection,
    #[serde(default)]
    pub aura_su: DiosAuraSuSection,
    #[serde(default)]
    pub addons: DiosAddonsSection,
    #[serde(default)]
    pub chunks: Vec<DiosPayloadEntry>,
}

impl DiosPackageManifest {
    /// Returns true only when `avb_lock_mode == "yellow-custom-key"`.
    pub fn supports_aura_vault(&self) -> bool {
        self.compat.avb_lock_mode == "yellow-custom-key"
    }
}

/// Parses and strictly validates a Schema-v2 `dios-{device}-manifest.toml` document.
pub fn parse_dios_manifest(raw: &str) -> Result<DiosPackageManifest, DiosManifestError> {
    let m: DiosPackageManifest = toml::from_str(raw)?;
    if m.schema_version != 2 {
        return Err(DiosManifestError::Invalid(format!(
            "unsupported schema_version {} (expected 2)",
            m.schema_version
        )));
    }
    if m.ui_mode != "installer-only" {
        return Err(DiosManifestError::Invalid(format!(
            "expected ui_mode = 'installer-only', got '{}'",
            m.ui_mode
        )));
    }
    if m.package_kind != "dios_rom" {
        return Err(DiosManifestError::Invalid(format!(
            "expected package_kind = 'dios_rom', got '{}'",
            m.package_kind
        )));
    }
    if m.compat.allowed_devices.is_empty() {
        return Err(DiosManifestError::Invalid(
            "compat.allowed_devices must not be empty".into(),
        ));
    }
    if m.compat.avb_lock_mode != "orange-unlocked" && m.compat.avb_lock_mode != "yellow-custom-key"
    {
        return Err(DiosManifestError::Invalid(format!(
            "invalid avb_lock_mode '{}'",
            m.compat.avb_lock_mode
        )));
    }
    if let Some(ref gapps) = m.addons.gapps
        && !gapps.embedded_dir.is_empty()
    {
        validate_safe_chunk_path(&gapps.embedded_dir)
            .map_err(|e| DiosManifestError::Invalid(format!("unsafe embedded_dir: {e}")))?;
    }
    for ch in &m.chunks {
        validate_safe_chunk_path(&ch.name)
            .map_err(|e| DiosManifestError::Invalid(format!("unsafe chunk name: {e}")))?;
        let sha = ch.sha256.trim();
        if sha.len() != 64 || !sha.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(DiosManifestError::Invalid(format!(
                "invalid SHA-256 hex for chunk '{}'",
                ch.name
            )));
        }
    }
    Ok(m)
}

/// Verifies `DIOS-MANIFEST-V1\0 || manifest_bytes` with Ed25519 BEFORE parsing TOML.
pub fn verify_and_parse_dios_manifest(
    manifest_bytes: &[u8],
    pubkey_hex: &str,
    sig_hex: &str,
) -> Result<DiosPackageManifest, DiosManifestError> {
    verify_domain_ed25519(DIOS_MANIFEST_DOMAIN, manifest_bytes, pubkey_hex, sig_hex)?;
    let text = std::str::from_utf8(manifest_bytes)
        .map_err(|_| DiosManifestError::Invalid("manifest is not valid UTF-8".into()))?;
    parse_dios_manifest(text)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::device_compat::sign_domain_ed25519;

    const TEST_SEED: &str = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";

    const SAMPLE_TOML: &str = r#"
schema_version = 2
ui_mode = "installer-only"
package_kind = "dios_rom"
version = "17.0-20261229-BETA"
android_api = 37

[compat]
allowed_devices = ["myron"]
soc_platform = "sm8850"
avb_lock_mode = "orange-unlocked"

[aura_su]
supported_modes = ["vanilla", "aura_full"]
auto_reattach = true
anchor_partition_supported = true

[addons.gapps]
mode = "dynamic_online"
default_profile = "profile_dios_snapdragon"
catalog_url = "https://github.com/DEV-ICE-SOFTWARE-TECHNOLOGIES/AURA-GApps/releases/latest/download/catalog-api37.toml"
catalog_sig_url = "https://github.com/DEV-ICE-SOFTWARE-TECHNOLOGIES/AURA-GApps/releases/latest/download/catalog-api37.toml.sig"
public_key_hex = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
embedded_dir = "addons/aura-gapps"
sidecar_glob = "AURA-GApps-Offline-API37-*.zip"
"#;

    #[test]
    fn parses_verifies_and_checks_vault_gate() {
        let (pk, sig) =
            sign_domain_ed25519(DIOS_MANIFEST_DOMAIN, SAMPLE_TOML.as_bytes(), TEST_SEED).unwrap();
        let m = verify_and_parse_dios_manifest(SAMPLE_TOML.as_bytes(), &pk, &sig).unwrap();
        assert_eq!(m.compat.allowed_devices, vec!["myron"]);
        assert!(!m.supports_aura_vault());
        assert_eq!(
            m.addons.gapps.as_ref().unwrap().mode,
            DiosGappsMode::DynamicOnline
        );

        let yellow = SAMPLE_TOML.replace("orange-unlocked", "yellow-custom-key");
        let my = parse_dios_manifest(&yellow).unwrap();
        assert!(my.supports_aura_vault());

        // Tampered manifest fails signature verification
        assert!(verify_and_parse_dios_manifest(yellow.as_bytes(), &pk, &sig).is_err());

        // Reject unsafe embedded_dir
        let bad = SAMPLE_TOML.replace("addons/aura-gapps", "../escape");
        assert!(parse_dios_manifest(&bad).is_err());
    }
}
