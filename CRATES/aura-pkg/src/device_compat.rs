//! OS-free authoritative Device-ID compatibility engine & Ed25519 domain-separated
//! verifier for `DIOS-Releases/catalog/devices-index.json` and `dios-{device}-manifest.toml`.
//! Strictly `#![forbid(unsafe_code)]` and `wasm32-unknown-unknown`-compatible.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::verify::{VerifyError, sign_ed25519, verify_ed25519};

pub const DIOS_DEVICES_INDEX_DOMAIN: &[u8] = b"DIOS-DEVICES-INDEX-V1\0";
pub const DIOS_MANIFEST_DOMAIN: &[u8] = b"DIOS-MANIFEST-V1\0";

#[derive(Debug, Error)]
pub enum DeviceCompatError {
    #[error("signature verification failed: {0}")]
    Verify(#[from] VerifyError),
    #[error("index JSON parse error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("unsupported devices-index schema_version {0} (expected 1)")]
    UnsupportedSchema(u32),
    #[error("authoritative hardware device id missing")]
    MissingDeviceId,
    #[error("device '{actual}' is not permitted (allowed: {allowed})")]
    DeviceMismatch { actual: String, allowed: String },
    #[error("SoC platform '{actual}' does not match expected '{expected}'")]
    SocMismatch { actual: String, expected: String },
    #[error("device '{0}' has no native DIOS build enabled")]
    NoNativeBuild(String),
}

/// Authoritative hardware identity that ignores spoofable `ro.product.device`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct HardwareIdentity {
    pub vendor_device: Option<String>,
    pub fastboot_product: Option<String>,
    pub soc_platform: Option<String>,
    pub android_api: Option<u32>,
}

/// Returns true for generic vendor partition placeholders that must fall through to SKU/ODM IDs.
fn is_generic_vendor_placeholder(s: &str) -> bool {
    matches!(
        s.trim().to_ascii_lowercase().as_str(),
        "mivendor" | "qssi" | "missi" | "miproduct" | "generic"
    )
}

impl HardwareIdentity {
    /// Builds identity from Android/Recovery properties (strict precedence:
    /// `ro.product.vendor.device` -> `ro.boot.hardware.sku` -> `ro.product.odm.device`),
    /// skipping generic vendor placeholders such as Xiaomi's `mivendor`.
    pub fn from_android_props(
        vendor_device: Option<&str>,
        boot_sku: Option<&str>,
        odm_device: Option<&str>,
        board_platform: Option<&str>,
        api: Option<u32>,
    ) -> Self {
        let dev = [vendor_device, boot_sku, odm_device]
            .into_iter()
            .flatten()
            .map(str::trim)
            .find(|s| !s.is_empty() && !is_generic_vendor_placeholder(s))
            .map(str::to_string);
        let soc = board_platform
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        Self {
            vendor_device: dev,
            fastboot_product: None,
            soc_platform: soc,
            android_api: api,
        }
    }

    /// Builds identity from Fastboot `getvar product`.
    pub fn from_fastboot(product: &str, soc_platform: Option<&str>) -> Self {
        let p = product.trim();
        Self {
            vendor_device: None,
            fastboot_product: (!p.is_empty()).then(|| p.to_string()),
            soc_platform: soc_platform
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string),
            android_api: None,
        }
    }

    /// Returns the authoritative hardware device identifier.
    pub fn authoritative_device_id(&self) -> Option<&str> {
        self.vendor_device
            .as_deref()
            .filter(|s| !s.is_empty())
            .or_else(|| self.fastboot_product.as_deref().filter(|s| !s.is_empty()))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GappsUpstreamRef {
    pub repo: String,
    pub public_key_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiosPayloadChunk {
    pub name: String,
    pub size_bytes: u64,
    pub sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiosReleaseLatest {
    pub version: String,
    pub release_tag: String,
    pub recovery_asset: String,
    pub recovery_sha256: String,
    pub manifest_asset: String,
    pub manifest_sig_asset: String,
    pub total_size_mb: u64,
    #[serde(default)]
    pub chunks: Vec<DiosPayloadChunk>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiosDeviceEntry {
    pub name: String,
    #[serde(default)]
    pub match_vendor_devices: Vec<String>,
    #[serde(default)]
    pub fastboot_products: Vec<String>,
    pub soc_platform: String,
    pub has_native_build: bool,
    pub android_api: u32,
    pub recovery_partition: String,
    pub avb_lock_mode: String,
    #[serde(default)]
    pub default_gapps_profile: String,
    pub latest: Option<DiosReleaseLatest>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiosDevicesIndex {
    pub schema_version: u32,
    pub generated_at: String,
    pub gapps_upstream: GappsUpstreamRef,
    #[serde(default)]
    pub devices: BTreeMap<String, DiosDeviceEntry>,
}

/// Signs `domain || payload` with Ed25519 returning `(pubkey_hex, sig_hex)`.
pub fn sign_domain_ed25519(
    domain: &[u8],
    payload: &[u8],
    secret_key_hex: &str,
) -> Result<(String, String), VerifyError> {
    let mut msg = Vec::with_capacity(domain.len() + payload.len());
    msg.extend_from_slice(domain);
    msg.extend_from_slice(payload);
    sign_ed25519(&msg, secret_key_hex)
}

/// Verifies an Ed25519 detached signature over `domain || payload`.
pub fn verify_domain_ed25519(
    domain: &[u8],
    payload: &[u8],
    pubkey_hex: &str,
    sig_hex: &str,
) -> Result<(), VerifyError> {
    let mut msg = Vec::with_capacity(domain.len() + payload.len());
    msg.extend_from_slice(domain);
    msg.extend_from_slice(payload);
    verify_ed25519(&msg, pubkey_hex, sig_hex)
}

/// Verifies `DIOS-DEVICES-INDEX-V1\0 || index_bytes` BEFORE parsing JSON.
pub fn verify_and_parse_devices_index(
    index_bytes: &[u8],
    pubkey_hex: &str,
    sig_hex: &str,
) -> Result<DiosDevicesIndex, DeviceCompatError> {
    verify_domain_ed25519(DIOS_DEVICES_INDEX_DOMAIN, index_bytes, pubkey_hex, sig_hex)?;
    let idx: DiosDevicesIndex = serde_json::from_slice(index_bytes)?;
    if idx.schema_version != 1 {
        return Err(DeviceCompatError::UnsupportedSchema(idx.schema_version));
    }
    Ok(idx)
}

/// Matches authoritative hardware identity against `devices-index.json`.
/// Returns `Some((key, entry))` strictly when `has_native_build == true` and ID/SoC match.
pub fn match_device_in_index<'a>(
    index: &'a DiosDevicesIndex,
    hw: &HardwareIdentity,
) -> Option<(&'a str, &'a DiosDeviceEntry)> {
    let vendor_id = hw
        .vendor_device
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let fb_id = hw
        .fastboot_product
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if vendor_id.is_none() && fb_id.is_none() {
        return None;
    }

    for (key, entry) in &index.devices {
        if !entry.has_native_build {
            continue;
        }
        let vendor_match = vendor_id.is_some_and(|v| {
            entry
                .match_vendor_devices
                .iter()
                .any(|m| m.eq_ignore_ascii_case(v))
        });
        let fb_match = fb_id.is_some_and(|f| {
            entry
                .fastboot_products
                .iter()
                .any(|m| m.eq_ignore_ascii_case(f))
        });
        if !vendor_match && !fb_match {
            continue;
        }
        if let Some(ref soc) = hw.soc_platform
            && !soc.is_empty()
            && !entry.soc_platform.eq_ignore_ascii_case(soc)
        {
            continue;
        }
        return Some((key.as_str(), entry));
    }
    None
}

/// Enforces exact hardware device-ID + SoC match against a manifest's `[compat]` section.
pub fn verify_device_against_manifest(
    hw: &HardwareIdentity,
    allowed_devices: &[String],
    manifest_soc: &str,
) -> Result<String, DeviceCompatError> {
    let dev_id = hw
        .authoritative_device_id()
        .ok_or(DeviceCompatError::MissingDeviceId)?;
    if !allowed_devices
        .iter()
        .any(|allowed| allowed.eq_ignore_ascii_case(dev_id))
    {
        return Err(DeviceCompatError::DeviceMismatch {
            actual: dev_id.to_string(),
            allowed: allowed_devices.join(", "),
        });
    }
    if let Some(ref soc) = hw.soc_platform
        && !soc.is_empty()
        && !manifest_soc.is_empty()
        && !soc.eq_ignore_ascii_case(manifest_soc)
    {
        return Err(DeviceCompatError::SocMismatch {
            actual: soc.clone(),
            expected: manifest_soc.to_string(),
        });
    }
    Ok(dev_id.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_SEED: &str = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";

    fn sample_index_json(has_native: bool) -> Vec<u8> {
        let json = serde_json::json!({
            "schema_version": 1,
            "generated_at": "2026-12-29T01:00:00Z",
            "gapps_upstream": {
                "repo": "DEV-ICE-SOFTWARE-TECHNOLOGIES/AURA-GApps",
                "public_key_hex": "aa".repeat(32)
            },
            "devices": {
                "myron": {
                    "name": "POCO F8 Ultra",
                    "match_vendor_devices": ["myron"],
                    "fastboot_products": ["myron"],
                    "soc_platform": "sm8850",
                    "has_native_build": has_native,
                    "android_api": 37,
                    "recovery_partition": "recovery",
                    "avb_lock_mode": "orange-unlocked",
                    "default_gapps_profile": "profile_dios_snapdragon",
                    "latest": {
                        "version": "17.0-20261229-BETA",
                        "release_tag": "myron-20261229",
                        "recovery_asset": "aura-recovery-myron.img",
                        "recovery_sha256": "bb".repeat(32),
                        "manifest_asset": "dios-myron-manifest.toml",
                        "manifest_sig_asset": "dios-myron-manifest.toml.sig",
                        "total_size_mb": 2840,
                        "chunks": []
                    }
                }
            }
        });
        serde_json::to_vec(&json).unwrap()
    }

    #[test]
    fn verifies_domain_signed_index_and_rejects_tamper() {
        let raw = sample_index_json(true);
        let (pk, sig) = sign_domain_ed25519(DIOS_DEVICES_INDEX_DOMAIN, &raw, TEST_SEED).unwrap();
        let idx = verify_and_parse_devices_index(&raw, &pk, &sig).unwrap();
        assert_eq!(idx.devices.len(), 1);

        // Domain separation: raw sig without domain must fail
        let (_, wrong_sig) = sign_ed25519(&raw, TEST_SEED).unwrap();
        assert!(verify_and_parse_devices_index(&raw, &pk, &wrong_sig).is_err());

        // Single-byte tamper must fail
        let mut tampered = raw.clone();
        tampered[10] ^= 0x01;
        assert!(verify_and_parse_devices_index(&tampered, &pk, &sig).is_err());
    }

    #[test]
    fn matches_vendor_and_fastboot_ids_and_rejects_mismatch_or_disabled() {
        let raw = sample_index_json(true);
        let (pk, sig) = sign_domain_ed25519(DIOS_DEVICES_INDEX_DOMAIN, &raw, TEST_SEED).unwrap();
        let idx = verify_and_parse_devices_index(&raw, &pk, &sig).unwrap();

        let hw_ok = HardwareIdentity::from_android_props(
            Some("myron"),
            None,
            None,
            Some("sm8850"),
            Some(37),
        );
        assert!(match_device_in_index(&idx, &hw_ok).is_some());
        assert_eq!(
            verify_device_against_manifest(&hw_ok, &["myron".into()], "sm8850").unwrap(),
            "myron"
        );

        let hw_fb = HardwareIdentity::from_fastboot("myron", None);
        assert!(match_device_in_index(&idx, &hw_fb).is_some());

        // Fallback order ignores empty vendor_device and generic placeholders (e.g. Xiaomi "mivendor")
        let hw_odm =
            HardwareIdentity::from_android_props(Some(""), None, Some("myron"), None, None);
        assert_eq!(hw_odm.authoritative_device_id(), Some("myron"));

        let hw_mivendor = HardwareIdentity::from_android_props(
            Some("mivendor"),
            Some("myron"),
            Some("myron"),
            Some("canoe"),
            Some(37),
        );
        assert_eq!(hw_mivendor.authoritative_device_id(), Some("myron"));
        assert_eq!(hw_mivendor.soc_platform.as_deref(), Some("canoe"));

        // Mismatched SoC or device rejected
        let hw_bad_soc =
            HardwareIdentity::from_android_props(Some("myron"), None, None, Some("gs201"), None);
        assert!(match_device_in_index(&idx, &hw_bad_soc).is_none());
        assert!(verify_device_against_manifest(&hw_bad_soc, &["myron".into()], "sm8850").is_err());

        let hw_other =
            HardwareIdentity::from_android_props(Some("cheetah"), None, None, Some("gs201"), None);
        assert!(match_device_in_index(&idx, &hw_other).is_none());
        assert!(verify_device_against_manifest(&hw_other, &["myron".into()], "sm8850").is_err());

        // has_native_build = false stays hidden
        let raw_disabled = sample_index_json(false);
        let (pk2, sig2) =
            sign_domain_ed25519(DIOS_DEVICES_INDEX_DOMAIN, &raw_disabled, TEST_SEED).unwrap();
        let idx2 = verify_and_parse_devices_index(&raw_disabled, &pk2, &sig2).unwrap();
        assert!(match_device_in_index(&idx2, &hw_ok).is_none());
    }
}
