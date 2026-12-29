//! Signed `DIOS-Releases` Online Hub filter & Path A/C launch route selector.
//!
//! Strictly `#![forbid(unsafe_code)]`, OS-free by default, and `wasm32-unknown-unknown`-compatible.
//! Enforces the pinned `DIOS-Releases` Ed25519 trust anchor (no `REGISTRY/sources.json`).

#![forbid(unsafe_code)]

use crate::device_compat::{
    DiosDevicesIndex, HardwareIdentity, match_device_in_index, verify_and_parse_devices_index,
};

/// Canonical GitHub repository hosting the zero-blob signed `devices-index.json` and Release assets.
pub const DIOS_RELEASES_REPO: &str = "DEV-ICE-SOFTWARE-TECHNOLOGIES/DIOS-Releases";

/// Raw HTTPS URL of `DIOS-Releases/catalog/devices-index.json`.
pub const DIOS_RELEASES_INDEX_URL: &str = "https://raw.githubusercontent.com/DEV-ICE-SOFTWARE-TECHNOLOGIES/DIOS-Releases/main/catalog/devices-index.json";

/// Raw HTTPS URL of `DIOS-Releases/catalog/devices-index.json.sig`.
pub const DIOS_RELEASES_INDEX_SIG_URL: &str = "https://raw.githubusercontent.com/DEV-ICE-SOFTWARE-TECHNOLOGIES/DIOS-Releases/main/catalog/devices-index.json.sig";

/// Pinned Ed25519 public key (64 lowercase hex) matching `DIOS-Releases/catalog/release-pubkey.hex`.
pub const DIOS_RELEASES_PUBKEY_HEX: &str =
    "0a79a9a17a2a47fc906752ac8be4bb0ad8644d19657365cc13434f520ace45fd";

/// Verified DIOS release offer ready to display in the AURA Online Hub and launch the Kiosk Wizard.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiosHubOffer {
    pub device_key: String,
    pub device_name: String,
    pub soc_platform: String,
    pub android_api: u32,
    pub recovery_partition: String,
    pub avb_lock_mode: String,
    pub default_gapps_profile: String,
    pub version: String,
    pub release_tag: String,
    pub recovery_asset: String,
    pub recovery_sha256: String,
    pub manifest_asset: String,
    pub manifest_sig_asset: String,
    pub total_size_mb: u64,
    pub chunk_count: usize,
    pub gapps_repo: String,
    pub gapps_pubkey_hex: String,
}

impl DiosHubOffer {
    /// Returns `true` strictly when the device supports `AVB Yellow` (`avb_custom_key`).
    pub fn supports_avb_yellow(&self) -> bool {
        self.avb_lock_mode == "yellow-custom-key"
    }

    /// Builds the GitHub Release asset download URL for a file under this release tag.
    pub fn release_asset_url(&self, asset: &str) -> String {
        format!(
            "https://github.com/{DIOS_RELEASES_REPO}/releases/download/{}/{}",
            self.release_tag.trim(),
            asset.trim()
        )
    }
}

/// Fail-closed evaluation result for a fetched `devices-index.json` + `.sig` pair.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DiosHubFilterOutcome {
    /// Authoritative hardware identity matched a published release (`has_native_build == true` + complete `latest`).
    Available(Box<DiosHubOffer>),
    /// Device is registered in the catalog, but has `has_native_build == false` or no complete release published yet.
    NotPublishedYet {
        device_key: String,
        device_name: String,
    },
    /// Running hardware does not match any supported native DIOS build (Zero-Noise: hide card).
    UnsupportedDevice,
    /// Ed25519 signature, domain separation, or JSON schema verification failed (hard reject).
    VerificationFailed(String),
}

/// Seamless launch route selected when starting DIOS installation from the Online Hub.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiosLaunchRoute {
    /// Path A: Already in AURA Recovery, or live A/B dirty update on unlocked bootloader.
    LiveInactiveSlot,
    /// Path C: Signed Ed25519 handoff to AURA Recovery (supports clean install / data format).
    RecoveryHandoff { include_wifi_ticket: bool },
}

fn is_hex64(s: &str) -> bool {
    let trimmed = s.trim();
    trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit())
}

fn find_matching_key_ignoring_native_flag<'a>(
    index: &'a DiosDevicesIndex,
    hw: &HardwareIdentity,
) -> Option<(&'a str, &'a str)> {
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
        return Some((key.as_str(), entry.name.as_str()));
    }
    None
}

/// Verifies `DIOS-DEVICES-INDEX-V1\0 || index_bytes` and filters strictly for the running hardware.
pub fn evaluate_dios_hub_index(
    index_bytes: &[u8],
    sig_hex: &str,
    pubkey_hex: &str,
    hw: &HardwareIdentity,
) -> DiosHubFilterOutcome {
    let idx = match verify_and_parse_devices_index(index_bytes, pubkey_hex, sig_hex) {
        Ok(i) => i,
        Err(err) => return DiosHubFilterOutcome::VerificationFailed(err.to_string()),
    };

    if hw.authoritative_device_id().is_none() {
        return DiosHubFilterOutcome::UnsupportedDevice;
    }

    if let Some((key, entry)) = match_device_in_index(&idx, hw) {
        let Some(ref latest) = entry.latest else {
            return DiosHubFilterOutcome::NotPublishedYet {
                device_key: key.to_string(),
                device_name: entry.name.clone(),
            };
        };
        let complete = !latest.version.trim().is_empty()
            && !latest.release_tag.trim().is_empty()
            && !latest.manifest_asset.trim().is_empty()
            && !latest.manifest_sig_asset.trim().is_empty()
            && !latest.recovery_asset.trim().is_empty()
            && is_hex64(&latest.recovery_sha256);
        if !complete {
            return DiosHubFilterOutcome::NotPublishedYet {
                device_key: key.to_string(),
                device_name: entry.name.clone(),
            };
        }

        return DiosHubFilterOutcome::Available(Box::new(DiosHubOffer {
            device_key: key.to_string(),
            device_name: entry.name.clone(),
            soc_platform: entry.soc_platform.clone(),
            android_api: entry.android_api,
            recovery_partition: entry.recovery_partition.clone(),
            avb_lock_mode: entry.avb_lock_mode.clone(),
            default_gapps_profile: entry.default_gapps_profile.clone(),
            version: latest.version.clone(),
            release_tag: latest.release_tag.clone(),
            recovery_asset: latest.recovery_asset.clone(),
            recovery_sha256: latest.recovery_sha256.trim().to_ascii_lowercase(),
            manifest_asset: latest.manifest_asset.clone(),
            manifest_sig_asset: latest.manifest_sig_asset.clone(),
            total_size_mb: latest.total_size_mb,
            chunk_count: latest.chunks.len(),
            gapps_repo: idx.gapps_upstream.repo.clone(),
            gapps_pubkey_hex: idx.gapps_upstream.public_key_hex.clone(),
        }));
    }

    if let Some((key, name)) = find_matching_key_ignoring_native_flag(&idx, hw) {
        return DiosHubFilterOutcome::NotPublishedYet {
            device_key: key.to_string(),
            device_name: name.to_string(),
        };
    }

    DiosHubFilterOutcome::UnsupportedDevice
}

/// Evaluates `devices-index.json` + `.sig` against the pinned [`DIOS_RELEASES_PUBKEY_HEX`].
pub fn evaluate_dios_hub_index_pinned(
    index_bytes: &[u8],
    sig_hex: &str,
    hw: &HardwareIdentity,
) -> DiosHubFilterOutcome {
    evaluate_dios_hub_index(index_bytes, sig_hex, DIOS_RELEASES_PUBKEY_HEX, hw)
}

/// Convenience helper returning `Some(offer)` strictly when verified and ready to install.
pub fn filter_dios_hub_offer(
    index_bytes: &[u8],
    sig_hex: &str,
    pubkey_hex: &str,
    hw: &HardwareIdentity,
) -> Option<DiosHubOffer> {
    match evaluate_dios_hub_index(index_bytes, sig_hex, pubkey_hex, hw) {
        DiosHubFilterOutcome::Available(offer) => Some(*offer),
        _ => None,
    }
}

/// Selects Path A (Live A/B inactive slot) or Path C (signed handoff to AURA Recovery).
pub fn select_dios_launch_route(
    in_recovery: bool,
    bootloader_unlocked: bool,
    clean_install: bool,
) -> DiosLaunchRoute {
    if in_recovery {
        DiosLaunchRoute::LiveInactiveSlot
    } else if clean_install || !bootloader_unlocked {
        DiosLaunchRoute::RecoveryHandoff {
            include_wifi_ticket: true,
        }
    } else {
        DiosLaunchRoute::LiveInactiveSlot
    }
}

/// Fetches `devices-index.json` + `.sig` over Pure-Rust HTTPS and verifies against the trust anchor.
#[cfg(feature = "net")]
pub fn fetch_and_evaluate_dios_hub(
    hw: &HardwareIdentity,
    index_url: Option<&str>,
    sig_url: Option<&str>,
    pubkey_hex: Option<&str>,
) -> Result<DiosHubFilterOutcome, String> {
    use crate::chunks::fetch_https_bytes;

    let idx_url = index_url.unwrap_or(DIOS_RELEASES_INDEX_URL);
    let sig_u = sig_url.unwrap_or(DIOS_RELEASES_INDEX_SIG_URL);
    let pk = pubkey_hex.unwrap_or(DIOS_RELEASES_PUBKEY_HEX);

    let index_bytes = fetch_https_bytes(&[idx_url.to_string()], 20, |_, _| {})
        .map_err(|e| format!("index fetch: {e}"))?;
    let sig_bytes = fetch_https_bytes(&[sig_u.to_string()], 20, |_, _| {})
        .map_err(|e| format!("signature fetch: {e}"))?;
    let sig_str = std::str::from_utf8(&sig_bytes)
        .map_err(|_| "signature file is not valid UTF-8".to_string())?
        .trim();

    Ok(evaluate_dios_hub_index(&index_bytes, sig_str, pk, hw))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::device_compat::{DIOS_DEVICES_INDEX_DOMAIN, sign_domain_ed25519};
    use crate::verify::sign_ed25519;

    const TEST_SEED: &str = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";

    fn sample_index(has_native: bool, with_latest: bool, avb_mode: &str) -> Vec<u8> {
        let latest = if with_latest {
            serde_json::json!({
                "version": "17.0-20261229-BETA",
                "release_tag": "myron-20261229",
                "recovery_asset": "aura-recovery-myron.img",
                "recovery_sha256": "bb".repeat(32),
                "manifest_asset": "dios-myron-manifest.toml",
                "manifest_sig_asset": "dios-myron-manifest.toml.sig",
                "total_size_mb": 2840,
                "chunks": [
                    {
                        "name": "dios-myron-payload.part00.zst",
                        "size_bytes": 1572864000u64,
                        "sha256": "cc".repeat(32)
                    }
                ]
            })
        } else {
            serde_json::Value::Null
        };

        let doc = serde_json::json!({
            "schema_version": 1,
            "generated_at": "2026-12-29T13:48:53Z",
            "gapps_upstream": {
                "repo": "DEV-ICE-SOFTWARE-TECHNOLOGIES/AURA-GApps",
                "public_key_hex": "aa".repeat(32)
            },
            "devices": {
                "gsi": {
                    "name": "DIOS Generic System Image (ARM64)",
                    "match_vendor_devices": [],
                    "fastboot_products": [],
                    "soc_platform": "generic",
                    "has_native_build": false,
                    "android_api": 37,
                    "recovery_partition": "recovery",
                    "avb_lock_mode": "none",
                    "default_gapps_profile": "vanilla",
                    "latest": null
                },
                "myron": {
                    "name": "POCO F8 Ultra",
                    "match_vendor_devices": ["myron"],
                    "fastboot_products": ["myron"],
                    "soc_platform": "sm8850",
                    "has_native_build": has_native,
                    "android_api": 37,
                    "recovery_partition": "recovery",
                    "avb_lock_mode": avb_mode,
                    "default_gapps_profile": "profile_dios_snapdragon",
                    "latest": latest
                }
            }
        });
        serde_json::to_vec(&doc).unwrap()
    }

    #[test]
    fn pinned_pubkey_is_valid_64_lowercase_hex() {
        assert_eq!(
            DIOS_RELEASES_PUBKEY_HEX,
            "0a79a9a17a2a47fc906752ac8be4bb0ad8644d19657365cc13434f520ace45fd"
        );
        assert_eq!(DIOS_RELEASES_PUBKEY_HEX.len(), 64);
        assert!(
            DIOS_RELEASES_PUBKEY_HEX
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        );
    }

    #[test]
    fn matching_published_device_returns_verified_offer() {
        let raw = sample_index(true, true, "yellow-custom-key");
        let (pk, sig) = sign_domain_ed25519(DIOS_DEVICES_INDEX_DOMAIN, &raw, TEST_SEED).unwrap();
        let hw = HardwareIdentity::from_android_props(
            Some("myron"),
            None,
            None,
            Some("sm8850"),
            Some(37),
        );

        let outcome = evaluate_dios_hub_index(&raw, &sig, &pk, &hw);
        let DiosHubFilterOutcome::Available(offer) = outcome else {
            panic!("expected Available offer, got {outcome:?}");
        };
        assert_eq!(offer.device_key, "myron");
        assert_eq!(offer.version, "17.0-20261229-BETA");
        assert_eq!(offer.chunk_count, 1);
        assert!(offer.supports_avb_yellow());
        assert_eq!(
            offer.release_asset_url(&offer.recovery_asset),
            "https://github.com/DEV-ICE-SOFTWARE-TECHNOLOGIES/DIOS-Releases/releases/download/myron-20261229/aura-recovery-myron.img"
        );
        assert!(filter_dios_hub_offer(&raw, &sig, &pk, &hw).is_some());
    }

    #[test]
    fn rejects_unknown_device_soc_mismatch_and_missing_id() {
        let raw = sample_index(true, true, "orange-unlocked");
        let (pk, sig) = sign_domain_ed25519(DIOS_DEVICES_INDEX_DOMAIN, &raw, TEST_SEED).unwrap();

        let random_phone = HardwareIdentity::from_android_props(
            Some("random_phone"),
            None,
            None,
            Some("mt6991"),
            Some(37),
        );
        assert_eq!(
            evaluate_dios_hub_index(&raw, &sig, &pk, &random_phone),
            DiosHubFilterOutcome::UnsupportedDevice
        );
        assert!(filter_dios_hub_offer(&raw, &sig, &pk, &random_phone).is_none());

        let wrong_soc = HardwareIdentity::from_android_props(
            Some("myron"),
            None,
            None,
            Some("gs201"),
            Some(37),
        );
        assert_eq!(
            evaluate_dios_hub_index(&raw, &sig, &pk, &wrong_soc),
            DiosHubFilterOutcome::UnsupportedDevice
        );

        let empty_hw = HardwareIdentity::default();
        assert_eq!(
            evaluate_dios_hub_index(&raw, &sig, &pk, &empty_hw),
            DiosHubFilterOutcome::UnsupportedDevice
        );
    }

    #[test]
    fn treats_initial_unpublished_catalog_fail_closed() {
        let hw = HardwareIdentity::from_android_props(
            Some("myron"),
            None,
            None,
            Some("sm8850"),
            Some(37),
        );

        // Matches the initial DIOS-Releases catalog shape (has_native_build = false, latest = null)
        let init_raw = sample_index(false, false, "orange-unlocked");
        let (pk, sig) =
            sign_domain_ed25519(DIOS_DEVICES_INDEX_DOMAIN, &init_raw, TEST_SEED).unwrap();
        assert_eq!(
            evaluate_dios_hub_index(&init_raw, &sig, &pk, &hw),
            DiosHubFilterOutcome::NotPublishedYet {
                device_key: "myron".into(),
                device_name: "POCO F8 Ultra".into(),
            }
        );
        assert!(filter_dios_hub_offer(&init_raw, &sig, &pk, &hw).is_none());

        // Also fail-closed when has_native_build = true but latest = null
        let null_latest = sample_index(true, false, "orange-unlocked");
        let (pk2, sig2) =
            sign_domain_ed25519(DIOS_DEVICES_INDEX_DOMAIN, &null_latest, TEST_SEED).unwrap();
        assert!(matches!(
            evaluate_dios_hub_index(&null_latest, &sig2, &pk2, &hw),
            DiosHubFilterOutcome::NotPublishedYet { .. }
        ));
    }

    #[test]
    fn rejects_tampered_index_wrong_domain_and_wrong_pubkey() {
        let raw = sample_index(true, true, "orange-unlocked");
        let (pk, sig) = sign_domain_ed25519(DIOS_DEVICES_INDEX_DOMAIN, &raw, TEST_SEED).unwrap();
        let hw = HardwareIdentity::from_android_props(
            Some("myron"),
            None,
            None,
            Some("sm8850"),
            Some(37),
        );

        // Single-byte tamper
        let mut tampered = raw.clone();
        tampered[12] ^= 0x01;
        assert!(matches!(
            evaluate_dios_hub_index(&tampered, &sig, &pk, &hw),
            DiosHubFilterOutcome::VerificationFailed(_)
        ));
        assert!(filter_dios_hub_offer(&tampered, &sig, &pk, &hw).is_none());

        // Missing domain separation
        let (_, raw_sig) = sign_ed25519(&raw, TEST_SEED).unwrap();
        assert!(matches!(
            evaluate_dios_hub_index(&raw, &raw_sig, &pk, &hw),
            DiosHubFilterOutcome::VerificationFailed(_)
        ));

        // Pinned production pubkey must reject test-key-signed index
        assert!(matches!(
            evaluate_dios_hub_index_pinned(&raw, &sig, &hw),
            DiosHubFilterOutcome::VerificationFailed(_)
        ));
    }

    #[test]
    fn selects_path_a_and_path_c_launch_routes() {
        assert_eq!(
            select_dios_launch_route(true, false, true),
            DiosLaunchRoute::LiveInactiveSlot
        );
        assert_eq!(
            select_dios_launch_route(false, true, false),
            DiosLaunchRoute::LiveInactiveSlot
        );
        assert_eq!(
            select_dios_launch_route(false, true, true),
            DiosLaunchRoute::RecoveryHandoff {
                include_wifi_ticket: true
            }
        );
        assert_eq!(
            select_dios_launch_route(false, false, false),
            DiosLaunchRoute::RecoveryHandoff {
                include_wifi_ticket: true
            }
        );
    }
}
