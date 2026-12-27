//! Versioned AURA ↔ WebFlash handoff manifest (`schema_version = 1`).
//!
//! Strictly `#![forbid(unsafe_code)]` and `wasm32`-ready. Never carries plaintext private keys:
//! an optional vault backup MUST carry the `AURAVLT1` (`Argon2id` + `XChaCha20-Poly1305`) magic.

use base64::Engine;
use serde::{Deserialize, Serialize};

use crate::pkmd::decode_pkmd;
use crate::vault::VAULT_MAGIC;
use crate::{AvbError, AvbResult};

pub const VAULT_HANDOFF_SCHEMA_VERSION: u32 = 1;

/// JSON manifest emitted by `aura avb handoff --json` and consumed by `SITE/webflash.html`
/// over WebUSB ADB.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultHandoffManifest {
    pub schema_version: u32,
    pub device: String,
    pub slot: String,
    pub verified_boot_state: String,
    pub oem_unlock_allowed: bool,
    pub dry_run_verified: bool,
    pub dry_run_boot_id: Option<String>,
    pub key_fingerprint_sha256: String,
    pub pkmd_b64: String,
    pub pkmd_sha256: String,
    pub encrypted_vault_b64: Option<String>,
    pub encrypted_vault_sha256: Option<String>,
    pub chain_verified: bool,
}

/// Verification summary returned to CLI / WASM / WebFlash after integrity checks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HandoffVerificationSummary {
    pub valid: bool,
    pub ready_for_lock: bool,
    pub blocking_reasons: Vec<String>,
    pub device: String,
    pub slot: String,
    pub key_fingerprint_sha256: String,
    pub pkmd_len: usize,
    pub has_encrypted_vault: bool,
    pub encrypted_vault_sha256: Option<String>,
}

/// Verified decoded manifest containing validated `avb_pkmd.bin` and optional encrypted vault.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedHandoff {
    pub summary: HandoffVerificationSummary,
    pub pkmd_bytes: Vec<u8>,
    pub encrypted_vault_bytes: Option<Vec<u8>>,
}

impl VaultHandoffManifest {
    /// Builds a checksum-verified handoff manifest.
    /// Refuses malformed `pkmd.bin` or any non-`AURAVLT1` (plaintext) vault payload.
    #[allow(clippy::too_many_arguments)]
    pub fn build(
        device: impl Into<String>,
        slot: impl Into<String>,
        verified_boot_state: impl Into<String>,
        oem_unlock_allowed: bool,
        dry_run_verified: bool,
        dry_run_boot_id: Option<String>,
        pkmd_bytes: &[u8],
        encrypted_vault_bytes: Option<&[u8]>,
        chain_verified: bool,
    ) -> AvbResult<Self> {
        decode_pkmd(pkmd_bytes)?;
        let pkmd_sha256 = aura_pkg::sha256_hex(pkmd_bytes);
        let b64 = base64::engine::general_purpose::STANDARD;
        let pkmd_b64 = b64.encode(pkmd_bytes);

        let (encrypted_vault_b64, encrypted_vault_sha256) = match encrypted_vault_bytes {
            Some(bytes) => {
                if !bytes.starts_with(VAULT_MAGIC) {
                    return Err(AvbError::Vault(
                        "refusing plaintext key in handoff; only AURAVLT1 encrypted vault-keys.enc is allowed"
                            .into(),
                    ));
                }
                (Some(b64.encode(bytes)), Some(aura_pkg::sha256_hex(bytes)))
            }
            None => (None, None),
        };

        Ok(Self {
            schema_version: VAULT_HANDOFF_SCHEMA_VERSION,
            device: device.into(),
            slot: slot.into(),
            verified_boot_state: verified_boot_state.into(),
            oem_unlock_allowed,
            dry_run_verified,
            dry_run_boot_id,
            key_fingerprint_sha256: pkmd_sha256.clone(),
            pkmd_b64,
            pkmd_sha256,
            encrypted_vault_b64,
            encrypted_vault_sha256,
            chain_verified,
        })
    }

    /// Cryptographically verifies schema version, `pkmd.bin` Montgomery constants + SHA-256,
    /// encrypted vault `AURAVLT1` magic + SHA-256, and evaluates all hard lock gates.
    pub fn verify_integrity(&self) -> AvbResult<VerifiedHandoff> {
        if self.schema_version != VAULT_HANDOFF_SCHEMA_VERSION {
            return Err(AvbError::InvalidFormat(format!(
                "unsupported handoff schema_version {} (expected {VAULT_HANDOFF_SCHEMA_VERSION})",
                self.schema_version
            )));
        }

        let b64 = base64::engine::general_purpose::STANDARD;
        let pkmd_bytes = b64
            .decode(self.pkmd_b64.trim())
            .map_err(|e| AvbError::InvalidFormat(format!("invalid pkmd_b64: {e}")))?;
        let actual_pkmd_sha = aura_pkg::sha256_hex(&pkmd_bytes);
        if !actual_pkmd_sha.eq_ignore_ascii_case(&self.pkmd_sha256)
            || !actual_pkmd_sha.eq_ignore_ascii_case(&self.key_fingerprint_sha256)
        {
            return Err(AvbError::VerificationFailed(
                "handoff pkmd SHA-256 or key_fingerprint_sha256 mismatch".into(),
            ));
        }
        decode_pkmd(&pkmd_bytes)?;

        let encrypted_vault_bytes = match (&self.encrypted_vault_b64, &self.encrypted_vault_sha256)
        {
            (Some(raw_b64), Some(expected_sha)) => {
                let raw = b64.decode(raw_b64.trim()).map_err(|e| {
                    AvbError::InvalidFormat(format!("invalid encrypted_vault_b64: {e}"))
                })?;
                if !raw.starts_with(VAULT_MAGIC) {
                    return Err(AvbError::Vault(
                        "refusing plaintext key in handoff; missing AURAVLT1 magic".into(),
                    ));
                }
                let actual_sha = aura_pkg::sha256_hex(&raw);
                if !actual_sha.eq_ignore_ascii_case(expected_sha) {
                    return Err(AvbError::VerificationFailed(
                        "handoff encrypted_vault_sha256 mismatch".into(),
                    ));
                }
                Some(raw)
            }
            (Some(_), None) => {
                return Err(AvbError::InvalidFormat(
                    "encrypted_vault_b64 present without encrypted_vault_sha256".into(),
                ));
            }
            (None, Some(_)) => {
                return Err(AvbError::InvalidFormat(
                    "encrypted_vault_sha256 present without encrypted_vault_b64".into(),
                ));
            }
            (None, None) => None,
        };

        let mut blocking_reasons = Vec::new();
        if !self.dry_run_verified
            || self
                .dry_run_boot_id
                .as_deref()
                .is_none_or(|s| s.trim().is_empty())
        {
            blocking_reasons
                .push("Mandatory unlocked dry-run reboot has not been verified yet".to_string());
        }
        if !self.oem_unlock_allowed {
            blocking_reasons
                .push("OEM Unlocking is disabled (oem_unlock_allowed != 1)".to_string());
        }
        if !self.chain_verified {
            blocking_reasons.push("AVB2 lock-set chain verification has not passed".to_string());
        }
        if self.verified_boot_state.eq_ignore_ascii_case("yellow") {
            blocking_reasons.push("Device is already locked in AVB Yellow".to_string());
        }

        let ready_for_lock = blocking_reasons.is_empty();
        let summary = HandoffVerificationSummary {
            valid: true,
            ready_for_lock,
            blocking_reasons,
            device: self.device.clone(),
            slot: self.slot.clone(),
            key_fingerprint_sha256: self.key_fingerprint_sha256.clone(),
            pkmd_len: pkmd_bytes.len(),
            has_encrypted_vault: encrypted_vault_bytes.is_some(),
            encrypted_vault_sha256: self.encrypted_vault_sha256.clone(),
        };
        Ok(VerifiedHandoff {
            summary,
            pkmd_bytes,
            encrypted_vault_bytes,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::key::AvbKeyPair;
    use crate::pkmd::encode_pkmd;

    fn sample_pkmd() -> Vec<u8> {
        let kp = AvbKeyPair::generate_with_seed(2048, [0x44u8; 32]).unwrap();
        encode_pkmd(&kp.public_key()).unwrap()
    }

    fn sample_encrypted_vault() -> Vec<u8> {
        let mut v = VAULT_MAGIC.to_vec();
        v.extend_from_slice(&[0xAAu8; 96]);
        v
    }

    #[test]
    fn handoff_roundtrip_and_blocking_gates() {
        let pkmd = sample_pkmd();
        let enc_vault = sample_encrypted_vault();

        let ready = VaultHandoffManifest::build(
            "cheetah",
            "_b",
            "orange",
            true,
            true,
            Some("boot-uuid-2".into()),
            &pkmd,
            Some(&enc_vault),
            true,
        )
        .unwrap();
        let json = serde_json::to_string(&ready).unwrap();
        let parsed: VaultHandoffManifest = serde_json::from_str(&json).unwrap();
        let verified = parsed.verify_integrity().unwrap();
        assert!(verified.summary.valid);
        assert!(verified.summary.ready_for_lock);
        assert!(verified.summary.blocking_reasons.is_empty());
        assert_eq!(verified.pkmd_bytes, pkmd);
        assert_eq!(verified.encrypted_vault_bytes.unwrap(), enc_vault);

        // Missing dry-run and disabled OEM unlock block lock.
        let blocked = VaultHandoffManifest::build(
            "cheetah", "_b", "orange", false, false, None, &pkmd, None, true,
        )
        .unwrap()
        .verify_integrity()
        .unwrap();
        assert!(blocked.summary.valid);
        assert!(!blocked.summary.ready_for_lock);
        assert!(blocked.summary.blocking_reasons.len() >= 2);
    }

    #[test]
    fn handoff_rejects_plaintext_keys_and_tampered_digests() {
        let pkmd = sample_pkmd();
        assert!(matches!(
            VaultHandoffManifest::build(
                "cheetah",
                "_b",
                "orange",
                true,
                true,
                Some("id".into()),
                &pkmd,
                Some(b"-----BEGIN PRIVATE KEY-----"),
                true,
            ),
            Err(AvbError::Vault(_))
        ));

        let mut bad_pkmd_sha = VaultHandoffManifest::build(
            "cheetah",
            "_b",
            "orange",
            true,
            true,
            Some("id".into()),
            &pkmd,
            None,
            true,
        )
        .unwrap();
        bad_pkmd_sha.pkmd_sha256 = "00".repeat(32);
        assert!(bad_pkmd_sha.verify_integrity().is_err());

        let mut bad_vault_sha = VaultHandoffManifest::build(
            "cheetah",
            "_b",
            "orange",
            true,
            true,
            Some("id".into()),
            &pkmd,
            Some(&sample_encrypted_vault()),
            true,
        )
        .unwrap();
        bad_vault_sha.encrypted_vault_sha256 = Some("ff".repeat(32));
        assert!(bad_vault_sha.verify_integrity().is_err());
    }
}
