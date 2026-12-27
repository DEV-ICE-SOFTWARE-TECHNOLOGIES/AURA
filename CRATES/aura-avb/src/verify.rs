//! End-to-end AVB2 trust-chain verifier (`pkmd.bin` <-> `vbmeta.img` <-> `init_boot.img`).

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha512};

use crate::footer::{ParsedAvbFooter, parse_avb_footer};
use crate::key::{AvbAlgorithm, AvbKeyPair};
use crate::pkmd::decode_pkmd;
use crate::vbmeta::{AvbDescriptor, HashDescriptor, ParsedVbMeta, parse_vbmeta};
use crate::{AvbError, AvbResult};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerificationCheck {
    pub name: String,
    pub passed: bool,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainVerificationReport {
    pub passed: bool,
    pub flags_zero_verified: bool,
    pub pkmd_matches_vbmeta: bool,
    pub vbmeta_signature_valid: bool,
    pub init_boot_footer_valid: bool,
    pub init_boot_linked_in_vbmeta: bool,
    pub checks: Vec<VerificationCheck>,
}

/// Verifies an `AVB0` VBMeta blob's `flags == 0`, digest, RSA signature, and optional `pkmd.bin`.
pub fn verify_vbmeta_signature(
    vbmeta_bytes: &[u8],
    expected_pkmd: Option<&[u8]>,
) -> AvbResult<ParsedVbMeta> {
    let parsed = parse_vbmeta(vbmeta_bytes)?;
    if parsed.header.flags != 0 {
        return Err(AvbError::VerificationDisableForbidden(parsed.header.flags));
    }
    let algo = AvbAlgorithm::from_u32(parsed.header.algorithm_type)
        .ok_or(AvbError::UnsupportedAlgorithm(parsed.header.algorithm_type))?;
    if algo == AvbAlgorithm::None {
        return Err(AvbError::VerificationFailed(
            "vbmeta is unsigned (algorithm_type = NONE)".into(),
        ));
    }
    if let Some(exp) = expected_pkmd
        && parsed.public_key_bytes != exp
    {
        return Err(AvbError::VerificationFailed(
            "vbmeta public key does not match expected pkmd.bin".into(),
        ));
    }
    let decoded = decode_pkmd(&parsed.public_key_bytes)?;
    match algo {
        AvbAlgorithm::Sha256Rsa2048 | AvbAlgorithm::Sha256Rsa4096 => {
            let expected_hash = Sha256::digest(&parsed.signed_data);
            if parsed.hash_bytes != expected_hash.as_slice() {
                return Err(AvbError::VerificationFailed(
                    "vbmeta SHA-256 hash mismatch".into(),
                ));
            }
            AvbKeyPair::verify_pkcs1v15_sha256(
                &decoded.public_key,
                &parsed.signed_data,
                &parsed.signature_bytes,
            )?;
        }
        AvbAlgorithm::Sha512Rsa4096 => {
            let expected_hash = Sha512::digest(&parsed.signed_data);
            if parsed.hash_bytes != expected_hash.as_slice() {
                return Err(AvbError::VerificationFailed(
                    "vbmeta SHA-512 hash mismatch".into(),
                ));
            }
            AvbKeyPair::verify_pkcs1v15_sha512(
                &decoded.public_key,
                &parsed.signed_data,
                &parsed.signature_bytes,
            )?;
        }
        AvbAlgorithm::None => unreachable!(),
    }
    Ok(parsed)
}

/// Verifies a partition image's `AVBf` footer, embedded signed `AVB0` VBMeta, and payload digest.
pub fn verify_partition_footer(
    partition_bytes: &[u8],
    expected_pkmd: Option<&[u8]>,
) -> AvbResult<(ParsedAvbFooter, HashDescriptor)> {
    let footer = parse_avb_footer(partition_bytes)?;
    verify_vbmeta_signature(&footer.vbmeta_bytes, expected_pkmd)?;
    let hash_desc = footer
        .vbmeta
        .descriptors
        .iter()
        .find_map(|d| match d {
            AvbDescriptor::Hash(h) => Some(h.clone()),
            _ => None,
        })
        .ok_or_else(|| AvbError::InvalidFormat("footer vbmeta missing HashDescriptor".into()))?;

    let payload_len = usize::try_from(hash_desc.image_size)
        .map_err(|_| AvbError::InvalidFormat("image_size overflow".into()))?;
    if payload_len > partition_bytes.len().saturating_sub(64)
        || payload_len != footer.original_image_size as usize
    {
        return Err(AvbError::VerificationFailed(
            "AVBf original_image_size disagrees with HashDescriptor image_size".into(),
        ));
    }

    let mut hasher = Sha256::new();
    hasher.update(&hash_desc.salt);
    hasher.update(&partition_bytes[..payload_len]);
    let actual = hasher.finalize();
    if actual.as_slice() != hash_desc.digest.as_slice() {
        return Err(AvbError::VerificationFailed(
            "partition payload SHA-256(salt || payload) digest mismatch".into(),
        ));
    }
    Ok((footer, hash_desc))
}

/// End-to-end verification of the complete AURA Vault relock set (`pkmd.bin`, `vbmeta.img`, `init_boot.img`).
pub fn verify_lock_set(
    pkmd_bytes: &[u8],
    vbmeta_bytes: &[u8],
    init_boot_bytes: &[u8],
) -> ChainVerificationReport {
    let mut checks = Vec::new();
    let pkmd_ok = decode_pkmd(pkmd_bytes).is_ok();
    checks.push(VerificationCheck {
        name: "pkmd_valid".into(),
        passed: pkmd_ok,
        detail: if pkmd_ok {
            "pkmd.bin Montgomery constants verified".into()
        } else {
            "invalid pkmd.bin encoding or Montgomery constants".into()
        },
    });

    let vbmeta_parsed = parse_vbmeta(vbmeta_bytes).ok();
    let flags_zero_verified = vbmeta_parsed.as_ref().is_some_and(|v| v.header.flags == 0);
    checks.push(VerificationCheck {
        name: "vbmeta_flags_zero".into(),
        passed: flags_zero_verified,
        detail: match &vbmeta_parsed {
            Some(v) => format!("vbmeta flags={}", v.header.flags),
            None => "failed to parse vbmeta.img".into(),
        },
    });

    let pkmd_matches_vbmeta = vbmeta_parsed
        .as_ref()
        .is_some_and(|v| v.public_key_bytes == pkmd_bytes);
    checks.push(VerificationCheck {
        name: "pkmd_matches_vbmeta".into(),
        passed: pkmd_matches_vbmeta,
        detail: if pkmd_matches_vbmeta {
            "vbmeta public key matches pkmd.bin".into()
        } else {
            "vbmeta public key differs from pkmd.bin".into()
        },
    });

    let vbmeta_sig_res = verify_vbmeta_signature(vbmeta_bytes, Some(pkmd_bytes));
    let vbmeta_signature_valid = vbmeta_sig_res.is_ok();
    checks.push(VerificationCheck {
        name: "vbmeta_signature".into(),
        passed: vbmeta_signature_valid,
        detail: match &vbmeta_sig_res {
            Ok(_) => "RSA signature & digest valid".into(),
            Err(e) => e.to_string(),
        },
    });

    let ib_res = verify_partition_footer(init_boot_bytes, Some(pkmd_bytes));
    let init_boot_footer_valid = ib_res.is_ok();
    checks.push(VerificationCheck {
        name: "init_boot_footer".into(),
        passed: init_boot_footer_valid,
        detail: match &ib_res {
            Ok((_, h)) => format!("{} footer & payload SHA-256 valid", h.partition_name),
            Err(e) => e.to_string(),
        },
    });

    let init_boot_linked_in_vbmeta = match (&vbmeta_sig_res, &ib_res) {
        (Ok(vb), Ok((_, ib_hash))) => vb.descriptors.iter().any(|d| match d {
            AvbDescriptor::Hash(h) if h.partition_name == ib_hash.partition_name => {
                h.digest == ib_hash.digest && h.salt == ib_hash.salt
            }
            AvbDescriptor::ChainPartition(c) if c.partition_name == ib_hash.partition_name => {
                c.public_key == pkmd_bytes
            }
            _ => false,
        }),
        _ => false,
    };
    checks.push(VerificationCheck {
        name: "init_boot_linked_in_vbmeta".into(),
        passed: init_boot_linked_in_vbmeta,
        detail: if init_boot_linked_in_vbmeta {
            "init_boot descriptor linked cleanly inside vbmeta.img".into()
        } else {
            "init_boot digest/chain key not linked in vbmeta.img".into()
        },
    });

    let passed = pkmd_ok
        && flags_zero_verified
        && pkmd_matches_vbmeta
        && vbmeta_signature_valid
        && init_boot_footer_valid
        && init_boot_linked_in_vbmeta;
    ChainVerificationReport {
        passed,
        flags_zero_verified,
        pkmd_matches_vbmeta,
        vbmeta_signature_valid,
        init_boot_footer_valid,
        init_boot_linked_in_vbmeta,
        checks,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::footer::append_signed_avb_hash_footer;
    use crate::pkmd::encode_pkmd;
    use crate::vbmeta::{VbMetaBuildOptions, build_signed_vbmeta};

    #[test]
    fn verify_lock_set_accepts_valid_chain_and_rejects_any_tampering() {
        let kp = AvbKeyPair::generate_with_seed(2048, [0x51u8; 32]).unwrap();
        let wrong_kp = AvbKeyPair::generate_with_seed(2048, [0x52u8; 32]).unwrap();
        let pkmd = encode_pkmd(&kp.public_key()).unwrap();
        let wrong_pkmd = encode_pkmd(&wrong_kp.public_key()).unwrap();

        let payload = vec![0x42u8; 8192];
        let ib = append_signed_avb_hash_footer(
            &payload,
            64 * 1024,
            "init_boot",
            &[],
            &kp,
            AvbAlgorithm::Sha256Rsa2048,
            0,
            None,
        )
        .unwrap();
        let (_, ib_hash) = verify_partition_footer(&ib, Some(&pkmd)).unwrap();
        let vb = build_signed_vbmeta(
            &[AvbDescriptor::Hash(ib_hash)],
            &kp,
            AvbAlgorithm::Sha256Rsa2048,
            &VbMetaBuildOptions::default(),
        )
        .unwrap();

        assert!(verify_lock_set(&pkmd, &vb, &ib).passed);

        // Tamper init_boot payload byte
        let mut bad_ib = ib.clone();
        bad_ib[12] ^= 0x01;
        assert!(!verify_lock_set(&pkmd, &vb, &bad_ib).passed);

        // Tamper vbmeta header byte
        let mut bad_vb = vb.clone();
        bad_vb[120] = 2; // flags != 0
        let rep_flags = verify_lock_set(&pkmd, &bad_vb, &ib);
        assert!(!rep_flags.passed);
        assert!(!rep_flags.flags_zero_verified);

        // Wrong pkmd
        let rep_pk = verify_lock_set(&wrong_pkmd, &vb, &ib);
        assert!(!rep_pk.passed);
        assert!(!rep_pk.pkmd_matches_vbmeta);
    }
}
