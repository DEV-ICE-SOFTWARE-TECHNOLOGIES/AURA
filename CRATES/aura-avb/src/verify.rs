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
    #[serde(default)]
    pub init_boot_within_budget: bool,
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
    if !footer.vbmeta_offset.is_multiple_of(4096) {
        return Err(AvbError::InvalidFormat(format!(
            "AVBf vbmeta_offset ({}) is not 4096-byte aligned",
            footer.vbmeta_offset
        )));
    }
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

/// End-to-end verification of the complete AURA Vault relock set (`pkmd.bin`, `vbmeta.img`,
/// `init_boot.img`), enforcing the default Pixel 8 MiB `init_boot` budget.
pub fn verify_lock_set(
    pkmd_bytes: &[u8],
    vbmeta_bytes: &[u8],
    init_boot_bytes: &[u8],
) -> ChainVerificationReport {
    verify_lock_set_with_budget(
        pkmd_bytes,
        vbmeta_bytes,
        init_boot_bytes,
        aura_su::PIXEL_INIT_BOOT_BUDGET_BYTES,
    )
}

/// End-to-end verification of the complete AURA Vault relock set with an explicit maximum
/// `init_boot` partition size budget in bytes.
pub fn verify_lock_set_with_budget(
    pkmd_bytes: &[u8],
    vbmeta_bytes: &[u8],
    init_boot_bytes: &[u8],
    max_init_boot_bytes: usize,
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

    let init_boot_within_budget = init_boot_bytes.len() <= max_init_boot_bytes;
    checks.push(VerificationCheck {
        name: "init_boot_size_budget".into(),
        passed: init_boot_within_budget,
        detail: format!(
            "init_boot {} bytes (limit {} bytes)",
            init_boot_bytes.len(),
            max_init_boot_bytes
        ),
    });

    let passed = pkmd_ok
        && flags_zero_verified
        && pkmd_matches_vbmeta
        && vbmeta_signature_valid
        && init_boot_footer_valid
        && init_boot_linked_in_vbmeta
        && init_boot_within_budget;
    ChainVerificationReport {
        passed,
        flags_zero_verified,
        pkmd_matches_vbmeta,
        vbmeta_signature_valid,
        init_boot_footer_valid,
        init_boot_linked_in_vbmeta,
        init_boot_within_budget,
        checks,
    }
}

/// Compares bootloader-reported `ro.boot.vbmeta.<part>.digest` hex values (if provided)
/// against every `HashDescriptor` embedded in `vbmeta_bytes`. Returns mismatch descriptions
/// (empty = all reported partitions match `vbmeta`).
pub fn check_vbmeta_boot_digests(
    vbmeta_bytes: &[u8],
    reported_digests: &[(String, String)],
) -> AvbResult<Vec<String>> {
    let parsed = parse_vbmeta(vbmeta_bytes)?;
    let mut mismatches = Vec::new();
    for desc in &parsed.descriptors {
        if let AvbDescriptor::Hash(h) = desc
            && let Some((_, actual_raw)) = reported_digests
                .iter()
                .find(|(part, dig)| part == &h.partition_name && !dig.trim().is_empty())
        {
            let expected: String = h.digest.iter().map(|b| format!("{b:02x}")).collect();
            let actual = actual_raw.trim().to_ascii_lowercase();
            if actual != expected {
                let exp_short = &expected[..expected.len().min(16)];
                let act_short = &actual[..actual.len().min(16)];
                mismatches.push(format!(
                    "{} digest mismatch (vbmeta={exp_short}, booted={act_short}) — restore stock {} or re-sign before locking",
                    h.partition_name, h.partition_name
                ));
            }
        }
    }
    Ok(mismatches)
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

        // flags = 1 (HASHTREE_DISABLED) rejected
        let mut bad_vb_ht = vb.clone();
        bad_vb_ht[123] = 1;
        let rep_ht = verify_lock_set(&pkmd, &bad_vb_ht, &ib);
        assert!(!rep_ht.passed);
        assert!(!rep_ht.flags_zero_verified);

        // flags = 2 (VERIFICATION_DISABLED) rejected
        let mut bad_vb_vd = vb.clone();
        bad_vb_vd[123] = 2;
        let rep_vd = verify_lock_set(&pkmd, &bad_vb_vd, &ib);
        assert!(!rep_vd.passed);
        assert!(!rep_vd.flags_zero_verified);

        // 1-bit flip in vbmeta auxiliary/descriptor region rejected
        let mut flipped_vb = vb.clone();
        let aux_off = 256 + 320;
        flipped_vb[aux_off + 24] ^= 0x04;
        assert!(!verify_lock_set(&pkmd, &flipped_vb, &ib).passed);

        // Partition budget overflow (> 8 MiB) rejected
        let oversized_ib = append_signed_avb_hash_footer(
            &payload,
            aura_su::PIXEL_INIT_BOOT_BUDGET_BYTES + 4096,
            "init_boot",
            &[],
            &kp,
            AvbAlgorithm::Sha256Rsa2048,
            0,
            None,
        )
        .unwrap();
        let (_, over_hash) = verify_partition_footer(&oversized_ib, Some(&pkmd)).unwrap();
        let over_vb = build_signed_vbmeta(
            &[AvbDescriptor::Hash(over_hash)],
            &kp,
            AvbAlgorithm::Sha256Rsa2048,
            &VbMetaBuildOptions::default(),
        )
        .unwrap();
        let rep_over = verify_lock_set(&pkmd, &over_vb, &oversized_ib);
        assert!(!rep_over.passed);
        assert!(!rep_over.init_boot_within_budget);
    }

    /// Clean-room Rust port of AOSP `external/avb/libavb/avb_rsa.c`'s Montgomery `modpowF4`
    /// verifier so tests prove byte-for-byte compatibility with the Pixel 7 Pro bootloader.
    fn libavb_modpow_f4_verify(pkmd: &[u8], sig: &[u8], expected_sha256: &[u8]) {
        let key_num_bits = u32::from_be_bytes([pkmd[0], pkmd[1], pkmd[2], pkmd[3]]);
        let n0inv = u32::from_be_bytes([pkmd[4], pkmd[5], pkmd[6], pkmd[7]]);
        let key_bytes = (key_num_bits / 8) as usize;
        let len = (key_num_bits / 32) as usize;
        assert_eq!(pkmd.len(), 8 + 2 * key_bytes);
        assert_eq!(sig.len(), key_bytes);

        let n_be = &pkmd[8..8 + key_bytes];
        let rr_be = &pkmd[8 + key_bytes..8 + 2 * key_bytes];
        let to_le_words = |be: &[u8]| -> Vec<u32> {
            (0..len)
                .map(|i| {
                    let base = (len - 1 - i) * 4;
                    u32::from_be_bytes([be[base], be[base + 1], be[base + 2], be[base + 3]])
                })
                .collect()
        };
        let n = to_le_words(n_be);
        let rr = to_le_words(rr_be);
        let a = to_le_words(sig);

        let sub_m = |n: &[u32], x: &mut [u32]| {
            let mut acc: i64 = 0;
            for i in 0..n.len() {
                acc += i64::from(x[i]) - i64::from(n[i]);
                x[i] = acc as u32;
                acc >>= 32;
            }
        };
        let ge_m = |n: &[u32], x: &[u32]| -> bool {
            for i in (0..n.len()).rev() {
                if x[i] < n[i] {
                    return false;
                }
                if x[i] > n[i] {
                    return true;
                }
            }
            true
        };
        let mont_mul = |n: &[u32], c: &mut [u32], x: &[u32], y: &[u32]| {
            c.fill(0);
            for &xi in x {
                let mut a_acc = u64::from(xi) * u64::from(y[0]) + u64::from(c[0]);
                let d0 = (a_acc as u32).wrapping_mul(n0inv);
                let mut b_acc = u64::from(d0) * u64::from(n[0]) + u64::from(a_acc as u32);
                for j in 1..n.len() {
                    a_acc = (a_acc >> 32) + u64::from(xi) * u64::from(y[j]) + u64::from(c[j]);
                    b_acc =
                        (b_acc >> 32) + u64::from(d0) * u64::from(n[j]) + u64::from(a_acc as u32);
                    c[j - 1] = b_acc as u32;
                }
                a_acc = (a_acc >> 32) + (b_acc >> 32);
                c[n.len() - 1] = a_acc as u32;
                if (a_acc >> 32) != 0 {
                    sub_m(n, c);
                }
            }
        };

        let mut a_r = vec![0u32; len];
        let mut aa_r = vec![0u32; len];
        mont_mul(&n, &mut a_r, &a, &rr);
        for _ in 0..8 {
            mont_mul(&n, &mut aa_r, &a_r, &a_r);
            mont_mul(&n, &mut a_r, &aa_r, &aa_r);
        }
        mont_mul(&n, &mut aa_r, &a_r, &a);
        if ge_m(&n, &aa_r) {
            sub_m(&n, &mut aa_r);
        }

        let mut out = Vec::with_capacity(key_bytes);
        for &w in aa_r.iter().rev() {
            out.extend_from_slice(&w.to_be_bytes());
        }

        // RFC 4880 / AOSP SHA-256 DigestInfo DER prefix
        const SHA256_DER_PREFIX: &[u8] = &[
            0x00, 0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04,
            0x02, 0x01, 0x05, 0x00, 0x04, 0x20,
        ];
        let pad_ff_len = key_bytes - 32 - SHA256_DER_PREFIX.len() - 2;
        assert_eq!(&out[0..2], &[0x00, 0x01]);
        assert!(out[2..2 + pad_ff_len].iter().all(|&b| b == 0xff));
        let der_start = 2 + pad_ff_len;
        assert_eq!(
            &out[der_start..der_start + SHA256_DER_PREFIX.len()],
            SHA256_DER_PREFIX
        );
        assert_eq!(&out[key_bytes - 32..], expected_sha256);
    }

    #[test]
    fn pkmd_and_vbmeta_verify_with_aosp_libavb_modpow_f4_rsa2048_and_rsa4096() {
        for (bits, algo, seed) in [
            (2048usize, AvbAlgorithm::Sha256Rsa2048, [0xA1u8; 32]),
            (4096usize, AvbAlgorithm::Sha256Rsa4096, [0xB2u8; 32]),
        ] {
            let kp = AvbKeyPair::generate_with_seed(bits, seed).unwrap();
            let pkmd = encode_pkmd(&kp.public_key()).unwrap();
            let vb = build_signed_vbmeta(&[], &kp, algo, &VbMetaBuildOptions::default()).unwrap();
            let parsed = parse_vbmeta(&vb).unwrap();
            let expected_hash = Sha256::digest(&parsed.signed_data);
            assert_eq!(parsed.hash_bytes, expected_hash.as_slice());
            libavb_modpow_f4_verify(&pkmd, &parsed.signature_bytes, expected_hash.as_slice());
            verify_vbmeta_signature(&vb, Some(&pkmd)).unwrap();
        }
    }

    #[test]
    fn check_vbmeta_boot_digests_accepts_match_and_flags_vendor_boot_mismatch() {
        let kp = AvbKeyPair::generate_with_seed(2048, [0xC3u8; 32]).unwrap();
        let vb = build_signed_vbmeta(
            &[AvbDescriptor::Hash(HashDescriptor {
                image_size: 4096,
                hash_algorithm: "sha256".into(),
                flags: 0,
                partition_name: "vendor_boot".into(),
                salt: vec![0x01; 32],
                digest: vec![0xAB; 32],
            })],
            &kp,
            AvbAlgorithm::Sha256Rsa2048,
            &VbMetaBuildOptions::default(),
        )
        .unwrap();

        let matched = vec![("vendor_boot".to_string(), "ab".repeat(32))];
        assert!(check_vbmeta_boot_digests(&vb, &matched).unwrap().is_empty());

        let mismatched = vec![("vendor_boot".to_string(), "cd".repeat(32))];
        let errs = check_vbmeta_boot_digests(&vb, &mismatched).unwrap();
        assert_eq!(errs.len(), 1);
        assert!(errs[0].contains("vendor_boot"));
        assert!(errs[0].contains("mismatch"));
    }
}
