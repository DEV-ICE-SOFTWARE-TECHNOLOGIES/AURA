//! Official AOSP `AvbRSAPublicKeyHeader` (`pkmd.bin`) Montgomery encoder & decoder.
//!
//! Layout (all big-endian):
//! - `0..4`: `key_num_bits` (`u32`)
//! - `4..8`: `n0inv` (`u32`) = `(-n^{-1}) mod 2^32`
//! - `8..8+key_bytes`: `n` (RSA modulus, big-endian, zero-padded to `key_bytes`)
//! - `8+key_bytes..8+2*key_bytes`: `rr` = `R^2 mod n` where `R = 2^key_num_bits`

use rsa::traits::PublicKeyParts;
use rsa::{BoxedUint, PublicKey};
use serde::{Deserialize, Serialize};

use crate::{AvbError, AvbResult};

/// Decoded AOSP `pkmd.bin` public key metadata & reconstructed RSA key.
#[derive(Debug, Clone)]
pub struct DecodedPkmd {
    pub key_num_bits: u32,
    pub n0inv: u32,
    pub modulus: Vec<u8>,
    pub rr: Vec<u8>,
    pub public_key: PublicKey,
}

/// Summary metadata suitable for JSON serialization.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PkmdInfo {
    pub key_num_bits: u32,
    pub n0inv: u32,
    pub byte_len: usize,
    pub sha256: String,
}

/// Computes `n0inv = (-n^{-1}) mod 2^32` via Newton-Raphson lifting.
/// Satisfies `(n_low32.wrapping_mul(n0inv)) == u32::MAX` for odd `n_low32`.
pub fn compute_n0inv(n_low32: u32) -> AvbResult<u32> {
    if n_low32.is_multiple_of(2) {
        return Err(AvbError::Crypto("RSA modulus must be odd".into()));
    }
    let mut inv = 1u32;
    // 5 Newton-Raphson iterations double precision from 1 -> 2 -> 4 -> 8 -> 16 -> 32 bits.
    for _ in 0..5 {
        inv = inv.wrapping_mul(2u32.wrapping_sub(n_low32.wrapping_mul(inv)));
    }
    Ok(inv.wrapping_neg())
}

/// Computes `rr = (2^key_num_bits)^2 mod n` returning exact `key_bytes` big-endian bytes.
pub fn compute_rr(modulus_be: &[u8], key_num_bits: u32) -> AvbResult<Vec<u8>> {
    let key_bytes = (key_num_bits / 8) as usize;
    let n = left_pad_be(modulus_be, key_bytes);
    if n.iter().all(|&b| b == 0) {
        return Err(AvbError::Crypto("RSA modulus cannot be zero".into()));
    }
    // Start with val = 1 and double (2 * key_num_bits) times modulo n => 2^(2*bits) mod n.
    let mut val = vec![0u8; key_bytes];
    val[key_bytes - 1] = 1;
    let total_doublings = u64::from(key_num_bits) * 2;
    for _ in 0..total_doublings {
        let mut carry = 0u8;
        for b in val.iter_mut().rev() {
            let next_carry = *b >> 7;
            *b = (*b << 1) | carry;
            carry = next_carry;
        }
        if carry != 0 || val >= n {
            let mut borrow = 0u16;
            for i in (0..key_bytes).rev() {
                let diff = u16::from(val[i])
                    .wrapping_sub(u16::from(n[i]))
                    .wrapping_sub(borrow);
                val[i] = diff as u8;
                borrow = (diff >> 8) & 1;
            }
        }
    }
    Ok(val)
}

fn left_pad_be(raw: &[u8], target_len: usize) -> Vec<u8> {
    let trimmed = {
        let mut idx = 0;
        while idx < raw.len() && raw[idx] == 0 {
            idx += 1;
        }
        &raw[idx..]
    };
    if trimmed.len() >= target_len {
        return trimmed[trimmed.len() - target_len..].to_vec();
    }
    let mut out = vec![0u8; target_len];
    let start = target_len - trimmed.len();
    out[start..].copy_from_slice(trimmed);
    out
}

/// Encodes an RSA-2048 or RSA-4096 `PublicKey` into official AOSP `pkmd.bin` format.
pub fn encode_pkmd(pub_key: &PublicKey) -> AvbResult<Vec<u8>> {
    let key_bytes = pub_key.size();
    let key_num_bits = (key_bytes * 8) as u32;
    if key_num_bits != 2048 && key_num_bits != 4096 {
        return Err(AvbError::UnsupportedKeyBits(key_num_bits as usize));
    }
    let mod_bytes = left_pad_be(&pub_key.n().to_be_bytes(), key_bytes);
    let low_idx = mod_bytes.len() - 4;
    let n_low32 = u32::from_be_bytes([
        mod_bytes[low_idx],
        mod_bytes[low_idx + 1],
        mod_bytes[low_idx + 2],
        mod_bytes[low_idx + 3],
    ]);
    let n0inv = compute_n0inv(n_low32)?;
    let rr = compute_rr(&mod_bytes, key_num_bits)?;

    let mut out = Vec::with_capacity(8 + 2 * key_bytes);
    out.extend_from_slice(&key_num_bits.to_be_bytes());
    out.extend_from_slice(&n0inv.to_be_bytes());
    out.extend_from_slice(&mod_bytes);
    out.extend_from_slice(&rr);
    Ok(out)
}

/// Decodes and mathematically validates an AOSP `pkmd.bin` blob (`n0inv` & `rr` checked).
pub fn decode_pkmd(bytes: &[u8]) -> AvbResult<DecodedPkmd> {
    if bytes.len() < 8 {
        return Err(AvbError::InvalidFormat("pkmd shorter than 8 bytes".into()));
    }
    let key_num_bits = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    if key_num_bits != 2048 && key_num_bits != 4096 {
        return Err(AvbError::UnsupportedKeyBits(key_num_bits as usize));
    }
    let key_bytes = (key_num_bits / 8) as usize;
    let expected_len = 8 + 2 * key_bytes;
    if bytes.len() != expected_len {
        return Err(AvbError::InvalidFormat(format!(
            "pkmd length mismatch: got {}, expected {expected_len}",
            bytes.len()
        )));
    }
    let n0inv = u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
    let modulus = bytes[8..8 + key_bytes].to_vec();
    let rr = bytes[8 + key_bytes..expected_len].to_vec();

    let low_idx = modulus.len() - 4;
    let n_low32 = u32::from_be_bytes([
        modulus[low_idx],
        modulus[low_idx + 1],
        modulus[low_idx + 2],
        modulus[low_idx + 3],
    ]);
    let expected_n0inv = compute_n0inv(n_low32)?;
    if n0inv != expected_n0inv {
        return Err(AvbError::VerificationFailed(format!(
            "pkmd n0inv mismatch: got {n0inv:#010x}, expected {expected_n0inv:#010x}"
        )));
    }
    let expected_rr = compute_rr(&modulus, key_num_bits)?;
    if rr != expected_rr {
        return Err(AvbError::VerificationFailed(
            "pkmd Montgomery R^2 mod n mismatch".into(),
        ));
    }

    let n = BoxedUint::from_be_slice(&modulus, key_num_bits)
        .map_err(|e| AvbError::Crypto(format!("invalid pkmd modulus: {e}")))?;
    let e = BoxedUint::from(65537u32);
    let public_key = PublicKey::new(n, e)
        .map_err(|err| AvbError::Crypto(format!("failed to construct RSA public key: {err}")))?;

    Ok(DecodedPkmd {
        key_num_bits,
        n0inv,
        modulus,
        rr,
        public_key,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::key::AvbKeyPair;

    #[test]
    fn pkmd_roundtrips_and_validates_montgomery_constants() {
        let kp = AvbKeyPair::generate_with_seed(2048, [0x33u8; 32]).unwrap();
        let pkmd = encode_pkmd(&kp.public_key()).unwrap();
        assert_eq!(pkmd.len(), 8 + 2 * 256);

        let decoded = decode_pkmd(&pkmd).unwrap();
        assert_eq!(decoded.key_num_bits, 2048);
        let n_low32 = u32::from_be_bytes([
            decoded.modulus[252],
            decoded.modulus[253],
            decoded.modulus[254],
            decoded.modulus[255],
        ]);
        assert_eq!(n_low32.wrapping_mul(decoded.n0inv), u32::MAX);

        // Tampered n0inv rejected.
        let mut bad_n0 = pkmd.clone();
        bad_n0[7] ^= 0x01;
        assert!(decode_pkmd(&bad_n0).is_err());

        // Tampered R^2 mod n rejected.
        let mut bad_rr = pkmd;
        bad_rr[8 + 256 + 10] ^= 0x80;
        assert!(decode_pkmd(&bad_rr).is_err());
    }
}
