//! Broken-Screen Rescue — Zero-Trust ~1.1 KB DisplayList live mirror framing
//! with Ed25519 paired-client / loopback Bearer auth & input back-channel.

use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};

pub const RESCUE_FRAME_MAGIC: &[u8; 4] = b"ARSK";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RescueAuthConfig {
    pub paired_pubkeys_hex: Vec<String>,
    pub allow_loopback_bearer: bool,
}

impl RescueAuthConfig {
    /// Verifies whether a connecting client is authorized (paired Ed25519 key OR loopback token).
    pub fn authorize(&self, presented_pubkey: Option<&str>, loopback_token_ok: bool) -> bool {
        if self.allow_loopback_bearer && loopback_token_ok {
            return true;
        }
        if let Some(pk) = presented_pubkey {
            let clean = pk.trim().to_ascii_lowercase();
            return self
                .paired_pubkeys_hex
                .iter()
                .any(|p| p.trim().to_ascii_lowercase() == clean);
        }
        false
    }

    /// Verifies a paired client's Ed25519 proof-of-possession signature over `challenge`.
    /// Rejects unpaired keys, malformed hex/lengths, and non-strict/malleable signatures.
    pub fn authorize_signed_challenge(
        &self,
        presented_pubkey_hex: &str,
        challenge: &[u8],
        signature_hex: &str,
    ) -> bool {
        if challenge.is_empty() {
            return false;
        }
        let Ok(pk_bytes) = hex::decode(presented_pubkey_hex.trim()) else {
            return false;
        };
        let Ok(pk_arr): Result<[u8; 32], _> = pk_bytes.as_slice().try_into() else {
            return false;
        };
        let is_paired = self.paired_pubkeys_hex.iter().any(|p| {
            hex::decode(p.trim())
                .ok()
                .is_some_and(|paired| paired.len() == 32 && ct_eq(&paired, &pk_arr))
        });
        if !is_paired {
            return false;
        }
        let Ok(vk) = VerifyingKey::from_bytes(&pk_arr) else {
            return false;
        };
        let Ok(sig_bytes) = hex::decode(signature_hex.trim()) else {
            return false;
        };
        let Ok(sig_arr): Result<[u8; 64], _> = sig_bytes.as_slice().try_into() else {
            return false;
        };
        let sig = Signature::from_bytes(&sig_arr);
        vk.verify_strict(challenge, &sig).is_ok()
    }
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Frames a raw binary `DisplayList` buffer for zero-copy streaming over USB/WLAN.
pub fn frame_display_list(seq: u32, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(12 + payload.len());
    out.extend_from_slice(RESCUE_FRAME_MAGIC);
    out.extend_from_slice(&seq.to_le_bytes());
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(payload);
    out
}

/// Parses a framed `DisplayList` packet, returning `(seq, payload)`.
pub fn parse_display_list_frame(raw: &[u8]) -> Result<(u32, &[u8]), String> {
    if raw.len() < 12 || &raw[0..4] != RESCUE_FRAME_MAGIC {
        return Err("invalid rescue stream frame header".into());
    }
    let seq = u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]);
    let len = u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]) as usize;
    12usize
        .checked_add(len)
        .and_then(|end| raw.get(12..end))
        .map(|slice| (seq, slice))
        .ok_or_else(|| "truncated rescue stream frame".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rescue_stream_enforces_auth_and_roundtrips_frames() {
        let cfg = RescueAuthConfig {
            paired_pubkeys_hex: vec!["ab".repeat(32)],
            allow_loopback_bearer: true,
        };
        assert!(cfg.authorize(Some(&"AB".repeat(32)), false));
        assert!(cfg.authorize(None, true));
        assert!(!cfg.authorize(Some(&"cd".repeat(32)), false));
        assert!(!cfg.authorize(None, false));

        let framed = frame_display_list(7, b"DL_BYTES");
        let (seq, body) = parse_display_list_frame(&framed).unwrap();
        assert_eq!(seq, 7);
        assert_eq!(body, b"DL_BYTES");

        let mut overflow = Vec::new();
        overflow.extend_from_slice(RESCUE_FRAME_MAGIC);
        overflow.extend_from_slice(&1u32.to_le_bytes());
        overflow.extend_from_slice(&u32::MAX.to_le_bytes());
        assert!(parse_display_list_frame(&overflow).is_err());
    }

    #[test]
    fn rescue_stream_verifies_ed25519_signed_challenges() {
        use ed25519_dalek::{Signer, SigningKey};

        let sk = SigningKey::from_bytes(&[0x42u8; 32]);
        let pk_hex = hex::encode(sk.verifying_key().to_bytes());
        let other_sk = SigningKey::from_bytes(&[0x99u8; 32]);
        let other_pk_hex = hex::encode(other_sk.verifying_key().to_bytes());

        let cfg = RescueAuthConfig {
            paired_pubkeys_hex: vec![pk_hex.to_ascii_uppercase()],
            allow_loopback_bearer: false,
        };

        let challenge = b"aura-rescue-nonce-0123456789abcdef";
        let sig_hex = hex::encode(sk.sign(challenge).to_bytes());
        let wrong_sig_hex = hex::encode(other_sk.sign(challenge).to_bytes());

        // Valid paired key + strict signature over exact challenge
        assert!(cfg.authorize_signed_challenge(&pk_hex, challenge, &sig_hex));
        // Tampered challenge
        assert!(!cfg.authorize_signed_challenge(&pk_hex, b"aura-rescue-nonce-tampered", &sig_hex));
        // Empty challenge rejected
        assert!(!cfg.authorize_signed_challenge(&pk_hex, b"", &sig_hex));
        // Wrong (unpaired) key even with valid self-signature
        let other_sig_hex = hex::encode(other_sk.sign(challenge).to_bytes());
        assert!(!cfg.authorize_signed_challenge(&other_pk_hex, challenge, &other_sig_hex));
        // Invalid signature for paired key
        assert!(!cfg.authorize_signed_challenge(&pk_hex, challenge, &wrong_sig_hex));
        // Malformed hex / wrong length
        assert!(!cfg.authorize_signed_challenge(&pk_hex, challenge, "not-hex"));
        assert!(!cfg.authorize_signed_challenge(&pk_hex, challenge, &"00".repeat(63)));
    }
}
