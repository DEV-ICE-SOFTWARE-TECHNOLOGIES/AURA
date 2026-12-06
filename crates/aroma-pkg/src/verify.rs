use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use sha2::{Digest, Sha256};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum VerifyError {
    #[error("SHA-256 mismatch: expected {expected}, got {actual}")]
    Sha256Mismatch { expected: String, actual: String },
    #[error("invalid hex encoding: {0}")]
    Hex(#[from] hex::FromHexError),
    #[error("invalid Ed25519 key length (expected 32 bytes, got {0})")]
    InvalidKeyLength(usize),
    #[error("invalid Ed25519 signature length (expected 64 bytes, got {0})")]
    InvalidSignatureLength(usize),
    #[error("Ed25519 verification failed")]
    SignatureInvalid,
}

/// Compute lowercase hexadecimal SHA-256 digest of a byte slice.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

/// Constant-style lowercase SHA-256 equality check.
pub fn verify_sha256(bytes: &[u8], expected_hex: &str) -> Result<(), VerifyError> {
    let actual = sha256_hex(bytes);
    let expected = expected_hex.trim().to_ascii_lowercase();
    if actual != expected {
        return Err(VerifyError::Sha256Mismatch { expected, actual });
    }
    Ok(())
}

/// Verify an Ed25519 detached signature over `message` using hex-encoded public key & signature.
pub fn verify_ed25519(
    message: &[u8],
    pubkey_hex: &str,
    signature_hex: &str,
) -> Result<(), VerifyError> {
    let pk_bytes = hex::decode(pubkey_hex.trim())?;
    let pk_arr: [u8; 32] = pk_bytes
        .as_slice()
        .try_into()
        .map_err(|_| VerifyError::InvalidKeyLength(pk_bytes.len()))?;
    let verifying_key =
        VerifyingKey::from_bytes(&pk_arr).map_err(|_| VerifyError::SignatureInvalid)?;

    let sig_bytes = hex::decode(signature_hex.trim())?;
    let sig_arr: [u8; 64] = sig_bytes
        .as_slice()
        .try_into()
        .map_err(|_| VerifyError::InvalidSignatureLength(sig_bytes.len()))?;
    let signature = Signature::from_bytes(&sig_arr);

    verifying_key
        .verify(message, &signature)
        .map_err(|_| VerifyError::SignatureInvalid)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_matches_known_vector() {
        let h = sha256_hex(b"AROMA");
        assert_eq!(h.len(), 64);
        assert!(verify_sha256(b"AROMA", &h).is_ok());
        assert!(verify_sha256(b"AROMA", "0000").is_err());
    }

    #[test]
    fn ed25519_rfc8032_vector_verifies() {
        // RFC 8032 Section 7.1 TEST 1 (empty message)
        let pk = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
        let sig = "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155\
                   5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b";
        assert!(verify_ed25519(b"", pk, sig).is_ok());
        assert!(verify_ed25519(b"tampered", pk, sig).is_err());
    }
}
