//! Pure-Rust RSA-4096 / RSA-2048 keypair management & deterministic seeded CSPRNG for WASM.

use core::convert::Infallible;

use aura_su::ZeroizingSecret;
use base64::Engine;
use rsa::pkcs1v15::{Signature, SigningKey, VerifyingKey};
use rsa::pkcs8::{DecodePrivateKey, EncodePrivateKey};
use rsa::rand_core::{TryCryptoRng, TryRng};
use rsa::sha2::{Sha256 as RsaSha256, Sha512 as RsaSha512};
use rsa::signature::{SignatureEncoding, Signer, Verifier};
use rsa::traits::PublicKeyParts;
use rsa::{PrivateKey, PublicKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::pkmd::encode_pkmd;
use crate::{AvbError, AvbResult};

/// Official AOSP `AvbAlgorithmType` enum values supported by AURA Vault.
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AvbAlgorithm {
    None = 0,
    Sha256Rsa2048 = 1,
    #[default]
    Sha256Rsa4096 = 2,
    Sha512Rsa4096 = 5,
}

impl AvbAlgorithm {
    pub const fn from_u32(val: u32) -> Option<Self> {
        match val {
            0 => Some(Self::None),
            1 => Some(Self::Sha256Rsa2048),
            2 => Some(Self::Sha256Rsa4096),
            5 => Some(Self::Sha512Rsa4096),
            _ => None,
        }
    }

    pub const fn as_u32(self) -> u32 {
        self as u32
    }

    pub const fn hash_len(self) -> usize {
        match self {
            Self::None => 0,
            Self::Sha256Rsa2048 | Self::Sha256Rsa4096 => 32,
            Self::Sha512Rsa4096 => 64,
        }
    }

    pub const fn signature_len(self) -> usize {
        match self {
            Self::None => 0,
            Self::Sha256Rsa2048 => 256,
            Self::Sha256Rsa4096 | Self::Sha512Rsa4096 => 512,
        }
    }

    pub const fn key_bits(self) -> usize {
        match self {
            Self::None => 0,
            Self::Sha256Rsa2048 => 2048,
            Self::Sha256Rsa4096 | Self::Sha512Rsa4096 => 4096,
        }
    }

    pub const fn default_for_bits(bits: usize) -> Option<Self> {
        match bits {
            2048 => Some(Self::Sha256Rsa2048),
            4096 => Some(Self::Sha256Rsa4096),
            _ => None,
        }
    }
}

/// Deterministic SHA-256 counter RNG (zero OS / WASM imports).
///
/// Suitable for reproducible WASM demos and seeded key generation when entropy is supplied
/// explicitly from the caller (`getrandom` on native OS builds).
pub struct SeededCtrRng {
    seed: [u8; 32],
    counter: u64,
    buffer: [u8; 32],
    pos: usize,
}

impl SeededCtrRng {
    pub fn from_seed(seed: [u8; 32]) -> Self {
        Self {
            seed,
            counter: 0,
            buffer: [0u8; 32],
            pos: 32,
        }
    }

    fn refill(&mut self) {
        let mut h = Sha256::new();
        h.update(b"AURA-AVB-CTR-RNG\0");
        h.update(self.seed);
        h.update(self.counter.to_le_bytes());
        self.buffer.copy_from_slice(&h.finalize());
        self.counter = self.counter.wrapping_add(1);
        self.pos = 0;
    }
}

impl TryRng for SeededCtrRng {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut b = [0u8; 4];
        self.try_fill_bytes(&mut b)?;
        Ok(u32::from_le_bytes(b))
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut b = [0u8; 8];
        self.try_fill_bytes(&mut b)?;
        Ok(u64::from_le_bytes(b))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        let mut offset = 0;
        while offset < dst.len() {
            if self.pos >= self.buffer.len() {
                self.refill();
            }
            let avail = self.buffer.len() - self.pos;
            let take = avail.min(dst.len() - offset);
            dst[offset..offset + take].copy_from_slice(&self.buffer[self.pos..self.pos + take]);
            self.pos += take;
            offset += take;
        }
        Ok(())
    }
}

impl TryCryptoRng for SeededCtrRng {}

/// Pure-Rust RSA keypair wrapper keeping serialized private keys in `ZeroizingSecret`.
#[derive(Debug, Clone)]
pub struct AvbKeyPair {
    private: PrivateKey,
    key_bits: usize,
}

impl AvbKeyPair {
    /// Generates an RSA-2048 or RSA-4096 keypair deterministically from a 32-byte seed.
    pub fn generate_with_seed(bits: usize, seed: [u8; 32]) -> AvbResult<Self> {
        if bits != 2048 && bits != 4096 {
            return Err(AvbError::UnsupportedKeyBits(bits));
        }
        let mut rng = SeededCtrRng::from_seed(seed);
        let private = PrivateKey::new(&mut rng, bits)
            .map_err(|e| AvbError::Crypto(format!("RSA-{bits} keygen failed: {e}")))?;
        Ok(Self {
            private,
            key_bits: bits,
        })
    }

    /// Generates an RSA-2048 or RSA-4096 keypair from OS CSPRNG (`getrandom`).
    #[cfg(feature = "full")]
    pub fn generate_random(bits: usize) -> AvbResult<Self> {
        if bits != 2048 && bits != 4096 {
            return Err(AvbError::UnsupportedKeyBits(bits));
        }
        let mut seed = [0u8; 32];
        getrandom::fill(&mut seed).map_err(|e| AvbError::Crypto(format!("CSPRNG failed: {e}")))?;
        let res = Self::generate_with_seed(bits, seed);
        seed.fill(0);
        res
    }

    /// Encodes the private key as PKCS#8 DER inside `ZeroizingSecret`.
    pub fn to_pkcs8_der(&self) -> AvbResult<ZeroizingSecret> {
        let doc = self
            .private
            .to_pkcs8_der()
            .map_err(|e| AvbError::Crypto(format!("PKCS#8 DER encode failed: {e}")))?;
        Ok(ZeroizingSecret::from_bytes(doc.as_bytes().to_vec()))
    }

    /// Decodes a PKCS#8 DER private key from `ZeroizingSecret`.
    pub fn from_pkcs8_der(secret: &ZeroizingSecret) -> AvbResult<Self> {
        let private = PrivateKey::from_pkcs8_der(secret.as_bytes_slice())
            .map_err(|e| AvbError::Crypto(format!("PKCS#8 DER decode failed: {e}")))?;
        let key_bits = private.to_public_key().size() * 8;
        if key_bits != 2048 && key_bits != 4096 {
            return Err(AvbError::UnsupportedKeyBits(key_bits));
        }
        Ok(Self { private, key_bits })
    }

    /// Encodes the private key as PKCS#8 PEM inside `ZeroizingSecret` (64-char base64 lines).
    pub fn to_pkcs8_pem(&self) -> AvbResult<ZeroizingSecret> {
        let der = self.to_pkcs8_der()?;
        let mut b64 = base64::engine::general_purpose::STANDARD.encode(der.as_bytes_slice());
        let mut pem = String::from("-----BEGIN PRIVATE KEY-----\n");
        for chunk in b64.as_bytes().chunks(64) {
            if let Ok(line) = core::str::from_utf8(chunk) {
                pem.push_str(line);
                pem.push('\n');
            }
        }
        pem.push_str("-----END PRIVATE KEY-----\n");
        zeroize_string(&mut b64);
        Ok(ZeroizingSecret::from_string(pem))
    }

    /// Decodes a PKCS#8 private key from either raw DER or PEM bytes inside `ZeroizingSecret`.
    pub fn from_pkcs8_bytes(secret: &ZeroizingSecret) -> AvbResult<Self> {
        let raw = secret.as_bytes_slice();
        if let Ok(text) = core::str::from_utf8(raw)
            && text.contains("-----BEGIN")
        {
            let mut stripped = String::with_capacity(text.len());
            for line in text.lines() {
                let trimmed = line.trim();
                if trimmed.is_empty() || trimmed.starts_with("-----") {
                    continue;
                }
                stripped.push_str(trimmed);
            }
            let der = base64::engine::general_purpose::STANDARD
                .decode(stripped.as_bytes())
                .map_err(|e| AvbError::Crypto(format!("PKCS#8 PEM base64 decode failed: {e}")))?;
            zeroize_string(&mut stripped);
            let der_secret = ZeroizingSecret::from_bytes(der);
            return Self::from_pkcs8_der(&der_secret);
        }
        Self::from_pkcs8_der(secret)
    }

    pub fn public_key(&self) -> PublicKey {
        self.private.to_public_key()
    }

    pub fn key_bits(&self) -> usize {
        self.key_bits
    }

    pub fn default_algorithm(&self) -> AvbAlgorithm {
        if self.key_bits == 4096 {
            AvbAlgorithm::Sha256Rsa4096
        } else {
            AvbAlgorithm::Sha256Rsa2048
        }
    }

    pub fn sign_pkcs1v15_sha256(&self, data: &[u8]) -> AvbResult<Vec<u8>> {
        let sk = SigningKey::<RsaSha256>::new(self.private.clone());
        Ok(sk.sign(data).to_vec())
    }

    pub fn sign_pkcs1v15_sha512(&self, data: &[u8]) -> AvbResult<Vec<u8>> {
        let sk = SigningKey::<RsaSha512>::new(self.private.clone());
        Ok(sk.sign(data).to_vec())
    }

    pub fn verify_pkcs1v15_sha256(pub_key: &PublicKey, data: &[u8], sig: &[u8]) -> AvbResult<()> {
        let vk = VerifyingKey::<RsaSha256>::new(pub_key.clone());
        let sig_obj = Signature::try_from(sig)
            .map_err(|e| AvbError::VerificationFailed(format!("invalid RSA signature: {e}")))?;
        vk.verify(data, &sig_obj).map_err(|e| {
            AvbError::VerificationFailed(format!("RSA SHA-256 signature mismatch: {e}"))
        })
    }

    pub fn verify_pkcs1v15_sha512(pub_key: &PublicKey, data: &[u8], sig: &[u8]) -> AvbResult<()> {
        let vk = VerifyingKey::<RsaSha512>::new(pub_key.clone());
        let sig_obj = Signature::try_from(sig)
            .map_err(|e| AvbError::VerificationFailed(format!("invalid RSA signature: {e}")))?;
        vk.verify(data, &sig_obj).map_err(|e| {
            AvbError::VerificationFailed(format!("RSA SHA-512 signature mismatch: {e}"))
        })
    }

    /// Computes SHA-256 hex digest of the encoded `pkmd.bin` representation.
    pub fn public_key_sha256_fingerprint(&self) -> AvbResult<String> {
        let pkmd = encode_pkmd(&self.public_key())?;
        Ok(aura_pkg::sha256_hex(&pkmd))
    }
}

fn zeroize_string(s: &mut String) {
    let mut bytes = core::mem::take(s).into_bytes();
    bytes.fill(0);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deterministic_rsa2048_roundtrip_and_signatures() {
        let seed = [0x21u8; 32];
        let kp1 = AvbKeyPair::generate_with_seed(2048, seed).unwrap();
        let kp2 = AvbKeyPair::generate_with_seed(2048, seed).unwrap();
        assert_eq!(kp1.key_bits(), 2048);
        assert_eq!(
            kp1.public_key_sha256_fingerprint().unwrap(),
            kp2.public_key_sha256_fingerprint().unwrap()
        );

        let der = kp1.to_pkcs8_der().unwrap();
        let restored = AvbKeyPair::from_pkcs8_der(&der).unwrap();
        let restored_from_der_auto = AvbKeyPair::from_pkcs8_bytes(&der).unwrap();
        assert_eq!(
            restored.public_key_sha256_fingerprint().unwrap(),
            restored_from_der_auto
                .public_key_sha256_fingerprint()
                .unwrap()
        );

        let pem = kp1.to_pkcs8_pem().unwrap();
        assert!(
            core::str::from_utf8(pem.as_bytes_slice())
                .unwrap()
                .starts_with("-----BEGIN PRIVATE KEY-----\n")
        );
        let restored_from_pem = AvbKeyPair::from_pkcs8_bytes(&pem).unwrap();
        assert_eq!(
            kp1.public_key_sha256_fingerprint().unwrap(),
            restored_from_pem.public_key_sha256_fingerprint().unwrap()
        );

        let msg = b"AURA Vault AVB2 deterministic signature test";
        let sig256 = restored.sign_pkcs1v15_sha256(msg).unwrap();
        assert_eq!(sig256.len(), 256);
        AvbKeyPair::verify_pkcs1v15_sha256(&kp1.public_key(), msg, &sig256).unwrap();
        assert!(
            AvbKeyPair::verify_pkcs1v15_sha256(&kp1.public_key(), b"tampered", &sig256).is_err()
        );

        let sig512 = restored.sign_pkcs1v15_sha512(msg).unwrap();
        assert_eq!(sig512.len(), 256);
        AvbKeyPair::verify_pkcs1v15_sha512(&kp1.public_key(), msg, &sig512).unwrap();
    }

    #[test]
    fn unsupported_key_bits_rejected() {
        assert!(matches!(
            AvbKeyPair::generate_with_seed(1024, [0u8; 32]),
            Err(AvbError::UnsupportedKeyBits(1024))
        ));
    }
}
