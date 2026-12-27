//! Encrypted AURA Vault keystore (`vault-keys.enc`) using `Argon2id` + `XChaCha20-Poly1305`.

#[cfg(feature = "full")]
use std::path::Path;

use argon2::{Algorithm, Argon2, Params, Version};
use aura_su::ZeroizingSecret;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{AvbError, AvbResult};

pub const VAULT_KEYS_PATH: &str = "/data/adb/aura/vault-keys.enc";
pub const VAULT_MAGIC: &[u8; 8] = b"AURAVLT1";
const HEADER_LEN: usize = 8 + 4 + 4 + 4 + 16 + 24; // 60 bytes

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultArgon2Params {
    pub mem_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
}

impl Default for VaultArgon2Params {
    fn default() -> Self {
        Self {
            mem_kib: 64 * 1024,
            iterations: 3,
            parallelism: 1,
        }
    }
}

impl VaultArgon2Params {
    pub const fn fast_for_tests() -> Self {
        Self {
            mem_kib: 1024,
            iterations: 1,
            parallelism: 1,
        }
    }
}

/// Serialized key bundle persisted strictly encrypted inside `/data/adb/aura/vault-keys.enc` (`0600`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultKeyBundle {
    pub avb_pkcs8_der_b64: String,
    pub ota_pkcs8_der_b64: String,
    pub pkmd_sha256: String,
    pub key_bits: u32,
    pub created_epoch_s: u64,
    pub zero_key_on_device: bool,
}

fn derive_vault_key(
    passphrase: &ZeroizingSecret,
    salt: &[u8; 16],
    params: VaultArgon2Params,
) -> AvbResult<[u8; 32]> {
    let p = Params::new(
        params.mem_kib,
        params.iterations,
        params.parallelism,
        Some(32),
    )
    .map_err(|e| AvbError::Vault(format!("invalid Argon2id params: {e}")))?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, p);
    let mut key = [0u8; 32];
    argon
        .hash_password_into(passphrase.as_bytes_slice(), salt, &mut key)
        .map_err(|e| AvbError::Vault(format!("Argon2id KDF failed: {e}")))?;
    Ok(key)
}

fn build_header(params: VaultArgon2Params, salt: &[u8; 16], nonce: &[u8; 24]) -> [u8; HEADER_LEN] {
    let mut hdr = [0u8; HEADER_LEN];
    hdr[0..8].copy_from_slice(VAULT_MAGIC);
    hdr[8..12].copy_from_slice(&params.mem_kib.to_le_bytes());
    hdr[12..16].copy_from_slice(&params.iterations.to_le_bytes());
    hdr[16..20].copy_from_slice(&params.parallelism.to_le_bytes());
    hdr[20..36].copy_from_slice(salt);
    hdr[36..60].copy_from_slice(nonce);
    hdr
}

/// Encrypts a [`VaultKeyBundle`] using `Argon2id` + `XChaCha20-Poly1305` (header bound as AAD).
pub fn encrypt_vault_bundle(
    bundle: &VaultKeyBundle,
    passphrase: &ZeroizingSecret,
    salt: [u8; 16],
    nonce: [u8; 24],
    params: VaultArgon2Params,
) -> AvbResult<Vec<u8>> {
    let plain = serde_json::to_vec(bundle)
        .map_err(|e| AvbError::Vault(format!("serialize vault bundle: {e}")))?;
    let mut key = derive_vault_key(passphrase, &salt, params)?;
    let cipher = XChaCha20Poly1305::new((&key).into());
    key.fill(0);

    let hdr = build_header(params, &salt, &nonce);
    let aad = Sha256::digest(hdr);
    let ct = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: &plain,
                aad: aad.as_slice(),
            },
        )
        .map_err(|_| AvbError::Vault("XChaCha20-Poly1305 encrypt failed".into()))?;

    let mut out = Vec::with_capacity(HEADER_LEN + ct.len());
    out.extend_from_slice(&hdr);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Encrypts a [`VaultKeyBundle`] using OS CSPRNG salt (16 bytes) and XChaCha20 nonce (24 bytes).
#[cfg(feature = "full")]
pub fn encrypt_vault_bundle_random(
    bundle: &VaultKeyBundle,
    passphrase: &ZeroizingSecret,
    params: VaultArgon2Params,
) -> AvbResult<Vec<u8>> {
    let mut salt = [0u8; 16];
    let mut nonce = [0u8; 24];
    getrandom::fill(&mut salt).map_err(|e| AvbError::Vault(format!("CSPRNG salt failed: {e}")))?;
    getrandom::fill(&mut nonce)
        .map_err(|e| AvbError::Vault(format!("CSPRNG nonce failed: {e}")))?;
    encrypt_vault_bundle(bundle, passphrase, salt, nonce, params)
}

/// Decrypts and authenticates an `AURAVLT1` encrypted vault keystore blob.
pub fn decrypt_vault_bundle(
    bytes: &[u8],
    passphrase: &ZeroizingSecret,
) -> AvbResult<VaultKeyBundle> {
    if bytes.len() <= HEADER_LEN + 16 {
        return Err(AvbError::Vault("vault blob truncated".into()));
    }
    let hdr = &bytes[..HEADER_LEN];
    if &hdr[0..8] != VAULT_MAGIC {
        return Err(AvbError::Vault("invalid AURAVLT1 magic header".into()));
    }
    let mem_kib = u32::from_le_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]);
    let iterations = u32::from_le_bytes([hdr[12], hdr[13], hdr[14], hdr[15]]);
    let parallelism = u32::from_le_bytes([hdr[16], hdr[17], hdr[18], hdr[19]]);
    let mut salt = [0u8; 16];
    salt.copy_from_slice(&hdr[20..36]);
    let mut nonce = [0u8; 24];
    nonce.copy_from_slice(&hdr[36..60]);
    let params = VaultArgon2Params {
        mem_kib,
        iterations,
        parallelism,
    };

    let mut key = derive_vault_key(passphrase, &salt, params)?;
    let cipher = XChaCha20Poly1305::new((&key).into());
    key.fill(0);

    let aad = Sha256::digest(hdr);
    let plain = cipher
        .decrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: &bytes[HEADER_LEN..],
                aad: aad.as_slice(),
            },
        )
        .map_err(|_| AvbError::Vault("wrong passphrase or tampered vault-keys.enc".into()))?;
    serde_json::from_slice(&plain)
        .map_err(|e| AvbError::Vault(format!("invalid vault JSON payload: {e}")))
}

/// Atomically persists encrypted vault bytes with strict `0600` permissions.
#[cfg(feature = "full")]
pub fn save_vault_file_atomic(
    sys: &dyn aura_su::FsOps,
    path: &Path,
    encrypted: &[u8],
) -> AvbResult<()> {
    aura_su::write_file_atomic(sys, path, encrypted, 0o600).map_err(|e| AvbError::Io(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vault_bundle_encrypts_decrypts_and_rejects_wrong_pass_or_tamper() {
        let bundle = VaultKeyBundle {
            avb_pkcs8_der_b64: "QVZCX0tFWQ==".into(),
            ota_pkcs8_der_b64: "T1RBX0tFWQ==".into(),
            pkmd_sha256: "aa".repeat(32),
            key_bits: 4096,
            created_epoch_s: 1_760_000_000,
            zero_key_on_device: false,
        };
        let pw = ZeroizingSecret::from_string("VaultPass#2026".into());
        let enc = encrypt_vault_bundle(
            &bundle,
            &pw,
            [0x11u8; 16],
            [0x22u8; 24],
            VaultArgon2Params::fast_for_tests(),
        )
        .unwrap();
        let dec = decrypt_vault_bundle(&enc, &pw).unwrap();
        assert_eq!(dec, bundle);

        let wrong_pw = ZeroizingSecret::from_string("WrongPass".into());
        assert!(decrypt_vault_bundle(&enc, &wrong_pw).is_err());

        let mut tampered_ct = enc.clone();
        tampered_ct[HEADER_LEN + 5] ^= 0x01;
        assert!(decrypt_vault_bundle(&tampered_ct, &pw).is_err());

        let mut tampered_hdr = enc;
        tampered_hdr[22] ^= 0x01;
        assert!(decrypt_vault_bundle(&tampered_hdr, &pw).is_err());
    }
}
