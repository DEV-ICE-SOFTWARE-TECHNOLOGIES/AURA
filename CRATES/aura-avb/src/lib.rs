//! OS-free Pure-Rust AVB2 & AURA Vault engine (`#![forbid(unsafe_code)]`, `wasm32`-ready).
//!
//! Provides:
//! - Deterministic/random RSA-4096 / RSA-2048 keypairs (`key`)
//! - Official AOSP `AvbRSAPublicKeyHeader` / `pkmd.bin` Montgomery encoder/decoder (`pkmd`)
//! - `AVB0` VBMeta parser & rebuilder enforcing strict `flags = 0` (`vbmeta`)
//! - Signed `AVBf` footer builder implementing `aura_su::AvbFooterHook` (`footer`)
//! - End-to-end lock-set trust-chain verifier (`verify`)
//! - Encrypted `vault-keys.enc` (`Argon2id` + `XChaCha20-Poly1305`) (`vault`)
//! - Self-signed X.509 v3 OTA cert, `otacerts.zip`, and whole-file OTA ZIP signer (`ota_sign`)
//! - On-device Auto-OTA pipeline, `otacerts` VFS rule & `127.0.0.1` loopback HTTP Range server (`ota_pipeline`)

#![forbid(unsafe_code)]

use thiserror::Error;

pub mod footer;
pub mod handoff;
pub mod key;
pub mod ota_pipeline;
pub mod ota_sign;
pub mod pkmd;
pub mod sign;
pub mod state;
pub mod vault;
pub mod vbmeta;
pub mod verify;

/// Typed errors across all `aura-avb` operations.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum AvbError {
    #[error("unsupported RSA key size {0} bits (expected 2048 or 4096)")]
    UnsupportedKeyBits(usize),
    #[error("unsupported AVB algorithm type {0}")]
    UnsupportedAlgorithm(u32),
    #[error("invalid AVB magic or truncated structure: {0}")]
    InvalidFormat(String),
    #[error("cryptographic operation failed: {0}")]
    Crypto(String),
    #[error("AVB verification disable forbidden: vbmeta flags must remain 0 (got {0:#x})")]
    VerificationDisableForbidden(u32),
    #[error("signature or hash verification failed: {0}")]
    VerificationFailed(String),
    #[error("partition `{0}` not found in vbmeta descriptors")]
    PartitionNotFound(String),
    #[error("buffer too small: need {need} bytes, limit is {limit} bytes")]
    SizeLimitExceeded { need: usize, limit: usize },
    #[error("vault encryption/decryption error: {0}")]
    Vault(String),
    #[error("Virtual-A/B merge is still in progress; refusing OTA resign until merge completes")]
    VabMergeInProgress,
    #[error("I/O error: {0}")]
    Io(String),
}

pub type AvbResult<T> = Result<T, AvbError>;

pub use footer::{
    AVB_FOOTER_MAGIC, AVB_FOOTER_SIZE, ParsedAvbFooter, SignedAvbFooterHook,
    append_signed_avb_hash_footer, parse_avb_footer,
};
pub use handoff::{
    HandoffVerificationSummary, VAULT_HANDOFF_SCHEMA_VERSION, VaultHandoffManifest, VerifiedHandoff,
};
pub use key::{AvbAlgorithm, AvbKeyPair, SeededCtrRng};
pub use ota_pipeline::{
    AutoOtaPlan, InactiveSlotResignReport, InactiveSlotResignRequest, OTACERTS_BACKING_PATH,
    OTACERTS_TARGET_PATH, OtaResignMode, build_otacerts_vfs_rule, plan_auto_ota_resign,
    resign_inactive_slot_images,
};
#[cfg(feature = "full")]
pub use ota_pipeline::{LoopbackOtaServer, resign_inactive_slot_for_ota};
pub use ota_sign::{
    OtaZipVerifyReport, build_otacerts_zip, build_self_signed_ota_x509_der,
    sign_whole_file_ota_zip, verify_whole_file_ota_zip,
};
pub use pkmd::{DecodedPkmd, compute_n0inv, compute_rr, decode_pkmd, encode_pkmd};
pub use sign::{
    AvbImageInspection, AvbImageKind, PIXEL_INIT_BOOT_MAX_BYTES, inspect_avb_image,
    resign_vbmeta_for_init_boot, sign_partition_hash, strip_avb_footer_if_present,
};
#[cfg(feature = "full")]
pub use state::{
    DryRunFlashRequest, execute_dry_run_flash, execute_dry_run_restore, execute_prelock_check,
    load_vault_state, restore_encrypted_vault_bundle, save_vault_state_atomic,
};
pub use state::{
    VAULT_BACKUP_DIR, VAULT_PKMD_PATH, VAULT_STATE_PATH, VaultBackupRecord, VaultPersistedState,
    VaultPrelockCheckDetail, VaultSetupStage, apply_boot_digest_check, evaluate_prelock_check,
};
pub use vault::{
    VAULT_KEYS_PATH, VAULT_MAGIC, VaultArgon2Params, VaultKeyBundle, decrypt_vault_bundle,
    encrypt_vault_bundle,
};
#[cfg(feature = "full")]
pub use vault::{encrypt_vault_bundle_random, save_vault_file_atomic};
pub use vbmeta::{
    AVB_DESC_TAG_CHAIN_PARTITION, AVB_DESC_TAG_HASH, AVB_DESC_TAG_HASHTREE,
    AVB_DESC_TAG_KERNEL_CMDLINE, AVB_DESC_TAG_PROPERTY, AVB_HEADER_SIZE, AVB_MAGIC, AvbDescriptor,
    ChainPartitionDescriptor, HashDescriptor, HashtreeDescriptor, KernelCmdlineDescriptor,
    ParsedVbMeta, PropertyDescriptor, VbMetaBuildOptions, VbMetaHeader, build_signed_vbmeta,
    parse_vbmeta, rebuild_vbmeta_updating_partition,
};
pub use verify::{
    ChainVerificationReport, VerificationCheck, check_vbmeta_boot_digests, verify_lock_set,
    verify_lock_set_with_budget, verify_partition_footer, verify_vbmeta_signature,
};
