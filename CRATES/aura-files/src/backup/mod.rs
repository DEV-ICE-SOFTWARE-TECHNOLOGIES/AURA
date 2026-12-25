//! OS-free AURA Cloud Backup core (`#![forbid(unsafe_code)]`, `wasm32`-compatible).
//!
//! Includes:
//! - Auto-naming, presets & junk-exclude planner (`planner`)
//! - `aura-backup-manifest.toml` & atomic checkpoint journal (`manifest`)
//! - Pure-Rust chunked `XChaCha20-Poly1305` + `Argon2id` encryption (`crypto`)
//! - Zero-scratch POSIX `ustar` + `lz4_flex`/`flate2` hybrid streaming (`hybrid`)
//! - „Safe to Unlock“ verification gate (`verify`)
//! - Path-traversal-guarded streaming restore (`restore`)

#![forbid(unsafe_code)]

pub mod crypto;
pub mod hybrid;
pub mod manifest;
pub mod planner;
pub mod restore;
pub mod verify;

pub use crypto::{
    AURA_ENC_CHUNK_BYTES, AURA_ENC_MAGIC, Argon2Params, EncryptingReader, decrypt_stream_chunked,
    derive_key_argon2id, encrypt_stream_chunked,
};
pub use hybrid::{
    BundleInputItem, BundleStreamResult, ExtractedMember, StreamingTarBundleReader,
    extract_tar_bundle_streaming, validate_safe_rel_path,
};
pub use manifest::{
    ActiveResumableUpload, BACKUP_MANIFEST_FILENAME, BACKUP_MANIFEST_SCHEMA_VERSION,
    BACKUP_MANIFEST_SHA256_FILENAME, BACKUP_STATE_PATH, BackupCheckpoint, BackupManifest,
    ManifestAppEntry, ManifestBundle, ManifestBundleMember, ManifestObject, load_checkpoint,
    save_checkpoint_atomic,
};
pub use planner::{
    BackupMode, BackupNameDecision, BackupPlan, BackupPreset, BundlePlan, CompressionAlgo,
    DEFAULT_BUNDLE_TARGET_BYTES, DEFAULT_EXCLUDE_PATTERNS, DEFAULT_HYBRID_THRESHOLD_BYTES,
    SourceCategory, SourceFileEntry, compute_backup_name, is_excluded, plan_backup,
    sanitize_device_codename,
};
pub use restore::{
    DiscoveredBackup, MockRestoreSink, RestoreOptions, RestoreReport, RestoreSink,
    check_restore_preflight, discover_backups, restore_backup,
};
pub use verify::{VerifyEntryError, VerifyReport, verify_and_commit_manifest};
