//! AURA Files — OS-free VFS across 5+1 storage worlds, hybrid zero-scratch Cloud Backup,
//! Google Drive v3 provider, Zero-Trust OAuth2 vault, EROFS/SELinux/FBE guards & viewers.

pub mod backup;
pub mod container;
pub mod erofs_vrw;
pub mod guards;
#[cfg(target_os = "linux")]
pub mod linux_vfs;
pub mod remote;
pub mod transfer;
pub mod uri;
pub mod vfs;

pub use backup::{
    AURA_ENC_CHUNK_BYTES, AURA_ENC_MAGIC, ActiveResumableUpload, Argon2Params,
    BACKUP_MANIFEST_FILENAME, BACKUP_MANIFEST_SCHEMA_VERSION, BACKUP_MANIFEST_SHA256_FILENAME,
    BACKUP_STATE_PATH, BackupCheckpoint, BackupManifest, BackupMode, BackupNameDecision,
    BackupPlan, BackupPreset, BundleInputItem, BundlePlan, BundleStreamResult, CompressionAlgo,
    DEFAULT_BUNDLE_TARGET_BYTES, DEFAULT_EXCLUDE_PATTERNS, DEFAULT_HYBRID_THRESHOLD_BYTES,
    DiscoveredBackup, EncryptingReader, ExtractedMember, ManifestAppEntry, ManifestBundle,
    ManifestBundleMember, ManifestObject, MockRestoreSink, RestoreOptions, RestoreReport,
    RestoreSink, SourceCategory, SourceFileEntry, StreamingTarBundleReader, VerifyEntryError,
    VerifyReport, check_restore_preflight, compute_backup_name, decrypt_stream_chunked,
    derive_key_argon2id, discover_backups, encrypt_stream_chunked, extract_tar_bundle_streaming,
    is_excluded, load_checkpoint, plan_backup, restore_backup, sanitize_device_codename,
    save_checkpoint_atomic, validate_safe_rel_path, verify_and_commit_manifest,
};
pub use container::{
    ContainerEntry, ContainerFormat, ContainerInspection, detect_container_format,
    inspect_container,
};
pub use erofs_vrw::{
    EROFS_VRW_BACKING_DIR, EROFS_VRW_DEFAULT_SELINUX_CTX, ErofsVirtualRwJournal, VirtualRwEntry,
};
pub use guards::{
    ErofsWriteResolution, FbeLockState, FileMetaSnapshot, resolve_erofs_write_options,
    restore_raw_block_device,
};
#[cfg(target_os = "linux")]
pub use linux_vfs::{
    LinuxVfsProvider, read_selinux_xattr, resolve_linux_vfs_path, write_selinux_xattr,
};
#[cfg(feature = "remote-cloud")]
pub use remote::RustlsCloudHttpTransport;
pub use remote::{
    AuraPeerClient, CLOUD_AUTH_PATH, CloudAccountRecord, CloudAuthVault, CloudHttpRequest,
    CloudHttpResponse, CloudHttpTransport, DEFAULT_UPLOAD_CHUNK_BYTES, DRIVE_API_BASE,
    DRIVE_SCOPE_FILE, DRIVE_SCOPE_FULL, DRIVE_UPLOAD_BASE, DeviceCodeResponse, DevicePollOutcome,
    DriveError, DriveFileMeta, GDriveProvider, GOOGLE_AUTH_ENDPOINT, GOOGLE_DEVICE_CODE_ENDPOINT,
    GOOGLE_TOKEN_ENDPOINT, HttpMethod, MockGDriveTransport, OAuthScope, OneTapHttpServer,
    OneTapServerSession, PkcePair, RateLimitPolicy, RemoteProtocol, ServerScope, ViewerKind,
    WebDavClient, build_loopback_auth_url, detect_viewer_kind, exchange_auth_code,
    poll_device_token, probe_tcp_endpoint, refresh_access_token_if_needed, render_ascii_qr_box,
    resolve_client_id, start_device_flow,
};
pub use transfer::{ConflictStrategy, TransferJob, TransferState};
pub use uri::{VfsScheme, VfsUri};
#[cfg(any(test, target_arch = "wasm32"))]
pub use vfs::MockVfsProvider;
pub use vfs::{StorageWorld, VfsEntry, VfsProvider};

#[cfg(test)]
mod tests {
    use super::*;
    use aura_pkg::sha256_hex;

    #[test]
    fn vfs_uri_accepts_all_schemes_and_blocks_traversal() {
        assert!(VfsUri::parse("user://Download/a.zip").is_ok());
        assert!(VfsUri::parse("gdrive://primary/MYRON-BACKUP-261220").is_ok());
        assert!(VfsUri::parse("aura-peer://phone/backup.img").is_ok());
        assert!(VfsUri::parse("archive://mod.zip/../../etc/passwd").is_err());
        assert!(VfsUri::parse("ftp://insecure.example/x").is_err());
    }

    #[test]
    fn mock_vfs_transfer_verify_erofs_and_viewer() {
        let p = MockVfsProvider::demo();
        let u = VfsUri::parse("user://Download/aura-manifest.toml").unwrap();
        let bytes = p.read_bytes(&u).unwrap();
        assert_eq!(
            detect_viewer_kind("aura-manifest.toml", &bytes),
            ViewerKind::Toml
        );
        assert_eq!(
            detect_viewer_kind("db.bin", b"SQLite format 3\0extra"),
            ViewerKind::Sqlite
        );

        let mut job = TransferJob {
            id: "j1".into(),
            src: "user://a".into(),
            dst: "usb://a".into(),
            total_bytes: bytes.len() as u64,
            done_bytes: bytes.len() as u64,
            verify_sha256: true,
            expected_sha256: Some(sha256_hex(&bytes)),
            conflict: ConflictStrategy::Skip,
            state: TransferState::Queued,
        };
        assert!(job.verify_bytes(&bytes));
        assert_eq!(job.state, TransferState::Verified);
        assert!(!job.verify_bytes(b"tampered"));
        assert_eq!(job.state, TransferState::Failed);
        assert_eq!(resolve_erofs_write_options().len(), 2);
        assert_eq!(FbeLockState::FbeLocked.badge(), "FBE LOCKED");
    }

    #[test]
    fn restore_raw_block_device_requires_matching_write_permit() {
        let sys = aura_su::MockSys::new();
        let unlocked = aura_su::LockedBootloaderGuard::probe(
            &aura_su::MockSessionEnv::new()
                .with_cmdline("androidboot.flash.locked=0 androidboot.verifiedbootstate=orange"),
        );
        let wrong = unlocked
            .issue_write_permit(aura_su::ProtectedOperation::BootPartitionWrite)
            .unwrap();
        let right = unlocked
            .issue_write_permit(aura_su::ProtectedOperation::RawBlockDeviceRestore)
            .unwrap();

        assert!(
            restore_raw_block_device(&sys, std::path::Path::new("/dev/block/sda"), b"RAW", &wrong)
                .is_err()
        );
        assert_eq!(
            restore_raw_block_device(&sys, std::path::Path::new("/dev/block/sda"), b"RAW", &right)
                .unwrap(),
            3
        );
    }
}
