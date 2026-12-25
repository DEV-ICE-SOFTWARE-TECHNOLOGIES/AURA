//! Backup manifest schema (`aura-backup-manifest.toml` + `.sha256`) and atomic
//! resumable checkpoint journal (`/data/adb/aura/backup-state.json`).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::path::Path;

use aura_pkg::sha256_hex;
use aura_su::{FsOps, RootResult};
use serde::{Deserialize, Serialize};

use crate::backup::planner::{BackupMode, BackupPreset, CompressionAlgo};

pub const BACKUP_MANIFEST_SCHEMA_VERSION: u32 = 1;
pub const BACKUP_MANIFEST_FILENAME: &str = "aura-backup-manifest.toml";
pub const BACKUP_MANIFEST_SHA256_FILENAME: &str = "aura-backup-manifest.toml.sha256";
pub const BACKUP_STATE_PATH: &str = "/data/adb/aura/backup-state.json";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestObject {
    pub rel_path: String,
    pub remote_id: String,
    pub size_bytes: u64,
    pub md5_hex: String,
    pub sha256_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestBundleMember {
    pub rel_path: String,
    pub size_bytes: u64,
    pub sha256_hex: String,
    pub uid: u32,
    pub gid: u32,
    pub mode: u32,
    #[serde(default)]
    pub selinux_context: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestBundle {
    pub bundle_name: String,
    pub remote_id: String,
    pub compressed_bytes: u64,
    pub md5_hex: String,
    pub sha256_hex: String,
    pub encrypted: bool,
    pub members: Vec<ManifestBundleMember>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestAppEntry {
    pub package_name: String,
    #[serde(default)]
    pub apk_remote_id: Option<String>,
    #[serde(default)]
    pub data_remote_id: Option<String>,
    #[serde(default)]
    pub size_bytes: u64,
    #[serde(default)]
    pub md5_hex: String,
    pub uid: u32,
    pub gid: u32,
    pub mode: u32,
    #[serde(default)]
    pub selinux_context: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupManifest {
    pub schema_version: u32,
    pub backup_name: String,
    pub device_codename: String,
    pub created_epoch_s: u64,
    pub preset: BackupPreset,
    pub mode: BackupMode,
    pub compression: CompressionAlgo,
    pub encrypted: bool,
    /// MUST stay `false` until Phase 5 Verify gate confirms every `remote_id`, size & MD5.
    pub verified_safe_to_unlock: bool,
    pub total_source_bytes: u64,
    pub total_uploaded_bytes: u64,
    #[serde(default)]
    pub meta: Vec<ManifestObject>,
    #[serde(default)]
    pub files: Vec<ManifestObject>,
    #[serde(default)]
    pub bundles: Vec<ManifestBundle>,
    #[serde(default)]
    pub appdata: Vec<ManifestAppEntry>,
}

impl BackupManifest {
    pub fn to_toml(&self) -> Result<String, String> {
        toml::to_string_pretty(self).map_err(|e| format!("serialize backup manifest: {e}"))
    }

    pub fn from_toml(raw: &str) -> Result<Self, String> {
        let m: Self = toml::from_str(raw).map_err(|e| format!("parse backup manifest: {e}"))?;
        if m.schema_version != BACKUP_MANIFEST_SCHEMA_VERSION {
            return Err(format!(
                "unsupported backup manifest schema_version {}",
                m.schema_version
            ));
        }
        Ok(m)
    }

    pub fn sidecar_sha256_text(toml_bytes: &[u8]) -> String {
        format!("{}  {BACKUP_MANIFEST_FILENAME}\n", sha256_hex(toml_bytes))
    }

    pub fn verify_sidecar_sha256(toml_bytes: &[u8], sidecar: &str) -> bool {
        let actual = sha256_hex(toml_bytes);
        sidecar
            .split_whitespace()
            .next()
            .is_some_and(|exp| exp.eq_ignore_ascii_case(&actual))
    }
}

/// Active Google Drive resumable upload session persisted for crash/reboot resume.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActiveResumableUpload {
    pub object_key: String,
    pub upload_uri: String,
    pub confirmed_offset: u64,
    pub total_bytes: u64,
}

/// Atomic checkpoint journal saved at `/data/adb/aura/backup-state.json` (`0600`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct BackupCheckpoint {
    pub backup_name: String,
    pub account: String,
    pub root_folder_id: String,
    #[serde(default)]
    pub completed_keys: BTreeMap<String, ManifestObject>,
    #[serde(default)]
    pub completed_bundles: BTreeMap<String, ManifestBundle>,
    #[serde(default)]
    pub active_upload: Option<ActiveResumableUpload>,
    #[serde(default)]
    pub updated_epoch_s: u64,
}

pub fn load_checkpoint(fs: &dyn FsOps, path: &Path) -> Option<BackupCheckpoint> {
    let raw = fs.read_to_string(path).ok()?;
    serde_json::from_str(&raw).ok()
}

pub fn save_checkpoint_atomic(
    fs: &dyn FsOps,
    path: &Path,
    cp: &BackupCheckpoint,
) -> RootResult<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs.create_dir_all(parent)?;
    }
    let json = serde_json::to_string_pretty(cp)?;
    let tmp = path.with_extension("json.tmp");
    fs.write_string(&tmp, &json)?;
    let _ = fs.set_permissions_mode(&tmp, 0o600);
    let _ = fs.sync_file(&tmp);
    fs.rename_path(&tmp, path)?;
    let _ = fs.set_permissions_mode(path, 0o600);
    let _ = fs.sync_file(path);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use aura_su::MockSys;

    #[test]
    fn manifest_roundtrip_and_sidecar_sha256_verify() {
        let m = BackupManifest {
            schema_version: BACKUP_MANIFEST_SCHEMA_VERSION,
            backup_name: "MYRON-BACKUP-261220".into(),
            device_codename: "MYRON".into(),
            created_epoch_s: 1_766_220_000,
            preset: BackupPreset::PreUnlockEssentials,
            mode: BackupMode::Hybrid,
            compression: CompressionAlgo::Lz4,
            encrypted: false,
            verified_safe_to_unlock: true,
            total_source_bytes: 1024,
            total_uploaded_bytes: 512,
            meta: vec![],
            files: vec![],
            bundles: vec![],
            appdata: vec![],
        };
        let toml = m.to_toml().unwrap();
        let sidecar = BackupManifest::sidecar_sha256_text(toml.as_bytes());
        assert!(BackupManifest::verify_sidecar_sha256(
            toml.as_bytes(),
            &sidecar
        ));
        assert!(!BackupManifest::verify_sidecar_sha256(
            b"tampered",
            &sidecar
        ));
        assert_eq!(BackupManifest::from_toml(&toml).unwrap(), m);
    }

    #[test]
    fn checkpoint_saves_0600_and_loads_cleanly() {
        let sys = MockSys::new();
        let path = Path::new(BACKUP_STATE_PATH);
        let cp = BackupCheckpoint {
            backup_name: "MYRON-BACKUP-261220".into(),
            account: "primary".into(),
            root_folder_id: "fld-1".into(),
            active_upload: Some(ActiveResumableUpload {
                object_key: "files/video.mp4".into(),
                upload_uri: "https://example.invalid/session/123".into(),
                confirmed_offset: 8 * 1024 * 1024,
                total_bytes: 32 * 1024 * 1024,
            }),
            ..BackupCheckpoint::default()
        };
        save_checkpoint_atomic(&sys, path, &cp).unwrap();
        assert_eq!(sys.get_permissions_mode(path).unwrap(), 0o600);
        assert_eq!(load_checkpoint(&sys, path).unwrap(), cp);
    }
}
