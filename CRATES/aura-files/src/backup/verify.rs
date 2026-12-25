//! Phase 5 „Safe to Unlock“ Verification Gate.
//!
//! Verifies every `remote_id`, file size, and `md5Checksum` against Google Drive before
//! committing `aura-backup-manifest.toml` + `.sha256` with `verified_safe_to_unlock = true`.

#![forbid(unsafe_code)]

use std::io::Cursor;

use serde::{Deserialize, Serialize};

use crate::backup::manifest::{
    BACKUP_MANIFEST_FILENAME, BACKUP_MANIFEST_SHA256_FILENAME, BackupManifest,
};
use crate::remote::gdrive::GDriveProvider;
use crate::remote::http::CloudHttpTransport;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifyEntryError {
    pub key: String,
    pub remote_id: String,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifyReport {
    pub backup_name: String,
    pub checked_objects: usize,
    pub checked_bundles: usize,
    pub checked_appdata: usize,
    pub errors: Vec<VerifyEntryError>,
    pub verified_safe_to_unlock: bool,
    pub manifest_remote_id: Option<String>,
    pub manifest_sha256: Option<String>,
}

/// Verify EVERY object in `manifest` against live Drive metadata.
/// Only commits `aura-backup-manifest.toml` (`verified_safe_to_unlock = true`) + `.sha256`
/// when zero verification errors occur.
pub fn verify_and_commit_manifest<T: CloudHttpTransport>(
    drive: &GDriveProvider<T>,
    root_folder_id: &str,
    manifest: &mut BackupManifest,
) -> Result<VerifyReport, String> {
    let mut errors = Vec::new();
    let mut checked_objects = 0usize;
    let mut checked_bundles = 0usize;
    let mut checked_appdata = 0usize;

    let check_obj = |key: String,
                     remote_id: &str,
                     expected_size: u64,
                     expected_md5: &str,
                     errs: &mut Vec<VerifyEntryError>| {
        match drive.get_metadata(remote_id) {
            Ok(meta) => {
                if meta.size_bytes() != expected_size {
                    errs.push(VerifyEntryError {
                        key: key.clone(),
                        remote_id: remote_id.into(),
                        reason: format!(
                            "size mismatch: expected {expected_size}, remote {}",
                            meta.size_bytes()
                        ),
                    });
                } else if let Some(remote_md5) = &meta.md5_checksum
                    && !expected_md5.is_empty()
                    && !remote_md5.eq_ignore_ascii_case(expected_md5)
                {
                    errs.push(VerifyEntryError {
                        key,
                        remote_id: remote_id.into(),
                        reason: format!(
                            "md5 mismatch: expected {expected_md5}, remote {remote_md5}"
                        ),
                    });
                }
            }
            Err(e) => {
                errs.push(VerifyEntryError {
                    key,
                    remote_id: remote_id.into(),
                    reason: format!("remote lookup failed: {e}"),
                });
            }
        }
    };

    for obj in &manifest.meta {
        checked_objects += 1;
        check_obj(
            format!("meta/{}", obj.rel_path),
            &obj.remote_id,
            obj.size_bytes,
            &obj.md5_hex,
            &mut errors,
        );
    }
    for obj in &manifest.files {
        checked_objects += 1;
        check_obj(
            format!("files/{}", obj.rel_path),
            &obj.remote_id,
            obj.size_bytes,
            &obj.md5_hex,
            &mut errors,
        );
    }
    for b in &manifest.bundles {
        checked_bundles += 1;
        check_obj(
            format!("bundles/{}", b.bundle_name),
            &b.remote_id,
            b.compressed_bytes,
            &b.md5_hex,
            &mut errors,
        );
    }
    for app in &manifest.appdata {
        if let Some(ref rid) = app.data_remote_id {
            checked_appdata += 1;
            check_obj(
                format!("appdata/{}.tar", app.package_name),
                rid,
                app.size_bytes,
                &app.md5_hex,
                &mut errors,
            );
        }
    }

    if !errors.is_empty() {
        manifest.verified_safe_to_unlock = false;
        return Ok(VerifyReport {
            backup_name: manifest.backup_name.clone(),
            checked_objects,
            checked_bundles,
            checked_appdata,
            errors,
            verified_safe_to_unlock: false,
            manifest_remote_id: None,
            manifest_sha256: None,
        });
    }

    manifest.verified_safe_to_unlock = true;
    let toml_text = manifest.to_toml()?;
    let toml_bytes = toml_text.as_bytes();
    let sidecar = BackupManifest::sidecar_sha256_text(toml_bytes);
    let sha_hex = aura_pkg::sha256_hex(toml_bytes);

    let (m_meta, _) = drive
        .resumable_upload(
            root_folder_id,
            BACKUP_MANIFEST_FILENAME,
            "application/toml",
            Some(toml_bytes.len() as u64),
            None,
            &mut Cursor::new(toml_bytes),
            |_, _| {},
        )
        .map_err(|e| format!("upload manifest: {e}"))?;

    drive
        .resumable_upload(
            root_folder_id,
            BACKUP_MANIFEST_SHA256_FILENAME,
            "text/plain",
            Some(sidecar.len() as u64),
            None,
            &mut Cursor::new(sidecar.as_bytes()),
            |_, _| {},
        )
        .map_err(|e| format!("upload manifest sidecar: {e}"))?;

    Ok(VerifyReport {
        backup_name: manifest.backup_name.clone(),
        checked_objects,
        checked_bundles,
        checked_appdata,
        errors,
        verified_safe_to_unlock: true,
        manifest_remote_id: Some(m_meta.id),
        manifest_sha256: Some(sha_hex),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    use aura_su::ZeroizingSecret;

    use crate::backup::manifest::{BACKUP_MANIFEST_SCHEMA_VERSION, ManifestObject};
    use crate::backup::planner::{BackupMode, BackupPreset, CompressionAlgo};
    use crate::remote::gdrive::{MockGDriveTransport, RateLimitPolicy};

    #[test]
    fn verify_gate_commits_only_when_zero_errors() {
        let mock = Arc::new(MockGDriveTransport::new());
        let drive = GDriveProvider::new(
            "primary",
            ZeroizingSecret::from_string("ya29.test".into()),
            mock.clone(),
        )
        .with_policy(RateLimitPolicy::for_tests());

        let root = drive.ensure_folder("root", "MYRON-BACKUP-261220").unwrap();
        let data = b"aura dna snapshot".to_vec();
        let (meta, md5) = drive
            .resumable_upload(
                &root,
                "aura-state.lock.toml",
                "application/toml",
                Some(data.len() as u64),
                None,
                &mut Cursor::new(&data),
                |_, _| {},
            )
            .unwrap();

        let mut manifest = BackupManifest {
            schema_version: BACKUP_MANIFEST_SCHEMA_VERSION,
            backup_name: "MYRON-BACKUP-261220".into(),
            device_codename: "MYRON".into(),
            created_epoch_s: 1_766_220_000,
            preset: BackupPreset::PreUnlockEssentials,
            mode: BackupMode::Hybrid,
            compression: CompressionAlgo::Lz4,
            encrypted: false,
            verified_safe_to_unlock: false,
            total_source_bytes: data.len() as u64,
            total_uploaded_bytes: data.len() as u64,
            meta: vec![ManifestObject {
                rel_path: "aura-state.lock.toml".into(),
                remote_id: meta.id.clone(),
                size_bytes: data.len() as u64,
                md5_hex: md5,
                sha256_hex: aura_pkg::sha256_hex(&data),
            }],
            files: vec![],
            bundles: vec![],
            appdata: vec![],
        };

        // Tamper MD5 -> gate MUST refuse to set verified_safe_to_unlock!
        mock.tamper_remote_md5(&meta.id, "00000000000000000000000000000000");
        let failed = verify_and_commit_manifest(&drive, &root, &mut manifest).unwrap();
        assert!(!failed.verified_safe_to_unlock);
        assert_eq!(failed.errors.len(), 1);
        assert!(failed.manifest_remote_id.is_none());

        // Fix MD5 -> gate commits manifest + .sha256 sidecar!
        let good_md5 = manifest.meta[0].md5_hex.clone();
        mock.tamper_remote_md5(&meta.id, &good_md5);
        let ok = verify_and_commit_manifest(&drive, &root, &mut manifest).unwrap();
        assert!(ok.verified_safe_to_unlock);
        assert!(manifest.verified_safe_to_unlock);
        assert!(ok.manifest_remote_id.is_some());
        assert!(ok.manifest_sha256.is_some());
    }
}
