//! Phase 5 Post-Unlock Restore engine: auto-discovery, storage pre-flight,
//! zero-scratch streaming restore with strict Path-Traversal/Zip-Slip guard,
//! 1-Tap `AURA DNA` restore, AppData UID/GID/mode/SELinux restore, and MediaStore rescan.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::io::Cursor;

use aura_su::ZeroizingSecret;
use md5::{Digest, Md5};
use serde::{Deserialize, Serialize};

use crate::backup::crypto::decrypt_stream_chunked;
use crate::backup::hybrid::{extract_tar_bundle_streaming, validate_safe_rel_path};
use crate::backup::manifest::{
    BACKUP_MANIFEST_FILENAME, BACKUP_MANIFEST_SHA256_FILENAME, BackupManifest,
};
use crate::guards::FileMetaSnapshot;
use crate::remote::gdrive::GDriveProvider;
use crate::remote::http::CloudHttpTransport;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveredBackup {
    pub folder_id: String,
    pub backup_name: String,
    pub device_codename: String,
    pub created_epoch_s: u64,
    pub verified_safe_to_unlock: bool,
    pub total_source_bytes: u64,
    pub encrypted: bool,
    pub has_dna: bool,
    pub has_appdata: bool,
}

#[derive(Debug, Clone, Default)]
pub struct RestoreOptions {
    pub passphrase: Option<String>,
    pub restore_dna: bool,
    pub restore_appdata: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestoreReport {
    pub backup_name: String,
    pub files_restored: usize,
    pub bundle_members_restored: usize,
    pub dna_restored: bool,
    pub appdata_restored: usize,
    pub mediastore_rescanned: bool,
    pub total_bytes_restored: u64,
}

/// Abstract restore sink implemented for real Android/Linux filesystems and `MockRestoreSink`.
pub trait RestoreSink {
    fn write_file(&mut self, rel_path: &str, data: &[u8]) -> Result<(), String>;
    fn apply_metadata(&mut self, meta: &FileMetaSnapshot) -> Result<(), String>;
    fn apply_dna_lockfile(&mut self, toml_bytes: &[u8]) -> Result<(), String>;
    fn trigger_mediastore_rescan(&mut self) -> Result<(), String>;
}

/// OS-free in-memory restore sink for tests & `aura-wasm` interactive demos.
#[derive(Debug, Default)]
pub struct MockRestoreSink {
    pub files: BTreeMap<String, Vec<u8>>,
    pub metadata: Vec<FileMetaSnapshot>,
    pub dna_toml: Option<String>,
    pub mediastore_rescanned: bool,
}

impl RestoreSink for MockRestoreSink {
    fn write_file(&mut self, rel_path: &str, data: &[u8]) -> Result<(), String> {
        let safe = validate_safe_rel_path(rel_path)?;
        self.files.insert(safe, data.to_vec());
        Ok(())
    }

    fn apply_metadata(&mut self, meta: &FileMetaSnapshot) -> Result<(), String> {
        self.metadata.push(meta.clone());
        Ok(())
    }

    fn apply_dna_lockfile(&mut self, toml_bytes: &[u8]) -> Result<(), String> {
        self.dna_toml = Some(String::from_utf8_lossy(toml_bytes).to_string());
        Ok(())
    }

    fn trigger_mediastore_rescan(&mut self) -> Result<(), String> {
        self.mediastore_rescanned = true;
        Ok(())
    }
}

/// Pre-flight check ensuring target storage has at least `required_bytes + 5%` free space.
pub fn check_restore_preflight(required_bytes: u64, available_bytes: u64) -> Result<(), String> {
    let headroom = required_bytes / 20;
    let needed = required_bytes.saturating_add(headroom);
    if available_bytes < needed {
        return Err(format!(
            "insufficient storage for restore: need {needed} bytes (incl. 5% headroom), available {available_bytes} bytes"
        ));
    }
    Ok(())
}

/// Auto-discover `*-BACKUP-*` folders in `parent_id`, parsing and SHA-256-verifying manifests.
pub fn discover_backups<T: CloudHttpTransport>(
    drive: &GDriveProvider<T>,
    parent_id: &str,
) -> Result<Vec<DiscoveredBackup>, String> {
    let children = drive
        .list_children(parent_id)
        .map_err(|e| format!("list Drive root: {e}"))?;
    let mut found = Vec::new();
    for fld in children {
        if !fld.is_folder() || !fld.name.contains("-BACKUP-") {
            continue;
        }
        let Ok(items) = drive.list_children(&fld.id) else {
            continue;
        };
        let Some(manifest_file) = items.iter().find(|f| f.name == BACKUP_MANIFEST_FILENAME) else {
            continue;
        };
        let Ok(manifest_bytes) = drive.download_bytes(&manifest_file.id) else {
            continue;
        };
        if let Some(sidecar_file) = items
            .iter()
            .find(|f| f.name == BACKUP_MANIFEST_SHA256_FILENAME)
            && let Ok(sidecar_bytes) = drive.download_bytes(&sidecar_file.id)
            && let Ok(sidecar_str) = std::str::from_utf8(&sidecar_bytes)
            && !BackupManifest::verify_sidecar_sha256(&manifest_bytes, sidecar_str)
        {
            continue;
        }
        let Ok(manifest_str) = std::str::from_utf8(&manifest_bytes) else {
            continue;
        };
        let Ok(manifest) = BackupManifest::from_toml(manifest_str) else {
            continue;
        };
        found.push(DiscoveredBackup {
            folder_id: fld.id,
            backup_name: manifest.backup_name,
            device_codename: manifest.device_codename,
            created_epoch_s: manifest.created_epoch_s,
            verified_safe_to_unlock: manifest.verified_safe_to_unlock,
            total_source_bytes: manifest.total_source_bytes,
            encrypted: manifest.encrypted,
            has_dna: manifest
                .meta
                .iter()
                .any(|m| m.rel_path.ends_with("aura-state.lock.toml")),
            has_appdata: !manifest.appdata.is_empty(),
        });
    }
    Ok(found)
}

/// Stream-restore a verified backup from Google Drive into `sink`.
pub fn restore_backup<T: CloudHttpTransport, S: RestoreSink>(
    drive: &GDriveProvider<T>,
    manifest: &BackupManifest,
    sink: &mut S,
    opts: &RestoreOptions,
) -> Result<RestoreReport, String> {
    let pw_secret = opts
        .passphrase
        .as_ref()
        .map(|s| ZeroizingSecret::from_string(s.clone()));
    if manifest.encrypted && pw_secret.is_none() {
        return Err("backup is encrypted — passphrase required for restore".into());
    }

    let mut files_restored = 0usize;
    let mut bundle_members_restored = 0usize;
    let mut dna_restored = false;
    let mut appdata_restored = 0usize;
    let mut total_bytes_restored = 0u64;

    // 1. 1:1 direct files (with strict Zip-Slip / Path-Traversal guard & MD5 verify)
    for f in &manifest.files {
        let safe = validate_safe_rel_path(&f.rel_path)?;
        let raw = drive
            .download_bytes(&f.remote_id)
            .map_err(|e| format!("download '{safe}': {e}"))?;
        let actual_md5 = hex::encode(Md5::digest(&raw));
        if !f.md5_hex.is_empty() && !actual_md5.eq_ignore_ascii_case(&f.md5_hex) {
            return Err(format!("MD5 mismatch while restoring '{safe}'"));
        }
        let plain = if manifest.encrypted {
            let mut out = Vec::new();
            decrypt_stream_chunked(
                &mut Cursor::new(&raw),
                &mut out,
                pw_secret.as_ref().unwrap(),
            )?;
            out
        } else {
            raw
        };
        sink.write_file(&safe, &plain)?;
        total_bytes_restored += plain.len() as u64;
        files_restored += 1;
    }

    // 2. Hybrid bundles (zero-scratch streaming decrypt -> decompress -> untar)
    for b in &manifest.bundles {
        let raw = drive
            .download_bytes(&b.remote_id)
            .map_err(|e| format!("download bundle '{}': {e}", b.bundle_name))?;
        let actual_md5 = hex::encode(Md5::digest(&raw));
        if !b.md5_hex.is_empty() && !actual_md5.eq_ignore_ascii_case(&b.md5_hex) {
            return Err(format!("MD5 mismatch on bundle '{}'", b.bundle_name));
        }
        let pw_opt = if b.encrypted {
            pw_secret.as_ref()
        } else {
            None
        };
        let extracted = extract_tar_bundle_streaming(
            Cursor::new(&raw),
            manifest.compression,
            pw_opt,
            |path, mode, uid, gid, data| {
                let safe = validate_safe_rel_path(path)?;
                sink.write_file(&safe, data)?;
                let selinux = b
                    .members
                    .iter()
                    .find(|m| m.rel_path == safe)
                    .and_then(|m| m.selinux_context.clone());
                sink.apply_metadata(&FileMetaSnapshot {
                    path: safe,
                    uid,
                    gid,
                    mode,
                    selinux_context: selinux,
                })?;
                total_bytes_restored += data.len() as u64;
                Ok(())
            },
        )?;
        bundle_members_restored += extracted.len();
    }

    // 3. Optional 1-Tap AURA DNA restore
    if opts.restore_dna
        && let Some(dna_obj) = manifest
            .meta
            .iter()
            .find(|m| m.rel_path.ends_with("aura-state.lock.toml"))
    {
        let raw = drive
            .download_bytes(&dna_obj.remote_id)
            .map_err(|e| format!("download DNA lockfile: {e}"))?;
        sink.apply_dna_lockfile(&raw)?;
        dna_restored = true;
    }

    // 4. Optional AppData restore (preserves uid/gid/mode/security.selinux)
    if opts.restore_appdata {
        for app in &manifest.appdata {
            if let Some(ref rid) = app.data_remote_id {
                let raw = drive
                    .download_bytes(rid)
                    .map_err(|e| format!("download appdata '{}': {e}", app.package_name))?;
                let rel = validate_safe_rel_path(&format!("appdata/{}.bin", app.package_name))?;
                sink.write_file(&rel, &raw)?;
                sink.apply_metadata(&FileMetaSnapshot {
                    path: format!("/data/data/{}", app.package_name),
                    uid: app.uid,
                    gid: app.gid,
                    mode: app.mode,
                    selinux_context: app.selinux_context.clone(),
                })?;
                total_bytes_restored += raw.len() as u64;
                appdata_restored += 1;
            }
        }
    }

    // 5. Trigger Android MediaStore rescan
    let mediastore_rescanned = sink.trigger_mediastore_rescan().is_ok();

    Ok(RestoreReport {
        backup_name: manifest.backup_name.clone(),
        files_restored,
        bundle_members_restored,
        dna_restored,
        appdata_restored,
        mediastore_rescanned,
        total_bytes_restored,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;
    use std::sync::Arc;

    use crate::backup::hybrid::{BundleInputItem, StreamingTarBundleReader};
    use crate::backup::manifest::{
        BACKUP_MANIFEST_SCHEMA_VERSION, ManifestAppEntry, ManifestBundle, ManifestObject,
    };
    use crate::backup::planner::{BackupMode, BackupPreset, CompressionAlgo};
    use crate::backup::verify::verify_and_commit_manifest;
    use crate::remote::gdrive::{MockGDriveTransport, RateLimitPolicy};

    #[test]
    fn full_discover_verify_and_restore_roundtrip_with_dna_and_appdata() {
        assert!(check_restore_preflight(1000, 1020).is_err());
        assert!(check_restore_preflight(1000, 1100).is_ok());

        let mock = Arc::new(MockGDriveTransport::new());
        let drive = GDriveProvider::new(
            "primary",
            ZeroizingSecret::from_string("ya29.test".into()),
            mock,
        )
        .with_policy(RateLimitPolicy::for_tests());

        let root = drive.ensure_folder("root", "MYRON-BACKUP-261220").unwrap();
        let meta_dir = drive.ensure_folder(&root, "meta").unwrap();
        let files_dir = drive.ensure_folder(&root, "files").unwrap();
        let bundles_dir = drive.ensure_folder(&root, "bundles").unwrap();
        let appdata_dir = drive.ensure_folder(&root, "appdata").unwrap();

        let dna_bytes = b"schema_version = 1\nkmi = \"android16-6.12\"\n";
        let (dna_meta, dna_md5) = drive
            .resumable_upload(
                &meta_dir,
                "aura-state.lock.toml",
                "application/toml",
                Some(dna_bytes.len() as u64),
                None,
                &mut Cursor::new(dna_bytes),
                |_, _| {},
            )
            .unwrap();

        let big_file = b"LARGE_VIDEO_BYTES".repeat(100);
        let (big_meta, big_md5) = drive
            .resumable_upload(
                &files_dir,
                "video.mp4",
                "video/mp4",
                Some(big_file.len() as u64),
                None,
                &mut Cursor::new(&big_file),
                |_, _| {},
            )
            .unwrap();

        let mut bundler = StreamingTarBundleReader::new(
            vec![BundleInputItem {
                rel_path: "DCIM/note.txt".into(),
                size_bytes: 5,
                mode: 0o660,
                uid: 1023,
                gid: 1023,
                selinux_context: Some("u:object_r:media_rw_data_file:s0".into()),
                reader: Box::new(Cursor::new(b"hello".to_vec())),
            }],
            CompressionAlgo::Lz4,
        );
        let mut bundle_bytes = Vec::new();
        bundler.read_to_end(&mut bundle_bytes).unwrap();
        let bres = bundler.finish_digests();
        let (b_meta, b_md5) = drive
            .resumable_upload(
                &bundles_dir,
                "bundle-0001.tar.lz4",
                "application/octet-stream",
                Some(bundle_bytes.len() as u64),
                None,
                &mut Cursor::new(&bundle_bytes),
                |_, _| {},
            )
            .unwrap();

        let app_bytes = b"APPDATA_BLOB";
        let (a_meta, a_md5) = drive
            .resumable_upload(
                &appdata_dir,
                "com.example.tar",
                "application/octet-stream",
                Some(app_bytes.len() as u64),
                None,
                &mut Cursor::new(app_bytes),
                |_, _| {},
            )
            .unwrap();

        let mut manifest = BackupManifest {
            schema_version: BACKUP_MANIFEST_SCHEMA_VERSION,
            backup_name: "MYRON-BACKUP-261220".into(),
            device_codename: "MYRON".into(),
            created_epoch_s: 1_766_220_000,
            preset: BackupPreset::FullDevice,
            mode: BackupMode::Hybrid,
            compression: CompressionAlgo::Lz4,
            encrypted: false,
            verified_safe_to_unlock: false,
            total_source_bytes: (big_file.len() + 5) as u64,
            total_uploaded_bytes: (big_file.len() + bundle_bytes.len()) as u64,
            meta: vec![ManifestObject {
                rel_path: "aura-state.lock.toml".into(),
                remote_id: dna_meta.id,
                size_bytes: dna_bytes.len() as u64,
                md5_hex: dna_md5,
                sha256_hex: aura_pkg::sha256_hex(dna_bytes),
            }],
            files: vec![ManifestObject {
                rel_path: "DCIM/video.mp4".into(),
                remote_id: big_meta.id,
                size_bytes: big_file.len() as u64,
                md5_hex: big_md5,
                sha256_hex: aura_pkg::sha256_hex(&big_file),
            }],
            bundles: vec![ManifestBundle {
                bundle_name: "bundle-0001.tar.lz4".into(),
                remote_id: b_meta.id,
                compressed_bytes: bundle_bytes.len() as u64,
                md5_hex: b_md5,
                sha256_hex: bres.sha256_hex,
                encrypted: false,
                members: bres.members,
            }],
            appdata: vec![ManifestAppEntry {
                package_name: "com.example".into(),
                apk_remote_id: None,
                data_remote_id: Some(a_meta.id),
                size_bytes: app_bytes.len() as u64,
                md5_hex: a_md5,
                uid: 10240,
                gid: 10240,
                mode: 0o700,
                selinux_context: Some("u:object_r:app_data_file:s0:c1,c2".into()),
            }],
        };

        let ver = verify_and_commit_manifest(&drive, &root, &mut manifest).unwrap();
        assert!(ver.verified_safe_to_unlock);

        let discovered = discover_backups(&drive, "root").unwrap();
        assert_eq!(discovered.len(), 1);
        assert!(discovered[0].verified_safe_to_unlock);
        assert!(discovered[0].has_dna);
        assert!(discovered[0].has_appdata);

        let mut sink = MockRestoreSink::default();
        let report = restore_backup(
            &drive,
            &manifest,
            &mut sink,
            &RestoreOptions {
                passphrase: None,
                restore_dna: true,
                restore_appdata: true,
            },
        )
        .unwrap();
        assert_eq!(report.files_restored, 1);
        assert_eq!(report.bundle_members_restored, 1);
        assert!(report.dna_restored);
        assert_eq!(report.appdata_restored, 1);
        assert!(report.mediastore_rescanned);
        assert_eq!(sink.files["DCIM/video.mp4"], big_file);
        assert_eq!(sink.files["DCIM/note.txt"], b"hello");
        assert!(sink.dna_toml.unwrap().contains("android16-6.12"));
        assert!(
            sink.metadata
                .iter()
                .any(|m| m.path == "/data/data/com.example" && m.uid == 10240)
        );
    }
}
