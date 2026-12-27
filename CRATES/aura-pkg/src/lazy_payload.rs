//! Pure-Rust Lazy-Extraction Engine for self-contained `AURA-VXXXXXX.zip` releases.
//!
//! Reads ONLY the ZIP Central Directory to inspect bundled GKI 2.0 `aura_su.ko` KMI pools,
//! and streams individual selected entries straight from `$ZIPFILE` to disk with
//! on-the-fly SHA-256 verification (never unpacking the entire archive into `/tmp` RAM).

use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zip::ZipArchive;

use crate::archive::{ArchiveError, validate_safe_entry_path};

pub const KMI_POOL_MANIFEST_ENTRY: &str = "aura-assets/kmi-pool-manifest.json";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct LazyKmiPoolEntry {
    kmi: String,
    zip_entry: String,
    sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct LazyKmiPoolManifest {
    schema_version: u32,
    #[serde(default)]
    release_tag: String,
    #[serde(default)]
    entries: Vec<LazyKmiPoolEntry>,
}

/// Lazily streams ONLY the single `aura_su.ko` matching `kmi` from an `AURA-VXXXXXX.zip` release,
/// verifying its SHA-256 on the fly against `aura-assets/kmi-pool-manifest.json`.
/// Never extracts other KMI `.ko` files into RAM or disk.
pub fn stream_extract_aura_su_lkm(
    zip_path: &Path,
    kmi: &str,
    dest_path: &Path,
) -> Result<ExtractedEntryReport, ArchiveError> {
    let target_kmi = kmi.trim().to_ascii_lowercase();
    if target_kmi.is_empty() {
        return Err(ArchiveError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "kmi must not be empty",
        )));
    }
    let file = File::open(zip_path)?;
    let mut archive = ZipArchive::new(file)?;
    let mut mf_entry = archive.by_name(KMI_POOL_MANIFEST_ENTRY)?;
    let mut raw = String::new();
    mf_entry.read_to_string(&mut raw)?;
    drop(mf_entry);
    drop(archive);

    let manifest: LazyKmiPoolManifest = serde_json::from_str(&raw).map_err(|e| {
        ArchiveError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("invalid {KMI_POOL_MANIFEST_ENTRY}: {e}"),
        ))
    })?;
    if manifest.schema_version != 1 {
        return Err(ArchiveError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!(
                "unsupported kmi-pool-manifest schema_version {}",
                manifest.schema_version
            ),
        )));
    }
    let matched = manifest
        .entries
        .iter()
        .find(|e| e.kmi.trim().eq_ignore_ascii_case(&target_kmi))
        .ok_or_else(|| {
            ArchiveError::Io(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("offline setup ZIP does not contain aura_su.ko for KMI '{target_kmi}'"),
            ))
        })?;
    validate_safe_entry_path(&matched.zip_entry)?;
    stream_extract_zip_entry(
        zip_path,
        &matched.zip_entry,
        dest_path,
        Some(&matched.sha256),
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PayloadBundleKind {
    SelfContainedAuraSu,
    Standalone,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetupZipInventory {
    pub kind: PayloadBundleKind,
    pub release_tag: Option<String>,
    pub bundled_kmis: Vec<String>,
    pub entry_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtractedEntryReport {
    pub entry_name: String,
    pub dest_path: PathBuf,
    pub size_bytes: u64,
    pub sha256: String,
}

/// Inspects a release ZIP's Central Directory without extracting any `.ko` payload bytes.
pub fn inspect_setup_zip(zip_path: &Path) -> Result<SetupZipInventory, ArchiveError> {
    let file = File::open(zip_path)?;
    let mut archive = ZipArchive::new(file)?;
    let entry_count = archive.len();
    let mut has_manifest = false;
    let mut entry_names = std::collections::BTreeSet::new();

    for i in 0..entry_count {
        let entry = archive.by_index(i)?;
        let name = entry.name()?.into_owned();
        validate_safe_entry_path(&name)?;
        if name == KMI_POOL_MANIFEST_ENTRY {
            has_manifest = true;
        }
        entry_names.insert(name);
    }

    if !has_manifest {
        return Ok(SetupZipInventory {
            kind: PayloadBundleKind::Standalone,
            release_tag: None,
            bundled_kmis: Vec::new(),
            entry_count,
        });
    }

    let mut mf_entry = archive.by_name(KMI_POOL_MANIFEST_ENTRY)?;
    let mut raw = String::new();
    mf_entry.read_to_string(&mut raw)?;
    let manifest: LazyKmiPoolManifest = serde_json::from_str(&raw).map_err(|e| {
        ArchiveError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("invalid {KMI_POOL_MANIFEST_ENTRY}: {e}"),
        ))
    })?;

    let mut bundled_kmis: Vec<String> = manifest
        .entries
        .iter()
        .filter(|e| entry_names.contains(e.zip_entry.as_str()))
        .map(|e| e.kmi.clone())
        .collect();
    bundled_kmis.sort();
    bundled_kmis.dedup();

    let kind = if bundled_kmis.is_empty() {
        PayloadBundleKind::Standalone
    } else {
        PayloadBundleKind::SelfContainedAuraSu
    };

    Ok(SetupZipInventory {
        kind,
        release_tag: if manifest.release_tag.is_empty() {
            None
        } else {
            Some(manifest.release_tag)
        },
        bundled_kmis,
        entry_count,
    })
}

/// Streams a single ZIP entry to `dest_path` in 64 KiB chunks while verifying SHA-256 on the fly.
/// Fail-closed: deletes `dest_path` if SHA-256 does not match `expected_sha256`.
pub fn stream_extract_zip_entry(
    zip_path: &Path,
    entry_name: &str,
    dest_path: &Path,
    expected_sha256: Option<&str>,
) -> Result<ExtractedEntryReport, ArchiveError> {
    validate_safe_entry_path(entry_name)?;
    let file = File::open(zip_path)?;
    let mut archive = ZipArchive::new(file)?;
    let mut entry = archive.by_name(entry_name)?;

    if let Some(parent) = dest_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }

    let mut out = File::create(dest_path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total = 0u64;

    loop {
        let n = entry.read(&mut buf)?;
        if n == 0 {
            break;
        }
        out.write_all(&buf[..n])?;
        hasher.update(&buf[..n]);
        total += n as u64;
    }
    out.flush()?;
    drop(out);

    let actual_sha256 = hex::encode(hasher.finalize());
    if let Some(expected) = expected_sha256 {
        let norm = expected.trim().to_ascii_lowercase();
        if actual_sha256 != norm {
            let _ = fs::remove_file(dest_path);
            return Err(ArchiveError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!(
                    "SHA-256 mismatch for '{entry_name}': expected {norm}, got {actual_sha256}"
                ),
            )));
        }
    }

    Ok(ExtractedEntryReport {
        entry_name: entry_name.to_string(),
        dest_path: dest_path.to_path_buf(),
        size_bytes: total,
        sha256: actual_sha256,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::verify::sha256_hex;
    use zip::write::SimpleFileOptions;
    use zip::{CompressionMethod, ZipWriter};

    #[test]
    fn lazy_extracts_single_matching_aura_su_kmi_and_rejects_mismatch() {
        let dir = std::env::temp_dir().join(format!("aura_lazy_kmi_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let zip_path = dir.join("AURA-V261299.zip");

        let ko_61 = b"\x7fELF_KMI_6_1_PAYLOAD";
        let ko_66 = b"\x7fELF_KMI_6_6_PAYLOAD";
        let manifest = serde_json::json!({
            "schema_version": 1,
            "release_tag": "V261299",
            "entries": [
                {
                    "kmi": "android14-6.1",
                    "zip_entry": "aura-assets/kmi-pool/android14-6.1_aura_su.ko",
                    "sha256": sha256_hex(ko_61),
                },
                {
                    "kmi": "android15-6.6",
                    "zip_entry": "aura-assets/kmi-pool/android15-6.6_aura_su.ko",
                    "sha256": sha256_hex(ko_66),
                }
            ]
        });

        {
            let f = File::create(&zip_path).unwrap();
            let mut zw = ZipWriter::new(f);
            let stored = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
            zw.start_file(KMI_POOL_MANIFEST_ENTRY, stored).unwrap();
            zw.write_all(manifest.to_string().as_bytes()).unwrap();
            zw.start_file("aura-assets/kmi-pool/android14-6.1_aura_su.ko", stored)
                .unwrap();
            zw.write_all(ko_61).unwrap();
            zw.start_file("aura-assets/kmi-pool/android15-6.6_aura_su.ko", stored)
                .unwrap();
            zw.write_all(ko_66).unwrap();
            zw.finish().unwrap();
        }

        let inv = inspect_setup_zip(&zip_path).unwrap();
        assert_eq!(inv.kind, PayloadBundleKind::SelfContainedAuraSu);
        assert_eq!(inv.release_tag.as_deref(), Some("V261299"));
        assert_eq!(inv.bundled_kmis, vec!["android14-6.1", "android15-6.6"]);

        let dst = dir.join("selected.ko");
        let rep = stream_extract_aura_su_lkm(&zip_path, "android14-6.1", &dst).unwrap();
        assert_eq!(rep.sha256, sha256_hex(ko_61));
        assert_eq!(fs::read(&dst).unwrap(), ko_61);

        let missing = stream_extract_aura_su_lkm(&zip_path, "android16-6.12", &dir.join("m.ko"));
        assert!(missing.is_err());
        assert!(!dir.join("m.ko").exists());

        // Corrupt entry hash must fail closed and delete output
        let corrupt_zip = dir.join("corrupt.zip");
        {
            let f = File::create(&corrupt_zip).unwrap();
            let mut zw = ZipWriter::new(f);
            let stored = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
            zw.start_file(KMI_POOL_MANIFEST_ENTRY, stored).unwrap();
            zw.write_all(manifest.to_string().as_bytes()).unwrap();
            zw.start_file("aura-assets/kmi-pool/android14-6.1_aura_su.ko", stored)
                .unwrap();
            zw.write_all(b"\x7fELF_TAMPERED").unwrap();
            zw.finish().unwrap();
        }
        let bad_dst = dir.join("tampered.ko");
        assert!(stream_extract_aura_su_lkm(&corrupt_zip, "android14-6.1", &bad_dst).is_err());
        assert!(!bad_dst.exists());

        let _ = fs::remove_dir_all(&dir);
    }
}
