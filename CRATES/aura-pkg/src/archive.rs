use std::io::{Cursor, Read};
use std::path::{Component, Path};

use aura_core::WizardManifest;
use thiserror::Error;
use zip::ZipArchive;

#[derive(Debug, Error)]
pub enum ArchiveError {
    #[error("ZIP archive error: {0}")]
    Zip(#[from] zip::result::ZipError),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("unsafe path in archive: {0}")]
    UnsafePath(String),
    #[error("invalid UTF-8 in manifest: {0}")]
    Utf8(#[from] std::string::FromUtf8Error),
    #[error("manifest parse error: {0}")]
    Schema(#[from] aura_core::schema::SchemaError),
    #[error("no aura-manifest.json or aura-manifest.toml found in archive")]
    MissingManifest,
}

/// Safe pure-Rust wrapper around an in-memory AURA package ZIP.
pub struct PackageArchive {
    bytes: Vec<u8>,
}

impl PackageArchive {
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self, ArchiveError> {
        // Validate archive structure & path safety upfront.
        let mut archive = ZipArchive::new(Cursor::new(&bytes))?;
        for i in 0..archive.len() {
            let entry = archive.by_index(i)?;
            validate_safe_entry_path(entry.name()?.as_ref())?;
        }
        Ok(Self { bytes })
    }

    pub fn list_entries(&self) -> Result<Vec<String>, ArchiveError> {
        let mut archive = ZipArchive::new(Cursor::new(&self.bytes))?;
        let mut out = Vec::with_capacity(archive.len());
        for i in 0..archive.len() {
            out.push(archive.by_index(i)?.name()?.into_owned());
        }
        Ok(out)
    }

    pub fn read_entry(&self, name: &str) -> Result<Vec<u8>, ArchiveError> {
        validate_safe_entry_path(name)?;
        let mut archive = ZipArchive::new(Cursor::new(&self.bytes))?;
        let mut file = archive.by_name(name)?;
        let mut buf = Vec::with_capacity((file.size() as usize).min(1024 * 1024));
        file.read_to_end(&mut buf)?;
        Ok(buf)
    }

    pub fn load_manifest(&self) -> Result<WizardManifest, ArchiveError> {
        if let Ok(raw) = self.read_entry("aura-manifest.json") {
            let text = String::from_utf8(raw)?;
            return Ok(WizardManifest::from_json(&text)?);
        }
        if let Ok(raw) = self.read_entry("aura-manifest.toml") {
            let text = String::from_utf8(raw)?;
            return Ok(WizardManifest::from_toml(&text)?);
        }
        Err(ArchiveError::MissingManifest)
    }
}

/// Rejects path traversal (`..`), absolute paths, and Windows drive prefixes.
pub fn validate_safe_entry_path(name: &str) -> Result<(), ArchiveError> {
    if name.is_empty() || name.starts_with('/') || name.starts_with('\\') || name.contains('\0') {
        return Err(ArchiveError::UnsafePath(name.to_string()));
    }
    let path = Path::new(name);
    for comp in path.components() {
        match comp {
            Component::Normal(_) | Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(ArchiveError::UnsafePath(name.to_string()));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_zip_slip_paths() {
        assert!(validate_safe_entry_path("META-INF/aura-manifest.json").is_ok());
        assert!(validate_safe_entry_path("../etc/passwd").is_err());
        assert!(validate_safe_entry_path("/system/bin/sh").is_err());
        assert!(validate_safe_entry_path("foo/../../bar").is_err());
    }
}
