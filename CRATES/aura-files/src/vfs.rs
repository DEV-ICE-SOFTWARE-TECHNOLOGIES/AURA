//! Five storage worlds, `VfsProvider` trait, and `MockVfsProvider` for CI & WASM.

#[cfg(any(test, target_arch = "wasm32"))]
use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

#[cfg(any(test, target_arch = "wasm32"))]
use crate::uri::VfsScheme;
use crate::uri::VfsUri;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StorageWorld {
    UserAndroid,
    SystemSuperInactive,
    AuraLinux,
    ExternalUsbSd,
    RemoteProtocols,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VfsEntry {
    pub name: String,
    pub is_dir: bool,
    pub size_bytes: u64,
    pub mode: u32,
    pub selinux_ctx: Option<String>,
}

pub trait VfsProvider {
    fn list_dir(&self, uri: &VfsUri) -> Result<Vec<VfsEntry>, String>;
    fn read_bytes(&self, uri: &VfsUri) -> Result<Vec<u8>, String>;
    fn write_bytes(&mut self, uri: &VfsUri, data: &[u8]) -> Result<(), String>;
}

#[cfg(any(test, target_arch = "wasm32"))]
#[derive(Debug, Default)]
pub struct MockVfsProvider {
    files: BTreeMap<String, Vec<u8>>,
}

#[cfg(any(test, target_arch = "wasm32"))]
impl MockVfsProvider {
    fn key(uri: &VfsUri) -> String {
        format!(
            "{}://{}",
            uri.scheme.as_str(),
            uri.path.trim_start_matches('/')
        )
    }

    pub fn seed(&mut self, raw_uri: &str, bytes: &[u8]) {
        if let Ok(u) = VfsUri::parse(raw_uri) {
            self.files.insert(Self::key(&u), bytes.to_vec());
        }
    }

    pub fn demo() -> Self {
        let mut p = Self::default();
        p.seed(
            "user://Download/aura-manifest.toml",
            b"schema_version = 1\n",
        );
        p.seed("system://build.prop", b"ro.build.display.id=AURA-Demo\n");
        p.seed("linux://debian/aura/shared/readme.txt", b"shared bridge\n");
        p.seed("usb://sda1/boot.img", b"ANDROID!");
        p.seed("sftp://peer/backup.zip", b"PK\x03\x04");
        p
    }
}

#[cfg(any(test, target_arch = "wasm32"))]
impl VfsProvider for MockVfsProvider {
    fn list_dir(&self, uri: &VfsUri) -> Result<Vec<VfsEntry>, String> {
        let prefix = format!("{}://", uri.scheme.as_str());
        Ok(self
            .files
            .iter()
            .filter(|(k, _)| k.starts_with(&prefix))
            .map(|(k, v)| VfsEntry {
                name: k.trim_start_matches(&prefix).to_string(),
                is_dir: false,
                size_bytes: v.len() as u64,
                mode: if uri.scheme == VfsScheme::System {
                    0o644
                } else {
                    0o660
                },
                selinux_ctx: if uri.scheme == VfsScheme::System {
                    Some("u:object_r:system_file:s0".into())
                } else {
                    None
                },
            })
            .collect())
    }

    fn read_bytes(&self, uri: &VfsUri) -> Result<Vec<u8>, String> {
        self.files
            .get(&Self::key(uri))
            .cloned()
            .ok_or_else(|| format!("not found: {}", Self::key(uri)))
    }

    fn write_bytes(&mut self, uri: &VfsUri, data: &[u8]) -> Result<(), String> {
        self.files.insert(Self::key(uri), data.to_vec());
        Ok(())
    }
}
