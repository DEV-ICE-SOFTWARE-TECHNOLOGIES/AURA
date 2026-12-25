//! Typed `VfsUri` supporting all 11 AURA Files schemes with strict traversal & Zip-Slip rejection.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VfsScheme {
    User,
    Android,
    System,
    Super,
    Linux,
    Usb,
    Archive,
    Sftp,
    Smb,
    WebDav,
    AuraPeer,
    GDrive,
}

impl VfsScheme {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::User => "user",
            Self::Android => "android",
            Self::System => "system",
            Self::Super => "super",
            Self::Linux => "linux",
            Self::Usb => "usb",
            Self::Archive => "archive",
            Self::Sftp => "sftp",
            Self::Smb => "smb",
            Self::WebDav => "webdav",
            Self::AuraPeer => "aura-peer",
            Self::GDrive => "gdrive",
        }
    }

    pub fn from_prefix(raw: &str) -> Option<Self> {
        match raw.to_ascii_lowercase().as_str() {
            "user" => Some(Self::User),
            "android" => Some(Self::Android),
            "system" => Some(Self::System),
            "super" => Some(Self::Super),
            "linux" => Some(Self::Linux),
            "usb" => Some(Self::Usb),
            "archive" => Some(Self::Archive),
            "sftp" => Some(Self::Sftp),
            "smb" => Some(Self::Smb),
            "webdav" => Some(Self::WebDav),
            "aura-peer" => Some(Self::AuraPeer),
            "gdrive" => Some(Self::GDrive),
            _ => None,
        }
    }

    pub fn defaults_readonly(self) -> bool {
        matches!(self, Self::System | Self::Super | Self::Archive)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VfsUri {
    pub scheme: VfsScheme,
    pub path: String,
}

impl VfsUri {
    pub fn parse(raw: &str) -> Result<Self, String> {
        let (scheme_raw, rest) = raw
            .split_once("://")
            .ok_or_else(|| format!("missing VFS scheme separator in '{raw}'"))?;
        let scheme = VfsScheme::from_prefix(scheme_raw)
            .ok_or_else(|| format!("unsupported VFS scheme '{scheme_raw}'"))?;
        if rest.contains('\0') || rest.contains('\\') {
            return Err(format!("forbidden character in VFS URI '{raw}'"));
        }
        for seg in rest.split('/') {
            if seg == ".." {
                return Err(format!("path traversal ('..') rejected in VFS URI '{raw}'"));
            }
        }
        Ok(Self {
            scheme,
            path: rest.to_string(),
        })
    }
}
