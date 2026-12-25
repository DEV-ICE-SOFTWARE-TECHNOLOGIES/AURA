//! Honest Files guards: EROFS 2-choice export, SELinux/ownership snapshots,
//! FBE lock transparency, and Read-Only safe-mode lock.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErofsWriteResolution {
    ExportAsSystemlessModule,
    JumpToSuperRo2Rw,
}

/// When attempting to write to an EROFS mount, AURA offers strictly two honest paths.
pub fn resolve_erofs_write_options() -> [ErofsWriteResolution; 2] {
    [
        ErofsWriteResolution::ExportAsSystemlessModule,
        ErofsWriteResolution::JumpToSuperRo2Rw,
    ]
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileMetaSnapshot {
    pub path: String,
    pub uid: u32,
    pub gid: u32,
    pub mode: u32,
    pub selinux_context: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FbeLockState {
    #[default]
    Unlocked,
    FbeLocked,
}

impl FbeLockState {
    pub fn badge(self) -> &'static str {
        match self {
            Self::Unlocked => "FBE UNLOCKED",
            Self::FbeLocked => "FBE LOCKED",
        }
    }
}

/// Restores a raw block device image.
///
/// Requires a compile-time `&WritePermit` for `ProtectedOperation::RawBlockDeviceRestore`.
/// FUSE bypass, user/Linux filesystems, and SFTP/SMB3/WebDAV remain unaffected on locked bootloaders.
pub fn restore_raw_block_device<F: aura_su::FsOps>(
    fs: &F,
    block_device: &std::path::Path,
    image_bytes: &[u8],
    permit: &aura_su::WritePermit,
) -> aura_su::RootResult<usize> {
    permit.ensure_matches(
        aura_su::ProtectedOperation::RawBlockDeviceRestore,
        "Raw block device restore requires RawBlockDeviceRestore permit",
    )?;
    fs.write_bytes(block_device, image_bytes)?;
    fs.sync_file(block_device)?;
    Ok(image_bytes.len())
}
