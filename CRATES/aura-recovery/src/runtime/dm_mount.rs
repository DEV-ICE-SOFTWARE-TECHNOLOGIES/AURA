//! Read-only `super` logical partition mapper & RAII `MountGuard`.
//! Uses `CRATES/aura-super` (`liblp`) to extract extents and detects `erofs` vs `ext4`.

#![forbid(unsafe_code)]

use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use aura_super::{LP_TARGET_TYPE_LINEAR, SuperMetadata, parse_super_metadata};

use crate::converter::{RecoveryError, RecoveryResult};
use crate::runtime::sys::{self, DmLinearSegment};

const SUPER_CANDIDATES: &[&str] = &[
    "/dev/block/by-name/super",
    "/dev/block/bootdevice/by-name/super",
];
const EROFS_MAGIC: u32 = 0xe0f5_e1e2;
const EXT4_MAGIC: u16 = 0xef53;

type CleanupFn = Box<dyn FnOnce(&Path, Option<&str>) + Send>;

/// RAII guard guaranteeing unmount ALWAYS completes before Device-Mapper removal.
pub struct MountGuard {
    pub mount_point: PathBuf,
    pub dm_name: Option<String>,
    cleanup: Option<CleanupFn>,
    disarmed: bool,
}

impl MountGuard {
    pub fn new(mount_point: PathBuf, dm_name: Option<String>) -> Self {
        Self {
            mount_point,
            dm_name,
            cleanup: None,
            disarmed: false,
        }
    }

    #[cfg(test)]
    pub fn with_cleanup<F>(mount_point: PathBuf, dm_name: Option<String>, cleanup: F) -> Self
    where
        F: FnOnce(&Path, Option<&str>) + Send + 'static,
    {
        Self {
            mount_point,
            dm_name,
            cleanup: Some(Box::new(cleanup)),
            disarmed: false,
        }
    }

    pub fn disarm(mut self) {
        self.disarmed = true;
    }
}

impl Drop for MountGuard {
    fn drop(&mut self) {
        if self.disarmed {
            return;
        }
        if let Some(cb) = self.cleanup.take() {
            cb(&self.mount_point, self.dm_name.as_deref());
            return;
        }
        let _ = sys::umount_detach(&self.mount_point);
        if let Some(ref dm) = self.dm_name {
            let _ = sys::dm_remove(dm);
        }
    }
}

/// Detects the active A/B slot suffix (`_a` or `_b`) from `/proc/cmdline` then `/proc/bootconfig`.
pub fn detect_active_slot() -> String {
    let cmdline = fs::read_to_string("/proc/cmdline").unwrap_or_default();
    let bootconfig = fs::read_to_string("/proc/bootconfig").unwrap_or_default();
    detect_active_slot_from(&cmdline, &bootconfig)
}

pub fn detect_active_slot_from(cmdline: &str, bootconfig: &str) -> String {
    for src in [cmdline, bootconfig] {
        for line in src.lines() {
            if let Some(rest) = line.trim().strip_prefix("androidboot.slot_suffix")
                && let Some(val) = rest.trim_start().strip_prefix('=')
            {
                let clean = val.trim().trim_matches('"').trim();
                if clean == "_a" || clean == "_b" {
                    return clean.to_string();
                }
                if clean == "a" || clean == "b" {
                    return format!("_{clean}");
                }
            }
        }
        for tok in src.split(|c: char| c.is_whitespace() || c == ',' || c == '"') {
            if let Some(val) = tok.strip_prefix("androidboot.slot_suffix=") {
                let clean = val.trim_matches('"').trim();
                if clean == "_a" || clean == "_b" {
                    return clean.to_string();
                }
                if clean == "a" || clean == "b" {
                    return format!("_{clean}");
                }
            }
        }
    }
    "_a".to_string()
}

/// Detects `erofs` vs `ext4` filesystem type from a 4 KiB partition header sample.
pub fn detect_fs_type_from_header(header: &[u8]) -> Option<&'static str> {
    if header.len() >= 1028 {
        let erofs = u32::from_le_bytes([header[1024], header[1025], header[1026], header[1027]]);
        if erofs == EROFS_MAGIC {
            return Some("erofs");
        }
    }
    if header.len() >= 1082 {
        let ext4 = u16::from_le_bytes([header[1080], header[1081]]);
        if ext4 == EXT4_MAGIC {
            return Some("ext4");
        }
    }
    None
}

/// Converts a `liblp` `SuperMetadata` partition entry into DM `linear` segments.
pub fn build_linear_segments_for_partition(
    meta: &SuperMetadata,
    partition_name: &str,
    super_dev_path: &str,
) -> RecoveryResult<Vec<DmLinearSegment>> {
    let part = meta
        .partitions
        .iter()
        .find(|p| p.name == partition_name)
        .ok_or_else(|| {
            RecoveryError::UnsupportedRamdisk(format!(
                "logical partition '{partition_name}' not found in super metadata"
            ))
        })?;
    let start = part.first_extent_index as usize;
    let end = start
        .checked_add(part.num_extents as usize)
        .filter(|&e| e <= meta.extents.len())
        .ok_or_else(|| {
            RecoveryError::UnsupportedRamdisk(format!(
                "extent bounds invalid for partition '{partition_name}'"
            ))
        })?;

    let mut logical_sector = 0u64;
    let mut segs = Vec::new();
    for ext in &meta.extents[start..end] {
        if ext.target_type != LP_TARGET_TYPE_LINEAR {
            continue;
        }
        segs.push(DmLinearSegment {
            sector_start: logical_sector,
            num_sectors: ext.num_sectors,
            dev_path: super_dev_path.to_string(),
            physical_start_sector: ext.target_data,
        });
        logical_sector = logical_sector.saturating_add(ext.num_sectors);
    }
    if segs.is_empty() {
        return Err(RecoveryError::UnsupportedRamdisk(format!(
            "logical partition '{partition_name}' has no linear extents"
        )));
    }
    Ok(segs)
}

fn find_super_block_device() -> RecoveryResult<PathBuf> {
    SUPER_CANDIDATES
        .iter()
        .map(PathBuf::from)
        .find(|p| p.exists())
        .ok_or_else(|| {
            RecoveryError::UnsupportedRamdisk("could not locate /dev/block/by-name/super".into())
        })
}

/// Maps a logical partition from `super` read-only via DM-linear and mounts it with an RAII `MountGuard`.
pub fn mount_super_partition_ro(
    base_name: &str,
    slot_suffix: &str,
    mount_point: &Path,
    noexec: bool,
) -> RecoveryResult<MountGuard> {
    let super_path = find_super_block_device()?;
    let mut super_file = File::open(&super_path)
        .map_err(|e| RecoveryError::UnsupportedRamdisk(format!("open super: {e}")))?;
    let mut meta_buf = vec![0u8; 512 * 1024];
    let n = super_file
        .read(&mut meta_buf)
        .map_err(|e| RecoveryError::UnsupportedRamdisk(format!("read super metadata: {e}")))?;
    meta_buf.truncate(n);

    let slot_idx = usize::from(slot_suffix == "_b");
    let meta = parse_super_metadata(&meta_buf, slot_idx)
        .or_else(|_| parse_super_metadata(&meta_buf, 0))
        .map_err(|e| RecoveryError::UnsupportedRamdisk(format!("parse liblp: {e}")))?;

    let suffixed = format!("{base_name}{slot_suffix}");
    let target_name = if meta.partitions.iter().any(|p| p.name == suffixed) {
        suffixed
    } else {
        base_name.to_string()
    };

    let segments =
        build_linear_segments_for_partition(&meta, &target_name, &super_path.to_string_lossy())?;
    let first_byte = segments[0].physical_start_sector.saturating_mul(512);
    let mut hdr = [0u8; 4096];
    super_file
        .seek(SeekFrom::Start(first_byte))
        .map_err(|e| RecoveryError::UnsupportedRamdisk(format!("seek super extent: {e}")))?;
    let _ = super_file.read(&mut hdr);
    let fstype = detect_fs_type_from_header(&hdr).unwrap_or("erofs");

    let dm_name = format!("aura_{target_name}");
    let _ = sys::dm_remove(&dm_name);
    let dm_dev = sys::dm_create_linear_ro(&dm_name, &segments)
        .map_err(|e| RecoveryError::UnsupportedRamdisk(format!("dm create {dm_name}: {e}")))?;

    let _ = fs::create_dir_all(mount_point);
    if let Err(e) = sys::mount_ro(&dm_dev, mount_point, fstype, noexec) {
        let _ = sys::dm_remove(&dm_name);
        return Err(RecoveryError::UnsupportedRamdisk(format!(
            "mount {dm_name} ({fstype}) failed: {e}"
        )));
    }

    Ok(MountGuard::new(mount_point.to_path_buf(), Some(dm_name)))
}
