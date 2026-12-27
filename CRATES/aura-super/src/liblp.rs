//! OS-free Pure-Rust parser, serializer, and asymmetric A/B slot sizer
//! for Android Dynamic Partitions (`super` / `liblp` metadata v10.0–10.2).
//!
//! 100% `wasm32-unknown-unknown`-compatible (no OS syscalls).

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::{SuperError, SuperResult};

pub const LP_METADATA_GEOMETRY_MAGIC: u32 = 0x616c_4467;
pub const LP_METADATA_GEOMETRY_SIZE: usize = 4096;
pub const LP_METADATA_GEOMETRY_STRUCT_SIZE: usize = 52;
pub const LP_METADATA_RESERVED_SIZE: usize = 4096;
pub const LP_METADATA_HEADER_MAGIC: u32 = 0x414c_5030;
pub const LP_METADATA_MAJOR_VERSION: u16 = 10;
pub const LP_METADATA_MINOR_VERSION_MIN: u16 = 0;
pub const LP_METADATA_MINOR_VERSION_MAX: u16 = 2;
pub const LP_SECTOR_SIZE: u64 = 512;
pub const LP_NAME_LEN: usize = 36;

pub const LP_TARGET_TYPE_LINEAR: u32 = 0;
pub const LP_TARGET_TYPE_ZERO: u32 = 1;

pub const LP_PARTITION_ATTR_READONLY: u32 = 1 << 0;
pub const LP_PARTITION_ATTR_SLOT_SUFFIXED: u32 = 1 << 1;
pub const LP_PARTITION_ATTR_UPDATED: u32 = 1 << 2;
pub const LP_PARTITION_ATTR_DISABLED: u32 = 1 << 3;

pub const LP_BLOCK_DEVICE_SLOT_SUFFIXED: u32 = 1 << 0;

/// Parsed `LpMetadataGeometry` (stored at offset 4096 and backup at 8192).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LpGeometry {
    pub metadata_max_size: u32,
    pub metadata_slot_count: u32,
    pub logical_block_size: u32,
}

impl Default for LpGeometry {
    fn default() -> Self {
        Self {
            metadata_max_size: 65536,
            metadata_slot_count: 3,
            logical_block_size: 4096,
        }
    }
}

impl LpGeometry {
    pub fn to_bytes(&self) -> [u8; LP_METADATA_GEOMETRY_SIZE] {
        let mut buf = [0u8; LP_METADATA_GEOMETRY_SIZE];
        buf[0..4].copy_from_slice(&LP_METADATA_GEOMETRY_MAGIC.to_le_bytes());
        buf[4..8].copy_from_slice(&(LP_METADATA_GEOMETRY_STRUCT_SIZE as u32).to_le_bytes());
        // Checksum field at [8..40] is zeroed during calculation.
        buf[40..44].copy_from_slice(&self.metadata_max_size.to_le_bytes());
        buf[44..48].copy_from_slice(&self.metadata_slot_count.to_le_bytes());
        buf[48..52].copy_from_slice(&self.logical_block_size.to_le_bytes());
        let digest = Sha256::digest(&buf[0..LP_METADATA_GEOMETRY_STRUCT_SIZE]);
        buf[8..40].copy_from_slice(&digest);
        buf
    }

    pub fn parse(bytes: &[u8]) -> SuperResult<Self> {
        if bytes.len() < LP_METADATA_GEOMETRY_STRUCT_SIZE {
            return Err(SuperError::InvalidGeometry(
                "buffer smaller than 52-byte geometry struct".into(),
            ));
        }
        let magic = read_u32_le(bytes, 0);
        if magic != LP_METADATA_GEOMETRY_MAGIC {
            return Err(SuperError::InvalidGeometry(format!(
                "bad magic 0x{magic:08x} (expected 0x{LP_METADATA_GEOMETRY_MAGIC:08x})"
            )));
        }
        let struct_size = read_u32_le(bytes, 4) as usize;
        if struct_size < LP_METADATA_GEOMETRY_STRUCT_SIZE || struct_size > bytes.len() {
            return Err(SuperError::InvalidGeometry(format!(
                "invalid struct_size {struct_size}"
            )));
        }
        let expected_hash = &bytes[8..40];
        let mut copy = bytes[0..struct_size].to_vec();
        copy[8..40].fill(0);
        let actual_hash = Sha256::digest(&copy);
        if actual_hash.as_slice() != expected_hash {
            return Err(SuperError::ChecksumMismatch {
                field: "geometry.checksum",
                expected: hex::encode(expected_hash),
                actual: hex::encode(actual_hash),
            });
        }
        let metadata_max_size = read_u32_le(bytes, 40);
        let metadata_slot_count = read_u32_le(bytes, 44);
        let logical_block_size = read_u32_le(bytes, 48);
        if metadata_max_size == 0 || metadata_slot_count == 0 || logical_block_size == 0 {
            return Err(SuperError::InvalidGeometry(
                "geometry sizes and slot count must be non-zero".into(),
            ));
        }
        Ok(Self {
            metadata_max_size,
            metadata_slot_count,
            logical_block_size,
        })
    }
}

/// Partition table entry (`LpMetadataPartition`, 52 bytes).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LpPartition {
    pub name: String,
    pub attributes: u32,
    pub first_extent_index: u32,
    pub num_extents: u32,
    pub group_index: u32,
}

impl LpPartition {
    pub fn is_readonly(&self) -> bool {
        (self.attributes & LP_PARTITION_ATTR_READONLY) != 0
    }

    pub fn is_slot_suffixed(&self) -> bool {
        (self.attributes & LP_PARTITION_ATTR_SLOT_SUFFIXED) != 0
    }
}

/// Partition extent entry (`LpMetadataExtent`, 24 bytes).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LpExtent {
    pub num_sectors: u64,
    pub target_type: u32,
    pub target_data: u64,
    pub target_source: u32,
}

impl LpExtent {
    pub fn byte_len(&self) -> u64 {
        self.num_sectors.saturating_mul(LP_SECTOR_SIZE)
    }
}

/// Partition group entry (`LpMetadataPartitionGroup`, 48 bytes).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LpPartitionGroup {
    pub name: String,
    pub flags: u32,
    pub maximum_size: u64,
}

/// Block device entry (`LpMetadataBlockDevice`, 64 bytes).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LpBlockDevice {
    pub first_logical_sector: u64,
    pub alignment: u32,
    pub alignment_offset: u32,
    pub size: u64,
    pub partition_name: String,
    pub flags: u32,
}

/// Complete parsed `super` metadata slot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SuperMetadata {
    pub major_version: u16,
    pub minor_version: u16,
    pub geometry: LpGeometry,
    pub partitions: Vec<LpPartition>,
    pub extents: Vec<LpExtent>,
    pub groups: Vec<LpPartitionGroup>,
    pub block_devices: Vec<LpBlockDevice>,
}

impl SuperMetadata {
    /// Total bytes assigned to a specific partition across all its extents.
    pub fn partition_size_bytes(&self, name: &str) -> Option<u64> {
        let p = self.partitions.iter().find(|p| p.name == name)?;
        let start = p.first_extent_index as usize;
        let end = start.checked_add(p.num_extents as usize)?;
        let slice = self.extents.get(start..end)?;
        Some(slice.iter().map(LpExtent::byte_len).sum())
    }

    /// Total bytes used across all partitions belonging to a group index.
    pub fn group_used_bytes(&self, group_index: usize) -> u64 {
        self.partitions
            .iter()
            .filter(|p| p.group_index as usize == group_index)
            .filter_map(|p| {
                let start = p.first_extent_index as usize;
                let end = start.checked_add(p.num_extents as usize)?;
                Some(
                    self.extents
                        .get(start..end)?
                        .iter()
                        .map(LpExtent::byte_len)
                        .sum::<u64>(),
                )
            })
            .sum()
    }

    /// Total usable size of the primary `super` block device.
    pub fn total_super_bytes(&self) -> u64 {
        self.block_devices.first().map(|d| d.size).unwrap_or(0)
    }

    /// Remaining unallocated bytes inside `super`.
    pub fn free_super_bytes(&self) -> u64 {
        let total = self.total_super_bytes();
        let reserved = self
            .block_devices
            .first()
            .map(|d| d.first_logical_sector.saturating_mul(LP_SECTOR_SIZE))
            .unwrap_or(0);
        let used: u64 = self
            .extents
            .iter()
            .filter(|e| e.target_type == LP_TARGET_TYPE_LINEAR)
            .map(LpExtent::byte_len)
            .sum();
        total.saturating_sub(reserved).saturating_sub(used)
    }

    /// Clears the `READONLY` flag on a logical partition (used for RW conversion).
    pub fn set_partition_readonly(&mut self, name: &str, readonly: bool) -> SuperResult<()> {
        let p = self
            .partitions
            .iter_mut()
            .find(|p| p.name == name)
            .ok_or_else(|| SuperError::PartitionNotFound(name.to_string()))?;
        if readonly {
            p.attributes |= LP_PARTITION_ATTR_READONLY;
        } else {
            p.attributes &= !LP_PARTITION_ATTR_READONLY;
        }
        Ok(())
    }

    /// Serializes metadata header + tables into a single `metadata_max_size` buffer.
    pub fn serialize_metadata_slot(&self) -> SuperResult<Vec<u8>> {
        let header_size: u32 = if self.minor_version >= 2 { 256 } else { 128 };
        let mut tables = Vec::new();

        let partitions_offset = 0u32;
        for p in &self.partitions {
            push_fixed_str(&mut tables, &p.name, LP_NAME_LEN);
            tables.extend_from_slice(&p.attributes.to_le_bytes());
            tables.extend_from_slice(&p.first_extent_index.to_le_bytes());
            tables.extend_from_slice(&p.num_extents.to_le_bytes());
            tables.extend_from_slice(&p.group_index.to_le_bytes());
        }
        let partitions_size = (self.partitions.len() * 52) as u32;

        let extents_offset = tables.len() as u32;
        for e in &self.extents {
            tables.extend_from_slice(&e.num_sectors.to_le_bytes());
            tables.extend_from_slice(&e.target_type.to_le_bytes());
            tables.extend_from_slice(&e.target_data.to_le_bytes());
            tables.extend_from_slice(&e.target_source.to_le_bytes());
        }
        let extents_size = (self.extents.len() * 24) as u32;

        let groups_offset = tables.len() as u32;
        for g in &self.groups {
            push_fixed_str(&mut tables, &g.name, LP_NAME_LEN);
            tables.extend_from_slice(&g.flags.to_le_bytes());
            tables.extend_from_slice(&g.maximum_size.to_le_bytes());
        }
        let groups_size = (self.groups.len() * 48) as u32;

        let block_devices_offset = tables.len() as u32;
        for d in &self.block_devices {
            tables.extend_from_slice(&d.first_logical_sector.to_le_bytes());
            tables.extend_from_slice(&d.alignment.to_le_bytes());
            tables.extend_from_slice(&d.alignment_offset.to_le_bytes());
            tables.extend_from_slice(&d.size.to_le_bytes());
            push_fixed_str(&mut tables, &d.partition_name, LP_NAME_LEN);
            tables.extend_from_slice(&d.flags.to_le_bytes());
        }
        let block_devices_size = (self.block_devices.len() * 64) as u32;

        let tables_size = tables.len() as u32;
        let tables_checksum = Sha256::digest(&tables);

        let total_needed = (header_size as usize) + tables.len();
        if total_needed > self.geometry.metadata_max_size as usize {
            return Err(SuperError::InvalidHeader(format!(
                "serialized tables ({total_needed} B) exceed metadata_max_size ({} B)",
                self.geometry.metadata_max_size
            )));
        }

        let mut header = vec![0u8; header_size as usize];
        header[0..4].copy_from_slice(&LP_METADATA_HEADER_MAGIC.to_le_bytes());
        header[4..6].copy_from_slice(&self.major_version.to_le_bytes());
        header[6..8].copy_from_slice(&self.minor_version.to_le_bytes());
        header[8..12].copy_from_slice(&header_size.to_le_bytes());
        // header[12..44] = header_checksum (zeroed while hashing)
        header[44..48].copy_from_slice(&tables_size.to_le_bytes());
        header[48..80].copy_from_slice(&tables_checksum);

        // Table descriptors start at offset 80 (4 descriptors * 12 bytes = 48 bytes -> ends at 128).
        write_table_desc(
            &mut header,
            80,
            partitions_offset,
            self.partitions.len() as u32,
            52,
        );
        write_table_desc(
            &mut header,
            92,
            extents_offset,
            self.extents.len() as u32,
            24,
        );
        write_table_desc(
            &mut header,
            104,
            groups_offset,
            self.groups.len() as u32,
            48,
        );
        write_table_desc(
            &mut header,
            116,
            block_devices_offset,
            self.block_devices.len() as u32,
            64,
        );
        let _ = (
            partitions_size,
            extents_size,
            groups_size,
            block_devices_size,
        );

        let hdr_checksum = Sha256::digest(&header);
        header[12..44].copy_from_slice(&hdr_checksum);

        let mut out = Vec::with_capacity(total_needed);
        out.extend_from_slice(&header);
        out.extend_from_slice(&tables);
        Ok(out)
    }

    /// Total byte length of the `liblp` metadata region (reserved + geometries + both metadata slot copies).
    pub fn metadata_region_size(&self) -> usize {
        LP_METADATA_RESERVED_SIZE
            + 2 * LP_METADATA_GEOMETRY_SIZE
            + 2 * (self.geometry.metadata_slot_count as usize)
                * (self.geometry.metadata_max_size as usize)
    }

    /// Patches the `liblp` metadata header region of `original_image` while preserving 100%
    /// of logical partition payload bytes that live after `metadata_region_size()`.
    /// For metadata-only synthetic buffers (`len <= metadata_region_size()`), emits just the header region.
    pub fn patch_super_image_preserving_payload(
        &self,
        original_image: &[u8],
    ) -> SuperResult<Vec<u8>> {
        let header_bytes = self.serialize_super_image()?;
        if original_image.len() <= header_bytes.len() {
            return Ok(header_bytes);
        }
        let header_len_u64 = header_bytes.len() as u64;
        for extent in &self.extents {
            if extent.target_type == LP_TARGET_TYPE_LINEAR {
                let start_byte = extent.target_data.saturating_mul(LP_SECTOR_SIZE);
                if start_byte < header_len_u64 {
                    return Err(SuperError::InvalidHeader(format!(
                        "linear extent starts at byte {start_byte} inside liblp metadata region ({header_len_u64} B)"
                    )));
                }
            }
        }
        let mut out = original_image.to_vec();
        out[..header_bytes.len()].copy_from_slice(&header_bytes);
        Ok(out)
    }

    /// Serializes a complete minimal `super` metadata image (reserved + primary/backup geometry + metadata slots).
    pub fn serialize_super_image(&self) -> SuperResult<Vec<u8>> {
        let slot_bytes = self.serialize_metadata_slot()?;
        let slot_cap = self.geometry.metadata_max_size as usize;
        let slot_count = self.geometry.metadata_slot_count as usize;
        let geo_bytes = self.geometry.to_bytes();

        let header_region =
            LP_METADATA_RESERVED_SIZE + 2 * LP_METADATA_GEOMETRY_SIZE + 2 * slot_count * slot_cap;
        let mut out = vec![0u8; header_region];
        out[LP_METADATA_RESERVED_SIZE..LP_METADATA_RESERVED_SIZE + LP_METADATA_GEOMETRY_SIZE]
            .copy_from_slice(&geo_bytes);
        out[LP_METADATA_RESERVED_SIZE + LP_METADATA_GEOMETRY_SIZE
            ..LP_METADATA_RESERVED_SIZE + 2 * LP_METADATA_GEOMETRY_SIZE]
            .copy_from_slice(&geo_bytes);

        let slots_base = LP_METADATA_RESERVED_SIZE + 2 * LP_METADATA_GEOMETRY_SIZE;
        for copy_idx in 0..2 {
            for slot_idx in 0..slot_count {
                let off = slots_base + (copy_idx * slot_count + slot_idx) * slot_cap;
                out[off..off + slot_bytes.len()].copy_from_slice(&slot_bytes);
            }
        }
        Ok(out)
    }
}

/// Parses `super` metadata from a raw image slice (reads primary geometry with backup fallback).
pub fn parse_super_metadata(image: &[u8], slot_index: usize) -> SuperResult<SuperMetadata> {
    let geo_primary = LP_METADATA_RESERVED_SIZE;
    let geo_backup = LP_METADATA_RESERVED_SIZE + LP_METADATA_GEOMETRY_SIZE;
    let geometry = if image.len() >= geo_primary + LP_METADATA_GEOMETRY_STRUCT_SIZE {
        LpGeometry::parse(&image[geo_primary..]).or_else(|_| {
            if image.len() >= geo_backup + LP_METADATA_GEOMETRY_STRUCT_SIZE {
                LpGeometry::parse(&image[geo_backup..])
            } else {
                Err(SuperError::InvalidGeometry(
                    "missing backup geometry".into(),
                ))
            }
        })?
    } else {
        return Err(SuperError::CorruptImage(
            "super image too small to contain liblp geometry".into(),
        ));
    };

    if slot_index >= geometry.metadata_slot_count as usize {
        return Err(SuperError::InvalidHeader(format!(
            "slot_index {slot_index} out of range (slot_count={})",
            geometry.metadata_slot_count
        )));
    }

    let slots_base = LP_METADATA_RESERVED_SIZE + 2 * LP_METADATA_GEOMETRY_SIZE;
    let slot_cap = geometry.metadata_max_size as usize;
    let slot_off = slots_base + slot_index * slot_cap;
    let slot_end = slot_off
        .checked_add(slot_cap)
        .filter(|&end| end <= image.len())
        .ok_or_else(|| SuperError::CorruptImage("metadata slot exceeds image bounds".into()))?;

    parse_metadata_slot(&image[slot_off..slot_end], geometry)
}

pub fn parse_metadata_slot(slot: &[u8], geometry: LpGeometry) -> SuperResult<SuperMetadata> {
    if slot.len() < 128 {
        return Err(SuperError::InvalidHeader(
            "metadata slot smaller than 128-byte header".into(),
        ));
    }
    let magic = read_u32_le(slot, 0);
    if magic != LP_METADATA_HEADER_MAGIC {
        return Err(SuperError::InvalidHeader(format!(
            "bad header magic 0x{magic:08x} (expected 0x{LP_METADATA_HEADER_MAGIC:08x})"
        )));
    }
    let major_version = read_u16_le(slot, 4);
    let minor_version = read_u16_le(slot, 6);
    if major_version != LP_METADATA_MAJOR_VERSION || minor_version > LP_METADATA_MINOR_VERSION_MAX {
        return Err(SuperError::InvalidHeader(format!(
            "unsupported liblp version {major_version}.{minor_version}"
        )));
    }
    let header_size = read_u32_le(slot, 8) as usize;
    if header_size < 128 || header_size > slot.len() {
        return Err(SuperError::InvalidHeader(format!(
            "invalid header_size {header_size}"
        )));
    }

    let expected_hdr_hash = &slot[12..44];
    let mut hdr_copy = slot[0..header_size].to_vec();
    hdr_copy[12..44].fill(0);
    let actual_hdr_hash = Sha256::digest(&hdr_copy);
    if actual_hdr_hash.as_slice() != expected_hdr_hash {
        return Err(SuperError::ChecksumMismatch {
            field: "header.header_checksum",
            expected: hex::encode(expected_hdr_hash),
            actual: hex::encode(actual_hdr_hash),
        });
    }

    let tables_size = read_u32_le(slot, 44) as usize;
    let tables_end = header_size
        .checked_add(tables_size)
        .filter(|&e| e <= slot.len())
        .ok_or_else(|| SuperError::InvalidHeader("tables exceed metadata slot bounds".into()))?;
    let tables = &slot[header_size..tables_end];

    let expected_tbl_hash = &slot[48..80];
    let actual_tbl_hash = Sha256::digest(tables);
    if actual_tbl_hash.as_slice() != expected_tbl_hash {
        return Err(SuperError::ChecksumMismatch {
            field: "header.tables_checksum",
            expected: hex::encode(expected_tbl_hash),
            actual: hex::encode(actual_tbl_hash),
        });
    }

    let (p_off, p_num, p_size) = read_table_desc(slot, 80);
    let (e_off, e_num, e_size) = read_table_desc(slot, 92);
    let (g_off, g_num, g_size) = read_table_desc(slot, 104);
    let (d_off, d_num, d_size) = read_table_desc(slot, 116);

    let p_cap = (p_num as usize).min(tables.len() / 52);
    let mut partitions = Vec::with_capacity(p_cap);
    for i in 0..p_num as usize {
        let base = (p_off as usize)
            .checked_add(
                i.checked_mul(p_size as usize)
                    .ok_or_else(|| SuperError::InvalidHeader("partition offset overflow".into()))?,
            )
            .ok_or_else(|| SuperError::InvalidHeader("partition offset overflow".into()))?;
        let end = base
            .checked_add(52)
            .ok_or_else(|| SuperError::InvalidHeader("partition entry overflow".into()))?;
        let rec = tables
            .get(base..end)
            .ok_or_else(|| SuperError::InvalidHeader("partition entry out of bounds".into()))?;
        partitions.push(LpPartition {
            name: read_fixed_str(&rec[0..LP_NAME_LEN]),
            attributes: read_u32_le(rec, 36),
            first_extent_index: read_u32_le(rec, 40),
            num_extents: read_u32_le(rec, 44),
            group_index: read_u32_le(rec, 48),
        });
    }

    let e_cap = (e_num as usize).min(tables.len() / 24);
    let mut extents = Vec::with_capacity(e_cap);
    for i in 0..e_num as usize {
        let base = (e_off as usize)
            .checked_add(
                i.checked_mul(e_size as usize)
                    .ok_or_else(|| SuperError::InvalidHeader("extent offset overflow".into()))?,
            )
            .ok_or_else(|| SuperError::InvalidHeader("extent offset overflow".into()))?;
        let end = base
            .checked_add(24)
            .ok_or_else(|| SuperError::InvalidHeader("extent entry overflow".into()))?;
        let rec = tables
            .get(base..end)
            .ok_or_else(|| SuperError::InvalidHeader("extent entry out of bounds".into()))?;
        extents.push(LpExtent {
            num_sectors: read_u64_le(rec, 0),
            target_type: read_u32_le(rec, 8),
            target_data: read_u64_le(rec, 12),
            target_source: read_u32_le(rec, 20),
        });
    }

    let g_cap = (g_num as usize).min(tables.len() / 48);
    let mut groups = Vec::with_capacity(g_cap);
    for i in 0..g_num as usize {
        let base = (g_off as usize)
            .checked_add(
                i.checked_mul(g_size as usize)
                    .ok_or_else(|| SuperError::InvalidHeader("group offset overflow".into()))?,
            )
            .ok_or_else(|| SuperError::InvalidHeader("group offset overflow".into()))?;
        let end = base
            .checked_add(48)
            .ok_or_else(|| SuperError::InvalidHeader("group entry overflow".into()))?;
        let rec = tables
            .get(base..end)
            .ok_or_else(|| SuperError::InvalidHeader("group entry out of bounds".into()))?;
        groups.push(LpPartitionGroup {
            name: read_fixed_str(&rec[0..LP_NAME_LEN]),
            flags: read_u32_le(rec, 36),
            maximum_size: read_u64_le(rec, 40),
        });
    }

    let d_cap = (d_num as usize).min(tables.len() / 64);
    let mut block_devices = Vec::with_capacity(d_cap);
    for i in 0..d_num as usize {
        let base = (d_off as usize)
            .checked_add(
                i.checked_mul(d_size as usize)
                    .ok_or_else(|| SuperError::InvalidHeader("block dev offset overflow".into()))?,
            )
            .ok_or_else(|| SuperError::InvalidHeader("block dev offset overflow".into()))?;
        let end = base
            .checked_add(64)
            .ok_or_else(|| SuperError::InvalidHeader("block dev entry overflow".into()))?;
        let rec = tables
            .get(base..end)
            .ok_or_else(|| SuperError::InvalidHeader("block device entry out of bounds".into()))?;
        block_devices.push(LpBlockDevice {
            first_logical_sector: read_u64_le(rec, 0),
            alignment: read_u32_le(rec, 8),
            alignment_offset: read_u32_le(rec, 12),
            size: read_u64_le(rec, 16),
            partition_name: read_fixed_str(&rec[20..56]),
            flags: read_u32_le(rec, 56),
        });
    }

    Ok(SuperMetadata {
        major_version,
        minor_version,
        geometry,
        partitions,
        extents,
        groups,
        block_devices,
    })
}

/// Asymmetric A/B slot layout plan (used for Dual-Boot & AURA Linux Cold-Boot).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AsymmetricSlotLayout {
    pub total_usable_bytes: u64,
    pub slot_a_bytes: u64,
    pub slot_b_bytes: u64,
    pub reserved_linux_bytes: u64,
    pub unallocated_bytes: u64,
    pub alignment_bytes: u64,
}

/// Computes an aligned asymmetric A/B slot allocation inside `super`.
pub fn compute_asymmetric_slot_layout(
    total_super_bytes: u64,
    reserved_metadata_bytes: u64,
    slot_a_ratio_percent: u8,
    linux_reserve_bytes: u64,
    alignment_bytes: u64,
) -> SuperResult<AsymmetricSlotLayout> {
    if !(10..=90).contains(&slot_a_ratio_percent) {
        return Err(SuperError::InvalidHeader(format!(
            "slot_a_ratio_percent {slot_a_ratio_percent} must be in 10..=90"
        )));
    }
    let align = alignment_bytes.max(LP_SECTOR_SIZE);
    let usable = total_super_bytes.saturating_sub(reserved_metadata_bytes);
    if linux_reserve_bytes > usable {
        return Err(SuperError::InsufficientSpace {
            location: "super".into(),
            required_bytes: linux_reserve_bytes,
            available_bytes: usable,
        });
    }
    let remaining = usable - linux_reserve_bytes;
    let align_down = |v: u64| (v / align) * align;
    let slot_a_bytes = align_down((remaining * u64::from(slot_a_ratio_percent)) / 100);
    let slot_b_bytes = align_down(remaining.saturating_sub(slot_a_bytes));
    let reserved_linux_bytes = align_down(linux_reserve_bytes);
    let unallocated_bytes = usable
        .saturating_sub(slot_a_bytes)
        .saturating_sub(slot_b_bytes)
        .saturating_sub(reserved_linux_bytes);

    Ok(AsymmetricSlotLayout {
        total_usable_bytes: usable,
        slot_a_bytes,
        slot_b_bytes,
        reserved_linux_bytes,
        unallocated_bytes,
        alignment_bytes: align,
    })
}

/// Generates a valid synthetic A/B `super` metadata image for unit tests & WASM demos.
pub fn build_synthetic_super_metadata(total_super_bytes: u64) -> SuperMetadata {
    let mb = 1024 * 1024;
    let sec = |bytes: u64| bytes / LP_SECTOR_SIZE;
    let first_sector = 2048u64;
    let mut cur_sector = first_sector;

    let mut extents = Vec::new();
    let mut partitions = Vec::new();
    let specs: &[(&str, u64, u32, u32)] = &[
        (
            "system_a",
            1536 * mb,
            LP_PARTITION_ATTR_READONLY | LP_PARTITION_ATTR_SLOT_SUFFIXED,
            1,
        ),
        (
            "vendor_a",
            768 * mb,
            LP_PARTITION_ATTR_READONLY | LP_PARTITION_ATTR_SLOT_SUFFIXED,
            1,
        ),
        (
            "product_a",
            1024 * mb,
            LP_PARTITION_ATTR_READONLY | LP_PARTITION_ATTR_SLOT_SUFFIXED,
            1,
        ),
        (
            "system_ext_a",
            512 * mb,
            LP_PARTITION_ATTR_READONLY | LP_PARTITION_ATTR_SLOT_SUFFIXED,
            1,
        ),
        (
            "system_b",
            1280 * mb,
            LP_PARTITION_ATTR_READONLY | LP_PARTITION_ATTR_SLOT_SUFFIXED,
            2,
        ),
        (
            "vendor_b",
            512 * mb,
            LP_PARTITION_ATTR_READONLY | LP_PARTITION_ATTR_SLOT_SUFFIXED,
            2,
        ),
    ];

    for (idx, (name, bytes, attrs, group_idx)) in specs.iter().enumerate() {
        let num_sectors = sec(*bytes);
        extents.push(LpExtent {
            num_sectors,
            target_type: LP_TARGET_TYPE_LINEAR,
            target_data: cur_sector,
            target_source: 0,
        });
        partitions.push(LpPartition {
            name: (*name).to_string(),
            attributes: *attrs,
            first_extent_index: idx as u32,
            num_extents: 1,
            group_index: *group_idx,
        });
        cur_sector += num_sectors;
    }

    SuperMetadata {
        major_version: LP_METADATA_MAJOR_VERSION,
        minor_version: 2,
        geometry: LpGeometry::default(),
        partitions,
        extents,
        groups: vec![
            LpPartitionGroup {
                name: "default".into(),
                flags: 0,
                maximum_size: 0,
            },
            LpPartitionGroup {
                name: "qti_dynamic_partitions_a".into(),
                flags: 0,
                maximum_size: 6 * 1024 * mb,
            },
            LpPartitionGroup {
                name: "qti_dynamic_partitions_b".into(),
                flags: 0,
                maximum_size: 6 * 1024 * mb,
            },
        ],
        block_devices: vec![LpBlockDevice {
            first_logical_sector: first_sector,
            alignment: mb as u32,
            alignment_offset: 0,
            size: total_super_bytes,
            partition_name: "super".into(),
            flags: LP_BLOCK_DEVICE_SLOT_SUFFIXED,
        }],
    }
}

/// Planned extent copy operations for cloning dynamic partitions from one A/B slot to another.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlotClonePlan {
    pub source_slot: String,
    pub target_slot: String,
    pub cloned_partitions: Vec<String>,
    pub total_bytes: u64,
}

/// Plans cloning all slot-suffixed partitions from `source_suffix` (`"_a"` or `"_b"`) into
/// `target_suffix`, failing closed if `super` lacks enough free space for the cloned extents.
pub fn plan_slot_clone(
    meta: &SuperMetadata,
    source_suffix: &str,
    target_suffix: &str,
) -> SuperResult<SlotClonePlan> {
    if source_suffix == target_suffix
        || !matches!(source_suffix, "_a" | "_b")
        || !matches!(target_suffix, "_a" | "_b")
    {
        return Err(SuperError::InvalidHeader(format!(
            "invalid slot clone pair '{source_suffix}' -> '{target_suffix}'"
        )));
    }
    let mut cloned = Vec::new();
    let mut total_bytes = 0u64;
    for part in &meta.partitions {
        if let Some(stem) = part.name.strip_suffix(source_suffix) {
            let dst_name = format!("{stem}{target_suffix}");
            let size = meta.partition_size_bytes(&part.name).unwrap_or(0);
            let existing = meta.partition_size_bytes(&dst_name).unwrap_or(0);
            if size > existing {
                total_bytes = total_bytes.saturating_add(size - existing);
            }
            cloned.push(dst_name);
        }
    }
    if total_bytes > meta.free_super_bytes() {
        return Err(SuperError::InsufficientSpace {
            location: "super".to_string(),
            required_bytes: total_bytes,
            available_bytes: meta.free_super_bytes(),
        });
    }
    Ok(SlotClonePlan {
        source_slot: source_suffix.to_string(),
        target_slot: target_suffix.to_string(),
        cloned_partitions: cloned,
        total_bytes,
    })
}

/// Clones `source_suffix` partition metadata entries into `target_suffix` in-memory
/// (allocating new contiguous extents starting after the highest currently occupied sector).
pub fn clone_slot_metadata(
    meta: &mut SuperMetadata,
    source_suffix: &str,
    target_suffix: &str,
) -> SuperResult<SlotClonePlan> {
    let plan = plan_slot_clone(meta, source_suffix, target_suffix)?;
    let target_group_suffix = target_suffix;
    let target_group_idx = meta
        .groups
        .iter()
        .position(|g| g.name.ends_with(target_group_suffix))
        .unwrap_or(0);
    let mut next_sector = meta
        .extents
        .iter()
        .map(|e| e.target_data.saturating_add(e.num_sectors))
        .max()
        .unwrap_or(2048);

    let sources: Vec<(String, u32, u64)> = meta
        .partitions
        .iter()
        .filter_map(|p| {
            let stem = p.name.strip_suffix(source_suffix)?;
            let size = meta.partition_size_bytes(&p.name)?;
            Some((format!("{stem}{target_suffix}"), p.attributes, size))
        })
        .collect();

    for (dst_name, attrs, size_bytes) in sources {
        if meta.partitions.iter().any(|p| p.name == dst_name) {
            continue;
        }
        let num_sectors = size_bytes / LP_SECTOR_SIZE;
        let ext_idx = meta.extents.len() as u32;
        meta.extents.push(LpExtent {
            num_sectors,
            target_type: LP_TARGET_TYPE_LINEAR,
            target_data: next_sector,
            target_source: 0,
        });
        meta.partitions.push(LpPartition {
            name: dst_name,
            attributes: attrs,
            first_extent_index: ext_idx,
            num_extents: 1,
            group_index: target_group_idx as u32,
        });
        next_sector = next_sector.saturating_add(num_sectors);
    }

    Ok(plan)
}

fn read_u16_le(buf: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([buf[off], buf[off + 1]])
}

fn read_u32_le(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

fn read_u64_le(buf: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        buf[off],
        buf[off + 1],
        buf[off + 2],
        buf[off + 3],
        buf[off + 4],
        buf[off + 5],
        buf[off + 6],
        buf[off + 7],
    ])
}

fn read_table_desc(buf: &[u8], off: usize) -> (u32, u32, u32) {
    (
        read_u32_le(buf, off),
        read_u32_le(buf, off + 4),
        read_u32_le(buf, off + 8),
    )
}

fn write_table_desc(buf: &mut [u8], off: usize, tbl_off: u32, num: u32, entry_size: u32) {
    buf[off..off + 4].copy_from_slice(&tbl_off.to_le_bytes());
    buf[off + 4..off + 8].copy_from_slice(&num.to_le_bytes());
    buf[off + 8..off + 12].copy_from_slice(&entry_size.to_le_bytes());
}

fn read_fixed_str(buf: &[u8]) -> String {
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    String::from_utf8_lossy(&buf[..end]).into_owned()
}

fn push_fixed_str(out: &mut Vec<u8>, s: &str, len: usize) {
    let mut fixed = vec![0u8; len];
    let bytes = s.as_bytes();
    let copy_len = bytes.len().min(len);
    fixed[..copy_len].copy_from_slice(&bytes[..copy_len]);
    out.extend_from_slice(&fixed);
}
