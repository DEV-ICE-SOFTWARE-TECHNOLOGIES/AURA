//! OS-free Pure-Rust AURA Anchor (`aura_core`) partition planner, injector, and Auto-Re-Attach
//! helper for Mode 3 (`AURA Full` / unlocked bootloader) dynamic `super` (`liblp`) layouts.
//!
//! Strictly `#![forbid(unsafe_code)]` and `wasm32-unknown-unknown`-compatible.

#![forbid(unsafe_code)]

use aura_su::uapi::TrustMode;
use serde::{Deserialize, Serialize};

use crate::error::{SuperError, SuperResult};
use crate::liblp::{
    LP_SECTOR_SIZE, LP_TARGET_TYPE_LINEAR, LpExtent, LpPartition, LpPartitionGroup, SuperMetadata,
};

/// Logical partition name reserved inside `super` for the persistent AURA anchor.
pub const AURA_ANCHOR_PARTITION_NAME: &str = "aura_core";

/// Dedicated `liblp` partition group for `aura_core`.
pub const AURA_ANCHOR_GROUP_NAME: &str = "aura_anchor";

/// Minimum supported `aura_core` size in MiB.
pub const AURA_ANCHOR_MIN_MIB: u64 = 32;

/// Maximum supported `aura_core` size in MiB.
pub const AURA_ANCHOR_MAX_MIB: u64 = 64;

/// Default recommended `aura_core` size in MiB.
pub const AURA_ANCHOR_DEFAULT_MIB: u64 = 48;

const MIB: u64 = 1024 * 1024;
const DEFAULT_ALIGNMENT_BYTES: u64 = MIB;

/// Inspection result describing whether `aura_core` already exists inside `super`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnchorStatus {
    pub present: bool,
    pub size_bytes: u64,
    pub group_name: Option<String>,
    pub first_sector: Option<u64>,
    pub readonly: bool,
}

/// Validated allocation plan for adding `aura_core` into a `SuperMetadata` table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnchorPlan {
    pub partition_name: String,
    pub group_name: String,
    pub size_bytes: u64,
    pub start_sector: u64,
    pub num_sectors: u64,
    pub alignment_bytes: u64,
}

/// Declarative Auto-Re-Attach recovery plan executed after a ROM or kernel update in `AURA Full`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnchorReattachPlan {
    pub anchor_found: bool,
    pub anchor_size_bytes: u64,
    pub target_slot: String,
    pub kmi: String,
    pub requires_lkm_reload: bool,
    pub requires_boot_reattach: bool,
    pub steps: Vec<String>,
}

/// Inspects a parsed `SuperMetadata` table for an existing `aura_core` anchor partition.
pub fn inspect_anchor_partition(meta: &SuperMetadata) -> AnchorStatus {
    let Some(part) = meta
        .partitions
        .iter()
        .find(|p| p.name == AURA_ANCHOR_PARTITION_NAME)
    else {
        return AnchorStatus {
            present: false,
            size_bytes: 0,
            group_name: None,
            first_sector: None,
            readonly: false,
        };
    };

    let size_bytes = meta
        .partition_size_bytes(AURA_ANCHOR_PARTITION_NAME)
        .unwrap_or(0);
    let group_name = meta
        .groups
        .get(part.group_index as usize)
        .map(|g| g.name.clone());
    let first_sector = meta
        .extents
        .get(part.first_extent_index as usize)
        .filter(|e| e.target_type == LP_TARGET_TYPE_LINEAR)
        .map(|e| e.target_data);

    AnchorStatus {
        present: true,
        size_bytes,
        group_name,
        first_sector,
        readonly: part.is_readonly(),
    }
}

/// Computes a non-overlapping, aligned allocation plan for `aura_core` (32–64 MiB).
///
/// Strictly requires `TrustMode::AuraFull` (Mode 3, unlocked bootloader). Locked bootloader modes
/// (`GhostSession` and `AuraVault`) are rejected before modifying any metadata.
pub fn plan_anchor_allocation(
    meta: &SuperMetadata,
    size_mib: u64,
    trust_mode: TrustMode,
) -> SuperResult<AnchorPlan> {
    if trust_mode != TrustMode::AuraFull {
        return Err(SuperError::InvalidHeader(format!(
            "AURA Anchor (`{AURA_ANCHOR_PARTITION_NAME}`) is only permitted in AURA Full mode (active: {})",
            trust_mode.badge()
        )));
    }
    if !(AURA_ANCHOR_MIN_MIB..=AURA_ANCHOR_MAX_MIB).contains(&size_mib) {
        return Err(SuperError::InvalidHeader(format!(
            "aura_core size {size_mib} MiB out of allowed range ({AURA_ANCHOR_MIN_MIB}..={AURA_ANCHOR_MAX_MIB} MiB)"
        )));
    }
    if inspect_anchor_partition(meta).present {
        return Err(SuperError::InvalidHeader(format!(
            "anchor partition `{AURA_ANCHOR_PARTITION_NAME}` already exists in super"
        )));
    }

    let size_bytes = size_mib
        .checked_mul(MIB)
        .ok_or_else(|| SuperError::InvalidHeader("anchor size overflow".into()))?;
    let total_super = meta.total_super_bytes();
    let alignment_bytes = meta
        .block_devices
        .first()
        .map(|d| u64::from(d.alignment))
        .filter(|&a| a >= LP_SECTOR_SIZE && a.is_multiple_of(LP_SECTOR_SIZE))
        .unwrap_or(DEFAULT_ALIGNMENT_BYTES);

    let meta_region_bytes = meta.metadata_region_size() as u64;
    let first_dev_bytes = meta
        .block_devices
        .first()
        .map(|d| d.first_logical_sector.saturating_mul(LP_SECTOR_SIZE))
        .unwrap_or(0);
    let highest_extent_end_bytes = meta
        .extents
        .iter()
        .filter(|e| e.target_type == LP_TARGET_TYPE_LINEAR)
        .map(|e| {
            e.target_data
                .saturating_mul(LP_SECTOR_SIZE)
                .saturating_add(e.byte_len())
        })
        .max()
        .unwrap_or(0);

    let min_start = meta_region_bytes
        .max(first_dev_bytes)
        .max(highest_extent_end_bytes);
    let aligned_start_bytes = align_up(min_start, alignment_bytes)?;
    let end_bytes = aligned_start_bytes
        .checked_add(size_bytes)
        .ok_or_else(|| SuperError::InvalidHeader("anchor end offset overflow".into()))?;

    if end_bytes > total_super {
        let available_bytes = total_super.saturating_sub(aligned_start_bytes);
        return Err(SuperError::InsufficientSpace {
            location: "super (after highest linear extent)".into(),
            required_bytes: size_bytes,
            available_bytes,
        });
    }

    Ok(AnchorPlan {
        partition_name: AURA_ANCHOR_PARTITION_NAME.to_string(),
        group_name: AURA_ANCHOR_GROUP_NAME.to_string(),
        size_bytes,
        start_sector: aligned_start_bytes / LP_SECTOR_SIZE,
        num_sectors: size_bytes / LP_SECTOR_SIZE,
        alignment_bytes,
    })
}

/// Injects an `AnchorPlan` directly into `meta`, creating the `aura_anchor` group if absent.
///
/// The resulting `aura_core` logical partition is intentionally writable (`readonly = false`) and
/// NOT slot-suffixed so it survives A/B OTA swaps and ROM/kernel reinstalls.
pub fn inject_anchor_partition(meta: &mut SuperMetadata, plan: &AnchorPlan) -> SuperResult<()> {
    let min_bytes = AURA_ANCHOR_MIN_MIB * MIB;
    let max_bytes = AURA_ANCHOR_MAX_MIB * MIB;
    if plan.size_bytes < min_bytes || plan.size_bytes > max_bytes {
        return Err(SuperError::InvalidHeader(format!(
            "anchor plan size {} B out of range ({min_bytes}..={max_bytes} B)",
            plan.size_bytes
        )));
    }
    if meta
        .partitions
        .iter()
        .any(|p| p.name == plan.partition_name)
    {
        return Err(SuperError::InvalidHeader(format!(
            "partition `{}` already exists in super",
            plan.partition_name
        )));
    }
    let start_byte = plan.start_sector.saturating_mul(LP_SECTOR_SIZE);
    let end_byte = start_byte.saturating_add(plan.num_sectors.saturating_mul(LP_SECTOR_SIZE));
    if start_byte < meta.metadata_region_size() as u64 {
        return Err(SuperError::InvalidHeader(
            "anchor extent overlaps liblp metadata region".into(),
        ));
    }
    if end_byte > meta.total_super_bytes() {
        return Err(SuperError::InsufficientSpace {
            location: "super".into(),
            required_bytes: plan.size_bytes,
            available_bytes: meta.total_super_bytes().saturating_sub(start_byte),
        });
    }

    let group_index = match meta.groups.iter().position(|g| g.name == plan.group_name) {
        Some(idx) => {
            if meta.groups[idx].maximum_size < plan.size_bytes {
                meta.groups[idx].maximum_size = plan.size_bytes;
            }
            idx as u32
        }
        None => {
            let idx = meta.groups.len() as u32;
            meta.groups.push(LpPartitionGroup {
                name: plan.group_name.clone(),
                flags: 0,
                maximum_size: plan.size_bytes,
            });
            idx
        }
    };

    let first_extent_index = meta.extents.len() as u32;
    meta.extents.push(LpExtent {
        num_sectors: plan.num_sectors,
        target_type: LP_TARGET_TYPE_LINEAR,
        target_data: plan.start_sector,
        target_source: 0,
    });

    meta.partitions.push(LpPartition {
        name: plan.partition_name.clone(),
        attributes: 0,
        first_extent_index,
        num_extents: 1,
        group_index,
    });

    Ok(())
}

/// Builds a declarative Auto-Re-Attach plan ("Install Once, Never Re-Root Again") for a slot or
/// kernel change in `AURA Full` mode.
pub fn plan_auto_reattach(
    meta: &SuperMetadata,
    target_slot: &str,
    kmi: &str,
    trust_mode: TrustMode,
) -> SuperResult<AnchorReattachPlan> {
    if trust_mode != TrustMode::AuraFull {
        return Err(SuperError::InvalidHeader(format!(
            "Auto-Re-Attach requires AURA Full mode (active: {})",
            trust_mode.badge()
        )));
    }
    let slot_norm = match target_slot.trim().to_ascii_lowercase().as_str() {
        "a" | "_a" => "_a".to_string(),
        "b" | "_b" => "_b".to_string(),
        other => {
            return Err(SuperError::InvalidHeader(format!(
                "invalid target slot `{other}` (expected `_a` or `_b`)"
            )));
        }
    };
    let kmi_trimmed = kmi.trim();
    if kmi_trimmed.is_empty() {
        return Err(SuperError::InvalidHeader(
            "KMI string must not be empty".into(),
        ));
    }

    let status = inspect_anchor_partition(meta);
    let mut steps = Vec::new();
    if status.present {
        steps.push(format!(
            "Mount logical partition `/dev/block/mapper/{AURA_ANCHOR_PARTITION_NAME}` read-only"
        ));
        steps.push("Verify pinned Ed25519 anchor manifest and `/etc/aura/su.pub`".into());
        steps.push(format!(
            "Select matching KMI module `aura_su_{kmi_trimmed}.ko` for slot `{slot_norm}`"
        ));
        steps.push("Re-attach early-boot initramfs hook without wiping `/data/adb/aura/`".into());
        steps.push(
            "Restart `aurad` and perform Generic Netlink `aura_su_v1` Ed25519 handshake".into(),
        );
    } else {
        steps.push(format!(
            "Anchor `{AURA_ANCHOR_PARTITION_NAME}` not provisioned; allocate 32–64 MiB first"
        ));
    }

    Ok(AnchorReattachPlan {
        anchor_found: status.present,
        anchor_size_bytes: status.size_bytes,
        target_slot: slot_norm,
        kmi: kmi_trimmed.to_string(),
        requires_lkm_reload: status.present,
        requires_boot_reattach: status.present,
        steps,
    })
}

fn align_up(value: u64, alignment: u64) -> SuperResult<u64> {
    let rem = value % alignment;
    if rem == 0 {
        Ok(value)
    } else {
        value
            .checked_add(alignment - rem)
            .ok_or_else(|| SuperError::InvalidHeader("alignment overflow".into()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::liblp::{build_synthetic_super_metadata, parse_super_metadata};

    fn test_super_with_headroom(total_gib: u64) -> SuperMetadata {
        let mut meta = build_synthetic_super_metadata(total_gib * 1024 * MIB);
        let safe_start = (meta.metadata_region_size() as u64).div_ceil(LP_SECTOR_SIZE) + 2048;
        let mut cursor = safe_start;
        for ext in &mut meta.extents {
            if ext.target_type == LP_TARGET_TYPE_LINEAR {
                ext.target_data = cursor;
                cursor = cursor.saturating_add(ext.num_sectors);
            }
        }
        meta
    }

    #[test]
    fn anchor_plan_enforces_mode_bounds_and_roundtrips_liblp() {
        let mut meta = test_super_with_headroom(12);
        assert!(!inspect_anchor_partition(&meta).present);

        // Locked modes must be rejected.
        assert!(plan_anchor_allocation(&meta, 48, TrustMode::GhostSession).is_err());
        assert!(plan_anchor_allocation(&meta, 48, TrustMode::AuraVault).is_err());

        // Size bounds must stay strictly inside 32..=64 MiB.
        assert!(plan_anchor_allocation(&meta, 16, TrustMode::AuraFull).is_err());
        assert!(plan_anchor_allocation(&meta, 96, TrustMode::AuraFull).is_err());

        let plan =
            plan_anchor_allocation(&meta, AURA_ANCHOR_DEFAULT_MIB, TrustMode::AuraFull).unwrap();
        assert_eq!(plan.size_bytes, 48 * MIB);
        assert_eq!(plan.partition_name, AURA_ANCHOR_PARTITION_NAME);

        inject_anchor_partition(&mut meta, &plan).unwrap();

        // Duplicate injection must fail.
        assert!(plan_anchor_allocation(&meta, 48, TrustMode::AuraFull).is_err());
        assert!(inject_anchor_partition(&mut meta, &plan).is_err());

        let serialized = meta.serialize_super_image().unwrap();
        let reparsed = parse_super_metadata(&serialized, 0).unwrap();
        let status = inspect_anchor_partition(&reparsed);
        assert!(status.present);
        assert_eq!(status.size_bytes, 48 * MIB);
        assert_eq!(status.group_name.as_deref(), Some(AURA_ANCHOR_GROUP_NAME));
        assert!(!status.readonly);
    }

    #[test]
    fn anchor_plan_rejects_insufficient_super_space() {
        let meta = test_super_with_headroom(4);
        assert!(matches!(
            plan_anchor_allocation(&meta, 48, TrustMode::AuraFull),
            Err(SuperError::InsufficientSpace { .. })
        ));
    }

    #[test]
    fn auto_reattach_plan_reports_presence_and_slot_normalization() {
        let mut meta = test_super_with_headroom(12);
        let missing = plan_auto_reattach(&meta, "b", "android15-6.6", TrustMode::AuraFull).unwrap();
        assert!(!missing.anchor_found);
        assert!(!missing.requires_boot_reattach);

        let plan = plan_anchor_allocation(&meta, 32, TrustMode::AuraFull).unwrap();
        inject_anchor_partition(&mut meta, &plan).unwrap();
        let found = plan_auto_reattach(&meta, "_b", "android15-6.6", TrustMode::AuraFull).unwrap();
        assert!(found.anchor_found);
        assert_eq!(found.anchor_size_bytes, 32 * MIB);
        assert_eq!(found.target_slot, "_b");
        assert!(found.requires_lkm_reload);
        assert!(found.requires_boot_reattach);
        assert!(found.steps.len() >= 4);

        assert!(plan_auto_reattach(&meta, "a", "android15-6.6", TrustMode::AuraVault).is_err());
        assert!(plan_auto_reattach(&meta, "c", "android15-6.6", TrustMode::AuraFull).is_err());
    }
}
