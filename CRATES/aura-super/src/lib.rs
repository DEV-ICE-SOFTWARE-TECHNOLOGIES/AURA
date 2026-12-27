//! AURA Super — Pure-Rust Android `super` (`liblp`) parser/serializer,
//! asymmetric A/B slot sizer, pre-flight guards, and clean-room RO2RW/DFE pipeline.
//!
//! MIT OR Apache-2.0 · 100% OS-free core (`wasm32-unknown-unknown`-compatible).

pub mod anchor;
pub mod error;
pub mod liblp;
pub mod preflight;
pub mod ro2rw;

pub use anchor::{
    AURA_ANCHOR_DEFAULT_MIB, AURA_ANCHOR_GROUP_NAME, AURA_ANCHOR_MAX_MIB, AURA_ANCHOR_MIN_MIB,
    AURA_ANCHOR_PARTITION_NAME, AnchorPlan, AnchorReattachPlan, AnchorStatus,
    inject_anchor_partition, inspect_anchor_partition, plan_anchor_allocation, plan_auto_reattach,
};

pub use error::{SuperError, SuperResult};
pub use liblp::{
    AsymmetricSlotLayout, LP_BLOCK_DEVICE_SLOT_SUFFIXED, LP_METADATA_GEOMETRY_MAGIC,
    LP_METADATA_GEOMETRY_SIZE, LP_METADATA_HEADER_MAGIC, LP_METADATA_MAJOR_VERSION,
    LP_PARTITION_ATTR_DISABLED, LP_PARTITION_ATTR_READONLY, LP_PARTITION_ATTR_SLOT_SUFFIXED,
    LP_PARTITION_ATTR_UPDATED, LP_SECTOR_SIZE, LP_TARGET_TYPE_LINEAR, LP_TARGET_TYPE_ZERO,
    LpBlockDevice, LpExtent, LpGeometry, LpPartition, LpPartitionGroup, SlotClonePlan,
    SuperMetadata, build_synthetic_super_metadata, clone_slot_metadata,
    compute_asymmetric_slot_layout, parse_metadata_slot, parse_super_metadata, plan_slot_clone,
};
pub use preflight::{
    LogicalFsKind, LogicalPartitionReport, SuperPreflightReport, WorkspaceSpace,
    detect_vab_pending, parse_df_free_bytes, parse_logical_mounts, run_super_preflight,
};
pub use ro2rw::{
    AVB_FLAG_HASHTREE_DISABLED, AVB_FLAG_VERIFICATION_DISABLED, AVB_VBMETA_MAGIC,
    DEFAULT_RW_HEADROOM_PERCENT, Ro2RwMode, Ro2RwOutputMode, Ro2RwRequest, Ro2RwResult,
    SUPER_BACKUP_DIR, SuperBackupManifest, convert_super_metadata_ro2rw, create_super_backup,
    direct_flash_super_image, patch_fstab_dfe, patch_vbmeta_disable_verity, validate_ro2rw_guards,
    validate_ro2rw_guards_with_guard, verify_and_read_super_backup, write_patched_vbmeta_to_block,
};

#[cfg(test)]
mod tests {
    use super::*;
    use aura_su::MockSys;
    use std::path::Path;

    #[test]
    fn liblp_synthetic_image_roundtrips_and_detects_tampering() {
        let meta = build_synthetic_super_metadata(10 * 1024 * 1024 * 1024);
        let img = meta.serialize_super_image().expect("serialize");
        let parsed = parse_super_metadata(&img, 0).expect("parse");
        assert_eq!(parsed.partitions.len(), meta.partitions.len());
        assert_eq!(parsed.groups.len(), meta.groups.len());
        assert_eq!(
            parsed.partition_size_bytes("system_a"),
            Some(1536 * 1024 * 1024)
        );
        assert!(parsed.partitions[0].is_readonly());

        // Slot clone plans and clones missing `_b` partitions (e.g. `product_b`, `system_ext_b`).
        let mut cloned_meta = meta.clone();
        let plan = clone_slot_metadata(&mut cloned_meta, "_a", "_b").expect("slot clone");
        assert_eq!(plan.source_slot, "_a");
        assert_eq!(plan.target_slot, "_b");
        assert!(cloned_meta.partition_size_bytes("product_b").is_some());
        assert!(cloned_meta.partition_size_bytes("system_ext_b").is_some());
        let reparsed = parse_super_metadata(&cloned_meta.serialize_super_image().unwrap(), 0)
            .expect("reparse cloned super");
        assert!(reparsed.partition_size_bytes("product_b").is_some());

        // Tamper a byte in the metadata header -> checksum mismatch.
        let mut tampered = img.clone();
        let slot_off = LP_METADATA_GEOMETRY_SIZE + 2 * LP_METADATA_GEOMETRY_SIZE;
        tampered[slot_off + 100] ^= 0xFF;
        assert!(parse_super_metadata(&tampered, 0).is_err());

        // Corrupt primary geometry -> backup geometry recovers cleanly.
        let mut geo_corrupt = img;
        geo_corrupt[LP_METADATA_GEOMETRY_SIZE + 2] ^= 0xAA;
        let recovered = parse_super_metadata(&geo_corrupt, 0).expect("backup geometry recovery");
        assert_eq!(recovered.partitions.len(), meta.partitions.len());
    }

    #[test]
    fn asymmetric_slot_layout_aligns_and_reserves_linux_space() {
        let gb = 1024 * 1024 * 1024u64;
        let layout =
            compute_asymmetric_slot_layout(12 * gb, 16 * 1024 * 1024, 65, 2 * gb, 1024 * 1024)
                .expect("layout");
        assert_eq!(layout.slot_a_bytes % (1024 * 1024), 0);
        assert_eq!(layout.slot_b_bytes % (1024 * 1024), 0);
        assert_eq!(layout.reserved_linux_bytes, 2 * gb);
        assert!(layout.slot_a_bytes > layout.slot_b_bytes);
        assert!(
            layout.slot_a_bytes + layout.slot_b_bytes + layout.reserved_linux_bytes
                <= layout.total_usable_bytes
        );
        assert!(compute_asymmetric_slot_layout(gb, 0, 50, 2 * gb, 1024 * 1024).is_err());
    }

    #[test]
    fn ro2rw_guards_enforce_vab_dfe_ack_backup_confirm_and_unmount() {
        let meta = build_synthetic_super_metadata(10 * 1024 * 1024 * 1024);
        let raw = meta.serialize_super_image().unwrap();
        let clean_preflight = SuperPreflightReport {
            super_block_path: Some("/dev/block/by-name/super".into()),
            active_slot: "_a".into(),
            logical_partitions: vec![],
            vab_merge_pending: false,
            vab_status_raw: "none".into(),
            workspaces: vec![],
            has_erofs: true,
            has_shared_blocks: false,
            warnings: vec![],
        };

        // Default BuildOnly succeeds cleanly.
        let (converted, res) =
            convert_super_metadata_ro2rw(&raw, &Ro2RwRequest::default(), &clean_preflight)
                .expect("build only");
        assert!(!res.modified_partitions.is_empty());
        assert!(!converted.partitions[0].is_readonly());

        // DFE without acknowledgement fails.
        let dfe_req = Ro2RwRequest {
            mode: Ro2RwMode::DfeAndRo2Rw,
            dfe_acknowledged: false,
            ..Default::default()
        };
        assert!(matches!(
            validate_ro2rw_guards(&dfe_req, &clean_preflight),
            Err(SuperError::DfeError(_))
        ));

        // DirectFlash without backup fails.
        let direct_no_backup = Ro2RwRequest {
            output_mode: Ro2RwOutputMode::DirectFlash,
            physical_confirm_digest: Some("0123456789abcdef".into()),
            ..Default::default()
        };
        assert!(matches!(
            validate_ro2rw_guards(&direct_no_backup, &clean_preflight),
            Err(SuperError::BackupError(_))
        ));

        // DirectFlash without PhysicalInputGate confirmation fails.
        let direct_no_confirm = Ro2RwRequest {
            output_mode: Ro2RwOutputMode::DirectFlash,
            backup_id: Some("stock-001".into()),
            physical_confirm_digest: None,
            ..Default::default()
        };
        assert!(matches!(
            validate_ro2rw_guards(&direct_no_confirm, &clean_preflight),
            Err(SuperError::ConfirmationRequired)
        ));

        // Pending VAB merge blocks everything.
        let mut vab_pf = clean_preflight.clone();
        vab_pf.vab_merge_pending = true;
        vab_pf.vab_status_raw = "state: merging".into();
        assert!(matches!(
            validate_ro2rw_guards(&Ro2RwRequest::default(), &vab_pf),
            Err(SuperError::VabMergeActive { .. })
        ));
    }

    #[test]
    fn dfe_patches_fstab_and_vbmeta_deterministically() {
        let fstab = "/dev/block/by-name/userdata /data f2fs noatime,nosuid wait,check,fileencryption=aes-256-xts:aes-256-cts:v2,metadata_encryption=aes-256-xts,quota\n\
                     /dev/block/mapper/system /system erofs ro wait,avb=vbmeta_system,verify\n";
        let (patched, removed) = patch_fstab_dfe(fstab);
        assert!(removed >= 4);
        assert!(!patched.contains("fileencryption"));
        assert!(!patched.contains("metadata_encryption"));
        assert!(!patched.contains("avb="));
        assert!(!patched.contains("verify"));
        assert!(patched.contains("quota"));

        let mut vbmeta = vec![0u8; 256];
        vbmeta[0..4].copy_from_slice(AVB_VBMETA_MAGIC);
        let out = patch_vbmeta_disable_verity(&vbmeta).expect("patch vbmeta");
        let flags = u32::from_be_bytes([out[120], out[121], out[122], out[123]]);
        assert_eq!(
            flags,
            AVB_FLAG_HASHTREE_DISABLED | AVB_FLAG_VERIFICATION_DISABLED
        );
    }

    #[test]
    fn backup_and_verify_detect_corruption() {
        let sys = MockSys::default();
        let dir = Path::new("/data/adb/aura/super-backups");
        let payload = b"synthetic-super-image-bytes".to_vec();
        let manifest = create_super_backup(
            &sys,
            dir,
            "stock_20261220",
            "super",
            1_766_200_000,
            &payload,
        )
        .expect("backup");
        let (loaded, bytes) =
            verify_and_read_super_backup(&sys, dir, &manifest.backup_id).expect("verify");
        assert_eq!(bytes, payload);
        assert_eq!(loaded.sha256, manifest.sha256);

        // Corrupt image -> checksum mismatch.
        aura_su::FsOps::write_bytes(&sys, Path::new(&manifest.image_path), b"corrupted!").unwrap();
        assert!(matches!(
            verify_and_read_super_backup(&sys, dir, &manifest.backup_id),
            Err(SuperError::ChecksumMismatch { .. })
        ));
    }

    #[test]
    fn ro2rw_preserves_logical_partition_payload_bytes_after_metadata_region() {
        let mut meta = build_synthetic_super_metadata(10 * 1024 * 1024 * 1024);
        let meta_region = meta.metadata_region_size();
        // Place linear extents cleanly after the metadata region
        let safe_start_sector = (meta_region as u64).div_ceil(LP_SECTOR_SIZE) + 16;
        let mut cursor_sector = safe_start_sector;
        for ext in &mut meta.extents {
            if ext.target_type == LP_TARGET_TYPE_LINEAR {
                ext.target_data = cursor_sector;
                cursor_sector = cursor_sector.saturating_add(ext.num_sectors);
            }
        }

        let header_only = meta.serialize_super_image().expect("serialize");
        assert_eq!(header_only.len(), meta_region);

        let payload_len = 65_536usize;
        let mut full_image = Vec::with_capacity(meta_region + payload_len);
        full_image.extend_from_slice(&header_only);
        for i in 0..payload_len {
            full_image.push(((i * 37) ^ 0xA5) as u8);
        }

        let clean_preflight = SuperPreflightReport {
            super_block_path: Some("/dev/block/by-name/super".into()),
            active_slot: "_a".into(),
            logical_partitions: vec![],
            vab_merge_pending: false,
            vab_status_raw: "none".into(),
            workspaces: vec![],
            has_erofs: true,
            has_shared_blocks: false,
            warnings: vec![],
        };

        let (converted, res) =
            convert_super_metadata_ro2rw(&full_image, &Ro2RwRequest::default(), &clean_preflight)
                .expect("convert preserving payload");
        assert!(!converted.partitions[0].is_readonly());
        assert_eq!(res.output_bytes.len(), full_image.len());
        assert_eq!(
            &res.output_bytes[meta_region..],
            &full_image[meta_region..],
            "logical partition payload bytes must remain byte-for-byte identical"
        );
        let reparsed = parse_super_metadata(&res.output_bytes, 0).expect("reparse");
        assert!(!reparsed.partitions[0].is_readonly());

        // Overlapping extent inside metadata region must be rejected loudly
        meta.extents[0].target_data = 1;
        assert!(
            meta.patch_super_image_preserving_payload(&full_image)
                .is_err()
        );
    }

    #[test]
    fn write_permit_guards_super_direct_flash_and_vbmeta_write() {
        let locked = aura_su::LockedBootloaderGuard::probe(
            &aura_su::MockSessionEnv::new()
                .with_cmdline("androidboot.flash.locked=1 androidboot.verifiedbootstate=green"),
        );
        let unlocked = aura_su::LockedBootloaderGuard::probe(
            &aura_su::MockSessionEnv::new()
                .with_cmdline("androidboot.flash.locked=0 androidboot.verifiedbootstate=orange"),
        );
        let clean_pf = SuperPreflightReport {
            super_block_path: Some("/dev/block/by-name/super".into()),
            active_slot: "_a".into(),
            logical_partitions: vec![],
            vab_merge_pending: false,
            vab_status_raw: "none".into(),
            workspaces: vec![],
            has_erofs: false,
            has_shared_blocks: false,
            warnings: vec![],
        };

        // BuildOnly stays allowed when locked; DirectFlash is blocked.
        assert!(
            validate_ro2rw_guards_with_guard(&Ro2RwRequest::default(), &clean_pf, &locked).is_ok()
        );
        let df_req = Ro2RwRequest {
            output_mode: Ro2RwOutputMode::DirectFlash,
            backup_id: Some("b1".into()),
            physical_confirm_digest: Some("0123456789abcdef".into()),
            ..Default::default()
        };
        assert!(matches!(
            validate_ro2rw_guards_with_guard(&df_req, &clean_pf, &locked),
            Err(SuperError::LockedBootloader(_))
        ));

        // Direct flash & vbmeta enforce exact matching WritePermit.
        let sys = MockSys::new();
        let super_permit = unlocked
            .issue_write_permit(aura_su::ProtectedOperation::SuperPartitionDirectFlash)
            .unwrap();
        let vbmeta_permit = unlocked
            .issue_write_permit(aura_su::ProtectedOperation::VbmetaWrite)
            .unwrap();
        assert!(
            direct_flash_super_image(&sys, Path::new("/dev/super"), b"SUP", &vbmeta_permit)
                .is_err()
        );
        assert_eq!(
            direct_flash_super_image(&sys, Path::new("/dev/super"), b"SUP", &super_permit).unwrap(),
            3
        );
        assert!(
            write_patched_vbmeta_to_block(&sys, Path::new("/dev/vbmeta"), b"AVB0", &super_permit)
                .is_err()
        );
        assert_eq!(
            write_patched_vbmeta_to_block(&sys, Path::new("/dev/vbmeta"), b"AVB0", &vbmeta_permit)
                .unwrap(),
            4
        );
    }
}
