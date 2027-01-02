//! AURA Recovery — Universal Pure-Rust recovery engine:
//! - Build-time Stock-Recovery-Hijack (`recovery.img`, `boot.img`, `vendor_boot.img` v3/v4)
//! - Donor recovery converter (TWRP, OrangeFox, PBRP, Lineage) preserving legacy fallback
//! - OS-free runtime resolvers & declarative `REGISTRY/device-quirks.toml` matcher.
//!
//! MIT OR Apache-2.0.

#![cfg_attr(not(feature = "linux-runtime"), forbid(unsafe_code))]

pub mod bcb;
pub mod converter;
pub mod donor;
pub mod handoff;
pub mod hijack;
pub mod inspector;
pub mod mod_resolve;
pub mod model;
pub mod ops;
pub mod quirks;
#[cfg(all(target_os = "linux", feature = "linux-runtime"))]
pub mod runtime;
pub mod theme_sync;
pub mod vintf_parse;

pub use bcb::{
    BCB_COMMAND_SIZE, BCB_HEADER_SIZE, BcbClearOutcome, MISC_PARTITION_CANDIDATES,
    clear_bcb_in_file, clear_misc_bcb, detect_clearable_bcb_command,
};
pub use converter::{
    AURA_RECOVERY_BIN_PATH, AURA_RECOVERY_HOOK_PATH, AURA_RECOVERY_MANIFEST_PATH,
    AURA_SEAMLESS_PUB_RAMDISK_PATH, ConversionReport, ConversionRequest, LEGACY_RECOVERY_PATH,
    RecoveryError, RecoveryResult, convert_donor_recovery, convert_donor_recovery_with_host_key,
    convert_donor_recovery_with_host_key_and_bin, flash_recovery, inspect_donor_recovery,
};
pub use donor::{DonorFlavor, DonorInspection, detect_donor_flavor, find_fbe_decrypt_assets};
pub use handoff::{
    EphemeralWifiCredentials, EphemeralWifiTicket, VerifiedHandoff, WifiSecurityKind,
    consume_recovery_handoff, verify_handoff_bytes, wipe_ephemeral_handoff_file,
};
pub use hijack::{
    SPLIT_STAGE_META_PATH, STOCK_RECOVERY_BIN_PATH, STOCK_RECOVERY_RC_PATH,
    compress_zstd_raw_frame, hijack_recovery_image, recompress_any_ramdisk,
};
pub use inspector::{
    ParsedVendorBoot, VENDOR_BOOT_HDR_V3_SIZE, VENDOR_BOOT_HDR_V4_SIZE,
    VENDOR_RAMDISK_TABLE_ENTRY_SIZE, VENDOR_RAMDISK_TYPE_DLKM, VENDOR_RAMDISK_TYPE_NONE,
    VENDOR_RAMDISK_TYPE_PLATFORM, VENDOR_RAMDISK_TYPE_RECOVERY, VendorRamdiskTableEntry,
    decompress_any_ramdisk, detect_compression_kind, inspect_recovery_image, parse_vendor_boot,
};
pub use mod_resolve::{
    DLKM_PROBE_STATE_PATH, DlkmProbeState, ModuleAliasEntry, TouchLoadPlan, glob_match,
    is_touch_module, normalize_mod_name, parse_modules_alias, parse_modules_dep,
    resolve_explicit_modules_order, resolve_touch_load_order,
};
pub use model::{
    BorrowHandle, BorrowPlan, BorrowServiceSpec, DirectTouchDevice, DlkmTouchQuirk, FbeBorrowQuirk,
    FbeHydrationReport, FbeState, HijackMode, HijackPlan, HijackReport, HijackRequest,
    ImageContainer, MountToken, QuirkProfile, RamdiskCompressionKind, RecoveryInspection,
    RecoverySourceKind, RecoveryWifiQuirk, RuntimePlatform, TouchHydrationMode,
    TouchHydrationReport, VendorFragmentSummary, orchestrate_fbe_borrow,
    orchestrate_touch_hydration,
};
pub use ops::{
    ALLOWED_RECOVERY_ZIP_DIRS, FormatDataFsKind, FormatDataPlan, RecoveryOpReport,
    RecoveryZipCandidate, UpdateBinaryEvent, WipePlan, WipeTarget, ZipCentralEntry, ZipFlashKind,
    ZipFlashPlan, classify_zip_entries, compute_local_entry_data_offset,
    filter_factory_reset_entries, parse_update_binary_line, parse_zip_central_directory_from_slice,
    plan_format_data, plan_wipe, validate_flashable_zip_path,
};
pub use quirks::{EMBEDDED_RECOVERY_QUIRKS_TOML, RecoveryQuirksDb};
pub use theme_sync::{load_recovery_theme, load_recovery_theme_from_bytes};
pub use vintf_parse::{
    BuildPropFingerprint, VendorInitService, VintfHalEntry, build_fbe_borrow_plan,
    parse_build_props, parse_init_rc_services, parse_vintf_manifest,
};

#[cfg(test)]
mod tests {
    use super::*;
    use aura_su::{
        AvbDescriptorContext, AvbFooterHook, AvbFooterStrategy, CpioEntry, DEFAULT_BOOT_PAGE_SIZE,
        MockSys, SEAMLESS_PUBLIC_KEY_PATH, build_newc_cpio, parse_newc_cpio,
    };

    fn align_up(n: usize, page: usize) -> usize {
        n.div_ceil(page) * page
    }

    fn build_synthetic_donor(flavor_marker: &str) -> Vec<u8> {
        let entries = vec![
            CpioEntry::new("sbin/recovery", 0o100_755, b"DONOR-RECOVERY-BIN".to_vec()),
            CpioEntry::new(flavor_marker, 0o100_644, b"marker".to_vec()),
            CpioEntry::new(
                "system/bin/prepdecrypt.sh",
                0o100_755,
                b"#!/sbin/sh\n# FBE decrypt\n".to_vec(),
            ),
            CpioEntry::new(
                "vendor/bin/hw/android.hardware.keymint-service",
                0o100_755,
                b"keymint".to_vec(),
            ),
        ];
        let ramdisk = build_newc_cpio(&entries).expect("cpio");
        let kernel = b"Linux version 6.1.75-android14-11-g123456".to_vec();

        let ps = DEFAULT_BOOT_PAGE_SIZE as usize;
        let mut header = vec![0u8; ps];
        header[0..8].copy_from_slice(b"ANDROID!");
        header[8..12].copy_from_slice(&(kernel.len() as u32).to_le_bytes());
        header[12..16].copy_from_slice(&(ramdisk.len() as u32).to_le_bytes());
        header[20..24].copy_from_slice(&1584u32.to_le_bytes());
        header[40..44].copy_from_slice(&4u32.to_le_bytes());

        let mut img = Vec::new();
        img.extend_from_slice(&header);
        img.extend_from_slice(&kernel);
        img.resize(ps + align_up(kernel.len(), ps), 0);
        img.extend_from_slice(&ramdisk);
        let final_len = align_up(img.len(), ps);
        img.resize(final_len, 0);
        img
    }

    fn build_synthetic_stock_recovery_v2(comp: RamdiskCompressionKind) -> Vec<u8> {
        let entries = vec![
            CpioEntry::new(
                "system/bin/recovery",
                0o100_755,
                b"STOCK-RECOVERY-BIN".to_vec(),
            ),
            CpioEntry::new(
                "system/etc/init/recovery.rc",
                0o100_644,
                b"service recovery /system/bin/recovery\n    disabled\n    class main\n".to_vec(),
            ),
            CpioEntry::new(
                "res/images/installing_text.png",
                0o100_644,
                vec![0x89; 2048],
            ),
            CpioEntry::new("res/images/error_text.png", 0o100_644, vec![0x89; 1024]),
        ];
        let raw_cpio = build_newc_cpio(&entries).unwrap();
        let ramdisk = recompress_any_ramdisk(&raw_cpio, comp).unwrap();
        let kernel = b"Linux version 5.15.104-android13".to_vec();
        let ps = 4096usize;
        let mut header = vec![0u8; ps];
        header[0..8].copy_from_slice(b"ANDROID!");
        header[8..12].copy_from_slice(&(kernel.len() as u32).to_le_bytes());
        header[16..20].copy_from_slice(&(ramdisk.len() as u32).to_le_bytes());
        header[36..40].copy_from_slice(&(ps as u32).to_le_bytes());
        header[40..44].copy_from_slice(&2u32.to_le_bytes());

        let mut img = header;
        img.extend_from_slice(&kernel);
        img.resize(align_up(img.len(), ps), 0);
        img.extend_from_slice(&ramdisk);
        img.resize(align_up(img.len(), ps), 0);
        img
    }

    fn build_synthetic_vendor_boot_v4(comp: RamdiskCompressionKind) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        let plat_frag = b"PLATFORM-FRAG-BYTES-IMMUTABLE-0123456789".to_vec();
        let dlkm_frag = b"DLKM-FRAG-BYTES-IMMUTABLE-9876543210".to_vec();
        let rec_entries = vec![
            CpioEntry::new(
                "system/bin/recovery",
                0o100_755,
                b"STOCK-V4-RECOVERY".to_vec(),
            ),
            CpioEntry::new(
                "system/etc/init/recovery.rc",
                0o100_644,
                b"service recovery /system/bin/recovery\n    disabled\n    oneshot\n".to_vec(),
            ),
            CpioEntry::new("res/images/erasing_text.png", 0o100_644, vec![0x77; 1536]),
            CpioEntry::new("lib/modules/goodix_core.ko", 0o100_644, b"fake-ko".to_vec()),
        ];
        let rec_cpio = build_newc_cpio(&rec_entries).unwrap();
        let rec_frag = recompress_any_ramdisk(&rec_cpio, comp).unwrap();

        let frags = [
            (VENDOR_RAMDISK_TYPE_PLATFORM, "platform", &plat_frag),
            (VENDOR_RAMDISK_TYPE_RECOVERY, "recovery", &rec_frag),
            (VENDOR_RAMDISK_TYPE_DLKM, "dlkm", &dlkm_frag),
        ];

        let mut combined = Vec::new();
        let mut table = Vec::new();
        for (rtype, rname, data) in &frags {
            let off = combined.len() as u32;
            let sz = data.len() as u32;
            combined.extend_from_slice(data);
            let mut entry = [0u8; VENDOR_RAMDISK_TABLE_ENTRY_SIZE];
            entry[0..4].copy_from_slice(&sz.to_le_bytes());
            entry[4..8].copy_from_slice(&off.to_le_bytes());
            entry[8..12].copy_from_slice(&rtype.to_le_bytes());
            entry[12..12 + rname.len()].copy_from_slice(rname.as_bytes());
            table.extend_from_slice(&entry);
        }

        let dtb = b"\xd0\x0d\xfe\xedSYNTH-DTB".to_vec();
        let bootconfig = b"androidboot.hardware=cheetah\n".to_vec();
        let ps = 4096usize;
        let mut header = vec![0u8; ps];
        header[0..8].copy_from_slice(b"VNDRBOOT");
        header[8..12].copy_from_slice(&4u32.to_le_bytes());
        header[12..16].copy_from_slice(&(ps as u32).to_le_bytes());
        header[24..28].copy_from_slice(&(combined.len() as u32).to_le_bytes());
        header[2096..2100].copy_from_slice(&(VENDOR_BOOT_HDR_V4_SIZE as u32).to_le_bytes());
        header[2100..2104].copy_from_slice(&(dtb.len() as u32).to_le_bytes());
        header[2112..2116].copy_from_slice(&(table.len() as u32).to_le_bytes());
        header[2116..2120].copy_from_slice(&(frags.len() as u32).to_le_bytes());
        header[2120..2124].copy_from_slice(&(VENDOR_RAMDISK_TABLE_ENTRY_SIZE as u32).to_le_bytes());
        header[2124..2128].copy_from_slice(&(bootconfig.len() as u32).to_le_bytes());

        let mut img = header;
        img.extend_from_slice(&combined);
        img.resize(align_up(img.len(), ps), 0);
        img.extend_from_slice(&dtb);
        img.resize(align_up(img.len(), ps), 0);
        img.extend_from_slice(&table);
        img.resize(align_up(img.len(), ps), 0);
        img.extend_from_slice(&bootconfig);
        img.resize(align_up(img.len(), ps), 0);
        (img, plat_frag, dlkm_frag)
    }

    #[test]
    fn detects_all_donor_flavors_and_fbe_assets() {
        for (marker, expected) in [
            ("twres/ui.xml", DonorFlavor::Twrp),
            ("twres/of_theme.xml", DonorFlavor::OrangeFox),
            ("system/etc/pbrp.conf", DonorFlavor::Pbrp),
            ("system/etc/lineage.prop", DonorFlavor::LineageRecovery),
        ] {
            let img = build_synthetic_donor(marker);
            let info = inspect_donor_recovery(&img).expect("inspect");
            assert_eq!(info.flavor, expected);
            assert!(info.has_legacy_recovery_bin);
            assert!(info.has_fbe_decrypt_assets);
            assert!(!info.has_existing_seamless_pub);
        }
    }

    #[test]
    fn converts_donor_preserving_legacy_fbe_and_injecting_seamless_pubkey() {
        let img = build_synthetic_donor("twres/ui.xml");
        let sys = MockSys::default();
        let report = convert_donor_recovery_with_host_key(&sys, &img, Some("garnet".into()))
            .expect("convert");

        assert_eq!(report.donor_flavor, DonorFlavor::Twrp);
        assert!(report.legacy_fallback_preserved);
        assert!(report.fbe_assets_preserved.len() >= 2);
        assert!(
            report
                .injected_paths
                .contains(&AURA_SEAMLESS_PUB_RAMDISK_PATH.to_string())
        );

        let reinspect = inspect_donor_recovery(&report.output_bytes).expect("reinspect");
        assert!(reinspect.has_existing_seamless_pub);

        let info = aura_su::inspect_boot_image_bytes(&report.output_bytes).unwrap();
        let rstart = info.header.ramdisk_offset;
        let rend = rstart + info.header.ramdisk_size as usize;
        let entries = parse_newc_cpio(&report.output_bytes[rstart..rend]).unwrap();
        assert!(entries.iter().any(|e| e.name == LEGACY_RECOVERY_PATH));
        assert!(entries.iter().any(|e| e.name == AURA_RECOVERY_HOOK_PATH));
        assert!(
            entries
                .iter()
                .any(|e| e.name == AURA_RECOVERY_MANIFEST_PATH)
        );
        let injected_pub = entries
            .iter()
            .find(|e| e.name == AURA_SEAMLESS_PUB_RAMDISK_PATH)
            .expect("seamless.pub");
        let host_pub =
            aura_su::FsOps::read_to_string(&sys, std::path::Path::new(SEAMLESS_PUBLIC_KEY_PATH))
                .unwrap();
        assert_eq!(
            String::from_utf8_lossy(&injected_pub.data).trim(),
            host_pub.trim()
        );
    }

    #[test]
    fn vendor_boot_v4_hijack_preserves_platform_and_dlkm_byte_identically() {
        for comp in [
            RamdiskCompressionKind::Gzip,
            RamdiskCompressionKind::Lz4Legacy,
            RamdiskCompressionKind::Zstd,
        ] {
            let (img, plat_orig, dlkm_orig) = build_synthetic_vendor_boot_v4(comp);
            let insp = inspect_recovery_image(&img).expect("inspect v4");
            assert_eq!(insp.compression, comp);
            assert!(insp.has_touch_modules);
            assert_eq!(insp.strippable_localization_count, 1);
            assert!(matches!(
                insp.container,
                ImageContainer::VendorBootV4Fragment {
                    fragment_index: 1,
                    fragment_count: 3,
                    ..
                }
            ));

            let fake_elf = b"\x7fELF\x02\x01\x01\x00AURA-REC-ELF".to_vec();
            let pubkey = "cd".repeat(32);
            let report = hijack_recovery_image(
                &img,
                &HijackRequest {
                    mode: HijackMode::Auto,
                    seamless_pubkey_hex: pubkey.clone(),
                    device_codename: Some("cheetah".into()),
                    aura_binary_bytes: Some(fake_elf.clone()),
                    partition_budget_bytes: None,
                    preserve_legacy_fallback: true,
                    force_split_stage: false,
                    avb_strategy: AvbFooterStrategy::PreservePayloadOnly,
                    avb_partition_name: None,
                },
            )
            .expect("hijack v4");

            assert_eq!(report.compression, comp);
            assert_eq!(report.stripped_localization_count, 1);
            assert!(report.legacy_fallback_preserved);
            assert!(report.aura_binary_embedded);
            assert!(!report.used_split_staging);

            let out_vb = parse_vendor_boot(&report.output_bytes).expect("reparse v4");
            assert_eq!(out_vb.table_entries.len(), 3);
            let p_e = &out_vb.table_entries[0];
            let r_e = &out_vb.table_entries[1];
            let d_e = &out_vb.table_entries[2];
            assert_eq!(
                &out_vb.vendor_ramdisk
                    [p_e.ramdisk_offset as usize..(p_e.ramdisk_offset + p_e.ramdisk_size) as usize],
                plat_orig.as_slice()
            );
            assert_eq!(
                &out_vb.vendor_ramdisk
                    [d_e.ramdisk_offset as usize..(d_e.ramdisk_offset + d_e.ramdisk_size) as usize],
                dlkm_orig.as_slice()
            );
            assert_eq!(p_e.ramdisk_offset, 0);
            assert_eq!(r_e.ramdisk_offset, p_e.ramdisk_size);
            assert_eq!(d_e.ramdisk_offset, r_e.ramdisk_offset + r_e.ramdisk_size);
            assert_eq!(out_vb.bootconfig, b"androidboot.hardware=cheetah\n");

            let r_raw = &out_vb.vendor_ramdisk
                [r_e.ramdisk_offset as usize..(r_e.ramdisk_offset + r_e.ramdisk_size) as usize];
            let (cpio, out_comp) = decompress_any_ramdisk(r_raw).expect("decompress out frag");
            assert_eq!(out_comp, comp);
            let entries = parse_newc_cpio(&cpio).unwrap();
            assert!(!entries.iter().any(|e| e.name.ends_with("_text.png")));
            assert!(entries.iter().any(|e| e.name == LEGACY_RECOVERY_PATH));
            assert!(
                entries
                    .iter()
                    .any(|e| e.name == AURA_SEAMLESS_PUB_RAMDISK_PATH
                        && String::from_utf8_lossy(&e.data).trim() == pubkey)
            );
            let rc = String::from_utf8_lossy(
                &entries
                    .iter()
                    .find(|e| e.name == STOCK_RECOVERY_RC_PATH)
                    .unwrap()
                    .data,
            )
            .into_owned();
            assert!(rc.contains("--mode=recovery-hijack"));
            assert!(rc.contains("seclabel u:r:recovery:s0"));
            assert!(!rc.lines().any(|l| l.trim() == "disabled"));
        }
    }

    #[test]
    fn stock_recovery_v2_splits_stage_on_tight_budget_and_supports_avb_hook() {
        let img = build_synthetic_stock_recovery_v2(RamdiskCompressionKind::Gzip);
        let insp = inspect_recovery_image(&img).unwrap();
        assert_eq!(insp.strippable_localization_count, 2);
        assert!(matches!(
            insp.container,
            ImageContainer::RecoveryImg { header_version: 2 }
        ));

        let mut big_elf = b"\x7fELF\x02\x01\x01\x00".to_vec();
        let mut x: u32 = 0x9e37_79b9;
        for _ in 0..(48 * 1024) {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            big_elf.push((x & 0xff) as u8);
        }

        struct MockAvbHook;
        impl AvbFooterHook for MockAvbHook {
            fn apply_footer(
                &self,
                payload: &[u8],
                ctx: &AvbDescriptorContext,
            ) -> aura_su::RootResult<Vec<u8>> {
                assert_eq!(ctx.partition_name, "recovery");
                let mut out = payload.to_vec();
                out.extend_from_slice(b"MOCK-AVB");
                Ok(out)
            }
        }

        let hook = MockAvbHook;
        let report = hijack_recovery_image(
            &img,
            &HijackRequest {
                mode: HijackMode::Stock,
                seamless_pubkey_hex: "ef".repeat(32),
                device_codename: Some("testdev".into()),
                aura_binary_bytes: Some(big_elf),
                partition_budget_bytes: Some(24 * 1024),
                preserve_legacy_fallback: true,
                force_split_stage: false,
                avb_strategy: AvbFooterStrategy::CustomHook(&hook),
                avb_partition_name: Some("recovery".into()),
            },
        )
        .expect("split-stage hijack");

        assert!(report.used_split_staging);
        assert!(!report.aura_binary_embedded);
        assert!(report.avb_footer_applied);
        assert!(report.output_bytes.ends_with(b"MOCK-AVB"));
        assert!(
            report
                .injected_paths
                .contains(&SPLIT_STAGE_META_PATH.to_string())
        );

        let unsigned = hijack_recovery_image(
            &img,
            &HijackRequest {
                mode: HijackMode::Stock,
                seamless_pubkey_hex: "ab".repeat(32),
                device_codename: None,
                aura_binary_bytes: None,
                partition_budget_bytes: None,
                preserve_legacy_fallback: false,
                force_split_stage: true,
                avb_strategy: AvbFooterStrategy::UnsignedHashOnly,
                avb_partition_name: None,
            },
        )
        .expect("unsigned avb hijack");
        assert!(unsigned.avb_footer_applied);
        assert!(unsigned.output_bytes.len() >= 64);
        assert_eq!(
            &unsigned.output_bytes
                [unsigned.output_bytes.len() - 64..unsigned.output_bytes.len() - 60],
            b"AVBf"
        );
    }

    #[test]
    fn quirks_matcher_resolves_device_platform_and_brand_priority() {
        let db = RecoveryQuirksDb::load_embedded().expect("embedded recovery quirks");
        let cheetah = db.match_profile("gs201", "Google", "cheetah").unwrap();
        assert_eq!(cheetah.id, "pixel-cheetah-tensor");
        assert!(cheetah.dlkm_touch.extra_modules.iter().any(|m| m == "ftm5"));
        assert_eq!(cheetah.fbe_borrow.borrow_timeout_ms, 8000);

        let pineapple = db
            .match_profile("sm8650", "OnePlus", "unknown_dev")
            .unwrap();
        assert_eq!(pineapple.id, "qualcomm-pineapple-generic");

        let mtk = db.match_profile("mt6989", "vivo", "x200").unwrap();
        assert_eq!(mtk.id, "mediatek-dimensity-generic");

        assert!(db.match_profile("unknown", "NoBrand", "mystery").is_none());
    }

    #[test]
    fn rejects_invalid_public_key() {
        let img = build_synthetic_donor("twres/ui.xml");
        let err = convert_donor_recovery(
            &img,
            &ConversionRequest {
                seamless_pubkey_hex: "not-hex".into(),
                device_codename: None,
                aura_binary_bytes: None,
            },
        );
        assert!(matches!(err, Err(RecoveryError::InvalidPublicKey(_))));
    }

    #[test]
    fn converts_gzip_donor_with_v4_signature_and_embeds_sbin_aura() {
        let entries = vec![
            CpioEntry::new("sbin/recovery", 0o100_755, b"DONOR-RECOVERY-BIN".to_vec()),
            CpioEntry::new("twres/ui.xml", 0o100_644, b"twrp".to_vec()),
        ];
        let gz_ramdisk = aura_su::recompress_ramdisk(
            &build_newc_cpio(&entries).unwrap(),
            aura_su::RamdiskCompression::Gzip,
        )
        .unwrap();
        let kernel = b"Linux version 6.1.75-android14-11-g123456".to_vec();
        let sig = vec![0x5Au8; 128];

        let ps = DEFAULT_BOOT_PAGE_SIZE as usize;
        let mut header = vec![0u8; ps];
        header[0..8].copy_from_slice(b"ANDROID!");
        header[8..12].copy_from_slice(&(kernel.len() as u32).to_le_bytes());
        header[12..16].copy_from_slice(&(gz_ramdisk.len() as u32).to_le_bytes());
        header[20..24].copy_from_slice(&1584u32.to_le_bytes());
        header[40..44].copy_from_slice(&4u32.to_le_bytes());
        header[1580..1584].copy_from_slice(&(sig.len() as u32).to_le_bytes());

        let mut img = header;
        img.extend_from_slice(&kernel);
        img.resize(ps + align_up(kernel.len(), ps), 0);
        img.extend_from_slice(&gz_ramdisk);
        img.resize(align_up(img.len(), ps), 0);
        img.extend_from_slice(&sig);
        img.resize(align_up(img.len(), ps), 0);

        let fake_elf = b"\x7fELF\x02\x01\x01\x00AURA-ARM64-BIN".to_vec();
        let pubkey = "ab".repeat(32);

        assert!(matches!(
            convert_donor_recovery(
                &img,
                &ConversionRequest {
                    seamless_pubkey_hex: pubkey.clone(),
                    device_codename: Some("cheetah".into()),
                    aura_binary_bytes: Some(b"not-an-elf".to_vec()),
                }
            ),
            Err(RecoveryError::InvalidAuraBinary(_))
        ));

        let report = convert_donor_recovery(
            &img,
            &ConversionRequest {
                seamless_pubkey_hex: pubkey,
                device_codename: Some("cheetah".into()),
                aura_binary_bytes: Some(fake_elf.clone()),
            },
        )
        .expect("convert gzip donor");

        assert!(report.legacy_fallback_preserved);
        assert!(report.aura_binary_embedded);
        assert!(
            report
                .injected_paths
                .contains(&AURA_RECOVERY_BIN_PATH.to_string())
        );

        let out_info = aura_su::inspect_boot_image_bytes(&report.output_bytes).unwrap();
        assert_eq!(
            out_info.ramdisk_compression,
            aura_su::RamdiskCompression::Gzip
        );
        assert_eq!(out_info.header.signature_size, sig.len() as u32);
        assert_eq!(
            &report.output_bytes
                [out_info.header.signature_offset..out_info.header.signature_offset + sig.len()],
            sig.as_slice()
        );

        let rstart = out_info.header.ramdisk_offset;
        let rend = rstart + out_info.header.ramdisk_size as usize;
        let (raw_cpio, _) =
            aura_su::decompress_ramdisk(&report.output_bytes[rstart..rend]).unwrap();
        let out_entries = parse_newc_cpio(&raw_cpio).unwrap();
        let aura_bin = out_entries
            .iter()
            .find(|e| e.name == AURA_RECOVERY_BIN_PATH)
            .expect("sbin/aura");
        assert_eq!(aura_bin.mode, 0o100_755);
        assert_eq!(aura_bin.data, fake_elf);
        assert!(out_entries.iter().any(|e| e.name == LEGACY_RECOVERY_PATH));
    }

    #[test]
    fn flash_recovery_requires_matching_write_permit() {
        let sys = MockSys::new();
        let unlocked = aura_su::LockedBootloaderGuard::probe(
            &aura_su::MockSessionEnv::new()
                .with_cmdline("androidboot.flash.locked=0 androidboot.verifiedbootstate=orange"),
        );
        let wrong_permit = unlocked
            .issue_write_permit(aura_su::ProtectedOperation::BootPartitionWrite)
            .unwrap();
        let right_permit = unlocked
            .issue_write_permit(aura_su::ProtectedOperation::RecoveryPartitionFlash)
            .unwrap();

        assert!(
            flash_recovery(
                &sys,
                std::path::Path::new("/dev/block/by-name/recovery"),
                b"REC",
                &wrong_permit
            )
            .is_err()
        );
        assert_eq!(
            flash_recovery(
                &sys,
                std::path::Path::new("/dev/block/by-name/recovery"),
                b"REC",
                &right_permit
            )
            .unwrap(),
            3
        );
    }

    #[test]
    fn boot_img_v3_shared_ramdisk_is_detected() {
        let entries = vec![
            CpioEntry::new("init", 0o100_755, b"first_stage_init".to_vec()),
            CpioEntry::new("system/bin/recovery", 0o100_755, b"STOCK-RECOVERY".to_vec()),
        ];
        let ramdisk = build_newc_cpio(&entries).unwrap();
        let kernel = b"Linux version 5.10.100-android12".to_vec();
        let ps = 4096usize;
        let mut header = vec![0u8; ps];
        header[0..8].copy_from_slice(b"ANDROID!");
        header[8..12].copy_from_slice(&(kernel.len() as u32).to_le_bytes());
        header[12..16].copy_from_slice(&(ramdisk.len() as u32).to_le_bytes());
        header[20..24].copy_from_slice(&1580u32.to_le_bytes());
        header[40..44].copy_from_slice(&3u32.to_le_bytes());
        let mut img = header;
        img.extend_from_slice(&kernel);
        img.resize(align_up(img.len(), ps), 0);
        img.extend_from_slice(&ramdisk);
        img.resize(align_up(img.len(), ps), 0);

        let insp = inspect_recovery_image(&img).unwrap();
        assert!(matches!(
            insp.container,
            ImageContainer::BootImgSharedRamdisk {
                header_version: 3,
                is_vendor_boot_v3: false
            }
        ));
    }

    #[test]
    fn mod_resolve_filters_touch_orders_deps_handles_cycles_and_blacklists() {
        let dep_raw = "\
            drivers/input/touchscreen/goodix_core.ko: drivers/spi/spi_helper.ko drivers/input/touchscreen/goodix_cfg.ko\n\
            drivers/input/touchscreen/goodix_cfg.ko: drivers/spi/spi_helper.ko\n\
            drivers/spi/spi_helper.ko:\n\
            drivers/net/modem/rmnet.ko:\n\
            drivers/gpu/drm/msm/msm_drm.ko:\n\
            drivers/watchdog/qcom_wdt.ko:\n\
            drivers/input/touchscreen/cyc_a.ko: drivers/input/touchscreen/cyc_b.ko\n\
            drivers/input/touchscreen/cyc_b.ko: drivers/input/touchscreen/cyc_a.ko\n\
            drivers/input/touchscreen/crash_ts.ko:\n";
        let alias_raw = "\
            alias spi:goodix_ts goodix_core\n\
            alias platform:qcom_modem rmnet\n\
            alias platform:msm_drm msm_drm\n\
            alias i2c:wdt qcom_wdt\n\
            alias i2c:cyc* cyc_a\n\
            alias i2c:crash crash_ts\n";

        let deps = parse_modules_dep(dep_raw);
        let aliases = parse_modules_alias(alias_raw);
        assert!(glob_match("i2c:cyc*", "i2c:cyc_touch_01"));
        assert!(!glob_match("spi:goodix_*", "i2c:goodix_ts"));

        // Simulate previous-boot panic while loading crash_ts
        let mut st = DlkmProbeState::parse("IN_FLIGHT=crash_ts\n");
        let recovered = st.recover_from_previous_boot();
        assert_eq!(recovered.as_deref(), Some("crash_ts"));
        assert!(st.is_blacklisted("drivers/input/touchscreen/crash_ts.ko"));
        let roundtrip = DlkmProbeState::parse(&st.serialize());
        assert_eq!(roundtrip.blacklisted, vec!["crash_ts"]);

        let queries = vec![
            "spi:goodix_ts".into(),
            "platform:qcom_modem".into(),
            "platform:msm_drm".into(),
            "i2c:wdt".into(),
            "i2c:cyc_0".into(),
            "i2c:crash".into(),
        ];
        let plan = resolve_touch_load_order(&deps, &aliases, &queries, &[], &roundtrip);

        // Non-touch modules rejected
        assert!(plan.rejected_non_touch.contains(&"rmnet".into()));
        assert!(plan.rejected_non_touch.contains(&"msm_drm".into()));
        assert!(plan.rejected_non_touch.contains(&"qcom_wdt".into()));
        // Blacklisted crashed module skipped
        assert_eq!(plan.blacklisted_skipped, vec!["crash_ts"]);
        // Cycle broken safely without infinite recursion
        assert!(!plan.cycle_warnings.is_empty());
        // Topological order: spi_helper < goodix_cfg < goodix_core
        let pos = |needle: &str| {
            plan.load_order
                .iter()
                .position(|m| m.ends_with(needle))
                .unwrap()
        };
        assert!(pos("spi_helper.ko") < pos("goodix_cfg.ko"));
        assert!(pos("goodix_cfg.ko") < pos("goodix_core.ko"));
    }

    #[test]
    fn vintf_parse_builds_qualcomm_tensor_and_mtk_borrow_plans() {
        let qcom_xml = r#"
            <manifest version="1.0" type="device">
                <hal format="aidl">
                    <name>android.hardware.security.keymint</name>
                    <version>3</version>
                    <instance>default</instance>
                </hal>
                <hal format="aidl">
                    <name>android.hardware.gatekeeper</name>
                    <instance>default</instance>
                </hal>
                <hal format="aidl">
                    <name>android.hardware.graphics.composer3</name>
                    <instance>default</instance>
                </hal>
            </manifest>"#;
        let qcom_rc = "\
            service qseecomd /vendor/bin/qseecomd\n\
                class core\n\
                user root\n\
            service vendor.keymint-qti /vendor/bin/hw/android.hardware.security.keymint-service-qti\n\
                class early_hal\n\
                user system\n\
            service vendor.gatekeeper-qti /vendor/bin/hw/android.hardware.gatekeeper-service-qti\n\
                class early_hal\n";
        let props = parse_build_props(
            "ro.build.version.release=16\nro.build.version.security_patch=2026-12-05\n",
            "ro.vendor.build.security_patch=2026-11-05\nro.board.platform=sm8650\n",
        );
        let plan = build_fbe_borrow_plan(&[qcom_xml], &[qcom_rc], &props, None);
        assert!(!plan.send_early_boot_ended);
        assert_eq!(plan.hals.len(), 2);
        let names: Vec<&str> = plan.services.iter().map(|s| s.name.as_str()).collect();
        let idx_sm = names.iter().position(|&n| n == "servicemanager").unwrap();
        let idx_qsee = names.iter().position(|&n| n == "qseecomd").unwrap();
        let idx_km = names
            .iter()
            .position(|&n| n == "vendor.keymint-qti")
            .unwrap();
        assert!(idx_sm < idx_qsee && idx_qsee < idx_km);
        assert!(
            plan.sync_props
                .contains(&"ro.build.version.security_patch=2026-12-05".into())
        );
        assert!(
            plan.sync_props
                .contains(&"ro.vendor.build.security_patch=2026-11-05".into())
        );

        // Tensor/Trusty + Weaver
        let tensor_xml = r#"<manifest><hal format="aidl"><name>android.hardware.weaver</name><instance>default</instance></hal></manifest>"#;
        let tensor_rc = "service trusty_apploader /vendor/bin/trusty_apploader\n    class core\nservice vendor.weaver /vendor/bin/hw/android.hardware.weaver-service.citadel\n    class early_hal\n";
        let t_plan = build_fbe_borrow_plan(&[tensor_xml], &[tensor_rc], &props, None);
        assert!(t_plan.services.iter().any(|s| s.name == "trusty_apploader"));
        assert!(t_plan.services.iter().any(|s| s.name == "vendor.weaver"));
        assert!(!t_plan.send_early_boot_ended);

        // MediaTek HIDL Keymaster
        let mtk_xml = r#"<manifest><hal format="hidl"><name>android.hardware.keymaster</name><fqname>@4.1::IKeymasterDevice/default</fqname></hal></manifest>"#;
        let mtk_rc = "service beanpod_keymint /vendor/bin/beanpod_km\n    class core\nservice keymaster-4-1 /vendor/bin/hw/android.hardware.keymaster@4.1-service\n    class early_hal\n";
        let m_plan = build_fbe_borrow_plan(&[mtk_xml], &[mtk_rc], &props, None);
        assert!(m_plan.services.iter().any(|s| s.name == "hwservicemanager"));
        assert!(m_plan.services.iter().any(|s| s.name == "beanpod_keymint"));
        assert!(!m_plan.send_early_boot_ended);
    }

    #[test]
    fn runtime_platform_orchestrates_touch_and_fbe_timeout_fallback() {
        struct MockRuntime {
            fail_borrow: bool,
            dlkm_hotplug: bool,
        }
        impl RuntimePlatform for MockRuntime {
            fn probe_direct_touch_devices(&self) -> RecoveryResult<Vec<DirectTouchDevice>> {
                Ok(Vec::new())
            }
            fn read_bus_modaliases(&self) -> RecoveryResult<Vec<String>> {
                Ok(vec!["spi:goodix_ts".into()])
            }
            fn mount_logical_ro(
                &self,
                partition_name: &str,
                mount_point: &str,
            ) -> RecoveryResult<MountToken> {
                Ok(MountToken {
                    partition_name: partition_name.into(),
                    mount_point: mount_point.into(),
                    dm_name: Some("aura_test".into()),
                })
            }
            fn unmount_logical(&self, _token: MountToken) -> RecoveryResult<()> {
                Ok(())
            }
            fn set_firmware_search_path(&self, _path: &str) -> RecoveryResult<()> {
                Ok(())
            }
            fn load_kernel_module(&self, _ko_path: &str, _params: &str) -> RecoveryResult<()> {
                Ok(())
            }
            fn wait_for_touch_hotplug(
                &self,
                _timeout_ms: u64,
            ) -> RecoveryResult<Vec<DirectTouchDevice>> {
                if self.dlkm_hotplug {
                    Ok(vec![DirectTouchDevice {
                        event_path: "/dev/input/event3".into(),
                        name: "goodix_ts".into(),
                        has_input_prop_direct: true,
                        has_abs_mt_position_x: true,
                    }])
                } else {
                    Ok(Vec::new())
                }
            }
            fn spawn_borrow_namespace(
                &self,
                _plan: &BorrowPlan,
                _cred: Option<&aura_su::ZeroizingSecret>,
            ) -> RecoveryResult<BorrowHandle> {
                if self.fail_borrow {
                    Err(RecoveryError::UnsupportedRamdisk(
                        "borrow timeout (8000ms)".into(),
                    ))
                } else {
                    Ok(BorrowHandle {
                        pid: 4242,
                        unlocked: true,
                        method: "live_vendor_keymint".into(),
                        failure_reason: None,
                    })
                }
            }
            fn teardown_borrow_namespace(&self, _handle: BorrowHandle) -> RecoveryResult<()> {
                Ok(())
            }
        }

        let plan = TouchLoadPlan {
            load_order: vec!["drivers/input/touchscreen/goodix_core.ko".into()],
            ..Default::default()
        };
        let r_touch = orchestrate_touch_hydration(
            &MockRuntime {
                fail_borrow: false,
                dlkm_hotplug: true,
            },
            &plan,
            Some("/vendor/firmware"),
            800,
            true,
        );
        assert_eq!(r_touch.mode, TouchHydrationMode::DlkmLoaded);
        assert!(r_touch.keynav_ready);

        let r_fallback = orchestrate_touch_hydration(
            &MockRuntime {
                fail_borrow: false,
                dlkm_hotplug: false,
            },
            &plan,
            None,
            800,
            true,
        );
        assert_eq!(r_fallback.mode, TouchHydrationMode::KeyNavFallback);

        let mut borrow_plan = BorrowPlan {
            supported: true,
            borrow_timeout_ms: 8000,
            send_early_boot_ended: false,
            ..Default::default()
        };
        let ok = orchestrate_fbe_borrow(
            &MockRuntime {
                fail_borrow: false,
                dlkm_hotplug: true,
            },
            &borrow_plan,
            None,
        );
        assert!(ok.state.is_unlocked());
        assert!(ok.teardown_completed);
        assert!(!ok.early_boot_ended_sent);

        let fail = orchestrate_fbe_borrow(
            &MockRuntime {
                fail_borrow: true,
                dlkm_hotplug: true,
            },
            &borrow_plan,
            None,
        );
        assert!(!fail.state.is_unlocked());
        assert_eq!(fail.state.trust_badge(), "FBE LOCKED");
        assert!(fail.teardown_completed);

        // Invariant guard: send_early_boot_ended=true must be rejected
        borrow_plan.send_early_boot_ended = true;
        let blocked = orchestrate_fbe_borrow(
            &MockRuntime {
                fail_borrow: false,
                dlkm_hotplug: true,
            },
            &borrow_plan,
            None,
        );
        assert!(!blocked.state.is_unlocked());
        assert!(!blocked.early_boot_ended_sent);
    }

    #[test]
    fn handoff_bytes_verifier_accepts_valid_and_rejects_tamper_or_replay() {
        let sys = MockSys::default();
        let pub_hex = aura_su::ensure_seamless_keypair(
            &sys,
            std::path::Path::new(aura_su::SEAMLESS_PRIVATE_KEY_PATH),
            std::path::Path::new(SEAMLESS_PUBLIC_KEY_PATH),
        )
        .unwrap();
        let queue = handoff::OfflineQueue::new(Vec::new());
        let signed = aura_su::create_signed_handoff(
            &sys,
            std::path::Path::new(aura_su::SEAMLESS_PRIVATE_KEY_PATH),
            std::path::Path::new(aura_su::SEAMLESS_NONCE_PATH),
            std::path::Path::new(aura_su::SEAMLESS_HANDOFF_PATH),
            std::path::Path::new(aura_su::SEAMLESS_QUEUE_PATH),
            aura_core::SeamlessTier::NativeRecovery,
            false,
            1_700_000_000,
            aura_core::KineticCheckpoint {
                chapter_id: 0,
                t_phase_ms: 0,
                chapter_offset: 0,
                target_tier: aura_core::SeamlessTier::NativeRecovery,
                nonce: 0,
            },
            &queue,
            None,
        )
        .unwrap();
        let handoff_toml = aura_su::FsOps::read_to_string(
            &sys,
            std::path::Path::new(aura_su::SEAMLESS_HANDOFF_PATH),
        )
        .unwrap();
        let queue_toml = aura_su::FsOps::read_to_string(
            &sys,
            std::path::Path::new(aura_su::SEAMLESS_QUEUE_PATH),
        )
        .unwrap();

        let ok = verify_handoff_bytes(&pub_hex, &handoff_toml, &queue_toml, 0).unwrap();
        assert_eq!(ok.payload.nonce, signed.payload.nonce);
        // Replay rejected
        assert!(
            verify_handoff_bytes(&pub_hex, &handoff_toml, &queue_toml, signed.payload.nonce)
                .is_err()
        );
        // Tampered queue rejected
        assert!(
            verify_handoff_bytes(
                &pub_hex,
                &handoff_toml,
                &format!("{queue_toml}\n# tamper\n"),
                0
            )
            .is_err()
        );
        // Wrong pinned pubkey rejected
        assert!(verify_handoff_bytes(&"11".repeat(32), &handoff_toml, &queue_toml, 0).is_err());
    }

    #[test]
    fn recovery_wifi_quirks_explicit_resolver_and_ephemeral_ticket() {
        let db = RecoveryQuirksDb::load_embedded().expect("embedded recovery quirks");
        let myron = db.match_profile("canoe", "POCO", "myron").unwrap();
        assert_eq!(myron.id, "xiaomi-myron-sm8850");
        assert_eq!(myron.recovery_wifi.iface_name, "wlan0");
        assert!(myron.recovery_wifi.modules.iter().any(|m| m == "cnss2.ko"));
        assert!(
            myron
                .recovery_wifi
                .modules
                .iter()
                .any(|m| m == "qca_cld3_peach_v2.ko")
        );
        assert!(
            myron
                .dlkm_touch
                .extra_modules
                .iter()
                .any(|m| m == "focaltech_touch_3683")
        );
        assert!(
            myron
                .recovery_wifi
                .helper_daemons
                .iter()
                .any(|d| d == "cnss-daemon")
        );
        assert_eq!(
            myron
                .recovery_wifi
                .sysfs_triggers
                .get("/sys/kernel/cnss/fs_ready")
                .map(String::as_str),
            Some("1")
        );

        let cheetah = db.match_profile("gs201", "Google", "cheetah").unwrap();
        assert!(
            cheetah
                .recovery_wifi
                .modules
                .iter()
                .any(|m| m == "bcmdhd4389.ko")
        );
        assert!(cheetah.recovery_wifi.helper_daemons.is_empty());

        // Explicit topological order + crash blacklist
        let deps = parse_modules_dep(
            "extra/qca_cld3_wlan.ko: extra/cnss2.ko\nextra/cnss2.ko:\nextra/bad_wifi.ko:\n",
        );
        let mut st = DlkmProbeState::parse("IN_FLIGHT=bad_wifi\n");
        let _ = st.recover_from_previous_boot();
        let order = resolve_explicit_modules_order(
            &deps,
            &[
                "qca_cld3_wlan.ko".into(),
                "cnss2.ko".into(),
                "bad_wifi.ko".into(),
            ],
            &st,
        );
        assert_eq!(
            order.load_order,
            vec!["extra/cnss2.ko", "extra/qca_cld3_wlan.ko"]
        );
        assert_eq!(order.blacklisted_skipped, vec!["bad_wifi"]);

        // Ephemeral Wi-Fi ticket signed, verified, redacted in Debug, tamper-rejected, wiped
        let sys = MockSys::default();
        let priv_p = std::path::Path::new(aura_su::SEAMLESS_PRIVATE_KEY_PATH);
        let pub_p = std::path::Path::new(SEAMLESS_PUBLIC_KEY_PATH);
        let nonce_p = std::path::Path::new(aura_su::SEAMLESS_NONCE_PATH);
        let seen_p = std::path::Path::new("/metadata/aura/seen.nonce");
        let ho_p = std::path::Path::new(aura_su::SEAMLESS_HANDOFF_PATH);
        let q_p = std::path::Path::new(aura_su::SEAMLESS_QUEUE_PATH);
        let pub_hex = aura_su::ensure_seamless_keypair(&sys, priv_p, pub_p).unwrap();

        let ticket = EphemeralWifiTicket {
            ssid: "AuraLab".into(),
            psk: Some("TopSecretWifi99".into()),
            security: WifiSecurityKind::Wpa3Sae,
        };
        assert!(!format!("{ticket:?}").contains("TopSecretWifi99"));

        let queue = handoff::OfflineQueue::new(Vec::new());
        aura_su::create_signed_handoff_with_wifi(
            &sys,
            priv_p,
            nonce_p,
            ho_p,
            q_p,
            aura_core::SeamlessTier::NativeRecovery,
            false,
            1_798_540_630,
            aura_core::KineticCheckpoint {
                chapter_id: 0,
                t_phase_ms: 0,
                chapter_offset: 0,
                target_tier: aura_core::SeamlessTier::NativeRecovery,
                nonce: 0,
            },
            &queue,
            None,
            Some(ticket),
        )
        .unwrap();

        let ho_toml = aura_su::FsOps::read_to_string(&sys, ho_p).unwrap();
        let q_toml = aura_su::FsOps::read_to_string(&sys, q_p).unwrap();
        assert!(ho_toml.contains("[wifi_ephemeral]"));

        // Tamper PSK inside TOML -> rejected
        let tampered = ho_toml.replace("TopSecretWifi99", "WrongPassword00");
        assert!(verify_handoff_bytes(&pub_hex, &tampered, &q_toml, 0).is_err());

        // Consume securely wipes handoff.toml and returns ZeroizingSecret credentials
        let consumed = consume_recovery_handoff(&sys, pub_p, seen_p, ho_p, q_p).unwrap();
        let creds = consumed.wifi_ephemeral.expect("wifi creds");
        assert_eq!(creds.ssid, "AuraLab");
        assert_eq!(creds.security, WifiSecurityKind::Wpa3Sae);
        assert_eq!(
            creds.psk.as_ref().unwrap().as_bytes_slice(),
            b"TopSecretWifi99"
        );
        assert!(!format!("{creds:?}").contains("TopSecretWifi99"));
        assert!(!aura_su::FsOps::is_file(&sys, ho_p));
        assert!(!aura_su::FsOps::is_file(&sys, q_p));
    }
}
