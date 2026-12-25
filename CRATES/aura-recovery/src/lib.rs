//! AURA Recovery — Pure-Rust donor recovery converter (TWRP, OrangeFox, PBRP, Lineage).
//!
//! MIT OR Apache-2.0 · Preserves legacy recovery fallback, FBE decryption assets, and
//! pairs `/etc/aura/seamless.pub` with Android's `/data/adb/aura/seamless.key`.

pub mod converter;
pub mod donor;

pub use converter::{
    AURA_RECOVERY_BIN_PATH, AURA_RECOVERY_HOOK_PATH, AURA_RECOVERY_MANIFEST_PATH,
    AURA_SEAMLESS_PUB_RAMDISK_PATH, ConversionReport, ConversionRequest, LEGACY_RECOVERY_PATH,
    RecoveryError, RecoveryResult, convert_donor_recovery, convert_donor_recovery_with_host_key,
    convert_donor_recovery_with_host_key_and_bin, flash_recovery, inspect_donor_recovery,
};
pub use donor::{DonorFlavor, DonorInspection, detect_donor_flavor, find_fbe_decrypt_assets};

#[cfg(test)]
mod tests {
    use super::*;
    use aura_su::{
        CpioEntry, DEFAULT_BOOT_PAGE_SIZE, MockSys, SEAMLESS_PUBLIC_KEY_PATH, build_newc_cpio,
        parse_newc_cpio,
    };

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
        let align_up = |n: usize| n.div_ceil(ps) * ps;
        let mut header = vec![0u8; ps];
        header[0..8].copy_from_slice(b"ANDROID!");
        header[8..12].copy_from_slice(&(kernel.len() as u32).to_le_bytes());
        header[12..16].copy_from_slice(&(ramdisk.len() as u32).to_le_bytes());
        header[20..24].copy_from_slice(&1584u32.to_le_bytes());
        header[40..44].copy_from_slice(&4u32.to_le_bytes());

        let mut img = Vec::new();
        img.extend_from_slice(&header);
        img.extend_from_slice(&kernel);
        img.resize(ps + align_up(kernel.len()), 0);
        img.extend_from_slice(&ramdisk);
        let final_len = img.len() + (align_up(ramdisk.len()) - ramdisk.len());
        img.resize(final_len, 0);
        img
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
        let align_up = |n: usize| n.div_ceil(ps) * ps;
        let mut header = vec![0u8; ps];
        header[0..8].copy_from_slice(b"ANDROID!");
        header[8..12].copy_from_slice(&(kernel.len() as u32).to_le_bytes());
        header[12..16].copy_from_slice(&(gz_ramdisk.len() as u32).to_le_bytes());
        header[20..24].copy_from_slice(&1584u32.to_le_bytes());
        header[40..44].copy_from_slice(&4u32.to_le_bytes());
        header[1580..1584].copy_from_slice(&(sig.len() as u32).to_le_bytes());

        let mut img = header;
        img.extend_from_slice(&kernel);
        img.resize(ps + align_up(kernel.len()), 0);
        img.extend_from_slice(&gz_ramdisk);
        img.resize(align_up(img.len()), 0);
        img.extend_from_slice(&sig);
        img.resize(align_up(img.len()), 0);

        let fake_elf = b"\x7fELF\x02\x01\x01\x00AURA-ARM64-BIN".to_vec();
        let pubkey = "ab".repeat(32);

        // Non-ELF binary rejected loudly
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
}
