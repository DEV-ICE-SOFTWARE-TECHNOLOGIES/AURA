//! High-level Pure-Rust AVB2 signing, `vbmeta` re-signing, and image inspection APIs.

use serde::{Deserialize, Serialize};

use crate::footer::{append_signed_avb_hash_footer, parse_avb_footer};
use crate::key::{AvbAlgorithm, AvbKeyPair};
use crate::pkmd::encode_pkmd;
use crate::vbmeta::{
    AVB_MAGIC, AvbDescriptor, VbMetaHeader, parse_vbmeta, rebuild_vbmeta_updating_partition,
};
use crate::verify::{verify_lock_set, verify_partition_footer};
use crate::{AvbError, AvbResult};

/// Default Pixel 7 Pro (`cheetah`) `init_boot` partition budget (8 MiB).
pub const PIXEL_INIT_BOOT_MAX_BYTES: usize = aura_su::PIXEL_INIT_BOOT_BUDGET_BYTES;

/// Kind of image recognized by [`inspect_avb_image`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AvbImageKind {
    VbMeta,
    PartitionFooter,
}

/// Structured inspection summary for both `vbmeta.img` and footer-bearing partitions
/// (`init_boot.img`, `boot.img`, etc.).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AvbImageInspection {
    pub kind: AvbImageKind,
    pub image_bytes: usize,
    pub header: VbMetaHeader,
    pub algorithm_name: String,
    pub dm_verity_enforced: bool,
    pub pkmd_sha256: Option<String>,
    pub footer_original_image_size: Option<u64>,
    pub footer_vbmeta_offset: Option<u64>,
    pub footer_vbmeta_size: Option<u64>,
    pub descriptors: Vec<AvbDescriptor>,
}

fn algorithm_display_name(algo_u32: u32) -> String {
    match AvbAlgorithm::from_u32(algo_u32) {
        Some(AvbAlgorithm::None) => "NONE".to_string(),
        Some(AvbAlgorithm::Sha256Rsa2048) => "SHA256_RSA2048".to_string(),
        Some(AvbAlgorithm::Sha256Rsa4096) => "SHA256_RSA4096".to_string(),
        Some(AvbAlgorithm::Sha512Rsa4096) => "SHA512_RSA4096".to_string(),
        None => format!("UNKNOWN({algo_u32})"),
    }
}

/// Strips an existing valid `AVBf` footer and returns the original partition payload slice.
/// Matches `avbtool add_hash_footer` idempotency.
pub fn strip_avb_footer_if_present(image: &[u8]) -> &[u8] {
    if let Ok(footer) = parse_avb_footer(image)
        && let Ok(orig) = usize::try_from(footer.original_image_size)
        && orig <= image.len().saturating_sub(64)
    {
        return &image[..orig];
    }
    image
}

/// Signs a partition image payload with a 4 KiB-aligned `AVB0` HashDescriptor + `AVBf` footer
/// and immediately self-verifies the output before returning.
#[allow(clippy::too_many_arguments)]
pub fn sign_partition_hash(
    input_image: &[u8],
    partition_size: usize,
    partition_name: &str,
    props: &[(String, Vec<u8>)],
    key: &AvbKeyPair,
    algo: AvbAlgorithm,
    rollback_index: u64,
    salt_override: Option<[u8; 32]>,
) -> AvbResult<Vec<u8>> {
    if partition_name == "init_boot" && partition_size > PIXEL_INIT_BOOT_MAX_BYTES {
        return Err(AvbError::SizeLimitExceeded {
            need: partition_size,
            limit: PIXEL_INIT_BOOT_MAX_BYTES,
        });
    }
    if partition_size < 4096 || !partition_size.is_multiple_of(4096) {
        return Err(AvbError::InvalidFormat(format!(
            "partition_size ({partition_size}) must be a non-zero multiple of 4096 bytes"
        )));
    }

    let inherited_props: Vec<(String, Vec<u8>)>;
    let effective_props = if props.is_empty() {
        inherited_props = parse_avb_footer(input_image)
            .map(|f| {
                f.vbmeta
                    .descriptors
                    .into_iter()
                    .filter_map(|d| match d {
                        AvbDescriptor::Property(p) => Some((p.key, p.value)),
                        _ => None,
                    })
                    .collect()
            })
            .unwrap_or_default();
        &inherited_props
    } else {
        props
    };

    let payload = strip_avb_footer_if_present(input_image);
    let signed = append_signed_avb_hash_footer(
        payload,
        partition_size,
        partition_name,
        effective_props,
        key,
        algo,
        rollback_index,
        salt_override,
    )?;

    let pkmd = encode_pkmd(&key.public_key())?;
    verify_partition_footer(&signed, Some(&pkmd))?;
    Ok(signed)
}

/// Re-signs `stock_vbmeta` updating strictly the `init_boot` descriptor (Hash or ChainPartition)
/// to match `signed_init_boot`, preserving all other stock descriptors and `rollback_index`
/// verbatim with `flags == 0`, then verifies the full chain before returning.
pub fn resign_vbmeta_for_init_boot(
    stock_vbmeta: &[u8],
    signed_init_boot: &[u8],
    key: &AvbKeyPair,
    algo: AvbAlgorithm,
) -> AvbResult<Vec<u8>> {
    let pkmd = encode_pkmd(&key.public_key())?;
    let (_, hash_desc) = verify_partition_footer(signed_init_boot, Some(&pkmd))?;
    let signed_vbmeta = rebuild_vbmeta_updating_partition(
        stock_vbmeta,
        &hash_desc.partition_name,
        Some(&hash_desc),
        Some(&pkmd),
        key,
        algo,
    )?;
    let report = verify_lock_set(&pkmd, &signed_vbmeta, signed_init_boot);
    if !report.passed {
        return Err(AvbError::VerificationFailed(format!(
            "AVB lock-set self-verification failed: {:?}",
            report
                .checks
                .iter()
                .filter(|c| !c.passed)
                .map(|c| format!("{}: {}", c.name, c.detail))
                .collect::<Vec<_>>()
        )));
    }
    Ok(signed_vbmeta)
}

/// Inspects either a standalone `vbmeta.img` (`AVB0` magic) or a partition image carrying an
/// `AVBf` footer (`init_boot.img`, `boot.img`, etc.).
pub fn inspect_avb_image(bytes: &[u8]) -> AvbResult<AvbImageInspection> {
    if bytes.len() >= 4 && &bytes[0..4] == AVB_MAGIC {
        let parsed = parse_vbmeta(bytes)?;
        let pkmd_sha256 = (!parsed.public_key_bytes.is_empty())
            .then(|| aura_pkg::sha256_hex(&parsed.public_key_bytes));
        let dm_verity_enforced = parsed.header.flags == 0;
        let algorithm_name = algorithm_display_name(parsed.header.algorithm_type);
        return Ok(AvbImageInspection {
            kind: AvbImageKind::VbMeta,
            image_bytes: bytes.len(),
            header: parsed.header,
            algorithm_name,
            dm_verity_enforced,
            pkmd_sha256,
            footer_original_image_size: None,
            footer_vbmeta_offset: None,
            footer_vbmeta_size: None,
            descriptors: parsed.descriptors,
        });
    }

    let footer = parse_avb_footer(bytes)?;
    let pkmd_sha256 = (!footer.vbmeta.public_key_bytes.is_empty())
        .then(|| aura_pkg::sha256_hex(&footer.vbmeta.public_key_bytes));
    let dm_verity_enforced = footer.vbmeta.header.flags == 0;
    let algorithm_name = algorithm_display_name(footer.vbmeta.header.algorithm_type);
    Ok(AvbImageInspection {
        kind: AvbImageKind::PartitionFooter,
        image_bytes: bytes.len(),
        header: footer.vbmeta.header,
        algorithm_name,
        dm_verity_enforced,
        pkmd_sha256,
        footer_original_image_size: Some(footer.original_image_size),
        footer_vbmeta_offset: Some(footer.vbmeta_offset),
        footer_vbmeta_size: Some(footer.vbmeta_size),
        descriptors: footer.vbmeta.descriptors,
    })
}

#[cfg(test)]
mod tests {
    use aura_su::sys::{FsOps, MockSys};
    use aura_su::{
        AURA_RUNTIME_BIN, AURA_RUNTIME_DIR, AURA_RUNTIME_SU_BIN, AURA_SU_KEY_PATH,
        AuraSuInitBootRequest, AvbFooterStrategy, ColdStartConfig, CpioEntry, SelfContainedPayload,
        TrustMode, build_synthetic_boot_image_v4, patch_init_boot_aura_su_with_strategy,
        run_empty_data_cold_bootstrap,
    };

    use super::*;
    use crate::footer::SignedAvbFooterHook;
    use crate::vbmeta::{
        AVB_DESC_TAG_PROPERTY, HashDescriptor, HashtreeDescriptor, KernelCmdlineDescriptor,
        PropertyDescriptor, VbMetaBuildOptions, build_signed_vbmeta,
    };

    #[test]
    fn sign_resign_inspect_and_empty_data_cold_start_roundtrip() {
        let stock_key = AvbKeyPair::generate_with_seed(2048, [0x41u8; 32]).unwrap();
        let vault_key = AvbKeyPair::generate_with_seed(2048, [0x42u8; 32]).unwrap();
        let algo = AvbAlgorithm::Sha256Rsa2048;
        let pkmd = encode_pkmd(&vault_key.public_key()).unwrap();

        let stock_ib_raw = build_synthetic_boot_image_v4(
            &[],
            &[CpioEntry::new("init", 0o100755, b"STOCK_INIT".to_vec())],
        );
        let stock_ib = sign_partition_hash(
            &stock_ib_raw,
            64 * 1024,
            "init_boot",
            &[(
                "com.android.build.init_boot.os_version".into(),
                b"17".to_vec(),
            )],
            &stock_key,
            algo,
            7,
            None,
        )
        .unwrap();

        // Idempotent re-signing strips old footer and preserves existing properties.
        let resigned_ib = sign_partition_hash(
            &stock_ib,
            64 * 1024,
            "init_boot",
            &[],
            &vault_key,
            algo,
            7,
            None,
        )
        .unwrap();
        let ib_info = inspect_avb_image(&resigned_ib).unwrap();
        assert_eq!(ib_info.kind, AvbImageKind::PartitionFooter);
        assert_eq!(ib_info.footer_vbmeta_offset.unwrap() % 4096, 0);
        assert!(ib_info.descriptors.iter().any(|d| matches!(
            d,
            AvbDescriptor::Property(PropertyDescriptor { key, .. })
                if key == "com.android.build.init_boot.os_version"
        )));
        let _ = AVB_DESC_TAG_PROPERTY;

        // Build synthetic stock vbmeta containing Hash, Hashtree, KernelCmdline, and Raw OEM desc.
        let sys_ht = AvbDescriptor::Hashtree(HashtreeDescriptor {
            dm_verity_version: 1,
            image_size: 262_144,
            tree_offset: 262_144,
            tree_size: 4096,
            data_block_size: 4096,
            hash_block_size: 4096,
            fec_num_roots: 0,
            fec_offset: 0,
            fec_size: 0,
            hash_algorithm: "sha256".into(),
            flags: 0,
            partition_name: "system".into(),
            salt: vec![0xAA; 16],
            root_digest: vec![0xBB; 32],
        });
        let kc = AvbDescriptor::KernelCmdline(KernelCmdlineDescriptor {
            flags: 1,
            cmdline: "androidboot.selinux=enforcing".into(),
        });
        let raw_oem = AvbDescriptor::Raw {
            tag: 99,
            body: vec![0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x00, 0x00, 0x00],
        };
        let old_ib = AvbDescriptor::Hash(HashDescriptor {
            image_size: stock_ib_raw.len() as u64,
            hash_algorithm: "sha256".into(),
            flags: 0,
            partition_name: "init_boot".into(),
            salt: vec![1; 32],
            digest: vec![2; 32],
        });
        let stock_vb = build_signed_vbmeta(
            &[sys_ht.clone(), kc.clone(), raw_oem.clone(), old_ib],
            &stock_key,
            algo,
            &VbMetaBuildOptions {
                rollback_index: 123,
                ..Default::default()
            },
        )
        .unwrap();

        let hook = SignedAvbFooterHook {
            key: &vault_key,
            algo,
            rollback_index: 0,
            salt_override: None,
        };
        let patched_ib = patch_init_boot_aura_su_with_strategy(
            &stock_ib,
            &AuraSuInitBootRequest {
                aura_init_bin: b"AURA_INIT_BIN",
                aura_su_ko: b"AURA_SU_KO",
                pubkey_hex: "cold_bootstrap",
                kmi: "android14-6.1",
                trust_mode: TrustMode::AuraVault,
                slot: "_b",
                max_output_size: Some(64 * 1024),
                skip_lkm: false,
                hooks_enable: true,
                daemon_path: None,
                self_contained: Some(SelfContainedPayload {
                    aura_daemon_bin: None,
                    trigger_template_apk: None,
                    bridge_dex: None,
                    cold_start_bootstrap: true,
                }),
                enforce_pixel_8mb_budget: true,
            },
            AvbFooterStrategy::CustomHook(&hook),
        )
        .unwrap();

        let signed_vb =
            resign_vbmeta_for_init_boot(&stock_vb, &patched_ib.image_bytes, &vault_key, algo)
                .unwrap();
        let vb_info = inspect_avb_image(&signed_vb).unwrap();
        assert_eq!(vb_info.kind, AvbImageKind::VbMeta);
        assert!(vb_info.dm_verity_enforced);
        assert_eq!(vb_info.header.rollback_index, 123);
        assert!(vb_info.descriptors.contains(&sys_ht));
        assert!(vb_info.descriptors.contains(&kc));
        assert!(vb_info.descriptors.contains(&raw_oem));
        assert!(verify_lock_set(&pkmd, &signed_vb, &patched_ib.image_bytes).passed);

        // Hard 8 MiB Pixel budget gate.
        assert!(matches!(
            sign_partition_hash(
                &stock_ib_raw,
                PIXEL_INIT_BOOT_MAX_BYTES + 4096,
                "init_boot",
                &[],
                &vault_key,
                algo,
                0,
                None,
            ),
            Err(AvbError::SizeLimitExceeded { .. })
        ));

        // Simulate empty /data after `fastboot flashing lock`.
        let sys = MockSys::new();
        sys.create_dir_all(std::path::Path::new("/dev/.aura_stage"))
            .unwrap();
        sys.write_bytes(
            std::path::Path::new("/dev/.aura_stage/aura_daemon.bin"),
            b"ELF_AURA",
        )
        .unwrap();
        let cfg = ColdStartConfig {
            staged_daemon_bin: Some(std::path::PathBuf::from("/dev/.aura_stage/aura_daemon.bin")),
            staged_trigger_template: None,
            boot_completed: false,
            key_seed_override: Some([0x55u8; 32]),
            ..Default::default()
        };
        let early = run_empty_data_cold_bootstrap(&sys, &cfg).unwrap();
        assert!(early.dirs_created);
        assert!(early.key_initialized);
        assert!(early.daemon_staged);
        assert!(sys.is_dir(std::path::Path::new(AURA_RUNTIME_DIR)));
        assert!(sys.is_file(std::path::Path::new(AURA_SU_KEY_PATH)));
        assert!(sys.is_file(std::path::Path::new(AURA_RUNTIME_BIN)));
        assert!(sys.is_file(std::path::Path::new(AURA_RUNTIME_SU_BIN)));
    }
}
