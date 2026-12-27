//! Signed `AVBf` footer builder & `aura_su::AvbFooterHook` implementation.

use aura_su::{AvbDescriptorContext, AvbFooterHook, RootError, RootResult};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::key::{AvbAlgorithm, AvbKeyPair};
use crate::vbmeta::{
    AvbDescriptor, HashDescriptor, ParsedVbMeta, PropertyDescriptor, VbMetaBuildOptions,
    build_signed_vbmeta, parse_vbmeta,
};
use crate::{AvbError, AvbResult};

pub const AVB_FOOTER_MAGIC: &[u8; 4] = b"AVBf";
pub const AVB_FOOTER_SIZE: usize = 64;

/// Parsed 64-byte `AVBf` footer together with its embedded signed `AVB0` VBMeta blob.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedAvbFooter {
    pub version_major: u32,
    pub version_minor: u32,
    pub original_image_size: u64,
    pub vbmeta_offset: u64,
    pub vbmeta_size: u64,
    pub vbmeta_bytes: Vec<u8>,
    pub vbmeta: ParsedVbMeta,
}

/// Pluggable signing hook connecting `CRATES/aura-avb` directly into
/// `aura_su::patch_init_boot_aura_su_with_strategy`.
pub struct SignedAvbFooterHook<'a> {
    pub key: &'a AvbKeyPair,
    pub algo: AvbAlgorithm,
    pub rollback_index: u64,
    pub salt_override: Option<[u8; 32]>,
}

impl AvbFooterHook for SignedAvbFooterHook<'_> {
    fn apply_footer(&self, payload: &[u8], ctx: &AvbDescriptorContext) -> RootResult<Vec<u8>> {
        append_signed_avb_hash_footer(
            payload,
            ctx.partition_size,
            &ctx.partition_name,
            &ctx.properties,
            self.key,
            self.algo,
            self.rollback_index,
            self.salt_override,
        )
        .map_err(|e| RootError::Backend(format!("AVB signing failed: {e}")))
    }
}

/// Computes `SHA-256(salt || payload)` and appends a signed `AVB0` VBMeta (`flags = 0`) +
/// 64-byte `AVBf` footer at `partition_size - 64`.
#[allow(clippy::too_many_arguments)]
pub fn append_signed_avb_hash_footer(
    payload: &[u8],
    partition_size: usize,
    partition_name: &str,
    props: &[(String, Vec<u8>)],
    key: &AvbKeyPair,
    algo: AvbAlgorithm,
    rollback_index: u64,
    salt_override: Option<[u8; 32]>,
) -> AvbResult<Vec<u8>> {
    let salt: [u8; 32] = match salt_override {
        Some(s) => s,
        None => {
            let mut sh = Sha256::new();
            sh.update(b"aura-avb-signed-salt\0");
            sh.update((payload.len() as u64).to_be_bytes());
            sh.update(partition_name.as_bytes());
            sh.update(Sha256::digest(payload));
            sh.finalize().into()
        }
    };

    let mut dh = Sha256::new();
    dh.update(salt);
    dh.update(payload);
    let digest = dh.finalize().to_vec();

    let mut descriptors = Vec::with_capacity(1 + props.len());
    descriptors.push(AvbDescriptor::Hash(HashDescriptor {
        image_size: payload.len() as u64,
        hash_algorithm: "sha256".to_string(),
        flags: 0,
        partition_name: partition_name.to_string(),
        salt: salt.to_vec(),
        digest,
    }));
    for (k, v) in props {
        descriptors.push(AvbDescriptor::Property(PropertyDescriptor {
            key: k.clone(),
            value: v.clone(),
        }));
    }

    let vbmeta_bytes = build_signed_vbmeta(
        &descriptors,
        key,
        algo,
        &VbMetaBuildOptions {
            flags: 0,
            rollback_index,
            rollback_index_location: 0,
            release_string: "aura-avb 1.0".to_string(),
            min_size: 0,
            required_libavb_version_minor: 0,
        },
    )?;

    // Align vbmeta_offset up to 4096-byte block boundary (matching AOSP avbtool add_hash_footer).
    let vb_off = (payload
        .len()
        .checked_add(4095)
        .ok_or_else(|| AvbError::InvalidFormat("vbmeta offset overflow".into()))?)
        & !4095usize;
    let need = vb_off
        .checked_add(vbmeta_bytes.len())
        .and_then(|v| v.checked_add(AVB_FOOTER_SIZE))
        .ok_or_else(|| AvbError::InvalidFormat("footer size overflow".into()))?;
    if need > partition_size {
        return Err(AvbError::SizeLimitExceeded {
            need,
            limit: partition_size,
        });
    }

    let mut out = vec![0u8; partition_size];
    out[..payload.len()].copy_from_slice(payload);
    out[vb_off..vb_off + vbmeta_bytes.len()].copy_from_slice(&vbmeta_bytes);

    let f_off = partition_size - AVB_FOOTER_SIZE;
    out[f_off..f_off + 4].copy_from_slice(AVB_FOOTER_MAGIC);
    out[f_off + 4..f_off + 8].copy_from_slice(&1u32.to_be_bytes());
    out[f_off + 8..f_off + 12].copy_from_slice(&0u32.to_be_bytes());
    out[f_off + 12..f_off + 20].copy_from_slice(&(payload.len() as u64).to_be_bytes());
    out[f_off + 20..f_off + 28].copy_from_slice(&(vb_off as u64).to_be_bytes());
    out[f_off + 28..f_off + 36].copy_from_slice(&(vbmeta_bytes.len() as u64).to_be_bytes());
    Ok(out)
}

/// Parses an `AVBf` footer and embedded `AVB0` VBMeta from the end of a partition image.
pub fn parse_avb_footer(image: &[u8]) -> AvbResult<ParsedAvbFooter> {
    if image.len() < AVB_FOOTER_SIZE {
        return Err(AvbError::InvalidFormat(
            "image shorter than 64-byte AVBf footer".into(),
        ));
    }
    let f = &image[image.len() - AVB_FOOTER_SIZE..];
    if &f[0..4] != AVB_FOOTER_MAGIC {
        return Err(AvbError::InvalidFormat("missing AVBf magic".into()));
    }
    let read_u32 = |o: usize| u32::from_be_bytes([f[o], f[o + 1], f[o + 2], f[o + 3]]);
    let read_u64 = |o: usize| {
        u64::from_be_bytes([
            f[o],
            f[o + 1],
            f[o + 2],
            f[o + 3],
            f[o + 4],
            f[o + 5],
            f[o + 6],
            f[o + 7],
        ])
    };
    let version_major = read_u32(4);
    if version_major > 1 {
        return Err(AvbError::InvalidFormat(format!(
            "unsupported AVBf footer version_major {version_major}"
        )));
    }
    let version_minor = read_u32(8);
    let original_image_size = read_u64(12);
    let vbmeta_offset = read_u64(20);
    let vbmeta_size = read_u64(28);

    let off = usize::try_from(vbmeta_offset)
        .map_err(|_| AvbError::InvalidFormat("vbmeta offset overflow".into()))?;
    let sz = usize::try_from(vbmeta_size)
        .map_err(|_| AvbError::InvalidFormat("vbmeta size overflow".into()))?;
    let end = off
        .checked_add(sz)
        .ok_or_else(|| AvbError::InvalidFormat("vbmeta end overflow".into()))?;
    if end > image.len() - AVB_FOOTER_SIZE {
        return Err(AvbError::InvalidFormat(
            "AVBf vbmeta slice overlaps footer or exceeds image bounds".into(),
        ));
    }

    let vbmeta_bytes = image[off..end].to_vec();
    let vbmeta = parse_vbmeta(&vbmeta_bytes)?;
    Ok(ParsedAvbFooter {
        version_major,
        version_minor,
        original_image_size,
        vbmeta_offset,
        vbmeta_size,
        vbmeta_bytes,
        vbmeta,
    })
}

#[cfg(test)]
mod tests {
    use aura_su::{
        AuraSuInitBootRequest, AvbFooterStrategy, CpioEntry, TrustMode,
        build_synthetic_boot_image_v4, patch_init_boot_aura_su_with_strategy,
    };

    use super::*;

    #[test]
    fn signed_avb_footer_hook_plugs_into_aura_su_boot_img_core() {
        let kp = AvbKeyPair::generate_with_seed(2048, [0x77u8; 32]).unwrap();
        let hook = SignedAvbFooterHook {
            key: &kp,
            algo: AvbAlgorithm::Sha256Rsa2048,
            rollback_index: 1,
            salt_override: None,
        };
        let init_boot = build_synthetic_boot_image_v4(
            &[],
            &[CpioEntry::new("init", 0o100755, b"STOCK_INIT".to_vec())],
        );
        let pk = "ab".repeat(32);
        let res = patch_init_boot_aura_su_with_strategy(
            &init_boot,
            &AuraSuInitBootRequest {
                aura_init_bin: b"AURA_INIT",
                aura_su_ko: b"AURA_KO",
                pubkey_hex: &pk,
                kmi: "android14-6.1",
                trust_mode: TrustMode::AuraVault,
                slot: "_b",
                max_output_size: Some(64 * 1024),
                skip_lkm: false,
                hooks_enable: true,
                daemon_path: None,
                self_contained: None,
                enforce_pixel_8mb_budget: true,
            },
            AvbFooterStrategy::CustomHook(&hook),
        )
        .unwrap();

        assert!(res.avb_footer_applied);
        let parsed = parse_avb_footer(&res.image_bytes).unwrap();
        assert_eq!(parsed.vbmeta.header.flags, 0);
        assert_eq!(parsed.vbmeta_offset % 4096, 0);
        assert_eq!(
            parsed.vbmeta.header.algorithm_type,
            AvbAlgorithm::Sha256Rsa2048.as_u32()
        );
    }

    #[test]
    fn append_signed_avb_hash_footer_aligns_vbmeta_offset_to_4k() {
        let kp = AvbKeyPair::generate_with_seed(2048, [0x78u8; 32]).unwrap();
        let unaligned_payload = vec![0x5Au8; 5000];
        let img = append_signed_avb_hash_footer(
            &unaligned_payload,
            64 * 1024,
            "init_boot",
            &[],
            &kp,
            AvbAlgorithm::Sha256Rsa2048,
            0,
            None,
        )
        .unwrap();
        let parsed = parse_avb_footer(&img).unwrap();
        assert_eq!(parsed.original_image_size, 5000);
        assert_eq!(parsed.vbmeta_offset, 8192);
        assert_eq!(
            parsed.vbmeta_size,
            256 + parsed.vbmeta.header.authentication_data_block_size
                + parsed.vbmeta.header.auxiliary_data_block_size
        );
    }
}
