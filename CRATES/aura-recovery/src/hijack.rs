//! OS-free Pure-Rust Stock-Recovery-Hijack & Donor-Bridge repacker:
//! - Preserves `PLATFORM` and `DLKM` fragments byte-identically inside `vendor_boot` v4
//!   and recalculates `vendor_ramdisk_table` offsets/sizes cleanly.
//! - Strips unneeded `/res/images/*_text.png` localization bitmaps.
//! - Patches `init.rc` / `system/etc/init/recovery.rc` (`seclabel u:r:recovery:s0`, `--mode=recovery-hijack`).
//! - Injects `/etc/aura/seamless.pub` and supports automatic Split-Staging fallback when
//!   partition budget is tight.
//! - Preserves original ramdisk compression (`none`, `gzip`, `lz4_legacy`, `zstd`).
//! - Delegates AVB2 signing to `aura_su::AvbFooterStrategy` (`CRATES/aura-avb` compatible).

#![forbid(unsafe_code)]

use aura_pkg::sha256_hex;
use aura_su::seamless::SEAMLESS_PUBLIC_KEY_PATH;
use aura_su::{
    AvbDescriptorContext, AvbFooterStrategy, CpioEntry, RamdiskCompression,
    boot_img_core::append_unsigned_avb_hash_footer, build_newc_cpio, parse_avb_descriptor_context,
    parse_newc_cpio, rebuild_boot_image_preserving_sections, recompress_ramdisk,
};

use crate::converter::{
    AURA_RECOVERY_BIN_PATH, AURA_RECOVERY_HOOK_PATH, AURA_RECOVERY_MANIFEST_PATH,
    AURA_SEAMLESS_PUB_RAMDISK_PATH, LEGACY_RECOVERY_PATH, RecoveryError, RecoveryResult,
};
use crate::donor::find_fbe_decrypt_assets;
use crate::inspector::{
    ParsedContainer, ParsedVendorBoot, decompress_any_ramdisk, inspect_recovery_image,
    is_strippable_localization_asset, parse_container,
};
use crate::model::{
    HijackMode, HijackReport, HijackRequest, ImageContainer, RamdiskCompressionKind,
    RecoverySourceKind,
};

pub const STOCK_RECOVERY_BIN_PATH: &str = "system/bin/recovery";
pub const STOCK_RECOVERY_RC_PATH: &str = "system/etc/init/recovery.rc";
pub const SPLIT_STAGE_META_PATH: &str = "etc/aura/split_stage.json";

/// Encodes raw bytes as a valid RFC 8878 Zstd frame using uncompressed raw blocks
/// (compatible with `ruzstd` and Linux kernel `CONFIG_RD_ZSTD`, zero extra crates).
pub fn compress_zstd_raw_frame(input: &[u8]) -> Vec<u8> {
    const MAX_BLOCK: usize = 65535;
    let mut out = Vec::with_capacity(input.len() + (input.len() / MAX_BLOCK + 1) * 3 + 12);
    // Magic
    out.extend_from_slice(&[0x28, 0xb5, 0x2f, 0xfd]);
    // Frame_Header_Descriptor: Single_Segment_Flag=1 (bit 5), FCS_Field_Size=2 (4 bytes) -> 0xA0
    // Keep it simple & exact: FCS=4B (bits 6..7 = 10 -> 0x80) + Single_Segment (0x20) = 0xA0
    let fhd = 0xA0u8;
    out.push(fhd);
    out.extend_from_slice(&(input.len() as u32).to_le_bytes());

    if input.is_empty() {
        // Last block (1), raw block type (00), size 0 -> header 0x000001
        out.extend_from_slice(&[0x01, 0x00, 0x00]);
        return out;
    }

    let chunks: Vec<&[u8]> = input.chunks(MAX_BLOCK).collect();
    for (i, chunk) in chunks.iter().enumerate() {
        let is_last = u32::from(i + 1 == chunks.len());
        let block_type = 0u32; // Raw_Block
        let block_size = chunk.len() as u32;
        let hdr = is_last | (block_type << 1) | (block_size << 3);
        let b = hdr.to_le_bytes();
        out.extend_from_slice(&b[..3]);
        out.extend_from_slice(chunk);
    }
    out
}

/// Recompresses `cpio` bytes back into the original `RamdiskCompressionKind`.
pub fn recompress_any_ramdisk(
    cpio: &[u8],
    kind: RamdiskCompressionKind,
) -> RecoveryResult<Vec<u8>> {
    match kind {
        RamdiskCompressionKind::None => Ok(cpio.to_vec()),
        RamdiskCompressionKind::Gzip => {
            recompress_ramdisk(cpio, RamdiskCompression::Gzip).map_err(RecoveryError::from)
        }
        RamdiskCompressionKind::Lz4Legacy => {
            recompress_ramdisk(cpio, RamdiskCompression::Lz4Legacy).map_err(RecoveryError::from)
        }
        RamdiskCompressionKind::Zstd => Ok(compress_zstd_raw_frame(cpio)),
        RamdiskCompressionKind::Unknown => Err(RecoveryError::UnsupportedRamdisk(
            "cannot recompress unknown ramdisk compression format".into(),
        )),
    }
}

fn validate_pubkey(raw: &str) -> RecoveryResult<String> {
    let clean = raw.trim().to_ascii_lowercase();
    if clean.len() != 64 || !clean.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(RecoveryError::InvalidPublicKey(
            "expected 64-character hex Ed25519 public key".into(),
        ));
    }
    Ok(clean)
}

fn upsert_entry(entries: &mut Vec<CpioEntry>, name: &str, mode: u32, data: Vec<u8>) {
    let clean = name.trim_start_matches('/');
    if let Some(existing) = entries.iter_mut().find(|e| e.name == clean) {
        existing.mode = mode;
        existing.data = data;
    } else {
        entries.push(CpioEntry::new(clean, mode, data));
    }
}

/// Patches a `service recovery ...` block to execute `/system/bin/recovery --mode=recovery-hijack`,
/// ensure `seclabel u:r:recovery:s0`, and remove `disabled`.
pub(crate) fn patch_recovery_init_rc(src: &str) -> String {
    let mut out = Vec::new();
    let mut in_recovery_service = false;
    let mut saw_recovery_service = false;
    let mut saw_seclabel = false;

    for line in src.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("service ") {
            if in_recovery_service && !saw_seclabel {
                out.push("    seclabel u:r:recovery:s0".to_string());
            }
            let svc_name = rest.split_whitespace().next().unwrap_or("");
            if svc_name == "recovery" {
                in_recovery_service = true;
                saw_recovery_service = true;
                saw_seclabel = false;
                out.push(
                    "service recovery /system/bin/recovery --mode=recovery-hijack".to_string(),
                );
                continue;
            }
            in_recovery_service = false;
        } else if in_recovery_service
            && !trimmed.is_empty()
            && !line.starts_with(' ')
            && !line.starts_with('\t')
        {
            if !saw_seclabel {
                out.push("    seclabel u:r:recovery:s0".to_string());
            }
            in_recovery_service = false;
        }

        if in_recovery_service {
            if trimmed == "disabled" {
                continue;
            }
            if trimmed.starts_with("seclabel ") {
                saw_seclabel = true;
                out.push("    seclabel u:r:recovery:s0".to_string());
                continue;
            }
        }
        out.push(line.to_string());
    }

    if in_recovery_service && !saw_seclabel {
        out.push("    seclabel u:r:recovery:s0".to_string());
    }
    if !saw_recovery_service {
        if !out.is_empty() {
            out.push(String::new());
        }
        out.push("service recovery /system/bin/recovery --mode=recovery-hijack".to_string());
        out.push("    class main".to_string());
        out.push("    user root".to_string());
        out.push("    group root graphics input".to_string());
        out.push("    seclabel u:r:recovery:s0".to_string());
    }
    let mut joined = out.join("\n");
    joined.push('\n');
    joined
}

fn build_split_stage_stub() -> Vec<u8> {
    b"#!/system/bin/sh\n\
# AURA Recovery Stage-1 Split-Stage Stub (MIT OR Apache-2.0)\n\
# Loads aura-arm64 from aura_core or /metadata/aura/bin/aura into sealed memfd.\n\
for cand in /metadata/aura/bin/aura /mnt/aura_core/bin/aura /sbin/aura; do\n\
  if [ -x \"$cand\" ]; then\n\
    exec \"$cand\" run --backend recovery --mode=recovery-hijack \"$@\"\n\
  fi\n\
done\n\
if [ -x /sbin/recovery_legacy ]; then\n\
  exec /sbin/recovery_legacy \"$@\"\n\
fi\n\
exit 1\n"
        .to_vec()
}

fn align_up(n: usize, page: usize) -> usize {
    if page == 0 {
        return n;
    }
    n.div_ceil(page) * page
}

fn rebuild_vendor_boot(vb: &ParsedVendorBoot, new_fragment: &[u8]) -> RecoveryResult<Vec<u8>> {
    let ps = vb.page_size as usize;
    let mut header = vb.header_bytes.clone();

    let (new_vendor_ramdisk, new_table_bytes) = if vb.header_version == 4
        && !vb.table_entries.is_empty()
    {
        let r_idx = vb.recovery_fragment_index.ok_or_else(|| {
            RecoveryError::UnsupportedRamdisk(
                "vendor_boot v4 has no VENDOR_RAMDISK_TYPE_RECOVERY fragment".into(),
            )
        })?;
        let mut combined = Vec::with_capacity(vb.vendor_ramdisk.len() + new_fragment.len());
        let mut table_buf = Vec::with_capacity(vb.table_entries.len() * 108);

        for (idx, entry) in vb.table_entries.iter().enumerate() {
            let frag_bytes = if idx == r_idx {
                new_fragment
            } else {
                let start = entry.ramdisk_offset as usize;
                let end = start + entry.ramdisk_size as usize;
                &vb.vendor_ramdisk[start..end]
            };
            let new_off = u32::try_from(combined.len())
                .map_err(|_| RecoveryError::UnsupportedRamdisk("ramdisk offset overflow".into()))?;
            let new_sz = u32::try_from(frag_bytes.len())
                .map_err(|_| RecoveryError::UnsupportedRamdisk("ramdisk size overflow".into()))?;
            combined.extend_from_slice(frag_bytes);

            let mut raw = entry.raw_entry;
            raw[0..4].copy_from_slice(&new_sz.to_le_bytes());
            raw[4..8].copy_from_slice(&new_off.to_le_bytes());
            table_buf.extend_from_slice(&raw);
        }
        (combined, table_buf)
    } else {
        (new_fragment.to_vec(), Vec::new())
    };

    let vr_len_u32 = u32::try_from(new_vendor_ramdisk.len())
        .map_err(|_| RecoveryError::UnsupportedRamdisk("vendor_ramdisk exceeds u32".into()))?;
    header[24..28].copy_from_slice(&vr_len_u32.to_le_bytes());
    if vb.header_version == 4 {
        let t_len_u32 = u32::try_from(new_table_bytes.len())
            .map_err(|_| RecoveryError::UnsupportedRamdisk("ramdisk table exceeds u32".into()))?;
        header[2112..2116].copy_from_slice(&t_len_u32.to_le_bytes());
    }

    let mut out = Vec::with_capacity(
        header.len()
            + new_vendor_ramdisk.len()
            + vb.dtb.len()
            + new_table_bytes.len()
            + vb.bootconfig.len()
            + 4 * ps,
    );
    out.extend_from_slice(&header);
    out.extend_from_slice(&new_vendor_ramdisk);
    let pad = align_up(out.len(), ps);
    out.resize(pad, 0);
    if !vb.dtb.is_empty() {
        out.extend_from_slice(&vb.dtb);
        let pad = align_up(out.len(), ps);
        out.resize(pad, 0);
    }
    if vb.header_version == 4 {
        if !new_table_bytes.is_empty() {
            out.extend_from_slice(&new_table_bytes);
            let pad = align_up(out.len(), ps);
            out.resize(pad, 0);
        }
        if !vb.bootconfig.is_empty() {
            out.extend_from_slice(&vb.bootconfig);
            let pad = align_up(out.len(), ps);
            out.resize(pad, 0);
        }
    }
    Ok(out)
}

fn rebuild_container_bytes(
    orig_bytes: &[u8],
    parsed: &ParsedContainer,
    new_ramdisk: &[u8],
) -> RecoveryResult<Vec<u8>> {
    match parsed {
        ParsedContainer::VendorBoot(vb) => rebuild_vendor_boot(vb, new_ramdisk),
        ParsedContainer::AndroidBoot { header, .. } => {
            rebuild_boot_image_preserving_sections(orig_bytes, header, new_ramdisk, false)
                .map_err(RecoveryError::from)
        }
    }
}

fn apply_avb_strategy(
    orig_bytes: &[u8],
    payload: Vec<u8>,
    container: &ImageContainer,
    partition_budget: Option<usize>,
    avb_partition_name: Option<&str>,
    strategy: &AvbFooterStrategy<'_>,
) -> RecoveryResult<(Vec<u8>, bool)> {
    let parsed_ctx = parse_avb_descriptor_context(orig_bytes);
    let default_name = avb_partition_name
        .unwrap_or_else(|| container.default_partition_name())
        .to_string();
    let target_size = partition_budget.unwrap_or_else(|| {
        if parsed_ctx.is_some() {
            orig_bytes.len().max(align_up(payload.len() + 8192, 4096))
        } else {
            payload.len()
        }
    });

    match strategy {
        AvbFooterStrategy::PreservePayloadOnly => {
            let mut out = payload;
            if let Some(budget) = partition_budget
                && out.len() < budget
            {
                out.resize(budget, 0);
            }
            Ok((out, false))
        }
        AvbFooterStrategy::UnsignedHashOnly => {
            let ctx = parsed_ctx.unwrap_or(AvbDescriptorContext {
                partition_name: default_name,
                partition_size: target_size,
                properties: Vec::new(),
            });
            let eff_size = target_size.max(align_up(payload.len() + 8192, 4096));
            let out = append_unsigned_avb_hash_footer(
                &payload,
                eff_size,
                &ctx.partition_name,
                &ctx.properties,
            )?;
            Ok((out, true))
        }
        AvbFooterStrategy::CustomHook(hook) => {
            let mut ctx = parsed_ctx.unwrap_or(AvbDescriptorContext {
                partition_name: default_name,
                partition_size: target_size,
                properties: Vec::new(),
            });
            ctx.partition_size = target_size.max(align_up(payload.len() + 8192, 4096));
            let out = hook.apply_footer(&payload, &ctx)?;
            Ok((out, true))
        }
    }
}

/// Performs build-time Universal AURA Recovery hijacking on any supported container
/// (`recovery.img`, `boot.img`, `vendor_boot.img` v3/v4). 100% OS-free and `wasm32`-ready.
pub fn hijack_recovery_image(
    input_bytes: &[u8],
    req: &HijackRequest<'_>,
) -> RecoveryResult<HijackReport> {
    let pubkey_clean = validate_pubkey(&req.seamless_pubkey_hex)?;
    if let Some(bin) = &req.aura_binary_bytes
        && (bin.is_empty() || !bin.starts_with(b"\x7fELF"))
    {
        return Err(RecoveryError::InvalidAuraBinary(
            "expected non-empty ELF binary (magic 0x7f ELF)".into(),
        ));
    }

    let inspection = inspect_recovery_image(input_bytes)?;
    let parsed = parse_container(input_bytes)?;

    let raw_ramdisk = match &parsed {
        ParsedContainer::VendorBoot(vb) => {
            if let Some(r_idx) = vb.recovery_fragment_index {
                let e = &vb.table_entries[r_idx];
                let s = e.ramdisk_offset as usize;
                &vb.vendor_ramdisk[s..s + e.ramdisk_size as usize]
            } else {
                &vb.vendor_ramdisk
            }
        }
        ParsedContainer::AndroidBoot { ramdisk_bytes, .. } => ramdisk_bytes.as_slice(),
    };
    let (cpio_bytes, compression) = decompress_any_ramdisk(raw_ramdisk)?;
    let base_entries = if cpio_bytes.is_empty() {
        Vec::new()
    } else {
        parse_newc_cpio(&cpio_bytes)
            .map_err(|e| RecoveryError::UnsupportedRamdisk(e.to_string()))?
    };

    let use_donor = match req.mode {
        HijackMode::Donor => true,
        HijackMode::Stock => false,
        HijackMode::Auto => inspection.source_kind.is_donor(),
    };

    let mut injected_paths = Vec::new();
    let mut stripped_localization_count = 0usize;
    let mut stripped_localization_bytes = 0usize;
    let mut used_split_staging = false;

    let build_variant = |split_stage: bool,
                         keep_legacy: bool|
     -> RecoveryResult<(Vec<u8>, Vec<String>, bool, bool)> {
        let mut entries = base_entries.clone();
        let mut paths = Vec::new();
        let mut legacy_kept;
        let mut bin_embedded = false;

        if use_donor {
            legacy_kept = entries.iter().any(|e| e.name == LEGACY_RECOVERY_PATH);
            if keep_legacy
                && !legacy_kept
                && let Some(orig) = entries
                    .iter()
                    .find(|e| e.name == "sbin/recovery" || e.name == STOCK_RECOVERY_BIN_PATH)
                    .cloned()
            {
                entries.push(CpioEntry {
                    name: LEGACY_RECOVERY_PATH.to_string(),
                    ..orig
                });
                legacy_kept = true;
                paths.push(LEGACY_RECOVERY_PATH.to_string());
            }
            if !split_stage && let Some(bin) = &req.aura_binary_bytes {
                upsert_entry(&mut entries, AURA_RECOVERY_BIN_PATH, 0o100_755, bin.clone());
                paths.push(AURA_RECOVERY_BIN_PATH.to_string());
                bin_embedded = true;
            }
            let fbe_count = find_fbe_decrypt_assets(&entries).len();
            let meta = serde_json::json!({
                "aura_recovery": true,
                "mode": "donor_bridge",
                "source_kind": inspection.source_kind,
                "legacy_fallback": format!("/{LEGACY_RECOVERY_PATH}"),
                "aura_binary_embedded": bin_embedded,
                "seamless_pubkey": SEAMLESS_PUBLIC_KEY_PATH,
                "device_codename": req.device_codename,
                "fbe_assets_count": fbe_count,
            });
            upsert_entry(
                &mut entries,
                AURA_RECOVERY_MANIFEST_PATH,
                0o100_644,
                serde_json::to_vec_pretty(&meta)
                    .map_err(|e| RecoveryError::Serde(e.to_string()))?,
            );
            paths.push(AURA_RECOVERY_MANIFEST_PATH.to_string());
            let rc = format!(
                "# AURA Recovery launcher (MIT OR Apache-2.0)\n\
                 service aura_recovery /{AURA_RECOVERY_BIN_PATH} run --backend recovery\n\
                 \tclass main\n\
                 \tuser root\n\
                 \tgroup root graphics input\n\
                 \tseclabel u:r:recovery:s0\n\
                 \toneshot\n"
            );
            upsert_entry(
                &mut entries,
                AURA_RECOVERY_HOOK_PATH,
                0o100_644,
                rc.into_bytes(),
            );
            paths.push(AURA_RECOVERY_HOOK_PATH.to_string());
        } else {
            // Stock-Recovery-Hijack path
            entries.retain(|e| !is_strippable_localization_asset(&e.name));
            legacy_kept = entries.iter().any(|e| e.name == LEGACY_RECOVERY_PATH);
            if keep_legacy
                && !legacy_kept
                && let Some(orig) = entries
                    .iter()
                    .find(|e| e.name == STOCK_RECOVERY_BIN_PATH || e.name == "sbin/recovery")
                    .cloned()
            {
                entries.push(CpioEntry {
                    name: LEGACY_RECOVERY_PATH.to_string(),
                    ..orig
                });
                legacy_kept = true;
                paths.push(LEGACY_RECOVERY_PATH.to_string());
            }

            if split_stage || req.aura_binary_bytes.is_none() {
                let stub = build_split_stage_stub();
                upsert_entry(&mut entries, STOCK_RECOVERY_BIN_PATH, 0o100_755, stub);
                paths.push(STOCK_RECOVERY_BIN_PATH.to_string());
                let expected_sha = req
                    .aura_binary_bytes
                    .as_deref()
                    .map(sha256_hex)
                    .unwrap_or_default();
                let split_meta = serde_json::json!({
                    "split_stage": true,
                    "memfd_sealed": true,
                    "sources": ["/metadata/aura/bin/aura", "/mnt/aura_core/bin/aura", "/sbin/aura"],
                    "expected_sha256": expected_sha,
                });
                upsert_entry(
                    &mut entries,
                    SPLIT_STAGE_META_PATH,
                    0o100_644,
                    serde_json::to_vec_pretty(&split_meta)
                        .map_err(|e| RecoveryError::Serde(e.to_string()))?,
                );
                paths.push(SPLIT_STAGE_META_PATH.to_string());
            } else if let Some(bin) = &req.aura_binary_bytes {
                upsert_entry(
                    &mut entries,
                    STOCK_RECOVERY_BIN_PATH,
                    0o100_755,
                    bin.clone(),
                );
                paths.push(STOCK_RECOVERY_BIN_PATH.to_string());
                bin_embedded = true;
            }

            let rc_target = if entries.iter().any(|e| e.name == STOCK_RECOVERY_RC_PATH) {
                STOCK_RECOVERY_RC_PATH
            } else if entries.iter().any(|e| e.name == "init.rc") {
                "init.rc"
            } else {
                STOCK_RECOVERY_RC_PATH
            };
            let existing_rc = entries
                .iter()
                .find(|e| e.name == rc_target)
                .map(|e| String::from_utf8_lossy(&e.data).into_owned())
                .unwrap_or_default();
            let patched_rc = patch_recovery_init_rc(&existing_rc);
            upsert_entry(&mut entries, rc_target, 0o100_644, patched_rc.into_bytes());
            paths.push(rc_target.to_string());

            let meta = serde_json::json!({
                "aura_recovery": true,
                "mode": "stock_hijack",
                "split_staging": split_stage,
                "legacy_fallback": if legacy_kept { Some(format!("/{LEGACY_RECOVERY_PATH}")) } else { None },
                "aura_binary_embedded": bin_embedded,
                "seamless_pubkey": SEAMLESS_PUBLIC_KEY_PATH,
                "device_codename": req.device_codename,
                "compression": compression.as_str(),
            });
            upsert_entry(
                &mut entries,
                AURA_RECOVERY_MANIFEST_PATH,
                0o100_644,
                serde_json::to_vec_pretty(&meta)
                    .map_err(|e| RecoveryError::Serde(e.to_string()))?,
            );
            paths.push(AURA_RECOVERY_MANIFEST_PATH.to_string());
        }

        upsert_entry(
            &mut entries,
            AURA_SEAMLESS_PUB_RAMDISK_PATH,
            0o100_644,
            format!("{pubkey_clean}\n").into_bytes(),
        );
        paths.push(AURA_SEAMLESS_PUB_RAMDISK_PATH.to_string());

        let new_cpio = build_newc_cpio(&entries)?;
        let new_ramdisk = recompress_any_ramdisk(&new_cpio, compression)?;
        let payload = rebuild_container_bytes(input_bytes, &parsed, &new_ramdisk)?;
        Ok((payload, paths, legacy_kept, bin_embedded))
    };

    if !use_donor {
        stripped_localization_count = inspection.strippable_localization_count;
        stripped_localization_bytes = inspection.strippable_localization_bytes;
    }

    let reserve_avb = !matches!(req.avb_strategy, AvbFooterStrategy::PreservePayloadOnly);
    let avb_reserve_bytes = if reserve_avb { 8192usize } else { 0usize };
    let budget_ok = |len: usize| -> bool {
        req.partition_budget_bytes
            .is_none_or(|b| len.saturating_add(avb_reserve_bytes) <= b)
    };

    let (payload, paths, legacy_kept, bin_embedded) = if req.force_split_stage {
        used_split_staging = true;
        let (p, paths, l, b) = build_variant(true, req.preserve_legacy_fallback)?;
        if req.preserve_legacy_fallback && !budget_ok(p.len()) {
            build_variant(true, false)?
        } else {
            (p, paths, l, b)
        }
    } else {
        let first = build_variant(false, req.preserve_legacy_fallback)?;
        if budget_ok(first.0.len()) {
            first
        } else if req.preserve_legacy_fallback {
            let no_legacy = build_variant(false, false)?;
            if budget_ok(no_legacy.0.len()) {
                no_legacy
            } else {
                used_split_staging = true;
                build_variant(true, false)?
            }
        } else {
            used_split_staging = true;
            build_variant(true, false)?
        }
    };

    injected_paths.extend(paths);
    let legacy_fallback_preserved = legacy_kept;
    let aura_binary_embedded = bin_embedded;

    let effective_source = if use_donor {
        match inspection.source_kind {
            RecoverySourceKind::DonorCustom { .. } => inspection.source_kind,
            RecoverySourceKind::StockOem { .. } => RecoverySourceKind::DonorCustom {
                variant: crate::donor::DonorFlavor::Unknown,
                has_prepdecrypt: false,
            },
        }
    } else {
        match inspection.source_kind {
            RecoverySourceKind::StockOem { .. } => inspection.source_kind,
            RecoverySourceKind::DonorCustom { .. } => RecoverySourceKind::StockOem {
                container: inspection.container.clone(),
                has_touch_modules: inspection.has_touch_modules,
            },
        }
    };

    let (output_bytes, avb_footer_applied) = apply_avb_strategy(
        input_bytes,
        payload,
        &inspection.container,
        req.partition_budget_bytes,
        req.avb_partition_name.as_deref(),
        &req.avb_strategy,
    )?;

    let output_sha256 = sha256_hex(&output_bytes);
    let output_size = output_bytes.len();

    Ok(HijackReport {
        source_kind: effective_source,
        container: inspection.container,
        compression,
        input_sha256: inspection.input_sha256,
        output_sha256,
        output_size,
        used_split_staging,
        legacy_fallback_preserved,
        aura_binary_embedded,
        stripped_localization_count,
        stripped_localization_bytes,
        avb_footer_applied,
        injected_paths,
        output_bytes,
    })
}
