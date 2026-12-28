//! OS-free Pure-Rust multi-container recovery inspector:
//! - `ANDROID!` boot/recovery images (v0–v4)
//! - `VNDRBOOT` v3 shared ramdisk
//! - `VNDRBOOT` v4 ramdisk table (`VENDOR_RAMDISK_TYPE_RECOVERY == 2`)
//! - Compression detection & bounded decompression (`none`, `gzip`, `lz4_legacy`, `zstd`).

#![forbid(unsafe_code)]

use std::io::{Cursor, Read};

use aura_pkg::sha256_hex;
use aura_su::{
    BootImageHeader, CpioEntry, RamdiskCompression, VENDOR_BOOT_MAGIC, decompress_ramdisk,
    inspect_boot_image_bytes, parse_avb_descriptor_context, parse_newc_cpio,
};
use ruzstd::decoding::StreamingDecoder;

use crate::converter::{AURA_SEAMLESS_PUB_RAMDISK_PATH, RecoveryError, RecoveryResult};
use crate::donor::{DonorFlavor, detect_donor_flavor, find_fbe_decrypt_assets};
use crate::model::{
    ImageContainer, RamdiskCompressionKind, RecoveryInspection, RecoverySourceKind,
    VendorFragmentSummary,
};

pub const VENDOR_RAMDISK_TYPE_NONE: u32 = 0;
pub const VENDOR_RAMDISK_TYPE_PLATFORM: u32 = 1;
pub const VENDOR_RAMDISK_TYPE_RECOVERY: u32 = 2;
pub const VENDOR_RAMDISK_TYPE_DLKM: u32 = 3;

pub const VENDOR_RAMDISK_TABLE_ENTRY_SIZE: usize = 108;
pub const VENDOR_BOOT_HDR_V3_SIZE: usize = 2112;
pub const VENDOR_BOOT_HDR_V4_SIZE: usize = 2128;

const ZSTD_MAGIC: [u8; 4] = [0x28, 0xb5, 0x2f, 0xfd];
const MAX_DECOMPRESSED_BYTES: usize = 256 * 1024 * 1024;

/// Parsed entry from `vendor_boot` v4 `vendor_ramdisk_table`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VendorRamdiskTableEntry {
    pub ramdisk_size: u32,
    pub ramdisk_offset: u32,
    pub ramdisk_type: u32,
    pub ramdisk_name: String,
    pub board_id: [u32; 4],
    pub raw_entry: [u8; VENDOR_RAMDISK_TABLE_ENTRY_SIZE],
}

/// Parsed `VNDRBOOT` v3/v4 container with raw slices preserved for byte-identical repacking.
#[derive(Debug, Clone)]
pub struct ParsedVendorBoot {
    pub header_version: u32,
    pub page_size: u32,
    pub header_size: u32,
    pub header_bytes: Vec<u8>,
    pub vendor_ramdisk: Vec<u8>,
    pub dtb: Vec<u8>,
    pub table_entries: Vec<VendorRamdiskTableEntry>,
    pub bootconfig: Vec<u8>,
    pub recovery_fragment_index: Option<usize>,
}

/// Internal parsed container used by both `inspector` and `hijack`.
pub(crate) enum ParsedContainer {
    AndroidBoot {
        header: BootImageHeader,
        is_shared_ramdisk: bool,
        ramdisk_bytes: Vec<u8>,
    },
    VendorBoot(ParsedVendorBoot),
}

/// Detects compression format including Zstd (`28 B5 2F FD`).
pub fn detect_compression_kind(bytes: &[u8]) -> RamdiskCompressionKind {
    if bytes.starts_with(&ZSTD_MAGIC) {
        return RamdiskCompressionKind::Zstd;
    }
    match aura_su::detect_ramdisk_compression(bytes) {
        RamdiskCompression::None => RamdiskCompressionKind::None,
        RamdiskCompression::Gzip => RamdiskCompressionKind::Gzip,
        RamdiskCompression::Lz4Legacy => RamdiskCompressionKind::Lz4Legacy,
        RamdiskCompression::Unknown => RamdiskCompressionKind::Unknown,
    }
}

/// Decompresses a ramdisk blob (`none`, `gzip`, `lz4_legacy`, or `zstd`) with a 256 MiB cap.
pub fn decompress_any_ramdisk(bytes: &[u8]) -> RecoveryResult<(Vec<u8>, RamdiskCompressionKind)> {
    if bytes.is_empty() {
        return Ok((Vec::new(), RamdiskCompressionKind::None));
    }
    if bytes.starts_with(&ZSTD_MAGIC) {
        let mut decoder = StreamingDecoder::new(Cursor::new(bytes))
            .map_err(|e| RecoveryError::UnsupportedRamdisk(format!("zstd init failed: {e}")))?;
        let mut out = Vec::new();
        let mut limited = (&mut decoder).take((MAX_DECOMPRESSED_BYTES + 1) as u64);
        limited.read_to_end(&mut out).map_err(|e| {
            RecoveryError::UnsupportedRamdisk(format!("zstd decompress failed: {e}"))
        })?;
        if out.len() > MAX_DECOMPRESSED_BYTES {
            return Err(RecoveryError::UnsupportedRamdisk(
                "decompressed zstd ramdisk exceeds 256 MiB limit".into(),
            ));
        }
        if !out.starts_with(b"070701") {
            return Err(RecoveryError::UnsupportedRamdisk(
                "decompressed zstd ramdisk is not a valid newc CPIO archive".into(),
            ));
        }
        return Ok((out, RamdiskCompressionKind::Zstd));
    }
    let (raw, comp) =
        decompress_ramdisk(bytes).map_err(|e| RecoveryError::UnsupportedRamdisk(e.to_string()))?;
    let kind = match comp {
        RamdiskCompression::None => RamdiskCompressionKind::None,
        RamdiskCompression::Gzip => RamdiskCompressionKind::Gzip,
        RamdiskCompression::Lz4Legacy => RamdiskCompressionKind::Lz4Legacy,
        RamdiskCompression::Unknown => RamdiskCompressionKind::Unknown,
    };
    Ok((raw, kind))
}

fn align_up(n: usize, page: usize) -> usize {
    if page == 0 {
        return n;
    }
    n.div_ceil(page) * page
}

fn read_u32_le(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

fn cstr_from(buf: &[u8]) -> String {
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    String::from_utf8_lossy(&buf[..end]).into_owned()
}

/// Parses a `VNDRBOOT` v3 or v4 image buffer strictly per AOSP `bootimg.h`.
pub fn parse_vendor_boot(bytes: &[u8]) -> RecoveryResult<ParsedVendorBoot> {
    if bytes.len() < VENDOR_BOOT_HDR_V3_SIZE || &bytes[0..8] != VENDOR_BOOT_MAGIC {
        return Err(RecoveryError::UnsupportedRamdisk(
            "missing or truncated VNDRBOOT header".into(),
        ));
    }
    let header_version = read_u32_le(bytes, 8);
    if header_version != 3 && header_version != 4 {
        return Err(RecoveryError::UnsupportedRamdisk(format!(
            "unsupported vendor_boot header version {header_version}"
        )));
    }
    let page_size = read_u32_le(bytes, 12);
    if page_size == 0 || !page_size.is_power_of_two() {
        return Err(RecoveryError::UnsupportedRamdisk(format!(
            "invalid vendor_boot page_size {page_size}"
        )));
    }
    let ps = page_size as usize;
    let vendor_ramdisk_size = read_u32_le(bytes, 24) as usize;
    let header_size = read_u32_le(bytes, 2096) as usize;
    let dtb_size = read_u32_le(bytes, 2100) as usize;

    let min_hdr = if header_version == 4 {
        VENDOR_BOOT_HDR_V4_SIZE
    } else {
        VENDOR_BOOT_HDR_V3_SIZE
    };
    if header_size < min_hdr || header_size > bytes.len() {
        return Err(RecoveryError::UnsupportedRamdisk(format!(
            "invalid vendor_boot header_size {header_size}"
        )));
    }
    let hdr_aligned = align_up(header_size, ps);
    if hdr_aligned > bytes.len() {
        return Err(RecoveryError::UnsupportedRamdisk(
            "vendor_boot aligned header exceeds image bounds".into(),
        ));
    }

    let ramdisk_off = hdr_aligned;
    let ramdisk_end = ramdisk_off
        .checked_add(vendor_ramdisk_size)
        .filter(|&e| e <= bytes.len())
        .ok_or_else(|| RecoveryError::UnsupportedRamdisk("vendor_ramdisk exceeds bounds".into()))?;
    let vendor_ramdisk = bytes[ramdisk_off..ramdisk_end].to_vec();

    let dtb_off = align_up(ramdisk_end, ps);
    let dtb_end = dtb_off
        .checked_add(dtb_size)
        .filter(|&e| e <= bytes.len())
        .ok_or_else(|| {
            RecoveryError::UnsupportedRamdisk("vendor_boot dtb exceeds bounds".into())
        })?;
    let dtb = bytes[dtb_off..dtb_end].to_vec();

    let mut table_entries = Vec::new();
    let mut bootconfig = Vec::new();
    let mut recovery_fragment_index = None;

    if header_version == 4 {
        let table_size = read_u32_le(bytes, 2112) as usize;
        let entry_num = read_u32_le(bytes, 2116) as usize;
        let entry_size = read_u32_le(bytes, 2120) as usize;
        let bootconfig_size = read_u32_le(bytes, 2124) as usize;

        if entry_num > 0 && entry_size < VENDOR_RAMDISK_TABLE_ENTRY_SIZE {
            return Err(RecoveryError::UnsupportedRamdisk(format!(
                "invalid vendor_ramdisk_table_entry_size {entry_size}"
            )));
        }
        let table_off = align_up(dtb_end, ps);
        let table_end = table_off
            .checked_add(table_size)
            .filter(|&e| e <= bytes.len())
            .ok_or_else(|| {
                RecoveryError::UnsupportedRamdisk("vendor_ramdisk_table exceeds bounds".into())
            })?;
        let needed = entry_num
            .checked_mul(entry_size)
            .ok_or_else(|| RecoveryError::UnsupportedRamdisk("ramdisk table overflow".into()))?;
        if needed > table_size {
            return Err(RecoveryError::UnsupportedRamdisk(
                "vendor_ramdisk_table entries exceed table_size".into(),
            ));
        }

        for idx in 0..entry_num {
            let e_off = table_off + idx * entry_size;
            let raw = &bytes[e_off..e_off + VENDOR_RAMDISK_TABLE_ENTRY_SIZE];
            let r_size = read_u32_le(raw, 0);
            let r_offset = read_u32_le(raw, 4);
            let r_type = read_u32_le(raw, 8);
            let r_name = cstr_from(&raw[12..44]);
            let board_id = [
                read_u32_le(raw, 44),
                read_u32_le(raw, 48),
                read_u32_le(raw, 52),
                read_u32_le(raw, 56),
            ];
            let frag_end = (r_offset as usize)
                .checked_add(r_size as usize)
                .filter(|&e| e <= vendor_ramdisk.len())
                .ok_or_else(|| {
                    RecoveryError::UnsupportedRamdisk(format!(
                        "vendor ramdisk fragment #{idx} exceeds vendor_ramdisk bounds"
                    ))
                })?;
            let _ = frag_end;
            let mut raw_entry = [0u8; VENDOR_RAMDISK_TABLE_ENTRY_SIZE];
            raw_entry.copy_from_slice(raw);
            if r_type == VENDOR_RAMDISK_TYPE_RECOVERY && recovery_fragment_index.is_none() {
                recovery_fragment_index = Some(idx);
            }
            table_entries.push(VendorRamdiskTableEntry {
                ramdisk_size: r_size,
                ramdisk_offset: r_offset,
                ramdisk_type: r_type,
                ramdisk_name: r_name,
                board_id,
                raw_entry,
            });
        }

        let bc_off = align_up(table_end, ps);
        let bc_end = bc_off
            .checked_add(bootconfig_size)
            .filter(|&e| e <= bytes.len())
            .ok_or_else(|| RecoveryError::UnsupportedRamdisk("bootconfig exceeds bounds".into()))?;
        bootconfig = bytes[bc_off..bc_end].to_vec();
    }

    Ok(ParsedVendorBoot {
        header_version,
        page_size,
        header_size: header_size as u32,
        header_bytes: bytes[..hdr_aligned].to_vec(),
        vendor_ramdisk,
        dtb,
        table_entries,
        bootconfig,
        recovery_fragment_index,
    })
}

pub(crate) fn parse_container(bytes: &[u8]) -> RecoveryResult<ParsedContainer> {
    if bytes.starts_with(VENDOR_BOOT_MAGIC) {
        return Ok(ParsedContainer::VendorBoot(parse_vendor_boot(bytes)?));
    }
    let info = inspect_boot_image_bytes(bytes)?;
    let hdr = info.header;
    let r_end = hdr
        .ramdisk_offset
        .checked_add(hdr.ramdisk_size as usize)
        .filter(|&e| e <= bytes.len())
        .ok_or_else(|| RecoveryError::UnsupportedRamdisk("ramdisk exceeds image bounds".into()))?;
    let ramdisk_bytes = if hdr.ramdisk_size > 0 {
        bytes[hdr.ramdisk_offset..r_end].to_vec()
    } else {
        Vec::new()
    };
    let is_shared_ramdisk = hdr.kernel_size > 0 && hdr.header_version >= 3;
    Ok(ParsedContainer::AndroidBoot {
        header: hdr,
        is_shared_ramdisk,
        ramdisk_bytes,
    })
}

pub(crate) fn is_strippable_localization_asset(name: &str) -> bool {
    let low = name.trim_start_matches('/').to_ascii_lowercase();
    low.starts_with("res/images/") && low.ends_with("_text.png")
}

pub(crate) fn has_prepdecrypt_marker(entries: &[CpioEntry]) -> bool {
    entries.iter().any(|e| {
        let low = e.name.to_ascii_lowercase();
        low == "sbin/prepdecrypt.sh"
            || low == "system/bin/prepdecrypt.sh"
            || low.ends_with("/prepdecrypt.sh")
    })
}

pub(crate) fn has_touch_module_entries(entries: &[CpioEntry]) -> bool {
    const TOUCH_KEYS: &[&str] = &[
        "touch",
        "goodix",
        "synaptics",
        "fts",
        "focaltech",
        "nt36",
        "novatek",
        "sec_ts",
        "himax",
        "ilitek",
        "ftm5",
        "xiaomi_touch",
        "oplus_bsp_tp",
        "heatmap",
    ];
    entries.iter().any(|e| {
        let low = e.name.to_ascii_lowercase();
        if !low.ends_with(".ko") {
            return false;
        }
        low.contains("drivers/input/touchscreen/") || TOUCH_KEYS.iter().any(|k| low.contains(k))
    })
}

pub(crate) fn classify_source(
    entries: &[CpioEntry],
    container: &ImageContainer,
) -> RecoverySourceKind {
    let has_prepdecrypt = has_prepdecrypt_marker(entries);
    let has_donor_tree = entries.iter().any(|e| {
        let low = e.name.to_ascii_lowercase();
        low.starts_with("twres/")
            || low.starts_with("fox/")
            || low.starts_with("foxres/")
            || low.contains("orangefox")
            || low.contains("pbrp")
            || low.contains("pitchblack")
            || low == "sbin/twrp"
            || low == "system/bin/twrp"
            || low == "system/etc/lineage.prop"
    });
    if has_prepdecrypt || has_donor_tree {
        let variant = match detect_donor_flavor(entries) {
            DonorFlavor::Unknown => DonorFlavor::Twrp,
            other => other,
        };
        RecoverySourceKind::DonorCustom {
            variant,
            has_prepdecrypt,
        }
    } else {
        let has_touch_modules = has_touch_module_entries(entries);
        RecoverySourceKind::StockOem {
            container: container.clone(),
            has_touch_modules,
        }
    }
}

/// Inspects any supported recovery container (`recovery.img`, `boot.img`, `vendor_boot.img` v3/v4).
/// Strictly OS-free and `wasm32`-compatible.
pub fn inspect_recovery_image(bytes: &[u8]) -> RecoveryResult<RecoveryInspection> {
    let parsed = parse_container(bytes)?;
    let (container, target_ramdisk, vendor_fragments, used_bytes_no_slack) = match &parsed {
        ParsedContainer::VendorBoot(vb) => {
            let frags: Vec<VendorFragmentSummary> = vb
                .table_entries
                .iter()
                .enumerate()
                .map(|(idx, e)| VendorFragmentSummary {
                    index: idx,
                    ramdisk_type: e.ramdisk_type,
                    name: e.ramdisk_name.clone(),
                    offset: e.ramdisk_offset,
                    size: e.ramdisk_size,
                })
                .collect();
            if vb.header_version == 4 && !vb.table_entries.is_empty() {
                let Some(r_idx) = vb.recovery_fragment_index else {
                    return Err(RecoveryError::UnsupportedRamdisk(
                        "vendor_boot v4 contains no VENDOR_RAMDISK_TYPE_RECOVERY (type 2) fragment"
                            .into(),
                    ));
                };
                let entry = &vb.table_entries[r_idx];
                let start = entry.ramdisk_offset as usize;
                let end = start + entry.ramdisk_size as usize;
                let container = ImageContainer::VendorBootV4Fragment {
                    fragment_index: r_idx,
                    fragment_count: vb.table_entries.len(),
                    fragment_name: entry.ramdisk_name.clone(),
                };
                (
                    container,
                    vb.vendor_ramdisk[start..end].to_vec(),
                    frags,
                    vb.header_bytes.len() + vb.vendor_ramdisk.len() + vb.dtb.len(),
                )
            } else {
                let container = ImageContainer::BootImgSharedRamdisk {
                    header_version: vb.header_version,
                    is_vendor_boot_v3: true,
                };
                (
                    container,
                    vb.vendor_ramdisk.clone(),
                    frags,
                    vb.header_bytes.len() + vb.vendor_ramdisk.len() + vb.dtb.len(),
                )
            }
        }
        ParsedContainer::AndroidBoot {
            header,
            is_shared_ramdisk,
            ramdisk_bytes,
        } => {
            let container = if *is_shared_ramdisk {
                ImageContainer::BootImgSharedRamdisk {
                    header_version: header.header_version,
                    is_vendor_boot_v3: false,
                }
            } else {
                ImageContainer::RecoveryImg {
                    header_version: header.header_version,
                }
            };
            let used = header.ramdisk_offset.saturating_add(ramdisk_bytes.len());
            (container, ramdisk_bytes.clone(), Vec::new(), used)
        }
    };

    let (cpio_bytes, compression) = decompress_any_ramdisk(&target_ramdisk)?;
    let entries = if cpio_bytes.is_empty() {
        Vec::new()
    } else {
        parse_newc_cpio(&cpio_bytes)
            .map_err(|e| RecoveryError::UnsupportedRamdisk(e.to_string()))?
    };

    let source_kind = classify_source(&entries, &container);
    let fbe_assets = find_fbe_decrypt_assets(&entries);
    let has_touch_modules = has_touch_module_entries(&entries);
    let has_legacy_recovery_bin = entries
        .iter()
        .any(|e| e.name == "sbin/recovery" || e.name == "system/bin/recovery");
    let has_existing_seamless_pub = entries
        .iter()
        .any(|e| e.name == AURA_SEAMLESS_PUB_RAMDISK_PATH);
    let (strippable_localization_count, strippable_localization_bytes) = entries
        .iter()
        .filter(|e| is_strippable_localization_asset(&e.name))
        .fold((0usize, 0usize), |(c, b), e| (c + 1, b + e.data.len()));

    let has_avb_footer = parse_avb_descriptor_context(bytes).is_some();
    let avb_overhead = if has_avb_footer { 4096usize } else { 0usize };
    let estimated_free_budget_bytes = bytes
        .len()
        .saturating_sub(used_bytes_no_slack.saturating_add(avb_overhead));

    Ok(RecoveryInspection {
        container,
        source_kind,
        compression,
        input_sha256: sha256_hex(bytes),
        total_size: bytes.len(),
        entry_count: entries.len(),
        ramdisk_compressed_size: target_ramdisk.len(),
        ramdisk_uncompressed_size: cpio_bytes.len(),
        estimated_free_budget_bytes,
        strippable_localization_count,
        strippable_localization_bytes,
        has_legacy_recovery_bin,
        has_fbe_decrypt_assets: !fbe_assets.is_empty(),
        has_touch_modules,
        has_existing_seamless_pub,
        has_avb_footer,
        vendor_fragments,
    })
}
