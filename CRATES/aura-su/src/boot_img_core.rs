//! OS-free Pure-Rust Android Boot Image (v0–v4) & `newc`-CPIO Ramdisk byte pipeline.
//!
//! 100% `wasm32-unknown-unknown`-compatible (`Read + Seek + Write` / `Cursor<Vec<u8>>`),
//! shared identically across `aura-wasm` (AURA WebPatcher in Browser RAM), Desktop CLI,
//! Booted Android, and Custom Recovery.

use std::io::{Cursor, Read, Seek, SeekFrom, Write};
use std::path::PathBuf;

use aura_core::{RootFamily, RootVariant};
use aura_pkg::sha256_hex;
use flate2::Compression;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use serde::{Deserialize, Serialize};

use sha2::{Digest, Sha256};

use crate::error::{RootError, RootResult};
use crate::kmi::{KmiInfo, parse_kmi_from_kernel_bytes};
use crate::superkey::validate_superkey;

pub const ANDROID_BOOT_MAGIC: &[u8; 8] = b"ANDROID!";
pub const VENDOR_BOOT_MAGIC: &[u8; 8] = b"VNDRBOOT";
pub const CPIO_NEWC_MAGIC: &[u8; 6] = b"070701";
pub const CPIO_TRAILER_NAME: &str = "TRAILER!!!";
pub const DEFAULT_BOOT_PAGE_SIZE: u32 = 4096;
const MAX_DECOMPRESSED_RAMDISK_BYTES: usize = 256 * 1024 * 1024;
const LZ4_LEGACY_BLOCK_BYTES: usize = 8 * 1024 * 1024;
const GZIP_MAGIC: [u8; 2] = [0x1f, 0x8b];
const LZ4_LEGACY_MAGIC: [u8; 4] = [0x02, 0x21, 0x4c, 0x18];

/// Detected compression format of a boot/init_boot/recovery ramdisk blob.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RamdiskCompression {
    #[default]
    None,
    Gzip,
    Lz4Legacy,
    Unknown,
}

/// Detects the ramdisk compression format from magic bytes.
pub fn detect_ramdisk_compression(bytes: &[u8]) -> RamdiskCompression {
    if bytes.is_empty() || bytes.starts_with(CPIO_NEWC_MAGIC) {
        RamdiskCompression::None
    } else if bytes.starts_with(&GZIP_MAGIC) {
        RamdiskCompression::Gzip
    } else if bytes.starts_with(&LZ4_LEGACY_MAGIC) {
        RamdiskCompression::Lz4Legacy
    } else {
        RamdiskCompression::Unknown
    }
}

/// Decompresses a plain or GZIP-compressed `newc` CPIO ramdisk (bounded at 256 MiB).
/// Rejects unsupported formats (e.g. LZ4 legacy / unknown) loudly instead of corrupting the ramdisk.
pub fn decompress_ramdisk(bytes: &[u8]) -> RootResult<(Vec<u8>, RamdiskCompression)> {
    if bytes.is_empty() {
        return Ok((Vec::new(), RamdiskCompression::None));
    }
    match detect_ramdisk_compression(bytes) {
        RamdiskCompression::None => {
            if !bytes.starts_with(CPIO_NEWC_MAGIC) {
                return Err(RootError::Backend(
                    "uncompressed ramdisk does not start with newc CPIO magic (070701)".into(),
                ));
            }
            Ok((bytes.to_vec(), RamdiskCompression::None))
        }
        RamdiskCompression::Gzip => {
            let mut decoder = GzDecoder::new(Cursor::new(bytes))
                .take((MAX_DECOMPRESSED_RAMDISK_BYTES + 1) as u64);
            let mut out = Vec::new();
            decoder
                .read_to_end(&mut out)
                .map_err(|e| RootError::Backend(format!("gzip ramdisk decompress failed: {e}")))?;
            if out.len() > MAX_DECOMPRESSED_RAMDISK_BYTES {
                return Err(RootError::Backend(format!(
                    "decompressed gzip ramdisk exceeds {} MiB limit",
                    MAX_DECOMPRESSED_RAMDISK_BYTES / (1024 * 1024)
                )));
            }
            if !out.starts_with(CPIO_NEWC_MAGIC) {
                return Err(RootError::Backend(
                    "decompressed gzip ramdisk is not a valid newc CPIO archive".into(),
                ));
            }
            Ok((out, RamdiskCompression::Gzip))
        }
        RamdiskCompression::Lz4Legacy => {
            let out = decompress_lz4_legacy(bytes)?;
            if !out.starts_with(CPIO_NEWC_MAGIC) {
                return Err(RootError::Backend(
                    "decompressed LZ4-legacy ramdisk is not a valid newc CPIO archive".into(),
                ));
            }
            Ok((out, RamdiskCompression::Lz4Legacy))
        }
        RamdiskCompression::Unknown => Err(RootError::Backend(
            "unknown/unsupported ramdisk compression format".into(),
        )),
    }
}

/// Decompresses an Android LZ4-legacy (`0x02 0x21 0x4c 0x18`) stream (supports concatenated frames).
pub fn decompress_lz4_legacy(bytes: &[u8]) -> RootResult<Vec<u8>> {
    if !bytes.starts_with(&LZ4_LEGACY_MAGIC) {
        return Err(RootError::Backend(
            "input does not start with LZ4-legacy magic (02 21 4c 18)".into(),
        ));
    }
    let mut pos = 4usize;
    let mut out = Vec::new();
    while pos < bytes.len() {
        if bytes.len() - pos < 4 {
            break;
        }
        let chunk_magic = &bytes[pos..pos + 4];
        if chunk_magic == LZ4_LEGACY_MAGIC {
            // Concatenated LZ4-legacy frame (used by Android multi-ramdisk images).
            pos += 4;
            continue;
        }
        let block_size =
            u32::from_le_bytes([bytes[pos], bytes[pos + 1], bytes[pos + 2], bytes[pos + 3]])
                as usize;
        pos += 4;
        if block_size == 0 {
            break;
        }
        if block_size > LZ4_LEGACY_BLOCK_BYTES.saturating_mul(2)
            || pos.checked_add(block_size).is_none_or(|e| e > bytes.len())
        {
            return Err(RootError::Backend(format!(
                "corrupt LZ4-legacy block size {block_size} at offset {}",
                pos - 4
            )));
        }
        let block = &bytes[pos..pos + block_size];
        pos += block_size;
        let decoded = lz4_flex::block::decompress(block, LZ4_LEGACY_BLOCK_BYTES)
            .map_err(|e| RootError::Backend(format!("LZ4-legacy block decompress failed: {e}")))?;
        if out.len().saturating_add(decoded.len()) > MAX_DECOMPRESSED_RAMDISK_BYTES {
            return Err(RootError::Backend(format!(
                "decompressed LZ4-legacy ramdisk exceeds {} MiB limit",
                MAX_DECOMPRESSED_RAMDISK_BYTES / (1024 * 1024)
            )));
        }
        out.extend_from_slice(&decoded);
    }
    Ok(out)
}

/// Compresses raw bytes into Android LZ4-legacy (`0x02 0x21 0x4c 0x18`) format with 8 MiB blocks.
pub fn compress_lz4_legacy(raw: &[u8]) -> RootResult<Vec<u8>> {
    let mut out = Vec::with_capacity(raw.len() / 2 + 16);
    out.extend_from_slice(&LZ4_LEGACY_MAGIC);
    for chunk in raw.chunks(LZ4_LEGACY_BLOCK_BYTES) {
        let compressed = lz4_flex::block::compress(chunk);
        let len_u32 = u32::try_from(compressed.len())
            .map_err(|_| RootError::Backend("LZ4-legacy compressed block exceeds u32".into()))?;
        out.extend_from_slice(&len_u32.to_le_bytes());
        out.extend_from_slice(&compressed);
    }
    Ok(out)
}

/// Recompresses a `newc` CPIO ramdisk back into its original format.
pub fn recompress_ramdisk(cpio: &[u8], compression: RamdiskCompression) -> RootResult<Vec<u8>> {
    match compression {
        RamdiskCompression::None => Ok(cpio.to_vec()),
        RamdiskCompression::Gzip => {
            let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
            encoder
                .write_all(cpio)
                .map_err(|e| RootError::Backend(format!("gzip ramdisk compress failed: {e}")))?;
            encoder
                .finish()
                .map_err(|e| RootError::Backend(format!("gzip ramdisk finish failed: {e}")))
        }
        RamdiskCompression::Lz4Legacy => compress_lz4_legacy(cpio),
        RamdiskCompression::Unknown => Err(RootError::Backend(
            "cannot recompress unknown ramdisk format".into(),
        )),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PartitionKind {
    Boot,
    InitBoot,
}

impl PartitionKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Boot => "boot",
            Self::InitBoot => "init_boot",
        }
    }
}

/// Parsed Android Boot Image header (versions 0, 1, 2, 3, 4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BootImageHeader {
    pub header_version: u32,
    pub page_size: u32,
    pub header_size: u32,
    pub kernel_size: u32,
    pub ramdisk_size: u32,
    pub second_size: u32,
    pub os_version_raw: u32,
    pub cmdline: String,
    pub kernel_offset: usize,
    pub ramdisk_offset: usize,
    #[serde(default)]
    pub recovery_dtbo_size: u32,
    #[serde(default)]
    pub recovery_dtbo_offset: u64,
    #[serde(default)]
    pub dtb_size: u32,
    #[serde(default)]
    pub signature_size: u32,
    #[serde(default)]
    pub second_offset: usize,
    #[serde(default)]
    pub recovery_dtbo_file_offset: usize,
    #[serde(default)]
    pub dtb_offset: usize,
    #[serde(default)]
    pub signature_offset: usize,
}

impl BootImageHeader {
    pub fn parse<R: Read + Seek>(reader: &mut R) -> RootResult<Self> {
        reader.seek(SeekFrom::Start(0))?;
        let mut head = [0u8; 1660];
        let mut read_total = 0usize;
        while read_total < head.len() {
            let n = reader.read(&mut head[read_total..])?;
            if n == 0 {
                break;
            }
            read_total += n;
        }
        if read_total < 64 {
            return Err(RootError::Backend(
                "image too small to hold an Android boot header".into(),
            ));
        }
        if &head[0..8] != ANDROID_BOOT_MAGIC {
            return Err(RootError::Backend(
                "missing ANDROID! boot image magic".into(),
            ));
        }

        let u32_le = |off: usize| -> u32 {
            u32::from_le_bytes([head[off], head[off + 1], head[off + 2], head[off + 3]])
        };
        let u64_le = |off: usize| -> u64 {
            u64::from_le_bytes([
                head[off],
                head[off + 1],
                head[off + 2],
                head[off + 3],
                head[off + 4],
                head[off + 5],
                head[off + 6],
                head[off + 7],
            ])
        };

        let kernel_size = u32_le(8);
        // Android boot_img_hdr_v3/v4 stores header_version at offset 40, while v0..v2 stores it at 40 too!
        let header_version = u32_le(40);
        if header_version > 4 {
            return Err(RootError::Backend(format!(
                "unsupported Android boot header version {header_version}"
            )));
        }

        let (
            page_size,
            header_size,
            ramdisk_size,
            second_size,
            os_version_raw,
            cmdline,
            recovery_dtbo_size,
            recovery_dtbo_offset,
            dtb_size,
            signature_size,
        ) = if header_version >= 3 {
            let ramdisk_size = u32_le(12);
            let os_version_raw = u32_le(16);
            let header_size = u32_le(20).max(if header_version == 4 { 1584 } else { 1580 });
            let cmd_end = read_total.min(44 + 1536);
            let cmdline = extract_cstr(&head[44..cmd_end]);
            let signature_size = if header_version == 4 && read_total >= 1584 {
                u32_le(1580)
            } else {
                0
            };
            (
                DEFAULT_BOOT_PAGE_SIZE,
                header_size,
                ramdisk_size,
                0,
                os_version_raw,
                cmdline,
                0,
                0,
                0,
                signature_size,
            )
        } else {
            let ramdisk_size = u32_le(16);
            let second_size = u32_le(24);
            let page_size = u32_le(36);
            if page_size < 2048 || !page_size.is_power_of_two() {
                return Err(RootError::Backend(format!(
                    "invalid boot image page_size {page_size}"
                )));
            }
            let os_version_raw = u32_le(44);
            let cmd_end = read_total.min(64 + 512);
            let cmdline = extract_cstr(&head[64..cmd_end]);
            let (recovery_dtbo_size, recovery_dtbo_offset) =
                if header_version >= 1 && read_total >= 1648 {
                    (u32_le(1632), u64_le(1636))
                } else {
                    (0, 0)
                };
            let dtb_size = if header_version == 2 && read_total >= 1660 {
                u32_le(1648)
            } else {
                0
            };
            (
                page_size,
                page_size,
                ramdisk_size,
                second_size,
                os_version_raw,
                cmdline,
                recovery_dtbo_size,
                recovery_dtbo_offset,
                dtb_size,
                0,
            )
        };

        let ps = page_size as usize;
        let kernel_offset = align_up(header_size as usize, ps);
        let ramdisk_offset = kernel_offset.saturating_add(align_up(kernel_size as usize, ps));
        let second_offset = ramdisk_offset.saturating_add(align_up(ramdisk_size as usize, ps));
        let recovery_dtbo_file_offset =
            second_offset.saturating_add(align_up(second_size as usize, ps));
        let dtb_offset =
            recovery_dtbo_file_offset.saturating_add(align_up(recovery_dtbo_size as usize, ps));
        let signature_offset = if header_version == 4 {
            ramdisk_offset.saturating_add(align_up(ramdisk_size as usize, ps))
        } else {
            0
        };

        Ok(Self {
            header_version,
            page_size,
            header_size,
            kernel_size,
            ramdisk_size,
            second_size,
            os_version_raw,
            cmdline,
            kernel_offset,
            ramdisk_offset,
            recovery_dtbo_size,
            recovery_dtbo_offset,
            dtb_size,
            signature_size,
            second_offset,
            recovery_dtbo_file_offset,
            dtb_offset,
            signature_offset,
        })
    }
}

/// Complete inspection report for an Android `boot.img` / `init_boot.img` buffer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BootImageInspection {
    pub total_size: usize,
    pub sha256: String,
    pub header: BootImageHeader,
    pub has_kernel: bool,
    pub has_ramdisk: bool,
    /// True when header v3/v4 carries a ramdisk without a kernel (standard Android 13+ `init_boot.img`).
    pub is_init_boot_like: bool,
    pub detected_partition_kind: PartitionKind,
    pub kmi: Option<KmiInfo>,
    pub ramdisk_is_plain_cpio: bool,
    #[serde(default)]
    pub ramdisk_compression: RamdiskCompression,
    pub ramdisk_cpio_entries: usize,
    pub apatch_eligible: bool,
}

/// OS-free inspection over raw boot/init_boot image bytes.
pub fn inspect_boot_image_bytes(bytes: &[u8]) -> RootResult<BootImageInspection> {
    let mut cursor = Cursor::new(bytes);
    let header = BootImageHeader::parse(&mut cursor)?;
    let has_kernel = header.kernel_size > 0;
    let has_ramdisk = header.ramdisk_size > 0;
    let is_init_boot_like = header.header_version >= 3 && !has_kernel && has_ramdisk;
    let detected_partition_kind = if is_init_boot_like {
        PartitionKind::InitBoot
    } else {
        PartitionKind::Boot
    };

    let kmi = if has_kernel {
        let k_end = header
            .kernel_offset
            .saturating_add(header.kernel_size as usize)
            .min(bytes.len());
        if header.kernel_offset < k_end {
            parse_kmi_from_kernel_bytes(&bytes[header.kernel_offset..k_end]).ok()
        } else {
            None
        }
    } else {
        None
    };

    let (ramdisk_compression, ramdisk_is_plain_cpio, ramdisk_cpio_entries) = if has_ramdisk {
        let r_end = header
            .ramdisk_offset
            .saturating_add(header.ramdisk_size as usize)
            .min(bytes.len());
        if header.ramdisk_offset < r_end {
            let rslice = &bytes[header.ramdisk_offset..r_end];
            let compression = detect_ramdisk_compression(rslice);
            match compression {
                RamdiskCompression::None if rslice.starts_with(CPIO_NEWC_MAGIC) => {
                    let count = parse_newc_cpio(rslice).map(|e| e.len()).unwrap_or(0);
                    (compression, true, count)
                }
                RamdiskCompression::Gzip | RamdiskCompression::Lz4Legacy => {
                    let count = decompress_ramdisk(rslice)
                        .and_then(|(raw, _)| parse_newc_cpio(&raw))
                        .map(|e| e.len())
                        .unwrap_or(0);
                    (compression, false, count)
                }
                _ => (compression, false, 0),
            }
        } else {
            (RamdiskCompression::Unknown, false, 0)
        }
    } else {
        (RamdiskCompression::None, false, 0)
    };

    Ok(BootImageInspection {
        total_size: bytes.len(),
        sha256: sha256_hex(bytes),
        header,
        has_kernel,
        has_ramdisk,
        is_init_boot_like,
        detected_partition_kind,
        kmi,
        ramdisk_is_plain_cpio,
        ramdisk_compression,
        ramdisk_cpio_entries,
        apatch_eligible: has_kernel && !is_init_boot_like,
    })
}

/// Entry inside a `newc` (`070701`) CPIO ramdisk archive (preserves device node `rdev` & metadata).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CpioEntry {
    pub name: String,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub nlink: u32,
    pub mtime: u32,
    pub rdev_major: u32,
    pub rdev_minor: u32,
    pub data: Vec<u8>,
}

impl Default for CpioEntry {
    fn default() -> Self {
        Self {
            name: String::new(),
            mode: 0,
            uid: 0,
            gid: 0,
            nlink: 1,
            mtime: 0,
            rdev_major: 0,
            rdev_minor: 0,
            data: Vec::new(),
        }
    }
}

impl CpioEntry {
    /// Creates a regular file/directory entry with root ownership (`uid=0, gid=0, nlink=1`).
    pub fn new(name: impl Into<String>, mode: u32, data: Vec<u8>) -> Self {
        Self {
            name: name.into(),
            mode,
            data,
            ..Self::default()
        }
    }
}

/// Parses a `newc` (`070701`) CPIO archive from raw bytes, preserving full metadata & `rdev`.
pub fn parse_newc_cpio(bytes: &[u8]) -> RootResult<Vec<CpioEntry>> {
    let mut entries = Vec::new();
    let mut pos = 0usize;

    while pos + 110 <= bytes.len() {
        if &bytes[pos..pos + 6] != CPIO_NEWC_MAGIC {
            return Err(RootError::Backend(format!(
                "invalid newc CPIO magic at offset {pos}"
            )));
        }
        let mode = parse_hex_u32(&bytes[pos + 14..pos + 22])?;
        let uid = parse_hex_u32(&bytes[pos + 22..pos + 30])?;
        let gid = parse_hex_u32(&bytes[pos + 30..pos + 38])?;
        let nlink = parse_hex_u32(&bytes[pos + 38..pos + 46])?;
        let mtime = parse_hex_u32(&bytes[pos + 46..pos + 54])?;
        let filesize = parse_hex_u32(&bytes[pos + 54..pos + 62])? as usize;
        let rdev_major = parse_hex_u32(&bytes[pos + 78..pos + 86])?;
        let rdev_minor = parse_hex_u32(&bytes[pos + 86..pos + 94])?;
        let namesize = parse_hex_u32(&bytes[pos + 94..pos + 102])? as usize;
        if namesize == 0 {
            return Err(RootError::Backend("zero-length CPIO entry name".into()));
        }

        let name_start = pos + 110;
        let name_end = name_start
            .checked_add(namesize)
            .ok_or_else(|| RootError::Backend("CPIO name overflow".into()))?;
        if name_end > bytes.len() {
            return Err(RootError::Backend("truncated CPIO entry name".into()));
        }
        let raw_name = &bytes[name_start..name_end];
        let name = String::from_utf8_lossy(raw_name)
            .trim_end_matches('\0')
            .to_string();

        let data_start = align_up(name_end, 4);
        let data_end = data_start
            .checked_add(filesize)
            .ok_or_else(|| RootError::Backend("CPIO data overflow".into()))?;
        if data_end > bytes.len() {
            return Err(RootError::Backend("truncated CPIO entry payload".into()));
        }
        if name == CPIO_TRAILER_NAME {
            break;
        }
        entries.push(CpioEntry {
            name,
            mode,
            uid,
            gid,
            nlink: nlink.max(1),
            mtime,
            rdev_major,
            rdev_minor,
            data: bytes[data_start..data_end].to_vec(),
        });
        pos = align_up(data_end, 4);
    }

    Ok(entries)
}

/// Serializes `entries` into a deterministic `newc` (`070701`) CPIO ramdisk archive.
pub fn build_newc_cpio(entries: &[CpioEntry]) -> RootResult<Vec<u8>> {
    let mut out = Vec::new();
    for (idx, entry) in entries.iter().enumerate() {
        write_cpio_entry(&mut out, (idx + 1) as u32, entry)?;
    }
    let trailer = CpioEntry {
        name: CPIO_TRAILER_NAME.into(),
        nlink: 1,
        ..CpioEntry::default()
    };
    write_cpio_entry(&mut out, 0, &trailer)?;
    Ok(out)
}

fn write_cpio_entry(out: &mut Vec<u8>, ino: u32, entry: &CpioEntry) -> RootResult<()> {
    let name_bytes = entry.name.as_bytes();
    let namesize = name_bytes.len() + 1;
    let nlink = if entry.name == CPIO_TRAILER_NAME {
        1u32
    } else {
        entry.nlink.max(1)
    };
    let header = format!(
        "070701{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}",
        ino,
        entry.mode,
        entry.uid,
        entry.gid,
        nlink,
        entry.mtime,
        entry.data.len() as u32,
        0u32, // devmajor
        0u32, // devminor
        entry.rdev_major,
        entry.rdev_minor,
        namesize as u32,
        0u32, // check
    );
    out.write_all(header.as_bytes())?;
    out.write_all(name_bytes)?;
    out.push(0);
    while !out.len().is_multiple_of(4) {
        out.push(0);
    }
    out.write_all(&entry.data)?;
    while !out.len().is_multiple_of(4) {
        out.push(0);
    }
    Ok(())
}

/// Request payload for OS-free byte-pipeline boot image patching (WASM / Desktop / Android).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BytePatchRequest {
    pub method: RootFamily,
    pub variant: RootVariant,
    /// Optional APatch SuperKey (validated with `validate_superkey`, never written in plaintext to logs).
    pub superkey: Option<String>,
    /// Stage First-Boot Auto-Provisioning hook inside ramdisk (`aura_bootstrap.toml`).
    pub embed_aura_bootstrap: bool,
    /// Optional maximum partition size ceiling (aborts before emitting if exceeded).
    pub max_output_size: Option<usize>,
}

/// Result of OS-free byte-pipeline patching.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BytePatchReport {
    pub method: RootFamily,
    pub variant: RootVariant,
    pub header_version: u32,
    pub partition_kind: PartitionKind,
    pub kmi: Option<String>,
    pub original_sha256: String,
    pub patched_sha256: String,
    pub original_size: usize,
    pub patched_size: usize,
    pub bootstrap_embedded: bool,
    pub recommended_fastboot_cmd: String,
}

/// Rebuilds an Android boot/init_boot/recovery image (v0–v4) with a replacement ramdisk,
/// preserving `kernel`, `second`, `recovery_dtbo` (updating its file offset in the header),
/// `dtb` (v2), and `boot_signature` (v4) byte-for-byte.
pub fn rebuild_boot_image_preserving_sections(
    original: &[u8],
    hdr: &BootImageHeader,
    new_ramdisk: &[u8],
    preserve_original_pad_len: bool,
) -> RootResult<Vec<u8>> {
    let ps = hdr.page_size as usize;
    let header_page_len = align_up(hdr.header_size as usize, ps);
    if header_page_len > original.len() {
        return Err(RootError::Backend(
            "boot image shorter than aligned header page".into(),
        ));
    }

    let read_section = |offset: usize, size: u32, label: &str| -> RootResult<&[u8]> {
        if size == 0 {
            return Ok(&[]);
        }
        let end = offset
            .checked_add(size as usize)
            .filter(|&e| e <= original.len())
            .ok_or_else(|| {
                RootError::Backend(format!(
                    "boot image {label} section (offset={offset}, size={size}) exceeds image bounds ({})",
                    original.len()
                ))
            })?;
        Ok(&original[offset..end])
    };

    let kernel_bytes = read_section(hdr.kernel_offset, hdr.kernel_size, "kernel")?;
    let second_bytes = if hdr.header_version <= 2 {
        read_section(hdr.second_offset, hdr.second_size, "second")?
    } else {
        &[]
    };
    let recovery_dtbo_bytes = if (1..=2).contains(&hdr.header_version) {
        read_section(
            hdr.recovery_dtbo_file_offset,
            hdr.recovery_dtbo_size,
            "recovery_dtbo",
        )?
    } else {
        &[]
    };
    let dtb_bytes = if hdr.header_version == 2 {
        read_section(hdr.dtb_offset, hdr.dtb_size, "dtb")?
    } else {
        &[]
    };
    let signature_bytes = if hdr.header_version == 4 {
        read_section(hdr.signature_offset, hdr.signature_size, "boot_signature")?
    } else {
        &[]
    };

    let mut header_page = vec![0u8; header_page_len];
    header_page.copy_from_slice(&original[..header_page_len]);
    let new_ramdisk_u32 = u32::try_from(new_ramdisk.len())
        .map_err(|_| RootError::Backend("ramdisk exceeds u32 size".into()))?;
    if hdr.header_version >= 3 {
        header_page[12..16].copy_from_slice(&new_ramdisk_u32.to_le_bytes());
    } else {
        header_page[16..20].copy_from_slice(&new_ramdisk_u32.to_le_bytes());
    }

    let mut out = Cursor::new(Vec::with_capacity(
        original.len().max(header_page_len + 4096),
    ));
    out.write_all(&header_page)?;
    if !kernel_bytes.is_empty() {
        out.write_all(kernel_bytes)?;
        pad_to_page(&mut out, ps)?;
    }
    if !new_ramdisk.is_empty() {
        out.write_all(new_ramdisk)?;
        pad_to_page(&mut out, ps)?;
    }

    if hdr.header_version <= 2 {
        if !second_bytes.is_empty() {
            out.write_all(second_bytes)?;
            pad_to_page(&mut out, ps)?;
        }
        if !recovery_dtbo_bytes.is_empty() {
            let new_dtbo_off = out.get_ref().len() as u64;
            out.write_all(recovery_dtbo_bytes)?;
            pad_to_page(&mut out, ps)?;
            out.get_mut()[1636..1644].copy_from_slice(&new_dtbo_off.to_le_bytes());
        }
        if !dtb_bytes.is_empty() {
            out.write_all(dtb_bytes)?;
            pad_to_page(&mut out, ps)?;
        }
    } else if hdr.header_version == 4 && !signature_bytes.is_empty() {
        out.write_all(signature_bytes)?;
        pad_to_page(&mut out, ps)?;
    }

    let mut patched = out.into_inner();
    if preserve_original_pad_len && patched.len() < original.len() {
        patched.resize(original.len(), 0);
    }

    let mut verify_cursor = Cursor::new(&patched);
    let _reparsed = BootImageHeader::parse(&mut verify_cursor)?;
    Ok(patched)
}

/// Patches a boot / init_boot image completely in RAM (`Read + Seek + Write` / pure Rust).
///
/// Enforces strict per-method partition dispatch:
/// - **APatch**: hard assertion `boot` ONLY (never `init_boot`), SuperKey validation required.
/// - **KernelSU**: requires GKI 2.0 KMI when kernel is present or `init_boot` GKI 2.0 ramdisk.
/// - **Magisk & Forks**: patches `init_boot` or `boot` ramdisk cleanly with AURA First-Boot bootstrap.
pub fn patch_boot_image_bytes(
    input: &[u8],
    req: &BytePatchRequest,
) -> RootResult<(Vec<u8>, BytePatchReport)> {
    let info = inspect_boot_image_bytes(input)?;

    // Strict per-method partition dispatch (never global BLOCK=auto!)
    match req.method {
        RootFamily::APatch => {
            if info.is_init_boot_like || !info.has_kernel {
                return Err(RootError::ApatchBootOnlyViolation(PathBuf::from(
                    "init_boot",
                )));
            }
            let sk = req.superkey.as_deref().ok_or_else(|| {
                RootError::InvalidSuperKey(
                    "APatch requires a valid SuperKey (8..=63 ASCII alnum, letter + digit)".into(),
                )
            })?;
            validate_superkey(sk)?;
        }
        RootFamily::KernelSu | RootFamily::AuraSu => {
            if info.has_kernel && info.kmi.as_ref().is_none_or(|k| !k.is_gki2) {
                return Err(RootError::InvalidKmi(
                    "KernelSU/AURA-SU LKM requires a GKI 2.0 kernel image with valid KMI (androidNN-X.Y)"
                        .into(),
                ));
            }
        }
        RootFamily::Magisk => {}
        RootFamily::None => {
            return Err(RootError::Backend(
                "cannot patch boot image with RootFamily::None".into(),
            ));
        }
    }

    let hdr = &info.header;
    let orig_ramdisk = if hdr.ramdisk_size > 0 {
        let end = hdr
            .ramdisk_offset
            .checked_add(hdr.ramdisk_size as usize)
            .filter(|&e| e <= input.len())
            .ok_or_else(|| RootError::Backend("ramdisk exceeds image bounds".into()))?;
        &input[hdr.ramdisk_offset..end]
    } else {
        &[]
    };

    let (cpio_bytes, compression) = decompress_ramdisk(orig_ramdisk)?;
    let mut entries = if cpio_bytes.is_empty() {
        Vec::new()
    } else {
        parse_newc_cpio(&cpio_bytes)?
    };

    if req.embed_aura_bootstrap {
        let bootstrap_toml = format!(
            "schema_version = 1\n\
             method = \"{:?}\"\n\
             variant = \"{:?}\"\n\
             first_boot_provision = true\n\
             trigger_package = \"dev.ice.aura.trigger\"\n",
            req.method, req.variant
        );
        entries.retain(|e| e.name != "aura_bootstrap.toml");
        entries.push(CpioEntry::new(
            "aura_bootstrap.toml",
            0o100600,
            bootstrap_toml.into_bytes(),
        ));
    }

    let new_cpio = build_newc_cpio(&entries)?;
    let new_ramdisk = recompress_ramdisk(&new_cpio, compression)?;
    let patched = rebuild_boot_image_preserving_sections(input, hdr, &new_ramdisk, true)?;

    if let Some(limit) = req.max_output_size
        && patched.len() > limit
    {
        return Err(RootError::Backend(format!(
            "patched image size ({} bytes) exceeds partition limit ({limit} bytes)",
            patched.len()
        )));
    }

    let part_str = info.detected_partition_kind.as_str();
    let report = BytePatchReport {
        method: req.method,
        variant: req.variant,
        header_version: hdr.header_version,
        partition_kind: info.detected_partition_kind,
        kmi: info.kmi.map(|k| k.kmi),
        original_sha256: info.sha256,
        patched_sha256: sha256_hex(&patched),
        original_size: input.len(),
        patched_size: patched.len(),
        bootstrap_embedded: req.embed_aura_bootstrap,
        recommended_fastboot_cmd: format!("fastboot flash {part_str} aura_patched_{part_str}.img"),
    };

    Ok((patched, report))
}

/// Default hard ceiling for Pixel 7+/8+/9+ `init_boot` partition images (8 MiB).
pub const PIXEL_INIT_BOOT_BUDGET_BYTES: usize = 8 * 1024 * 1024;

/// Sentinel `pubkey_hex` allowed strictly when `self_contained.cold_start_bootstrap == true`.
/// Instructs `aura-init` to generate an ephemeral device-specific Ed25519 keypair in early init
/// after a `fastboot flashing lock` `/data` wipe and hand the seed to `aurad`.
pub const COLD_START_AUTO_PUBKEY: &str = "cold_bootstrap";

/// Optional self-contained runtime payload embedded inside `init_boot.img` so AURA survives
/// a factory reset / `fastboot flashing lock` wipe of `/data`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SelfContainedPayload<'a> {
    /// Raw `aura` / `aurad` binary (stored gzip-compressed as `aura_daemon.gz` `0600`).
    pub aura_daemon_bin: Option<&'a [u8]>,
    /// Zero-UI `AuraTrigger.apk` stub template (stored as `aura_trigger_tpl.apk` `0644`).
    pub trigger_template_apk: Option<&'a [u8]>,
    /// Optional `AuraBridge.dex` GPU display bridge (stored as `aura_bridge.dex` `0644`).
    pub bridge_dex: Option<&'a [u8]>,
    /// When true, emits `cold_start_bootstrap=1` in `aura_boot.cfg` for empty-`/data` cold start.
    pub cold_start_bootstrap: bool,
}

/// Byte-level size accounting for an `init_boot.img` build against the partition budget.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct InitBootBudgetBreakdown {
    pub budget_bytes: usize,
    pub base_ramdisk_bytes: usize,
    pub aura_init_bytes: usize,
    pub aura_su_ko_bytes: usize,
    pub self_contained_payload_bytes: usize,
    pub avb_overhead_bytes: usize,
    pub final_image_bytes: usize,
    pub headroom_bytes: usize,
}

/// Parsed AVB2 descriptor metadata preserved across `init_boot` patching and exposed to
/// `CRATES/aura-avb` signing hooks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AvbDescriptorContext {
    pub partition_name: String,
    pub partition_size: usize,
    pub properties: Vec<(String, Vec<u8>)>,
}

/// Extension trait allowing `CRATES/aura-avb` (or callers) to sign and append an AVB2 footer
/// directly onto the rebuilt `init_boot` payload bytes.
pub trait AvbFooterHook {
    fn apply_footer(&self, payload: &[u8], ctx: &AvbDescriptorContext) -> RootResult<Vec<u8>>;
}

/// Strategy controlling how an AVB2 hash footer is attached to a patched `init_boot` image.
#[derive(Default)]
pub enum AvbFooterStrategy<'a> {
    /// Default: preserve existing AVB descriptors with an unsigned (`algorithm_type = NONE`) footer.
    #[default]
    UnsignedHashOnly,
    /// Zero-pad payload to the partition limit without appending an AVB footer.
    PreservePayloadOnly,
    /// Delegate signing & footer creation to a caller-provided hook (e.g. `CRATES/aura-avb`).
    CustomHook(&'a dyn AvbFooterHook),
}

/// Complete output of `patch_init_boot_aura_su_with_strategy`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PatchedBootImage {
    pub image_bytes: Vec<u8>,
    pub raw_payload_bytes: Vec<u8>,
    pub avb_context: Option<AvbDescriptorContext>,
    pub avb_footer_applied: bool,
    pub report: AuraSuInitBootReport,
}

/// Request parameters for native AURA-SU `init_boot.img` ramdisk injection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuraSuInitBootRequest<'a> {
    pub aura_init_bin: &'a [u8],
    pub aura_su_ko: &'a [u8],
    pub pubkey_hex: &'a str,
    pub kmi: &'a str,
    pub trust_mode: crate::uapi::TrustMode,
    pub slot: &'a str,
    pub max_output_size: Option<usize>,
    pub skip_lkm: bool,
    pub hooks_enable: bool,
    pub daemon_path: Option<&'a str>,
    pub self_contained: Option<SelfContainedPayload<'a>>,
    pub enforce_pixel_8mb_budget: bool,
}

/// Verification report emitted by `patch_init_boot_aura_su_bytes`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuraSuInitBootReport {
    pub header_version: u32,
    pub compression: RamdiskCompression,
    pub original_size: usize,
    pub patched_size: usize,
    pub original_sha256: String,
    pub patched_sha256: String,
    pub cpio_entry_count: usize,
    pub kmi: String,
    pub slot: String,
    #[serde(default)]
    pub self_contained: bool,
    #[serde(default)]
    pub budget: InitBootBudgetBreakdown,
}

/// Publicly extracts AVB2 descriptor metadata (`partition_name`, `partition_size`, property
/// descriptors) from an image carrying a valid `AVBf` footer and `AVB0` header.
pub fn parse_avb_descriptor_context(image: &[u8]) -> Option<AvbDescriptorContext> {
    let parsed = parse_avb_footer_and_descriptors(image)?;
    Some(AvbDescriptorContext {
        partition_name: parsed.partition_name,
        partition_size: image.len(),
        properties: parsed.props,
    })
}

/// Patches an Android `init_boot.img` (v3/v4, plain/gzip/LZ4-legacy CPIO) in RAM to inject
/// `aura-init` (PID 1 wrapper), `aura_su.ko`, `/aura_su.pub`, `/aura_boot.cfg`, and optional
/// self-contained cold-start payloads while preserving original `init` as `init.real`.
pub fn patch_init_boot_aura_su_bytes(
    input: &[u8],
    req: &AuraSuInitBootRequest<'_>,
) -> RootResult<(Vec<u8>, AuraSuInitBootReport)> {
    let res =
        patch_init_boot_aura_su_with_strategy(input, req, AvbFooterStrategy::UnsignedHashOnly)?;
    Ok((res.image_bytes, res.report))
}

/// Patches an Android `init_boot.img` using an explicit [`AvbFooterStrategy`] hook.
pub fn patch_init_boot_aura_su_with_strategy(
    input: &[u8],
    req: &AuraSuInitBootRequest<'_>,
    strategy: AvbFooterStrategy<'_>,
) -> RootResult<PatchedBootImage> {
    let cold_start_enabled = req
        .self_contained
        .as_ref()
        .is_some_and(|sc| sc.cold_start_bootstrap);
    let pk_clean = req.pubkey_hex.trim();
    let is_cold_sentinel = cold_start_enabled && pk_clean == COLD_START_AUTO_PUBKEY;
    if !is_cold_sentinel
        && (pk_clean.len() != 64 || !pk_clean.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return Err(RootError::Backend(
            "pubkey_hex must be exactly 64 ASCII hex characters (32-byte Ed25519 key)".into(),
        ));
    }
    if req.aura_init_bin.is_empty() {
        return Err(RootError::Backend(
            "aura_init binary must not be empty".into(),
        ));
    }
    if req.aura_su_ko.is_empty() {
        return Err(RootError::Backend(
            "aura_su.ko binary must not be empty".into(),
        ));
    }
    let slot_norm = match req.slot.trim().to_ascii_lowercase().as_str() {
        "a" | "_a" => "_a",
        "b" | "_b" => "_b",
        other => {
            return Err(RootError::Backend(format!(
                "invalid slot '{other}' (expected _a or _b)"
            )));
        }
    };
    let trust_num: u8 = match req.trust_mode {
        crate::uapi::TrustMode::GhostSession => 0,
        crate::uapi::TrustMode::AuraVault => 1,
        crate::uapi::TrustMode::AuraFull => 2,
    };

    let info = inspect_boot_image_bytes(input)?;
    if !info.is_init_boot_like || info.has_kernel {
        return Err(RootError::Backend(
            "patch_init_boot_aura_su_bytes expects an init_boot image (no kernel section)".into(),
        ));
    }
    let hdr = &info.header;
    let orig_ramdisk = if hdr.ramdisk_size > 0 {
        let end = hdr
            .ramdisk_offset
            .checked_add(hdr.ramdisk_size as usize)
            .filter(|&e| e <= input.len())
            .ok_or_else(|| RootError::Backend("ramdisk exceeds image bounds".into()))?;
        &input[hdr.ramdisk_offset..end]
    } else {
        return Err(RootError::Backend(
            "init_boot image contains no ramdisk".into(),
        ));
    };

    let (cpio_bytes, compression) = decompress_ramdisk(orig_ramdisk)?;
    let mut entries = parse_newc_cpio(&cpio_bytes)?;

    // Preserve stock `init` as `init.real` exactly once (idempotent re-patch).
    let has_init_real = entries.iter().any(|e| e.name == "init.real");
    if !has_init_real {
        let init_entry = entries
            .iter()
            .find(|e| e.name == "init")
            .ok_or_else(|| RootError::Backend("init_boot ramdisk missing /init".into()))?
            .clone();
        entries.push(CpioEntry {
            name: "init.real".into(),
            ..init_entry
        });
    }

    // Replace injected root-level entries cleanly (NEVER create `/etc` in init_boot).
    let drop_names = [
        "init",
        "aura_su.ko",
        "aura_su.pub",
        "aura_boot.cfg",
        "aura_daemon.gz",
        "aura_daemon.lz4",
        "aura_trigger_tpl.apk",
        "aura_bridge.dex",
    ];
    entries.retain(|e| !drop_names.contains(&e.name.as_str()));

    let mut boot_cfg = format!(
        "kmi={}\ntrust_mode={trust_num}\nslot={slot_norm}\nskip_lkm={}\nhooks_enable={}\n",
        req.kmi.trim(),
        u8::from(req.skip_lkm),
        u8::from(req.hooks_enable),
    );
    if cold_start_enabled {
        boot_cfg.push_str("cold_start_bootstrap=1\n");
    }
    if let Some(dp) = req.daemon_path.map(str::trim)
        && dp.starts_with('/')
    {
        boot_cfg.push_str(&format!("daemon_path={dp}\n"));
    }
    let pubkey_cfg_val = if is_cold_sentinel {
        COLD_START_AUTO_PUBKEY.to_string()
    } else {
        pk_clean.to_ascii_lowercase()
    };

    entries.push(CpioEntry::new("init", 0o100755, req.aura_init_bin.to_vec()));
    entries.push(CpioEntry::new(
        "aura_su.ko",
        0o100600,
        req.aura_su_ko.to_vec(),
    ));
    entries.push(CpioEntry::new(
        "aura_su.pub",
        0o100644,
        format!("{pubkey_cfg_val}\n").into_bytes(),
    ));
    entries.push(CpioEntry::new(
        "aura_boot.cfg",
        0o100644,
        boot_cfg.into_bytes(),
    ));

    let mut self_contained_payload_bytes = 0usize;
    let mut expect_daemon_gz = false;
    let mut expect_trigger_tpl = false;
    let mut expect_bridge_dex = false;
    if let Some(sc) = &req.self_contained {
        if let Some(daemon_bin) = sc.aura_daemon_bin {
            if daemon_bin.is_empty() {
                return Err(RootError::Backend(
                    "self_contained aura_daemon_bin must not be empty".into(),
                ));
            }
            use std::io::Write;
            let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
            enc.write_all(daemon_bin)
                .map_err(|e| RootError::Backend(format!("gzip aura_daemon_bin failed: {e}")))?;
            let compressed = enc
                .finish()
                .map_err(|e| RootError::Backend(format!("gzip finalize failed: {e}")))?;
            self_contained_payload_bytes =
                self_contained_payload_bytes.saturating_add(compressed.len());
            entries.push(CpioEntry::new("aura_daemon.gz", 0o100600, compressed));
            expect_daemon_gz = true;
        }
        if let Some(tpl_apk) = sc.trigger_template_apk {
            if tpl_apk.is_empty() {
                return Err(RootError::Backend(
                    "self_contained trigger_template_apk must not be empty".into(),
                ));
            }
            self_contained_payload_bytes =
                self_contained_payload_bytes.saturating_add(tpl_apk.len());
            entries.push(CpioEntry::new(
                "aura_trigger_tpl.apk",
                0o100644,
                tpl_apk.to_vec(),
            ));
            expect_trigger_tpl = true;
        }
        if let Some(dex) = sc.bridge_dex {
            if dex.is_empty() {
                return Err(RootError::Backend(
                    "self_contained bridge_dex must not be empty".into(),
                ));
            }
            self_contained_payload_bytes = self_contained_payload_bytes.saturating_add(dex.len());
            entries.push(CpioEntry::new("aura_bridge.dex", 0o100644, dex.to_vec()));
            expect_bridge_dex = true;
        }
    }

    let new_cpio = build_newc_cpio(&entries)?;
    let new_ramdisk = recompress_ramdisk(&new_cpio, compression)?;

    // Clear stale v4 boot_signature metadata when patching unlocked init_boot.
    let mut base_img = input.to_vec();
    let mut base_hdr = hdr.clone();
    if hdr.header_version == 4 && hdr.signature_size > 0 && base_img.len() >= 1584 {
        base_img[1580..1584].copy_from_slice(&0u32.to_le_bytes());
        base_hdr.signature_size = 0;
    }

    let parsed_avb_ctx = parse_avb_descriptor_context(input);

    let patched_raw =
        rebuild_boot_image_preserving_sections(&base_img, &base_hdr, &new_ramdisk, false)?;

    let mut limit = req.max_output_size.unwrap_or(input.len());
    if req.enforce_pixel_8mb_budget {
        limit = limit.min(PIXEL_INIT_BOOT_BUDGET_BYTES);
        if patched_raw.len() > PIXEL_INIT_BOOT_BUDGET_BYTES {
            return Err(RootError::Backend(format!(
                "init_boot budget exceeded: raw_payload={}B > PIXEL_INIT_BOOT_BUDGET_BYTES={}B (aura_init={}B, aura_su_ko={}B, self_contained={}B)",
                patched_raw.len(),
                PIXEL_INIT_BOOT_BUDGET_BYTES,
                req.aura_init_bin.len(),
                req.aura_su_ko.len(),
                self_contained_payload_bytes
            )));
        }
    }

    let (patched, avb_footer_applied, avb_context_out) = match strategy {
        AvbFooterStrategy::UnsignedHashOnly => {
            if let Some(ref ctx) = parsed_avb_ctx {
                let mut ctx_eff = ctx.clone();
                ctx_eff.partition_size = limit;
                let out = append_unsigned_avb_hash_footer(
                    &patched_raw,
                    limit,
                    &ctx_eff.partition_name,
                    &ctx_eff.properties,
                )?;
                (out, true, Some(ctx_eff))
            } else {
                let mut padded = patched_raw.clone();
                if padded.len() > limit {
                    return Err(RootError::Backend(format!(
                        "patched init_boot ({} bytes) exceeds limit ({limit} bytes)",
                        padded.len()
                    )));
                }
                padded.resize(limit, 0);
                (padded, false, None)
            }
        }
        AvbFooterStrategy::PreservePayloadOnly => {
            let mut padded = patched_raw.clone();
            if padded.len() > limit {
                return Err(RootError::Backend(format!(
                    "patched init_boot ({} bytes) exceeds limit ({limit} bytes)",
                    padded.len()
                )));
            }
            padded.resize(limit, 0);
            (padded, false, parsed_avb_ctx)
        }
        AvbFooterStrategy::CustomHook(hook) => {
            let ctx = match parsed_avb_ctx {
                Some(mut existing) => {
                    existing.partition_size = limit;
                    existing
                }
                None => AvbDescriptorContext {
                    partition_name: "init_boot".to_string(),
                    partition_size: limit,
                    properties: Vec::new(),
                },
            };
            let out = hook.apply_footer(&patched_raw, &ctx)?;
            if out.len() > limit {
                return Err(RootError::Backend(format!(
                    "custom AVB hook output ({} bytes) exceeds limit ({limit} bytes)",
                    out.len()
                )));
            }
            (out, true, Some(ctx))
        }
    };

    if req.enforce_pixel_8mb_budget && patched.len() > PIXEL_INIT_BOOT_BUDGET_BYTES {
        return Err(RootError::Backend(format!(
            "init_boot budget exceeded: final_image={}B > PIXEL_INIT_BOOT_BUDGET_BYTES={}B (raw_payload={}B, self_contained={}B)",
            patched.len(),
            PIXEL_INIT_BOOT_BUDGET_BYTES,
            patched_raw.len(),
            self_contained_payload_bytes
        )));
    }
    if patched.len() > limit {
        return Err(RootError::Backend(format!(
            "patched init_boot ({} bytes) exceeds limit ({limit} bytes)",
            patched.len()
        )));
    }

    // Roundtrip-verify the repacked image contains every mandatory entry.
    let verify_hdr = BootImageHeader::parse(&mut Cursor::new(&patched))?;
    let verify_end = verify_hdr
        .ramdisk_offset
        .checked_add(verify_hdr.ramdisk_size as usize)
        .filter(|&e| e <= patched.len())
        .ok_or_else(|| RootError::Backend("repacked ramdisk out of bounds".into()))?;
    let (verify_cpio, _) = decompress_ramdisk(&patched[verify_hdr.ramdisk_offset..verify_end])?;
    let verify_entries = parse_newc_cpio(&verify_cpio)?;
    for req_name in [
        "init",
        "init.real",
        "aura_su.ko",
        "aura_su.pub",
        "aura_boot.cfg",
    ] {
        if !verify_entries.iter().any(|e| e.name == req_name) {
            return Err(RootError::Backend(format!(
                "post-patch verification failed: missing {req_name}"
            )));
        }
    }
    if expect_daemon_gz
        && !verify_entries
            .iter()
            .any(|e| e.name == "aura_daemon.gz" || e.name == "aura_daemon.lz4")
    {
        return Err(RootError::Backend(
            "post-patch verification failed: missing aura_daemon.gz".into(),
        ));
    }
    if expect_trigger_tpl
        && !verify_entries
            .iter()
            .any(|e| e.name == "aura_trigger_tpl.apk")
    {
        return Err(RootError::Backend(
            "post-patch verification failed: missing aura_trigger_tpl.apk".into(),
        ));
    }
    if expect_bridge_dex && !verify_entries.iter().any(|e| e.name == "aura_bridge.dex") {
        return Err(RootError::Backend(
            "post-patch verification failed: missing aura_bridge.dex".into(),
        ));
    }

    let avb_overhead_bytes = patched.len().saturating_sub(patched_raw.len());
    let budget = InitBootBudgetBreakdown {
        budget_bytes: limit,
        base_ramdisk_bytes: orig_ramdisk.len(),
        aura_init_bytes: req.aura_init_bin.len(),
        aura_su_ko_bytes: req.aura_su_ko.len(),
        self_contained_payload_bytes,
        avb_overhead_bytes,
        final_image_bytes: patched.len(),
        headroom_bytes: limit.saturating_sub(patched_raw.len()),
    };

    let report = AuraSuInitBootReport {
        header_version: verify_hdr.header_version,
        compression,
        original_size: input.len(),
        patched_size: patched.len(),
        original_sha256: info.sha256,
        patched_sha256: sha256_hex(&patched),
        cpio_entry_count: verify_entries.len(),
        kmi: req.kmi.trim().to_string(),
        slot: slot_norm.to_string(),
        self_contained: req.self_contained.is_some(),
        budget,
    };

    Ok(PatchedBootImage {
        image_bytes: patched,
        raw_payload_bytes: patched_raw,
        avb_context: avb_context_out,
        avb_footer_applied,
        report,
    })
}

/// Builds a synthetic valid Android Boot Image v4 (`boot` or `init_boot`) for deterministic tests.
pub fn build_synthetic_boot_image_v4(kernel: &[u8], ramdisk_entries: &[CpioEntry]) -> Vec<u8> {
    let ramdisk = build_newc_cpio(ramdisk_entries).unwrap_or_default();
    let ps = DEFAULT_BOOT_PAGE_SIZE as usize;
    let mut header = vec![0u8; ps];
    header[0..8].copy_from_slice(ANDROID_BOOT_MAGIC);
    header[8..12].copy_from_slice(&(kernel.len() as u32).to_le_bytes());
    header[12..16].copy_from_slice(&(ramdisk.len() as u32).to_le_bytes());
    header[16..20].copy_from_slice(&0u32.to_le_bytes()); // os_version
    header[20..24].copy_from_slice(&1584u32.to_le_bytes()); // header_size v4
    header[40..44].copy_from_slice(&4u32.to_le_bytes()); // header_version = 4
    let cmd = b"androidboot.hardware=cheetah";
    header[44..44 + cmd.len()].copy_from_slice(cmd);

    let mut out = header;
    if !kernel.is_empty() {
        out.extend_from_slice(kernel);
        let rem = out.len() % ps;
        if rem != 0 {
            out.resize(out.len() + (ps - rem), 0);
        }
    }
    if !ramdisk.is_empty() {
        out.extend_from_slice(&ramdisk);
        let rem = out.len() % ps;
        if rem != 0 {
            out.resize(out.len() + (ps - rem), 0);
        }
    }
    out
}

fn pad_to_page(out: &mut Cursor<Vec<u8>>, page_size: usize) -> RootResult<()> {
    let len = out.get_ref().len();
    let rem = len % page_size;
    if rem != 0 {
        out.write_all(&vec![0u8; page_size - rem])?;
    }
    Ok(())
}

fn align_up(v: usize, align: usize) -> usize {
    if align == 0 {
        return v;
    }
    (v + align - 1) & !(align - 1)
}

fn extract_cstr(slice: &[u8]) -> String {
    let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    String::from_utf8_lossy(&slice[..end]).trim().to_string()
}

fn parse_hex_u32(slice: &[u8]) -> RootResult<u32> {
    let s = std::str::from_utf8(slice)
        .map_err(|_| RootError::Backend("non-ASCII hex in CPIO header".into()))?;
    u32::from_str_radix(s, 16)
        .map_err(|_| RootError::Backend(format!("invalid CPIO hex field '{s}'")))
}

const AVB_FOOTER_MAGIC: &[u8; 4] = b"AVBf";
const AVB_HEADER_MAGIC: &[u8; 4] = b"AVB0";
const AVB_FOOTER_SIZE: usize = 64;
const AVB_HEADER_SIZE: usize = 256;
const AVB_DESC_TAG_PROPERTY: u64 = 0;
const AVB_DESC_TAG_HASH: u64 = 2;

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedAvbInfo {
    partition_name: String,
    props: Vec<(String, Vec<u8>)>,
}

fn read_be_u32(buf: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_be_bytes(buf.get(off..off + 4)?.try_into().ok()?))
}

fn read_be_u64(buf: &[u8], off: usize) -> Option<u64> {
    Some(u64::from_be_bytes(buf.get(off..off + 8)?.try_into().ok()?))
}

fn parse_avb_footer_and_descriptors(image: &[u8]) -> Option<ParsedAvbInfo> {
    if image.len() < AVB_FOOTER_SIZE {
        return None;
    }
    let footer = &image[image.len() - AVB_FOOTER_SIZE..];
    if footer.get(0..4)? != AVB_FOOTER_MAGIC {
        return None;
    }
    let vb_off = usize::try_from(read_be_u64(footer, 20)?).ok()?;
    let vb_sz = usize::try_from(read_be_u64(footer, 28)?).ok()?;
    let vb_end = vb_off.checked_add(vb_sz)?;
    if vb_sz < AVB_HEADER_SIZE || vb_end > image.len() - AVB_FOOTER_SIZE {
        return None;
    }
    let vb = &image[vb_off..vb_end];
    if vb.get(0..4)? != AVB_HEADER_MAGIC {
        return None;
    }
    let auth_sz = usize::try_from(read_be_u64(vb, 12)?).ok()?;
    let aux_sz = usize::try_from(read_be_u64(vb, 20)?).ok()?;
    let desc_off = usize::try_from(read_be_u64(vb, 96)?).ok()?;
    let desc_sz = usize::try_from(read_be_u64(vb, 104)?).ok()?;
    let aux_start = AVB_HEADER_SIZE.checked_add(auth_sz)?;
    let aux_end = aux_start.checked_add(aux_sz)?;
    if aux_end > vb.len() {
        return None;
    }
    let aux = &vb[aux_start..aux_end];
    let desc_end = desc_off.checked_add(desc_sz)?;
    if desc_end > aux.len() {
        return None;
    }

    let mut partition_name = String::from("init_boot");
    let mut props = Vec::new();
    let mut pos = desc_off;
    while pos + 16 <= desc_end {
        let tag = read_be_u64(aux, pos)?;
        let nb = usize::try_from(read_be_u64(aux, pos + 8)?).ok()?;
        let body_start = pos + 16;
        let body_end = body_start.checked_add(nb)?;
        if body_end > desc_end {
            break;
        }
        let body = &aux[body_start..body_end];
        match tag {
            AVB_DESC_TAG_PROPERTY if body.len() >= 16 => {
                let klen = usize::try_from(read_be_u64(body, 0)?).ok()?;
                let vlen = usize::try_from(read_be_u64(body, 8)?).ok()?;
                let key_start = 16usize;
                let key_end = key_start.checked_add(klen)?;
                let val_start = key_end.checked_add(1)?;
                let val_end = val_start.checked_add(vlen)?;
                if val_end <= body.len()
                    && let Ok(k) = std::str::from_utf8(&body[key_start..key_end])
                {
                    props.push((k.to_string(), body[val_start..val_end].to_vec()));
                }
            }
            AVB_DESC_TAG_HASH if body.len() >= 116 => {
                let pn_len = usize::try_from(read_be_u32(body, 40)?).ok()?;
                let pn_start = 116usize;
                let pn_end = pn_start.checked_add(pn_len)?;
                if pn_end <= body.len()
                    && let Ok(pn) = std::str::from_utf8(&body[pn_start..pn_end])
                    && !pn.is_empty()
                {
                    partition_name = pn.to_string();
                }
            }
            _ => {}
        }
        pos = body_end;
    }

    Some(ParsedAvbInfo {
        partition_name,
        props,
    })
}

/// Appends an unsigned (`algorithm_type = 0 / NONE`) `AVB0` VBMeta hash descriptor, preserved
/// `tag == 0` property descriptors, and 64-byte `AVBf` footer at `partition_size - 64`.
///
/// 100% OS-free and deterministic (zero external `avbtool` or RNG dependency).
pub fn append_unsigned_avb_hash_footer(
    payload: &[u8],
    partition_size: usize,
    partition_name: &str,
    props: &[(String, Vec<u8>)],
) -> RootResult<Vec<u8>> {
    // Deterministic 32-byte salt derived from payload digest & length (OS-free / WASM-safe).
    let mut salt_hasher = Sha256::new();
    salt_hasher.update(b"aura-avb-salt\0");
    salt_hasher.update((payload.len() as u64).to_be_bytes());
    salt_hasher.update(partition_name.as_bytes());
    salt_hasher.update(Sha256::digest(payload));
    let salt: [u8; 32] = salt_hasher.finalize().into();

    let mut digest_hasher = Sha256::new();
    digest_hasher.update(salt);
    digest_hasher.update(payload);
    let digest: [u8; 32] = digest_hasher.finalize().into();

    let mut descriptors = Vec::new();

    // 1. AVB_DESCRIPTOR_TAG_HASH (tag = 2)
    let pn_bytes = partition_name.as_bytes();
    let mut hash_body = Vec::with_capacity(116 + pn_bytes.len() + salt.len() + digest.len() + 8);
    hash_body.extend_from_slice(&(payload.len() as u64).to_be_bytes());
    let mut alg_field = [0u8; 32];
    alg_field[..6].copy_from_slice(b"sha256");
    hash_body.extend_from_slice(&alg_field);
    hash_body.extend_from_slice(&(pn_bytes.len() as u32).to_be_bytes());
    hash_body.extend_from_slice(&(salt.len() as u32).to_be_bytes());
    hash_body.extend_from_slice(&(digest.len() as u32).to_be_bytes());
    hash_body.extend_from_slice(&0u32.to_be_bytes()); // flags
    hash_body.extend_from_slice(&[0u8; 60]); // reserved
    hash_body.extend_from_slice(pn_bytes);
    hash_body.extend_from_slice(&salt);
    hash_body.extend_from_slice(&digest);
    while !hash_body.len().is_multiple_of(8) {
        hash_body.push(0);
    }
    descriptors.extend_from_slice(&AVB_DESC_TAG_HASH.to_be_bytes());
    descriptors.extend_from_slice(&(hash_body.len() as u64).to_be_bytes());
    descriptors.extend_from_slice(&hash_body);

    // 2. Preserved AVB_DESCRIPTOR_TAG_PROPERTY (tag = 0) entries
    for (k, v) in props {
        let kb = k.as_bytes();
        let mut prop_body = Vec::with_capacity(16 + kb.len() + 1 + v.len() + 1 + 8);
        prop_body.extend_from_slice(&(kb.len() as u64).to_be_bytes());
        prop_body.extend_from_slice(&(v.len() as u64).to_be_bytes());
        prop_body.extend_from_slice(kb);
        prop_body.push(0);
        prop_body.extend_from_slice(v);
        prop_body.push(0);
        while !prop_body.len().is_multiple_of(8) {
            prop_body.push(0);
        }
        descriptors.extend_from_slice(&AVB_DESC_TAG_PROPERTY.to_be_bytes());
        descriptors.extend_from_slice(&(prop_body.len() as u64).to_be_bytes());
        descriptors.extend_from_slice(&prop_body);
    }

    let desc_size = descriptors.len();
    let aux_size = align_up(desc_size, 64);
    let vbmeta_size = AVB_HEADER_SIZE + aux_size;

    let required_min = payload
        .len()
        .checked_add(vbmeta_size)
        .and_then(|v| v.checked_add(AVB_FOOTER_SIZE))
        .ok_or_else(|| RootError::Backend("AVB footer size overflow".into()))?;
    if required_min > partition_size {
        return Err(RootError::Backend(format!(
            "payload ({}) + AVB0 ({vbmeta_size}) + AVBf ({AVB_FOOTER_SIZE}) exceeds partition_size ({partition_size})",
            payload.len()
        )));
    }

    let mut header = [0u8; AVB_HEADER_SIZE];
    header[0..4].copy_from_slice(AVB_HEADER_MAGIC);
    header[4..8].copy_from_slice(&1u32.to_be_bytes()); // required_libavb_version_major
    header[8..12].copy_from_slice(&0u32.to_be_bytes()); // required_libavb_version_minor
    header[12..20].copy_from_slice(&0u64.to_be_bytes()); // authentication_data_block_size
    header[20..28].copy_from_slice(&(aux_size as u64).to_be_bytes());
    header[28..32].copy_from_slice(&0u32.to_be_bytes()); // algorithm_type = NONE
    header[96..104].copy_from_slice(&0u64.to_be_bytes()); // descriptors_offset
    header[104..112].copy_from_slice(&(desc_size as u64).to_be_bytes());
    let rel = b"aura-avb 1.0";
    header[128..128 + rel.len()].copy_from_slice(rel);

    let mut out = vec![0u8; partition_size];
    out[..payload.len()].copy_from_slice(payload);
    let vb_off = payload.len();
    out[vb_off..vb_off + AVB_HEADER_SIZE].copy_from_slice(&header);
    out[vb_off + AVB_HEADER_SIZE..vb_off + AVB_HEADER_SIZE + desc_size]
        .copy_from_slice(&descriptors);

    let footer_off = partition_size - AVB_FOOTER_SIZE;
    out[footer_off..footer_off + 4].copy_from_slice(AVB_FOOTER_MAGIC);
    out[footer_off + 4..footer_off + 8].copy_from_slice(&1u32.to_be_bytes());
    out[footer_off + 8..footer_off + 12].copy_from_slice(&0u32.to_be_bytes());
    out[footer_off + 12..footer_off + 20].copy_from_slice(&(payload.len() as u64).to_be_bytes());
    out[footer_off + 20..footer_off + 28].copy_from_slice(&(vb_off as u64).to_be_bytes());
    out[footer_off + 28..footer_off + 36].copy_from_slice(&(vbmeta_size as u64).to_be_bytes());

    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inspects_and_patches_boot_and_init_boot_v4_with_strict_apatch_guard() {
        let gki_kernel = b"\x00Linux version 6.1.124-android14-11-g99999 (build@aosp)\x00";
        let init_entries = vec![CpioEntry::new("init", 0o100755, b"#!/bin/sh\n".to_vec())];

        // 1. Synthetic Android 14 `init_boot.img` (no kernel, has ramdisk)
        let init_boot = build_synthetic_boot_image_v4(&[], &init_entries);
        let ib_info = inspect_boot_image_bytes(&init_boot).unwrap();
        assert_eq!(ib_info.header.header_version, 4);
        assert!(ib_info.is_init_boot_like);
        assert_eq!(ib_info.detected_partition_kind, PartitionKind::InitBoot);
        assert!(!ib_info.apatch_eligible);
        assert!(ib_info.ramdisk_is_plain_cpio);
        assert_eq!(ib_info.ramdisk_cpio_entries, 1);

        // APatch MUST reject `init_boot.img` with ApatchBootOnlyViolation!
        let apatch_err = patch_boot_image_bytes(
            &init_boot,
            &BytePatchRequest {
                method: RootFamily::APatch,
                variant: RootVariant::APatch,
                superkey: Some("AuraKey2026".into()),
                embed_aura_bootstrap: true,
                max_output_size: None,
            },
        );
        assert!(matches!(
            apatch_err,
            Err(RootError::ApatchBootOnlyViolation(_))
        ));

        // Magisk patches `init_boot.img` cleanly and embeds `aura_bootstrap.toml` in CPIO
        let (patched_ib, ib_rep) = patch_boot_image_bytes(
            &init_boot,
            &BytePatchRequest {
                method: RootFamily::Magisk,
                variant: RootVariant::MagiskOfficial,
                superkey: None,
                embed_aura_bootstrap: true,
                max_output_size: None,
            },
        )
        .unwrap();
        assert!(ib_rep.bootstrap_embedded);
        assert_eq!(ib_rep.partition_kind, PartitionKind::InitBoot);
        assert_ne!(ib_rep.original_sha256, ib_rep.patched_sha256);
        let re_inspected = inspect_boot_image_bytes(&patched_ib).unwrap();
        assert_eq!(re_inspected.ramdisk_cpio_entries, 2);

        // 2. Synthetic GKI 2.0 `boot.img` (has kernel + KMI)
        let boot_img = build_synthetic_boot_image_v4(gki_kernel, &init_entries);
        let b_info = inspect_boot_image_bytes(&boot_img).unwrap();
        assert!(b_info.has_kernel);
        assert!(b_info.apatch_eligible);
        assert_eq!(b_info.kmi.as_ref().unwrap().kmi, "android14-6.1");

        // APatch succeeds on `boot.img` with valid SuperKey
        let (_patched_b, b_rep) = patch_boot_image_bytes(
            &boot_img,
            &BytePatchRequest {
                method: RootFamily::APatch,
                variant: RootVariant::APatch,
                superkey: Some("AuraKey2026".into()),
                embed_aura_bootstrap: true,
                max_output_size: None,
            },
        )
        .unwrap();
        assert_eq!(b_rep.partition_kind, PartitionKind::Boot);
        assert_eq!(b_rep.kmi.as_deref(), Some("android14-6.1"));
    }

    #[test]
    fn gzip_ramdisk_roundtrips_and_rejects_lz4_legacy_and_unknown() {
        let init_entries = vec![CpioEntry::new(
            "init",
            0o100755,
            b"#!/bin/sh\necho init\n".to_vec(),
        )];
        let plain_cpio = build_newc_cpio(&init_entries).unwrap();
        let gz_ramdisk = recompress_ramdisk(&plain_cpio, RamdiskCompression::Gzip).unwrap();

        // Build synthetic v4 init_boot with GZIP-compressed ramdisk
        let ps = DEFAULT_BOOT_PAGE_SIZE as usize;
        let mut header = vec![0u8; ps];
        header[0..8].copy_from_slice(ANDROID_BOOT_MAGIC);
        header[12..16].copy_from_slice(&(gz_ramdisk.len() as u32).to_le_bytes());
        header[20..24].copy_from_slice(&1584u32.to_le_bytes());
        header[40..44].copy_from_slice(&4u32.to_le_bytes());
        let mut img = header;
        img.extend_from_slice(&gz_ramdisk);
        img.resize(align_up(img.len(), ps), 0);

        let info = inspect_boot_image_bytes(&img).unwrap();
        assert_eq!(info.ramdisk_compression, RamdiskCompression::Gzip);
        assert!(!info.ramdisk_is_plain_cpio);
        assert_eq!(info.ramdisk_cpio_entries, 1);

        let (patched, rep) = patch_boot_image_bytes(
            &img,
            &BytePatchRequest {
                method: RootFamily::Magisk,
                variant: RootVariant::MagiskOfficial,
                superkey: None,
                embed_aura_bootstrap: true,
                max_output_size: None,
            },
        )
        .unwrap();
        assert!(rep.bootstrap_embedded);

        let re = inspect_boot_image_bytes(&patched).unwrap();
        assert_eq!(re.ramdisk_compression, RamdiskCompression::Gzip);
        assert_eq!(re.ramdisk_cpio_entries, 2);

        // LZ4-legacy & unknown compression must return Err instead of wrapping ramdisk.orig
        assert!(decompress_ramdisk(&[0x02, 0x21, 0x4c, 0x18, 0x00, 0x00]).is_err());
        assert!(decompress_ramdisk(&[0xde, 0xad, 0xbe, 0xef]).is_err());
    }

    #[test]
    fn v2_preserves_second_dtbo_dtb_and_updates_dtbo_offset() {
        let ps = DEFAULT_BOOT_PAGE_SIZE as usize;
        let kernel = b"Linux version 5.10.100-android12-9-gabcdef\x00".to_vec();
        let ramdisk =
            build_newc_cpio(&[CpioEntry::new("init", 0o100755, vec![b'A'; 100])]).unwrap();
        let second = b"SECOND-STAGE-PAYLOAD".to_vec();
        let dtbo = b"RECOVERY-DTBO-BINARY".to_vec();
        let dtb = b"DEVICE-TREE-BLOB-DATA".to_vec();

        let mut img = vec![0u8; ps];
        img[0..8].copy_from_slice(ANDROID_BOOT_MAGIC);
        img[8..12].copy_from_slice(&(kernel.len() as u32).to_le_bytes());
        img[16..20].copy_from_slice(&(ramdisk.len() as u32).to_le_bytes());
        img[24..28].copy_from_slice(&(second.len() as u32).to_le_bytes());
        img[36..40].copy_from_slice(&(ps as u32).to_le_bytes());
        img[40..44].copy_from_slice(&2u32.to_le_bytes()); // header_version = 2
        img[1632..1636].copy_from_slice(&(dtbo.len() as u32).to_le_bytes());
        img[1644..1648].copy_from_slice(&1660u32.to_le_bytes());
        img[1648..1652].copy_from_slice(&(dtb.len() as u32).to_le_bytes());

        img.extend_from_slice(&kernel);
        img.resize(align_up(img.len(), ps), 0);
        img.extend_from_slice(&ramdisk);
        img.resize(align_up(img.len(), ps), 0);
        img.extend_from_slice(&second);
        img.resize(align_up(img.len(), ps), 0);
        let orig_dtbo_off = img.len() as u64;
        img[1636..1644].copy_from_slice(&orig_dtbo_off.to_le_bytes());
        img.extend_from_slice(&dtbo);
        img.resize(align_up(img.len(), ps), 0);
        img.extend_from_slice(&dtb);
        img.resize(align_up(img.len(), ps), 0);

        // Grow ramdisk past 1 page so second/dtbo/dtb all shift
        let bigger_ramdisk =
            build_newc_cpio(&[CpioEntry::new("init", 0o100755, vec![b'B'; ps + 512])]).unwrap();
        let hdr = BootImageHeader::parse(&mut Cursor::new(&img)).unwrap();
        let rebuilt =
            rebuild_boot_image_preserving_sections(&img, &hdr, &bigger_ramdisk, false).unwrap();
        let new_hdr = BootImageHeader::parse(&mut Cursor::new(&rebuilt)).unwrap();

        assert!(new_hdr.recovery_dtbo_offset > orig_dtbo_off);
        assert_eq!(
            new_hdr.recovery_dtbo_offset as usize,
            new_hdr.recovery_dtbo_file_offset
        );
        assert_eq!(
            &rebuilt[new_hdr.second_offset..new_hdr.second_offset + second.len()],
            second.as_slice()
        );
        assert_eq!(
            &rebuilt
                [new_hdr.recovery_dtbo_file_offset..new_hdr.recovery_dtbo_file_offset + dtbo.len()],
            dtbo.as_slice()
        );
        assert_eq!(
            &rebuilt[new_hdr.dtb_offset..new_hdr.dtb_offset + dtb.len()],
            dtb.as_slice()
        );
    }

    #[test]
    fn v4_preserves_boot_signature_across_ramdisk_resize() {
        let ps = DEFAULT_BOOT_PAGE_SIZE as usize;
        let kernel = b"Linux version 6.1.124-android14-11-g99999\x00".to_vec();
        let ramdisk =
            build_newc_cpio(&[CpioEntry::new("init", 0o100755, b"#!/bin/sh\n".to_vec())]).unwrap();
        let sig = vec![0xA5u8; 256];

        let mut img = vec![0u8; ps];
        img[0..8].copy_from_slice(ANDROID_BOOT_MAGIC);
        img[8..12].copy_from_slice(&(kernel.len() as u32).to_le_bytes());
        img[12..16].copy_from_slice(&(ramdisk.len() as u32).to_le_bytes());
        img[20..24].copy_from_slice(&1584u32.to_le_bytes());
        img[40..44].copy_from_slice(&4u32.to_le_bytes());
        img[1580..1584].copy_from_slice(&(sig.len() as u32).to_le_bytes());

        img.extend_from_slice(&kernel);
        img.resize(align_up(img.len(), ps), 0);
        img.extend_from_slice(&ramdisk);
        img.resize(align_up(img.len(), ps), 0);
        img.extend_from_slice(&sig);
        img.resize(align_up(img.len(), ps), 0);

        let bigger_ramdisk =
            build_newc_cpio(&[CpioEntry::new("init", 0o100755, vec![b'Z'; ps + 256])]).unwrap();
        let hdr = BootImageHeader::parse(&mut Cursor::new(&img)).unwrap();
        assert_eq!(hdr.signature_size, sig.len() as u32);
        let rebuilt =
            rebuild_boot_image_preserving_sections(&img, &hdr, &bigger_ramdisk, false).unwrap();
        let new_hdr = BootImageHeader::parse(&mut Cursor::new(&rebuilt)).unwrap();
        assert_eq!(new_hdr.signature_size, sig.len() as u32);
        assert!(new_hdr.signature_offset > hdr.signature_offset);
        assert_eq!(
            &rebuilt[new_hdr.signature_offset..new_hdr.signature_offset + sig.len()],
            sig.as_slice()
        );
    }

    #[test]
    fn lz4_legacy_roundtrips_and_patches_init_boot_aura_su_idempotently() {
        let orig_cpio = build_newc_cpio(&[
            CpioEntry {
                name: "dev/console".into(),
                mode: 0o20755,
                rdev_major: 5,
                rdev_minor: 1,
                ..CpioEntry::default()
            },
            CpioEntry {
                name: "dev/kmsg".into(),
                mode: 0o20755,
                rdev_major: 1,
                rdev_minor: 11,
                ..CpioEntry::default()
            },
            CpioEntry::new("init", 0o100755, b"REAL_ANDROID_INIT".to_vec()),
        ])
        .unwrap();
        let lz4_rd = compress_lz4_legacy(&orig_cpio).unwrap();
        assert_eq!(
            detect_ramdisk_compression(&lz4_rd),
            RamdiskCompression::Lz4Legacy
        );
        let (decompressed, kind) = decompress_ramdisk(&lz4_rd).unwrap();
        assert_eq!(kind, RamdiskCompression::Lz4Legacy);
        assert_eq!(decompressed, orig_cpio);

        // Build synthetic v4 init_boot with LZ4-legacy ramdisk + trailing signature bytes.
        let ps = DEFAULT_BOOT_PAGE_SIZE as usize;
        let mut img = vec![0u8; ps];
        img[0..8].copy_from_slice(ANDROID_BOOT_MAGIC);
        img[12..16].copy_from_slice(&(lz4_rd.len() as u32).to_le_bytes());
        img[20..24].copy_from_slice(&1584u32.to_le_bytes());
        img[40..44].copy_from_slice(&4u32.to_le_bytes());
        img[1580..1584].copy_from_slice(&64u32.to_le_bytes());
        img.extend_from_slice(&lz4_rd);
        img.resize(align_up(img.len(), ps), 0);
        img.extend_from_slice(&[0x55u8; 64]);
        img.resize(align_up(img.len(), ps), 0);

        let pk = "aa".repeat(32);
        let req = AuraSuInitBootRequest {
            aura_init_bin: b"AURA_INIT_SHIM",
            aura_su_ko: b"FAKE_KO_BYTES",
            pubkey_hex: &pk,
            kmi: "android14-6.1",
            trust_mode: crate::uapi::TrustMode::AuraFull,
            slot: "_b",
            max_output_size: Some(64 * 1024),
            skip_lkm: false,
            hooks_enable: true,
            daemon_path: None,
            self_contained: None,
            enforce_pixel_8mb_budget: true,
        };
        let (patched1, rep1) = patch_init_boot_aura_su_bytes(&img, &req).unwrap();
        assert_eq!(rep1.compression, RamdiskCompression::Lz4Legacy);
        assert_eq!(rep1.slot, "_b");

        // Re-patch must remain idempotent and keep original `init.real`.
        let (patched2, _rep2) = patch_init_boot_aura_su_bytes(&patched1, &req).unwrap();
        let hdr = BootImageHeader::parse(&mut Cursor::new(&patched2)).unwrap();
        assert_eq!(hdr.signature_size, 0);
        let (cpio_out, _) = decompress_ramdisk(
            &patched2[hdr.ramdisk_offset..hdr.ramdisk_offset + hdr.ramdisk_size as usize],
        )
        .unwrap();
        let entries = parse_newc_cpio(&cpio_out).unwrap();
        assert_eq!(
            entries.iter().find(|e| e.name == "init.real").unwrap().data,
            b"REAL_ANDROID_INIT"
        );
        assert_eq!(
            entries.iter().find(|e| e.name == "init").unwrap().data,
            b"AURA_INIT_SHIM"
        );
        assert_eq!(
            entries
                .iter()
                .find(|e| e.name == "aura_su.ko")
                .unwrap()
                .data,
            b"FAKE_KO_BYTES"
        );
        let console = entries.iter().find(|e| e.name == "dev/console").unwrap();
        assert_eq!(
            (console.mode, console.rdev_major, console.rdev_minor),
            (0o20755, 5, 1)
        );
        let kmsg = entries.iter().find(|e| e.name == "dev/kmsg").unwrap();
        assert_eq!(
            (kmsg.mode, kmsg.rdev_major, kmsg.rdev_minor),
            (0o20755, 1, 11)
        );
    }

    #[test]
    fn avb_hash_footer_preserves_props_and_updates_digest_on_repatch() {
        let orig_cpio = build_newc_cpio(&[CpioEntry::new(
            "init",
            0o100755,
            b"REAL_ANDROID_INIT".to_vec(),
        )])
        .unwrap();
        let lz4_rd = compress_lz4_legacy(&orig_cpio).unwrap();
        let ps = DEFAULT_BOOT_PAGE_SIZE as usize;
        let mut payload = vec![0u8; ps];
        payload[0..8].copy_from_slice(ANDROID_BOOT_MAGIC);
        payload[12..16].copy_from_slice(&(lz4_rd.len() as u32).to_le_bytes());
        payload[20..24].copy_from_slice(&1584u32.to_le_bytes());
        payload[40..44].copy_from_slice(&4u32.to_le_bytes());
        payload.extend_from_slice(&lz4_rd);
        payload.resize(align_up(payload.len(), ps), 0);

        let part_size = 64 * 1024;
        let props = vec![
            (
                "com.android.build.init_boot.os_version".into(),
                b"17".to_vec(),
            ),
            (
                "com.android.build.init_boot.security_patch".into(),
                b"2026-12-05".to_vec(),
            ),
        ];
        let with_avb =
            append_unsigned_avb_hash_footer(&payload, part_size, "init_boot", &props).unwrap();
        assert_eq!(with_avb.len(), part_size);
        let parsed = parse_avb_footer_and_descriptors(&with_avb).unwrap();
        assert_eq!(parsed.partition_name, "init_boot");
        assert_eq!(parsed.props, props);

        let pk = "bb".repeat(32);
        let (patched, _) = patch_init_boot_aura_su_bytes(
            &with_avb,
            &AuraSuInitBootRequest {
                aura_init_bin: b"AURA_INIT_SHIM",
                aura_su_ko: b"KO_BYTES_FOR_AVB_TEST",
                pubkey_hex: &pk,
                kmi: "android14-6.1",
                trust_mode: crate::uapi::TrustMode::AuraFull,
                slot: "_b",
                max_output_size: Some(part_size),
                skip_lkm: false,
                hooks_enable: true,
                daemon_path: None,
                self_contained: None,
                enforce_pixel_8mb_budget: true,
            },
        )
        .unwrap();
        assert_eq!(patched.len(), part_size);
        assert_eq!(&patched[part_size - 64..part_size - 60], b"AVBf");
        let parsed2 = parse_avb_footer_and_descriptors(&patched).unwrap();
        assert_eq!(parsed2.partition_name, "init_boot");
        assert_eq!(parsed2.props, props);

        // Verify SHA-256(salt || payload) stored inside tag=2 descriptor matches patched bytes.
        let orig_sz =
            usize::try_from(read_be_u64(&patched[part_size - 64..], 12).unwrap()).unwrap();
        let vb_off = usize::try_from(read_be_u64(&patched[part_size - 64..], 20).unwrap()).unwrap();
        let vb_sz = usize::try_from(read_be_u64(&patched[part_size - 64..], 28).unwrap()).unwrap();
        assert_eq!(orig_sz, vb_off);
        let vb = &patched[vb_off..vb_off + vb_sz];
        assert_eq!(&vb[0..4], b"AVB0");
        assert_eq!(read_be_u32(vb, 28), Some(0)); // NONE
        let desc_body = &vb[AVB_HEADER_SIZE + 16..];
        let pn_len = read_be_u32(desc_body, 40).unwrap() as usize;
        let salt_len = read_be_u32(desc_body, 44).unwrap() as usize;
        let dig_len = read_be_u32(desc_body, 48).unwrap() as usize;
        assert_eq!((pn_len, salt_len, dig_len), (9, 32, 32));
        let salt = &desc_body[116 + pn_len..116 + pn_len + salt_len];
        let stored_digest = &desc_body[116 + pn_len + salt_len..116 + pn_len + salt_len + dig_len];
        let mut h = Sha256::new();
        h.update(salt);
        h.update(&patched[..orig_sz]);
        assert_eq!(stored_digest, h.finalize().as_slice());
    }

    #[test]
    fn self_contained_init_boot_budget_gate_and_avb_strategy_hooks() {
        struct MarkerAvbHook {
            saw_props: std::cell::Cell<usize>,
            saw_payload_len: std::cell::Cell<usize>,
        }
        impl AvbFooterHook for MarkerAvbHook {
            fn apply_footer(
                &self,
                payload: &[u8],
                ctx: &AvbDescriptorContext,
            ) -> RootResult<Vec<u8>> {
                self.saw_props.set(ctx.properties.len());
                self.saw_payload_len.set(payload.len());
                let mut out = append_unsigned_avb_hash_footer(
                    payload,
                    ctx.partition_size,
                    &ctx.partition_name,
                    &ctx.properties,
                )?;
                // Stamp a deterministic marker into the AVB0 release string region to prove hook ran.
                let footer = &out[out.len() - AVB_FOOTER_SIZE..];
                let vb_off = usize::try_from(read_be_u64(footer, 20).unwrap()).unwrap();
                let tag = b"aura-avb-hk";
                out[vb_off + 128..vb_off + 128 + tag.len()].copy_from_slice(tag);
                Ok(out)
            }
        }

        let orig_cpio = build_newc_cpio(&[CpioEntry::new(
            "init",
            0o100755,
            b"REAL_ANDROID_INIT".to_vec(),
        )])
        .unwrap();
        let lz4_rd = compress_lz4_legacy(&orig_cpio).unwrap();
        let ps = DEFAULT_BOOT_PAGE_SIZE as usize;
        let mut payload = vec![0u8; ps];
        payload[0..8].copy_from_slice(ANDROID_BOOT_MAGIC);
        payload[12..16].copy_from_slice(&(lz4_rd.len() as u32).to_le_bytes());
        payload[20..24].copy_from_slice(&1584u32.to_le_bytes());
        payload[40..44].copy_from_slice(&4u32.to_le_bytes());
        payload.extend_from_slice(&lz4_rd);
        payload.resize(align_up(payload.len(), ps), 0);

        let part_size = 128 * 1024;
        let props = vec![(
            "com.android.build.init_boot.os_version".into(),
            b"17".to_vec(),
        )];
        let with_avb =
            append_unsigned_avb_hash_footer(&payload, part_size, "init_boot", &props).unwrap();

        let hook = MarkerAvbHook {
            saw_props: std::cell::Cell::new(0),
            saw_payload_len: std::cell::Cell::new(0),
        };
        let req = AuraSuInitBootRequest {
            aura_init_bin: b"AURA_INIT_SHIM",
            aura_su_ko: b"FAKE_KO",
            pubkey_hex: COLD_START_AUTO_PUBKEY,
            kmi: "android14-6.1",
            trust_mode: crate::uapi::TrustMode::AuraVault,
            slot: "_b",
            max_output_size: Some(part_size),
            skip_lkm: false,
            hooks_enable: true,
            daemon_path: Some("/data/adb/aura/bin/aura"),
            self_contained: Some(SelfContainedPayload {
                aura_daemon_bin: Some(b"DAEMON_BIN_CONTENT_FOR_COLD_START"),
                trigger_template_apk: Some(b"PK\x03\x04STUB"),
                bridge_dex: Some(b"dex\n039\0STUB"),
                cold_start_bootstrap: true,
            }),
            enforce_pixel_8mb_budget: true,
        };
        let patched_custom = patch_init_boot_aura_su_with_strategy(
            &with_avb,
            &req,
            AvbFooterStrategy::CustomHook(&hook),
        )
        .unwrap();
        assert!(patched_custom.avb_footer_applied);
        assert!(patched_custom.report.self_contained);
        assert_eq!(hook.saw_props.get(), 1);
        assert_eq!(
            hook.saw_payload_len.get(),
            patched_custom.raw_payload_bytes.len()
        );
        assert_eq!(patched_custom.report.budget.budget_bytes, part_size);
        let footer = &patched_custom.image_bytes[part_size - AVB_FOOTER_SIZE..];
        let vb_off = usize::try_from(read_be_u64(footer, 20).unwrap()).unwrap();
        assert_eq!(
            &patched_custom.image_bytes[vb_off + 128..vb_off + 139],
            b"aura-avb-hk"
        );

        // Verify PreservePayloadOnly strips AVBf footer.
        let preserve_only = patch_init_boot_aura_su_with_strategy(
            &with_avb,
            &req,
            AvbFooterStrategy::PreservePayloadOnly,
        )
        .unwrap();
        assert!(!preserve_only.avb_footer_applied);
        assert_ne!(
            &preserve_only.image_bytes[part_size - 64..part_size - 60],
            b"AVBf"
        );

        // Verify COLD_START_AUTO_PUBKEY is rejected without cold_start_bootstrap=true.
        let mut bad_cold = req.clone();
        bad_cold.self_contained = None;
        assert!(patch_init_boot_aura_su_bytes(&with_avb, &bad_cold).is_err());

        // Verify hard 8 MiB Pixel budget gate rejects oversized incompressible payload.
        let mut oversized_ko = vec![0u8; PIXEL_INIT_BOOT_BUDGET_BYTES + 4096];
        let mut rng_state: u32 = 0x9E37_79B9;
        for b in &mut oversized_ko {
            rng_state ^= rng_state << 13;
            rng_state ^= rng_state >> 17;
            rng_state ^= rng_state << 5;
            *b = rng_state as u8;
        }
        let oversized_req = AuraSuInitBootRequest {
            aura_su_ko: &oversized_ko,
            max_output_size: Some(16 * 1024 * 1024),
            enforce_pixel_8mb_budget: true,
            ..req
        };
        let err = patch_init_boot_aura_su_bytes(&with_avb, &oversized_req).unwrap_err();
        assert!(err.to_string().contains("budget exceeded"));
    }
}
