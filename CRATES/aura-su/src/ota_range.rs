//! OS-free Pure-Rust Android OTA ZIP EOCD + ChromeOS/Android `CrAU` `payload.bin`
//! HTTP-Range parser & partition chunk reconstructor (8–64 MB instead of 3 GB downloads).
//!
//! 100% `wasm32-unknown-unknown`-compatible with zero external protobuf crates.

use aura_pkg::sha256_hex;
use serde::{Deserialize, Serialize};

use crate::error::{RootError, RootResult};

pub const CRAU_MAGIC: &[u8; 4] = b"CrAU";
pub const CRAU_VERSION_V2: u64 = 2;

/// Located entry inside a remote/local OTA ZIP derived solely from its tail EOCD + Central Directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZipEntryRange {
    pub name: String,
    pub compression_method: u16,
    pub compressed_size: u64,
    pub uncompressed_size: u64,
    pub local_header_offset: u64,
    /// Exact byte offset where file payload starts (after 30-byte local header + name + extra).
    pub estimated_data_offset: u64,
}

/// Supported `InstallOperation::Type` opcodes from AOSP `update_metadata.proto`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InstallOpType {
    Replace,
    ReplaceBz,
    Zero,
    ReplaceXz,
    Zstd,
    Other(u32),
}

impl InstallOpType {
    pub fn from_proto(v: u32) -> Self {
        match v {
            0 => Self::Replace,
            1 => Self::ReplaceBz,
            6 => Self::Zero,
            8 => Self::ReplaceXz,
            14 => Self::Zstd,
            other => Self::Other(other),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PartitionExtent {
    pub start_block: u64,
    pub num_blocks: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PayloadOperation {
    pub op_type: InstallOpType,
    /// Offset relative to the start of the `payload.bin` data blob (after header + manifest + sig).
    pub data_offset: u64,
    pub data_length: u64,
    pub dst_extents: Vec<PartitionExtent>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PayloadPartitionPlan {
    pub partition_name: String,
    pub size: u64,
    pub expected_sha256: Option<String>,
    pub operations: Vec<PayloadOperation>,
    /// Inclusive `[start, end]` absolute byte ranges inside the remote file/URL for HTTP `Range: bytes=...`.
    pub http_ranges: Vec<(u64, u64)>,
    pub total_download_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PayloadManifestSummary {
    pub file_format_version: u64,
    pub block_size: u32,
    pub manifest_size: u64,
    pub metadata_signature_size: u32,
    /// Absolute byte offset where `payload.bin` blob data begins.
    pub data_blob_offset: u64,
    pub partitions: Vec<PayloadPartitionPlan>,
}

/// Finds a target entry (e.g. `"payload.bin"`) inside the tail slice of an OTA `.zip`
/// without downloading the full multi-gigabyte archive.
pub fn find_zip_entry_in_tail(
    tail_bytes: &[u8],
    total_file_size: u64,
    target_name: &str,
) -> RootResult<ZipEntryRange> {
    if tail_bytes.len() < 22 {
        return Err(RootError::Backend(
            "ZIP tail slice too short to contain EOCD".into(),
        ));
    }
    let tail_start_abs = total_file_size.saturating_sub(tail_bytes.len() as u64);

    // Locate EOCD signature `PK\x05\x06` scanning backward
    let mut eocd_pos = None;
    let mut pos = tail_bytes.len() - 22;
    loop {
        if tail_bytes[pos..pos + 4] == [0x50, 0x4b, 0x05, 0x06] {
            let comment_len =
                u16::from_le_bytes([tail_bytes[pos + 20], tail_bytes[pos + 21]]) as usize;
            if pos + 22 + comment_len == tail_bytes.len() {
                eocd_pos = Some(pos);
                break;
            }
        }
        if pos == 0 {
            break;
        }
        pos -= 1;
    }
    let eocd = eocd_pos.ok_or_else(|| RootError::Backend("ZIP EOCD signature not found".into()))?;

    let cd_size = u32::from_le_bytes(tail_bytes[eocd + 12..eocd + 16].try_into().unwrap()) as u64;
    let cd_offset = u32::from_le_bytes(tail_bytes[eocd + 16..eocd + 20].try_into().unwrap()) as u64;
    if cd_offset < tail_start_abs {
        return Err(RootError::Backend(format!(
            "Central Directory at offset {cd_offset} lies before fetched tail ({tail_start_abs}); fetch a larger tail window"
        )));
    }

    let mut cur = (cd_offset - tail_start_abs) as usize;
    let cd_end = cur.saturating_add(cd_size as usize).min(tail_bytes.len());
    while cur + 46 <= cd_end {
        if tail_bytes[cur..cur + 4] != [0x50, 0x4b, 0x01, 0x02] {
            break;
        }
        let compression_method = u16::from_le_bytes([tail_bytes[cur + 10], tail_bytes[cur + 11]]);
        let compressed_size =
            u32::from_le_bytes(tail_bytes[cur + 20..cur + 24].try_into().unwrap()) as u64;
        let uncompressed_size =
            u32::from_le_bytes(tail_bytes[cur + 24..cur + 28].try_into().unwrap()) as u64;
        let name_len = u16::from_le_bytes([tail_bytes[cur + 28], tail_bytes[cur + 29]]) as usize;
        let extra_len = u16::from_le_bytes([tail_bytes[cur + 30], tail_bytes[cur + 31]]) as usize;
        let comment_len = u16::from_le_bytes([tail_bytes[cur + 32], tail_bytes[cur + 33]]) as usize;
        let local_header_offset =
            u32::from_le_bytes(tail_bytes[cur + 42..cur + 46].try_into().unwrap()) as u64;

        let name_start = cur + 46;
        let name_end = name_start + name_len;
        if name_end > cd_end {
            break;
        }
        let name = String::from_utf8_lossy(&tail_bytes[name_start..name_end]).to_string();
        if name == target_name {
            let estimated_data_offset = local_header_offset + 30 + name_len as u64;
            return Ok(ZipEntryRange {
                name,
                compression_method,
                compressed_size,
                uncompressed_size,
                local_header_offset,
                estimated_data_offset,
            });
        }
        cur = name_end + extra_len + comment_len;
    }

    Err(RootError::Backend(format!(
        "entry '{target_name}' not found in OTA ZIP Central Directory"
    )))
}

/// Parses a `CrAU` v2 `payload.bin` header + `DeltaArchiveManifest` protobuf from the first ~50–256 KB
/// and computes exact HTTP byte ranges for every partition (`boot`, `init_boot`, etc.).
pub fn parse_crau_payload_header(
    header_bytes: &[u8],
    payload_base_offset: u64,
) -> RootResult<PayloadManifestSummary> {
    if header_bytes.len() < 24 {
        return Err(RootError::Backend(
            "payload.bin header too short (< 24 bytes)".into(),
        ));
    }
    if &header_bytes[0..4] != CRAU_MAGIC {
        return Err(RootError::Backend("missing CrAU payload.bin magic".into()));
    }
    let version = u64::from_be_bytes(header_bytes[4..12].try_into().unwrap());
    if version != CRAU_VERSION_V2 {
        return Err(RootError::Backend(format!(
            "unsupported CrAU version {version} (expected 2)"
        )));
    }
    let manifest_size = u64::from_be_bytes(header_bytes[12..20].try_into().unwrap());
    let metadata_sig_size = u32::from_be_bytes(header_bytes[20..24].try_into().unwrap());

    let manifest_end = 24usize
        .checked_add(manifest_size as usize)
        .ok_or_else(|| RootError::Backend("manifest size overflow".into()))?;
    if header_bytes.len() < manifest_end {
        return Err(RootError::Backend(format!(
            "need {manifest_end} bytes to parse CrAU manifest (got {})",
            header_bytes.len()
        )));
    }

    let data_blob_offset = payload_base_offset + 24 + manifest_size + u64::from(metadata_sig_size);
    let (block_size, mut partitions) =
        parse_delta_archive_manifest(&header_bytes[24..manifest_end])?;

    for part in &mut partitions {
        let mut ranges = Vec::new();
        let mut total = 0u64;
        for op in &part.operations {
            if op.data_length > 0 {
                let start = data_blob_offset + op.data_offset;
                let end = start + op.data_length - 1;
                ranges.push((start, end));
                total += op.data_length;
            }
        }
        part.http_ranges = coalesce_ranges(ranges);
        part.total_download_bytes = total;
    }

    Ok(PayloadManifestSummary {
        file_format_version: version,
        block_size,
        manifest_size,
        metadata_signature_size: metadata_sig_size,
        data_blob_offset,
        partitions,
    })
}

/// Reconstructs a partition image in RAM from fetched operation chunks (`REPLACE` & `ZERO`)
/// and verifies the SHA-256 hash against the manifest's `expected_sha256`.
pub fn reconstruct_partition_from_chunks(
    plan: &PayloadPartitionPlan,
    block_size: u32,
    chunks: &[&[u8]],
) -> RootResult<Vec<u8>> {
    if chunks.len() != plan.operations.len() {
        return Err(RootError::Backend(format!(
            "chunk count ({}) != operation count ({})",
            chunks.len(),
            plan.operations.len()
        )));
    }
    let mut out = vec![0u8; plan.size as usize];
    let bs = block_size as usize;

    for (op, chunk) in plan.operations.iter().zip(chunks.iter()) {
        match op.op_type {
            InstallOpType::Zero => {
                // Output buffer is already zero-initialized.
            }
            InstallOpType::Replace => {
                let mut src_off = 0usize;
                for ext in &op.dst_extents {
                    let dst_start = (ext.start_block as usize) * bs;
                    let dst_len = (ext.num_blocks as usize) * bs;
                    let copy_len = dst_len
                        .min(out.len().saturating_sub(dst_start))
                        .min(chunk.len().saturating_sub(src_off));
                    if copy_len > 0 {
                        out[dst_start..dst_start + copy_len]
                            .copy_from_slice(&chunk[src_off..src_off + copy_len]);
                    }
                    src_off += copy_len;
                }
            }
            other => {
                return Err(RootError::Backend(format!(
                    "compressed OTA op {other:?} requires streaming decompressor adapter"
                )));
            }
        }
    }

    if let Some(expected) = &plan.expected_sha256 {
        let actual = sha256_hex(&out);
        if !actual.eq_ignore_ascii_case(expected) {
            return Err(RootError::ArtifactVerificationFailed(format!(
                "reconstructed partition '{}' SHA-256 mismatch (expected {expected}, got {actual})",
                plan.partition_name
            )));
        }
    }
    Ok(out)
}

fn coalesce_ranges(mut ranges: Vec<(u64, u64)>) -> Vec<(u64, u64)> {
    if ranges.is_empty() {
        return ranges;
    }
    ranges.sort_by_key(|r| r.0);
    let mut merged = vec![ranges[0]];
    for (s, e) in ranges.into_iter().skip(1) {
        let last = merged.last_mut().unwrap();
        if s <= last.1 + 1 {
            last.1 = last.1.max(e);
        } else {
            merged.push((s, e));
        }
    }
    merged
}

// --- Minimal Pure-Rust Protobuf Wire Decoder for `DeltaArchiveManifest` ---

fn read_varint(buf: &[u8], pos: &mut usize) -> RootResult<u64> {
    let mut result = 0u64;
    let mut shift = 0u32;
    while *pos < buf.len() && shift < 64 {
        let b = buf[*pos];
        *pos += 1;
        result |= u64::from(b & 0x7f) << shift;
        if (b & 0x80) == 0 {
            return Ok(result);
        }
        shift += 7;
    }
    Err(RootError::Backend("truncated protobuf varint".into()))
}

fn read_len_delimited<'a>(buf: &'a [u8], pos: &mut usize) -> RootResult<&'a [u8]> {
    let len = read_varint(buf, pos)? as usize;
    let end = pos
        .checked_add(len)
        .ok_or_else(|| RootError::Backend("protobuf length overflow".into()))?;
    if end > buf.len() {
        return Err(RootError::Backend("truncated protobuf field".into()));
    }
    let slice = &buf[*pos..end];
    *pos = end;
    Ok(slice)
}

fn skip_field(buf: &[u8], pos: &mut usize, wire_type: u64) -> RootResult<()> {
    match wire_type {
        0 => {
            let _ = read_varint(buf, pos)?;
        }
        1 => {
            *pos = pos
                .checked_add(8)
                .filter(|&e| e <= buf.len())
                .ok_or_else(|| RootError::Backend("truncated fixed64".into()))?;
        }
        2 => {
            let _ = read_len_delimited(buf, pos)?;
        }
        5 => {
            *pos = pos
                .checked_add(4)
                .filter(|&e| e <= buf.len())
                .ok_or_else(|| RootError::Backend("truncated fixed32".into()))?;
        }
        _ => {
            return Err(RootError::Backend(format!(
                "unsupported protobuf wire type {wire_type}"
            )));
        }
    }
    Ok(())
}

fn parse_delta_archive_manifest(buf: &[u8]) -> RootResult<(u32, Vec<PayloadPartitionPlan>)> {
    let mut pos = 0usize;
    let mut block_size = 4096u32;
    let mut partitions = Vec::new();

    while pos < buf.len() {
        let tag = read_varint(buf, &mut pos)?;
        let field = tag >> 3;
        let wire = tag & 7;
        match (field, wire) {
            (3, 0) => block_size = read_varint(buf, &mut pos)? as u32,
            (13, 2) => {
                let raw = read_len_delimited(buf, &mut pos)?;
                partitions.push(parse_partition_update(raw)?);
            }
            _ => skip_field(buf, &mut pos, wire)?,
        }
    }
    Ok((block_size, partitions))
}

fn parse_partition_update(buf: &[u8]) -> RootResult<PayloadPartitionPlan> {
    let mut pos = 0usize;
    let mut name = String::new();
    let mut size = 0u64;
    let mut expected_sha256 = None;
    let mut operations = Vec::new();

    while pos < buf.len() {
        let tag = read_varint(buf, &mut pos)?;
        let field = tag >> 3;
        let wire = tag & 7;
        match (field, wire) {
            (1, 2) => {
                let b = read_len_delimited(buf, &mut pos)?;
                name = String::from_utf8_lossy(b).to_string();
            }
            (7, 2) => {
                let raw = read_len_delimited(buf, &mut pos)?;
                let (s, h) = parse_partition_info(raw)?;
                size = s;
                expected_sha256 = h;
            }
            (8, 2) => {
                let raw = read_len_delimited(buf, &mut pos)?;
                operations.push(parse_install_operation(raw)?);
            }
            _ => skip_field(buf, &mut pos, wire)?,
        }
    }

    Ok(PayloadPartitionPlan {
        partition_name: name,
        size,
        expected_sha256,
        operations,
        http_ranges: Vec::new(),
        total_download_bytes: 0,
    })
}

fn parse_partition_info(buf: &[u8]) -> RootResult<(u64, Option<String>)> {
    let mut pos = 0usize;
    let mut size = 0u64;
    let mut hash = None;
    while pos < buf.len() {
        let tag = read_varint(buf, &mut pos)?;
        let field = tag >> 3;
        let wire = tag & 7;
        match (field, wire) {
            (1, 0) => size = read_varint(buf, &mut pos)?,
            (2, 2) => {
                let raw = read_len_delimited(buf, &mut pos)?;
                if !raw.is_empty() {
                    hash = Some(hex::encode(raw));
                }
            }
            _ => skip_field(buf, &mut pos, wire)?,
        }
    }
    Ok((size, hash))
}

fn parse_install_operation(buf: &[u8]) -> RootResult<PayloadOperation> {
    let mut pos = 0usize;
    let mut op_type = InstallOpType::Replace;
    let mut data_offset = 0u64;
    let mut data_length = 0u64;
    let mut dst_extents = Vec::new();
    while pos < buf.len() {
        let tag = read_varint(buf, &mut pos)?;
        let field = tag >> 3;
        let wire = tag & 7;
        match (field, wire) {
            (1, 0) => op_type = InstallOpType::from_proto(read_varint(buf, &mut pos)? as u32),
            (2, 0) => data_offset = read_varint(buf, &mut pos)?,
            (3, 0) => data_length = read_varint(buf, &mut pos)?,
            (6, 2) => {
                let raw = read_len_delimited(buf, &mut pos)?;
                dst_extents.push(parse_extent(raw)?);
            }
            _ => skip_field(buf, &mut pos, wire)?,
        }
    }
    Ok(PayloadOperation {
        op_type,
        data_offset,
        data_length,
        dst_extents,
    })
}

fn parse_extent(buf: &[u8]) -> RootResult<PartitionExtent> {
    let mut pos = 0usize;
    let mut start_block = 0u64;
    let mut num_blocks = 0u64;
    while pos < buf.len() {
        let tag = read_varint(buf, &mut pos)?;
        let field = tag >> 3;
        let wire = tag & 7;
        match (field, wire) {
            (1, 0) => start_block = read_varint(buf, &mut pos)?,
            (2, 0) => num_blocks = read_varint(buf, &mut pos)?,
            _ => skip_field(buf, &mut pos, wire)?,
        }
    }
    Ok(PartitionExtent {
        start_block,
        num_blocks,
    })
}

// --- Synthetic CrAU Payload Builder (for deterministic CI & WASM tests) ---

fn push_varint(out: &mut Vec<u8>, mut v: u64) {
    loop {
        let mut b = (v & 0x7f) as u8;
        v >>= 7;
        if v != 0 {
            b |= 0x80;
        }
        out.push(b);
        if v == 0 {
            break;
        }
    }
}

fn push_varint_field(out: &mut Vec<u8>, field: u64, val: u64) {
    push_varint(out, field << 3);
    push_varint(out, val);
}

fn push_len_field(out: &mut Vec<u8>, field: u64, data: &[u8]) {
    push_varint(out, (field << 3) | 2);
    push_varint(out, data.len() as u64);
    out.extend_from_slice(data);
}

/// Builds a valid synthetic `CrAU` v2 `payload.bin` containing `partitions` (`(name, raw_bytes)`).
pub fn build_synthetic_crau_payload(partitions: &[(&str, &[u8])]) -> Vec<u8> {
    let block_size = 4096u64;
    let mut manifest = Vec::new();
    push_varint_field(&mut manifest, 3, block_size);

    let mut blob = Vec::new();
    for (name, data) in partitions {
        let data_offset = blob.len() as u64;
        blob.extend_from_slice(data);

        let num_blocks = (data.len() as u64).div_ceil(block_size);
        let mut ext = Vec::new();
        push_varint_field(&mut ext, 1, 0);
        push_varint_field(&mut ext, 2, num_blocks);

        let mut op = Vec::new();
        push_varint_field(&mut op, 1, 0); // REPLACE
        push_varint_field(&mut op, 2, data_offset);
        push_varint_field(&mut op, 3, data.len() as u64);
        push_len_field(&mut op, 6, &ext);

        let digest_bytes = hex::decode(sha256_hex(data)).unwrap();
        let mut pinfo = Vec::new();
        push_varint_field(&mut pinfo, 1, data.len() as u64);
        push_len_field(&mut pinfo, 2, &digest_bytes);

        let mut pupdate = Vec::new();
        push_len_field(&mut pupdate, 1, name.as_bytes());
        push_len_field(&mut pupdate, 7, &pinfo);
        push_len_field(&mut pupdate, 8, &op);

        push_len_field(&mut manifest, 13, &pupdate);
    }

    let mut out = Vec::new();
    out.extend_from_slice(CRAU_MAGIC);
    out.extend_from_slice(&CRAU_VERSION_V2.to_be_bytes());
    out.extend_from_slice(&(manifest.len() as u64).to_be_bytes());
    out.extend_from_slice(&0u32.to_be_bytes()); // metadata_signature_size = 0
    out.extend_from_slice(&manifest);
    out.extend_from_slice(&blob);
    out
}

#[cfg(all(test, feature = "full"))]
mod tests {
    use std::io::{Cursor, Write};

    use zip::write::SimpleFileOptions;
    use zip::{CompressionMethod, ZipWriter};

    use super::*;

    #[test]
    fn locates_payload_in_zip_tail_parses_crau_ranges_and_reconstructs_verified_partition() {
        let fake_init_boot = vec![0x42u8; 8192];
        let fake_boot = vec![0x99u8; 4096];
        let payload =
            build_synthetic_crau_payload(&[("init_boot", &fake_init_boot), ("boot", &fake_boot)]);

        // Pack into a STORED OTA ZIP archive
        let mut cursor = Cursor::new(Vec::new());
        {
            let mut zw = ZipWriter::new(&mut cursor);
            let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
            zw.start_file("META-INF/com/android/metadata", opts)
                .unwrap();
            zw.write_all(b"post-device=cheetah\n").unwrap();
            zw.start_file("payload.bin", opts).unwrap();
            zw.write_all(&payload).unwrap();
            zw.finish().unwrap();
        }
        let zip_bytes = cursor.into_inner();

        // 1. Parse only the tail EOCD + CD slice
        let entry =
            find_zip_entry_in_tail(&zip_bytes, zip_bytes.len() as u64, "payload.bin").unwrap();
        assert_eq!(entry.compression_method, 0);
        assert_eq!(entry.uncompressed_size as usize, payload.len());

        // 2. Parse only the CrAU header + manifest
        let payload_slice = &zip_bytes[entry.estimated_data_offset as usize..];
        let summary =
            parse_crau_payload_header(payload_slice, entry.estimated_data_offset).unwrap();
        assert_eq!(summary.file_format_version, 2);
        assert_eq!(summary.block_size, 4096);
        assert_eq!(summary.partitions.len(), 2);

        let ib_plan = &summary.partitions[0];
        assert_eq!(ib_plan.partition_name, "init_boot");
        assert_eq!(ib_plan.total_download_bytes, 8192);
        assert_eq!(ib_plan.http_ranges.len(), 1);

        // 3. Slice exact HTTP byte range from the ZIP and reconstruct + SHA-256 verify!
        let (r_start, r_end) = ib_plan.http_ranges[0];
        let chunk = &zip_bytes[r_start as usize..=r_end as usize];
        let reconstructed =
            reconstruct_partition_from_chunks(ib_plan, summary.block_size, &[chunk]).unwrap();
        assert_eq!(reconstructed, fake_init_boot);
    }
}
