//! Pure-Rust Zero-Scratch Chunk Catalog Verification, Decompression & Streaming TAR Extractor.
//!
//! Supports `.tar.zst` (`ruzstd`), `.tar.lz4` (`lz4_flex`), `.tar.gz` (`flate2`), and raw `.tar`
//! with mandatory Ed25519 catalog verification, SHA-256 chunk checking before decompression,
//! strict Zip-Slip / symlink-escape rejection, and optional Pure-Rust `rustls` HTTPS downloading.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Cursor, Read, Write};
use std::path::Path;

use flate2::read::GzDecoder;
use lz4_flex::frame::{FrameDecoder, FrameEncoder};
use ruzstd::decoding::StreamingDecoder;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::verify::{VerifyError, sha256_hex, verify_ed25519, verify_sha256};

const TAR_BLOCK: usize = 512;
const STREAM_BUF_LEN: usize = 64 * 1024;
const MAX_META_BYTES: usize = 1024 * 1024;

#[derive(Debug, Error)]
pub enum ChunkError {
    #[error("signature/hash verification error: {0}")]
    Verify(#[from] VerifyError),
    #[error("catalog TOML parse error: {0}")]
    CatalogToml(#[from] toml::de::Error),
    #[error("invalid catalog: {0}")]
    InvalidCatalog(String),
    #[error("unsafe path rejected: {0}")]
    UnsafePath(String),
    #[error("archive decompression/tar error: {0}")]
    Archive(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("HTTPS download error: {0}")]
    Network(String),
}

/// Supported chunk container compression codecs (all 100% Pure Rust).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ChunkCompression {
    #[default]
    Auto,
    Zstd,
    Lz4,
    Gzip,
    RawTar,
}

/// Entry describing a single signed module chunk inside `catalog.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatalogChunkEntry {
    pub id: String,
    pub filename: String,
    pub sha256: String,
    pub size_bytes: u64,
    #[serde(default)]
    pub unpacked_mb: u32,
    #[serde(default)]
    pub compression: Option<ChunkCompression>,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub mirrors: Vec<String>,
}

/// Signed `catalog.toml` contract shared between `AURA` and `AURA-GApps`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChunkCatalog {
    pub schema_version: u32,
    pub api_level: u32,
    pub release_tag: String,
    #[serde(default)]
    pub base_url: Option<String>,
    #[serde(default)]
    pub chunks: Vec<CatalogChunkEntry>,
}

/// Summary emitted after streaming extraction of a verified chunk.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChunkExtractReport {
    pub sha256: String,
    pub compression: ChunkCompression,
    pub dirs_created: usize,
    pub files_extracted: usize,
    pub symlinks_created: usize,
    pub bytes_extracted: u64,
    pub extracted_paths: Vec<String>,
}

/// Destination sink for zero-scratch streaming tar extraction.
pub trait ChunkSink {
    fn write_dir(&mut self, rel_path: &str, mode: u32) -> Result<(), ChunkError>;
    fn write_file(&mut self, rel_path: &str, mode: u32, data: &[u8]) -> Result<(), ChunkError>;
    fn write_symlink(&mut self, rel_path: &str, target: &str) -> Result<(), ChunkError>;
}

/// OS-free in-memory sink used by unit tests and Dry-Run/WASM previews.
#[derive(Debug, Default)]
pub struct MemoryChunkSink {
    pub dirs: BTreeSet<String>,
    pub files: BTreeMap<String, (u32, Vec<u8>)>,
    pub symlinks: BTreeMap<String, String>,
}

impl ChunkSink for MemoryChunkSink {
    fn write_dir(&mut self, rel_path: &str, _mode: u32) -> Result<(), ChunkError> {
        let safe = validate_safe_chunk_path(rel_path)?;
        self.dirs.insert(safe);
        Ok(())
    }

    fn write_file(&mut self, rel_path: &str, mode: u32, data: &[u8]) -> Result<(), ChunkError> {
        let safe = validate_safe_chunk_path(rel_path)?;
        self.files.insert(safe, (mode, data.to_vec()));
        Ok(())
    }

    fn write_symlink(&mut self, rel_path: &str, target: &str) -> Result<(), ChunkError> {
        let safe = validate_safe_chunk_path(rel_path)?;
        validate_safe_symlink_target(&safe, target)?;
        self.symlinks.insert(safe, target.to_string());
        Ok(())
    }
}

/// Verify Ed25519 signature over raw `catalog.toml` bytes BEFORE parsing and validate invariants.
pub fn verify_and_parse_catalog(
    catalog_bytes: &[u8],
    pubkey_hex: &str,
    sig_hex: &str,
) -> Result<ChunkCatalog, ChunkError> {
    verify_ed25519(catalog_bytes, pubkey_hex, sig_hex)?;
    let text = std::str::from_utf8(catalog_bytes)
        .map_err(|_| ChunkError::InvalidCatalog("catalog is not valid UTF-8".into()))?;
    let catalog: ChunkCatalog = toml::from_str(text)?;
    if catalog.schema_version != 1 {
        return Err(ChunkError::InvalidCatalog(format!(
            "unsupported catalog schema_version {} (expected 1)",
            catalog.schema_version
        )));
    }
    let mut seen_ids = BTreeSet::new();
    for entry in &catalog.chunks {
        if entry.id.trim().is_empty() || !seen_ids.insert(entry.id.clone()) {
            return Err(ChunkError::InvalidCatalog(format!(
                "duplicate or empty chunk id '{}'",
                entry.id
            )));
        }
        validate_safe_chunk_path(&entry.filename)?;
        let sha = entry.sha256.trim();
        if sha.len() != 64 || !sha.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(ChunkError::InvalidCatalog(format!(
                "invalid SHA-256 hex for chunk '{}'",
                entry.id
            )));
        }
    }
    Ok(catalog)
}

/// Detect chunk compression format from magic header bytes.
pub fn detect_compression(bytes: &[u8]) -> ChunkCompression {
    if bytes.len() >= 4 && bytes[0..4] == [0x28, 0xB5, 0x2F, 0xFD] {
        ChunkCompression::Zstd
    } else if bytes.len() >= 4 && bytes[0..4] == [0x04, 0x22, 0x4D, 0x18] {
        ChunkCompression::Lz4
    } else if bytes.len() >= 2 && bytes[0..2] == [0x1F, 0x8B] {
        ChunkCompression::Gzip
    } else {
        ChunkCompression::RawTar
    }
}

/// Strict Zip-Slip / Path-Traversal guard for chunk archive members.
pub fn validate_safe_chunk_path(raw: &str) -> Result<String, ChunkError> {
    if raw.is_empty() {
        return Err(ChunkError::UnsafePath("empty path".into()));
    }
    let normalized = raw.trim_end_matches('/');
    if normalized.is_empty()
        || normalized.starts_with('/')
        || normalized.contains('\\')
        || normalized.contains('\0')
        || normalized.contains(':')
        || normalized.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err(ChunkError::UnsafePath(raw.to_string()));
    }
    let mut parts = Vec::new();
    for seg in normalized.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return Err(ChunkError::UnsafePath(raw.to_string()));
        }
        parts.push(seg);
    }
    if parts.is_empty() {
        return Err(ChunkError::UnsafePath(raw.to_string()));
    }
    Ok(parts.join("/"))
}

/// Ensure a symlink target stays relative and cannot escape the extraction root.
pub fn validate_safe_symlink_target(link_rel_path: &str, target: &str) -> Result<(), ChunkError> {
    if target.is_empty()
        || target.starts_with('/')
        || target.starts_with('\\')
        || target.contains('\0')
        || target.contains(':')
    {
        return Err(ChunkError::UnsafePath(format!(
            "forbidden symlink target '{target}' for '{link_rel_path}'"
        )));
    }
    // Simulate directory depth starting from parent of `link_rel_path`
    let mut depth: isize = link_rel_path.split('/').count().saturating_sub(1) as isize;
    for seg in target.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            depth -= 1;
            if depth < 0 {
                return Err(ChunkError::UnsafePath(format!(
                    "symlink escape '{target}' from '{link_rel_path}'"
                )));
            }
        } else {
            depth += 1;
        }
    }
    Ok(())
}

/// Verify SHA-256 of `chunk_bytes` BEFORE decompressing, then stream-extract tar members into `sink`.
pub fn verify_and_extract_chunk(
    chunk_bytes: &[u8],
    expected_sha256: &str,
    compression: ChunkCompression,
    sink: &mut dyn ChunkSink,
) -> Result<ChunkExtractReport, ChunkError> {
    verify_sha256(chunk_bytes, expected_sha256)?;
    let actual_algo = match compression {
        ChunkCompression::Auto => detect_compression(chunk_bytes),
        other => other,
    };
    let cursor = Cursor::new(chunk_bytes);
    let mut report = match actual_algo {
        ChunkCompression::Zstd => {
            let mut dec = StreamingDecoder::new(cursor)
                .map_err(|e| ChunkError::Archive(format!("zstd header error: {e}")))?;
            extract_tar_stream(&mut dec, sink)?
        }
        ChunkCompression::Lz4 => {
            let mut dec = FrameDecoder::new(cursor);
            extract_tar_stream(&mut dec, sink)?
        }
        ChunkCompression::Gzip => {
            let mut dec = GzDecoder::new(cursor);
            extract_tar_stream(&mut dec, sink)?
        }
        ChunkCompression::RawTar | ChunkCompression::Auto => {
            let mut raw = cursor;
            extract_tar_stream(&mut raw, sink)?
        }
    };
    report.sha256 = expected_sha256.trim().to_ascii_lowercase();
    report.compression = actual_algo;
    Ok(report)
}

fn cstr_trim(field: &[u8]) -> &str {
    let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    std::str::from_utf8(&field[..end]).unwrap_or("").trim()
}

fn parse_octal(field: &[u8]) -> Result<u64, ChunkError> {
    let s = cstr_trim(field);
    if s.is_empty() {
        return Ok(0);
    }
    u64::from_str_radix(s, 8)
        .map_err(|_| ChunkError::Archive(format!("invalid octal field '{s}' in tar header")))
}

fn read_exact_or_eof(reader: &mut dyn Read, buf: &mut [u8]) -> Result<bool, ChunkError> {
    let mut filled = 0usize;
    while filled < buf.len() {
        let n = reader.read(&mut buf[filled..])?;
        if n == 0 {
            if filled == 0 {
                return Ok(false);
            }
            return Err(ChunkError::Archive("truncated tar block".into()));
        }
        filled += n;
    }
    Ok(true)
}

fn read_payload_exact(reader: &mut dyn Read, size: u64) -> Result<Vec<u8>, ChunkError> {
    let mut out = Vec::with_capacity((size as usize).min(STREAM_BUF_LEN));
    let mut remaining = size;
    let mut buf = [0u8; STREAM_BUF_LEN];
    while remaining > 0 {
        let want = (remaining as usize).min(buf.len());
        let n = reader.read(&mut buf[..want])?;
        if n == 0 {
            return Err(ChunkError::Archive("unexpected EOF in tar entry".into()));
        }
        out.extend_from_slice(&buf[..n]);
        remaining -= n as u64;
    }
    // Skip 512-byte padding
    let pad = (TAR_BLOCK - (size as usize % TAR_BLOCK)) % TAR_BLOCK;
    if pad > 0 {
        let mut pbuf = [0u8; TAR_BLOCK];
        let mut left = pad;
        while left > 0 {
            let n = reader.read(&mut pbuf[..left])?;
            if n == 0 {
                return Err(ChunkError::Archive("unexpected EOF in tar padding".into()));
            }
            left -= n;
        }
    }
    Ok(out)
}

fn parse_pax_records(data: &[u8]) -> (Option<String>, Option<String>) {
    let mut path_override = None;
    let mut link_override = None;
    let mut pos = 0usize;
    while pos < data.len() {
        let Some(sp) = data[pos..].iter().position(|&b| b == b' ') else {
            break;
        };
        let len_str = std::str::from_utf8(&data[pos..pos + sp]).unwrap_or("");
        let Ok(rec_len) = len_str.parse::<usize>() else {
            break;
        };
        if rec_len == 0 || pos + rec_len > data.len() {
            break;
        }
        let body = &data[pos + sp + 1..pos + rec_len];
        let body = body.strip_suffix(b"\n").unwrap_or(body);
        if let Ok(kv) = std::str::from_utf8(body)
            && let Some((k, v)) = kv.split_once('=')
        {
            match k {
                "path" => path_override = Some(v.to_string()),
                "linkpath" => link_override = Some(v.to_string()),
                _ => {}
            }
        }
        pos += rec_len;
    }
    (path_override, link_override)
}

/// Stream-parse a POSIX USTAR / PAX / GNU longname tar stream into `sink`.
pub fn extract_tar_stream(
    reader: &mut dyn Read,
    sink: &mut dyn ChunkSink,
) -> Result<ChunkExtractReport, ChunkError> {
    let mut hdr = [0u8; TAR_BLOCK];
    let mut dirs_created = 0usize;
    let mut files_extracted = 0usize;
    let mut symlinks_created = 0usize;
    let mut bytes_extracted = 0u64;
    let mut extracted_paths = Vec::new();

    let mut pax_path: Option<String> = None;
    let mut pax_link: Option<String> = None;
    let mut gnu_long_name: Option<String> = None;
    let mut gnu_long_link: Option<String> = None;

    while read_exact_or_eof(reader, &mut hdr)? {
        if hdr.iter().all(|&b| b == 0) {
            break;
        }
        let typeflag = hdr[156];
        let mode = parse_octal(&hdr[100..108])? as u32;
        let size = parse_octal(&hdr[124..136])?;

        match typeflag {
            b'x' => {
                if size > MAX_META_BYTES as u64 {
                    return Err(ChunkError::Archive("PAX header too large".into()));
                }
                let data = read_payload_exact(reader, size)?;
                let (p, l) = parse_pax_records(&data);
                if p.is_some() {
                    pax_path = p;
                }
                if l.is_some() {
                    pax_link = l;
                }
                continue;
            }
            b'L' => {
                if size > MAX_META_BYTES as u64 {
                    return Err(ChunkError::Archive("GNU longname too large".into()));
                }
                let data = read_payload_exact(reader, size)?;
                gnu_long_name = Some(cstr_trim(&data).to_string());
                continue;
            }
            b'K' => {
                if size > MAX_META_BYTES as u64 {
                    return Err(ChunkError::Archive("GNU longlink too large".into()));
                }
                let data = read_payload_exact(reader, size)?;
                gnu_long_link = Some(cstr_trim(&data).to_string());
                continue;
            }
            b'g' => {
                // Global PAX header — discard safely
                if size <= MAX_META_BYTES as u64 {
                    let _ = read_payload_exact(reader, size)?;
                }
                continue;
            }
            _ => {}
        }

        let name_field = cstr_trim(&hdr[0..100]);
        let prefix_field = cstr_trim(&hdr[345..500]);
        let raw_name = if let Some(p) = pax_path.take() {
            p
        } else if let Some(p) = gnu_long_name.take() {
            p
        } else if !prefix_field.is_empty() {
            format!("{prefix_field}/{name_field}")
        } else {
            name_field.to_string()
        };

        let raw_link = pax_link
            .take()
            .or_else(|| gnu_long_link.take())
            .unwrap_or_else(|| cstr_trim(&hdr[157..257]).to_string());

        let safe_path = validate_safe_chunk_path(&raw_name)?;

        match typeflag {
            b'5' => {
                let _ = read_payload_exact(reader, size)?;
                sink.write_dir(&safe_path, if mode == 0 { 0o755 } else { mode })?;
                dirs_created += 1;
            }
            b'2' => {
                let _ = read_payload_exact(reader, size)?;
                validate_safe_symlink_target(&safe_path, &raw_link)?;
                sink.write_symlink(&safe_path, &raw_link)?;
                symlinks_created += 1;
                extracted_paths.push(safe_path);
            }
            0 | b'0' => {
                let data = read_payload_exact(reader, size)?;
                sink.write_file(&safe_path, if mode == 0 { 0o644 } else { mode }, &data)?;
                files_extracted += 1;
                bytes_extracted = bytes_extracted.saturating_add(size);
                extracted_paths.push(safe_path);
            }
            _ => {
                // Skip non-regular metadata entries (FIFOs, device nodes, hardlinks) safely
                let _ = read_payload_exact(reader, size)?;
            }
        }
    }

    Ok(ChunkExtractReport {
        sha256: String::new(),
        compression: ChunkCompression::RawTar,
        dirs_created,
        files_extracted,
        symlinks_created,
        bytes_extracted,
        extracted_paths,
    })
}

fn write_octal(field: &mut [u8], value: u64) {
    let width = field.len() - 1;
    let formatted = format!("{value:0width$o}");
    let bytes = formatted.as_bytes();
    let copy_len = bytes.len().min(width);
    let start = bytes.len() - copy_len;
    field[..copy_len].copy_from_slice(&bytes[start..]);
    field[width] = 0;
}

fn encode_ustar_header(
    name: &str,
    size: u64,
    mode: u32,
    typeflag: u8,
    linkname: &str,
) -> Result<[u8; TAR_BLOCK], ChunkError> {
    let mut hdr = [0u8; TAR_BLOCK];
    let (prefix, short_name) = if name.len() <= 100 {
        ("", name)
    } else {
        let mut split_at = None;
        for (idx, ch) in name.char_indices() {
            if ch == '/' && idx <= 155 && name.len() - idx - 1 <= 100 {
                split_at = Some(idx);
            }
        }
        let Some(i) = split_at else {
            return Err(ChunkError::Archive(format!(
                "path too long for ustar: {name}"
            )));
        };
        (&name[..i], &name[i + 1..])
    };
    hdr[..short_name.len()].copy_from_slice(short_name.as_bytes());
    write_octal(&mut hdr[100..108], u64::from(mode & 0o7777));
    write_octal(&mut hdr[108..116], 0);
    write_octal(&mut hdr[116..124], 0);
    write_octal(&mut hdr[124..136], size);
    write_octal(&mut hdr[136..148], 0);
    hdr[148..156].fill(b' ');
    hdr[156] = typeflag;
    if !linkname.is_empty() {
        let lb = linkname.as_bytes();
        let l = lb.len().min(100);
        hdr[157..157 + l].copy_from_slice(&lb[..l]);
    }
    hdr[257..263].copy_from_slice(b"ustar\0");
    hdr[263..265].copy_from_slice(b"00");
    if !prefix.is_empty() {
        hdr[345..345 + prefix.len()].copy_from_slice(prefix.as_bytes());
    }
    let chksum: u32 = hdr.iter().map(|&b| u32::from(b)).sum();
    let ck_str = format!("{chksum:06o}\0 ");
    hdr[148..156].copy_from_slice(ck_str.as_bytes());
    Ok(hdr)
}

/// Build an uncompressed POSIX USTAR archive from `(rel_path, mode, bytes)` entries.
pub fn build_tar_bytes(entries: &[(&str, u32, &[u8])]) -> Result<Vec<u8>, ChunkError> {
    let mut out = Vec::new();
    for (rel_path, mode, data) in entries {
        let hdr = encode_ustar_header(rel_path, data.len() as u64, *mode, b'0', "")?;
        out.extend_from_slice(&hdr);
        out.extend_from_slice(data);
        let pad = (TAR_BLOCK - (data.len() % TAR_BLOCK)) % TAR_BLOCK;
        if pad > 0 {
            out.resize(out.len() + pad, 0);
        }
    }
    out.resize(out.len() + TAR_BLOCK * 2, 0);
    Ok(out)
}

/// Build a Pure-Rust `.tar.lz4` chunk and return `(lz4_bytes, sha256_hex)`.
pub fn build_tar_lz4_chunk(
    entries: &[(&str, u32, &[u8])],
) -> Result<(Vec<u8>, String), ChunkError> {
    let tar = build_tar_bytes(entries)?;
    let mut enc = FrameEncoder::new(Vec::new());
    enc.write_all(&tar)?;
    let compressed = enc
        .finish()
        .map_err(|e| ChunkError::Archive(format!("lz4 finish error: {e}")))?;
    let hash = sha256_hex(&compressed);
    Ok((compressed, hash))
}

/// Helper to test filesystem sink safety directly.
pub fn write_chunk_to_dir(
    root: &Path,
    chunk_bytes: &[u8],
    expected_sha256: &str,
    compression: ChunkCompression,
) -> Result<ChunkExtractReport, ChunkError> {
    struct FsSink<'a>(&'a Path);
    impl ChunkSink for FsSink<'_> {
        fn write_dir(&mut self, rel_path: &str, mode: u32) -> Result<(), ChunkError> {
            let safe = validate_safe_chunk_path(rel_path)?;
            let dst = self.0.join(&safe);
            std::fs::create_dir_all(&dst)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(&dst, std::fs::Permissions::from_mode(mode));
            }
            let _ = mode;
            Ok(())
        }
        fn write_file(&mut self, rel_path: &str, mode: u32, data: &[u8]) -> Result<(), ChunkError> {
            let safe = validate_safe_chunk_path(rel_path)?;
            let dst = self.0.join(&safe);
            if let Some(parent) = dst.parent() {
                std::fs::create_dir_all(parent)?;
            }
            std::fs::write(&dst, data)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(&dst, std::fs::Permissions::from_mode(mode));
            }
            let _ = mode;
            Ok(())
        }
        fn write_symlink(&mut self, rel_path: &str, target: &str) -> Result<(), ChunkError> {
            let safe = validate_safe_chunk_path(rel_path)?;
            validate_safe_symlink_target(&safe, target)?;
            let dst = self.0.join(&safe);
            if let Some(parent) = dst.parent() {
                std::fs::create_dir_all(parent)?;
            }
            #[cfg(unix)]
            {
                let _ = std::fs::remove_file(&dst);
                std::os::unix::fs::symlink(target, &dst)?;
            }
            Ok(())
        }
    }
    let mut sink = FsSink(root);
    verify_and_extract_chunk(chunk_bytes, expected_sha256, compression, &mut sink)
}

/// Fetch raw bytes over strict HTTPS using Pure-Rust `rustls` + `rustls-rustcrypto`.
/// Tries primary URL and fallback mirrors in order; refuses non-HTTPS URLs and redirects.
#[cfg(feature = "net")]
pub fn fetch_https_bytes(
    urls: &[String],
    timeout_secs: u64,
    mut on_progress: impl FnMut(u64, Option<u64>),
) -> Result<Vec<u8>, ChunkError> {
    use std::sync::{Arc, OnceLock};
    use std::time::Duration;
    use ureq::ResponseExt;

    static CRYPTO_INIT: OnceLock<()> = OnceLock::new();
    CRYPTO_INIT.get_or_init(|| {
        let _ = rustls::crypto::CryptoProvider::install_default(rustls_rustcrypto::provider());
    });

    if urls.is_empty() {
        return Err(ChunkError::Network("no HTTPS URLs provided".into()));
    }

    let provider = Arc::new(rustls_rustcrypto::provider());
    let tls_config = ureq::tls::TlsConfig::builder()
        .provider(ureq::tls::TlsProvider::Rustls)
        .unversioned_rustls_crypto_provider(provider)
        .root_certs(ureq::tls::RootCerts::WebPki)
        .build();
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(timeout_secs.max(5))))
        .http_status_as_error(false)
        .max_redirects(8)
        .tls_config(tls_config)
        .build()
        .into();

    let mut last_err = String::new();
    for url in urls {
        if !url.starts_with("https://") {
            last_err = format!("refusing non-HTTPS URL: {url}");
            continue;
        }
        let mut resp = match agent
            .get(url)
            .header("User-Agent", "AURA-Installer/0.1 (Pure-Rust; rustls)")
            .call()
        {
            Ok(r) => r,
            Err(e) => {
                last_err = format!("HTTPS GET {url} failed: {e}");
                continue;
            }
        };
        let status = resp.status().as_u16();
        let final_uri = resp.get_uri().to_string();
        if !final_uri.starts_with("https://") {
            last_err = format!("refusing insecure redirect target: {final_uri}");
            continue;
        }
        if !(200..300).contains(&status) {
            last_err = format!("HTTP {status} from {url}");
            continue;
        }
        let content_len = resp
            .headers()
            .get("content-length")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<u64>().ok());

        let mut reader = resp.body_mut().as_reader();
        let mut out = Vec::with_capacity(content_len.unwrap_or(0).min(16 * 1024 * 1024) as usize);
        let mut buf = [0u8; STREAM_BUF_LEN];
        let mut read_failed = false;
        loop {
            match reader.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    out.extend_from_slice(&buf[..n]);
                    on_progress(out.len() as u64, content_len);
                }
                Err(e) => {
                    last_err = format!("read error from {url}: {e}");
                    read_failed = true;
                    break;
                }
            }
        }
        if !read_failed {
            return Ok(out);
        }
    }
    Err(ChunkError::Network(last_err))
}

/// Download a signed chunk over strict HTTPS using Pure-Rust `rustls` + `rustls-rustcrypto`.
/// Tries primary URL and fallback mirrors in order and verifies SHA-256 before returning bytes.
#[cfg(feature = "net")]
pub fn download_verified_chunk(
    urls: &[String],
    expected_sha256: &str,
    timeout_secs: u64,
    on_progress: impl FnMut(u64, Option<u64>),
) -> Result<Vec<u8>, ChunkError> {
    let out = fetch_https_bytes(urls, timeout_secs, on_progress)?;
    verify_sha256(&out, expected_sha256)?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::verify::sign_ed25519;

    #[test]
    fn verifies_ed25519_signed_catalog_and_rejects_tampering() {
        let seed = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
        let toml = format!(
            r#"
schema_version = 1
api_level = 35
release_tag = "api35-20261220"

[[chunks]]
id = "core_gms"
filename = "core_gms.tar.lz4"
sha256 = "{}"
size_bytes = 1234
unpacked_mb = 180
"#,
            "ab".repeat(32)
        );
        let (pk, sig) = sign_ed25519(toml.as_bytes(), seed).unwrap();
        let cat = verify_and_parse_catalog(toml.as_bytes(), &pk, &sig).unwrap();
        assert_eq!(cat.api_level, 35);
        assert_eq!(cat.chunks.len(), 1);

        let tampered = toml.replace("180", "999");
        assert!(verify_and_parse_catalog(tampered.as_bytes(), &pk, &sig).is_err());
        assert!(verify_and_parse_catalog(toml.as_bytes(), &"00".repeat(32), &sig).is_err());
    }

    #[test]
    fn extracts_verified_tar_lz4_and_rejects_bad_sha256_and_zip_slip() {
        let entries = [
            (
                "product/priv-app/Demo/Demo.apk",
                0o644,
                b"DEMO_APK".as_slice(),
            ),
            (
                "product/etc/permissions/privapp-permissions-aura-demo.xml",
                0o644,
                b"<permissions/>".as_slice(),
            ),
        ];
        let (chunk, sha) = build_tar_lz4_chunk(&entries).unwrap();
        assert_eq!(detect_compression(&chunk), ChunkCompression::Lz4);

        let mut sink = MemoryChunkSink::default();
        let rep =
            verify_and_extract_chunk(&chunk, &sha, ChunkCompression::Auto, &mut sink).unwrap();
        assert_eq!(rep.files_extracted, 2);
        assert_eq!(rep.compression, ChunkCompression::Lz4);
        assert_eq!(
            sink.files
                .get("product/priv-app/Demo/Demo.apk")
                .map(|(_, d)| d.as_slice()),
            Some(b"DEMO_APK".as_slice())
        );

        // Corrupt 1 byte -> rejected BEFORE decompression
        let mut bad = chunk.clone();
        if let Some(last) = bad.last_mut() {
            *last ^= 0xFF;
        }
        assert!(matches!(
            verify_and_extract_chunk(
                &bad,
                &sha,
                ChunkCompression::Auto,
                &mut MemoryChunkSink::default()
            ),
            Err(ChunkError::Verify(_))
        ));

        // Path traversal / Zip-Slip rejected
        let evil_tar = build_tar_bytes(&[("../etc/passwd", 0o644, b"root")]).unwrap();
        let evil_sha = sha256_hex(&evil_tar);
        assert!(matches!(
            verify_and_extract_chunk(
                &evil_tar,
                &evil_sha,
                ChunkCompression::RawTar,
                &mut MemoryChunkSink::default()
            ),
            Err(ChunkError::UnsafePath(_))
        ));

        // Symlink escape rejected
        assert!(validate_safe_symlink_target("product/lib/foo.so", "../../../etc/passwd").is_err());
        assert!(validate_safe_symlink_target("product/lib/foo.so", "/system/bin/sh").is_err());
        assert!(validate_safe_symlink_target("product/lib/foo.so", "../lib64/foo.so").is_ok());
    }
}
