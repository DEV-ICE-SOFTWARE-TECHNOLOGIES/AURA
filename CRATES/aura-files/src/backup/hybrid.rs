//! Zero-scratch POSIX `ustar` tar + `lz4_flex`/`flate2` hybrid streaming engine.
//!
//! Produces a `Read` stream directly in bounded RAM (0 bytes local disk scratch),
//! computing live MD5 (for Google Drive `md5Checksum`), SHA-256, and per-member SHA-256.
//! Extraction enforces strict Path-Traversal / Zip-Slip rejection on every member.

#![forbid(unsafe_code)]

use std::io::{self, Cursor, Read, Write};

use aura_su::ZeroizingSecret;
use flate2::Compression;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use md5::Md5;
use sha2::{Digest, Sha256};

use crate::backup::crypto::decrypt_stream_chunked;
use crate::backup::manifest::ManifestBundleMember;
use crate::backup::planner::CompressionAlgo;

const TAR_BLOCK: usize = 512;

/// Strict Path-Traversal / Zip-Slip validator for backup entries and restore destinations.
pub fn validate_safe_rel_path(raw: &str) -> Result<String, String> {
    if raw.is_empty() {
        return Err("empty relative path rejected".into());
    }
    if raw.starts_with('/') || raw.contains('\\') || raw.contains('\0') {
        return Err(format!("unsafe path rejected: '{raw}'"));
    }
    if raw.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(format!("control character in path rejected: '{raw}'"));
    }
    if raw.contains(':') {
        return Err(format!(
            "drive/scheme colon in relative path rejected: '{raw}'"
        ));
    }
    let mut parts = Vec::new();
    for seg in raw.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return Err(format!("path traversal ('..') rejected: '{raw}'"));
        }
        parts.push(seg);
    }
    if parts.is_empty() {
        return Err(format!("path resolves to empty root: '{raw}'"));
    }
    Ok(parts.join("/"))
}

pub struct BundleInputItem {
    pub rel_path: String,
    pub size_bytes: u64,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub selinux_context: Option<String>,
    pub reader: Box<dyn Read>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BundleStreamResult {
    pub compressed_bytes: u64,
    pub md5_hex: String,
    pub sha256_hex: String,
    pub members: Vec<ManifestBundleMember>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtractedMember {
    pub rel_path: String,
    pub size_bytes: u64,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub sha256_hex: String,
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
    rel_path: &str,
    size_bytes: u64,
    mode: u32,
    uid: u32,
    gid: u32,
) -> Result<[u8; TAR_BLOCK], String> {
    let safe = validate_safe_rel_path(rel_path)?;
    let (prefix, name) = if safe.len() <= 100 {
        ("", safe.as_str())
    } else {
        // Split at a '/' boundary so name <= 100 and prefix <= 155.
        let mut split_idx = None;
        for (idx, ch) in safe.char_indices() {
            if ch == '/' && idx <= 155 && safe.len() - idx - 1 <= 100 {
                split_idx = Some(idx);
            }
        }
        let Some(i) = split_idx else {
            return Err(format!("tar path too long for POSIX ustar: '{safe}'"));
        };
        (&safe[..i], &safe[i + 1..])
    };

    let mut hdr = [0u8; TAR_BLOCK];
    hdr[..name.len()].copy_from_slice(name.as_bytes());
    write_octal(&mut hdr[100..108], u64::from(mode & 0o7777));
    write_octal(&mut hdr[108..116], u64::from(uid));
    write_octal(&mut hdr[116..124], u64::from(gid));
    write_octal(&mut hdr[124..136], size_bytes);
    write_octal(&mut hdr[136..148], 0); // deterministic mtime
    hdr[148..156].fill(b' ');
    hdr[156] = b'0'; // regular file
    hdr[257..263].copy_from_slice(b"ustar\0");
    hdr[263..265].copy_from_slice(b"00");
    if !prefix.is_empty() {
        hdr[345..345 + prefix.len()].copy_from_slice(prefix.as_bytes());
    }
    let chksum: u32 = hdr.iter().map(|&b| u32::from(b)).sum();
    let chk_str = format!("{chksum:06o}\0 ");
    hdr[148..156].copy_from_slice(chk_str.as_bytes());
    Ok(hdr)
}

fn parse_octal(field: &[u8]) -> Result<u64, String> {
    let trimmed = field
        .iter()
        .take_while(|&&b| b != 0)
        .copied()
        .collect::<Vec<u8>>();
    let s = std::str::from_utf8(&trimmed)
        .map_err(|_| "invalid UTF-8 in tar octal field".to_string())?
        .trim();
    if s.is_empty() {
        return Ok(0);
    }
    u64::from_str_radix(s, 8).map_err(|e| format!("invalid tar octal '{s}': {e}"))
}

enum CompressorSink {
    Lz4(Option<lz4_flex::frame::FrameEncoder<Vec<u8>>>),
    Gzip(Option<GzEncoder<Vec<u8>>>),
}

impl CompressorSink {
    fn new(algo: CompressionAlgo) -> Self {
        match algo {
            CompressionAlgo::Lz4 => Self::Lz4(Some(lz4_flex::frame::FrameEncoder::new(Vec::new()))),
            CompressionAlgo::Gzip => {
                Self::Gzip(Some(GzEncoder::new(Vec::new(), Compression::fast())))
            }
        }
    }

    fn write_all(&mut self, data: &[u8]) -> io::Result<()> {
        match self {
            Self::Lz4(Some(enc)) => enc.write_all(data),
            Self::Gzip(Some(enc)) => enc.write_all(data),
            _ => Ok(()),
        }
    }

    fn drain_available(&mut self) -> Vec<u8> {
        match self {
            Self::Lz4(Some(enc)) => std::mem::take(enc.get_mut()),
            Self::Gzip(Some(enc)) => std::mem::take(enc.get_mut()),
            _ => Vec::new(),
        }
    }

    fn finish(&mut self) -> io::Result<Vec<u8>> {
        match self {
            Self::Lz4(opt) => {
                if let Some(enc) = opt.take() {
                    enc.finish().map_err(io::Error::other)
                } else {
                    Ok(Vec::new())
                }
            }
            Self::Gzip(opt) => {
                if let Some(enc) = opt.take() {
                    enc.finish()
                } else {
                    Ok(Vec::new())
                }
            }
        }
    }
}

/// Zero-scratch streaming `Read` producing a POSIX `ustar` archive compressed on-the-fly
/// with `lz4_flex` (default) or `flate2` gzip, computing live MD5 + SHA-256 digests.
pub struct StreamingTarBundleReader {
    items: Vec<BundleInputItem>,
    cur_idx: usize,
    cur_header_emitted: bool,
    cur_bytes_read: u64,
    cur_sha: Sha256,
    members: Vec<ManifestBundleMember>,
    compressor: CompressorSink,
    out_buf: Vec<u8>,
    out_pos: usize,
    md5: Md5,
    sha256: Sha256,
    compressed_bytes: u64,
    eof_written: bool,
}

impl StreamingTarBundleReader {
    pub fn new(items: Vec<BundleInputItem>, algo: CompressionAlgo) -> Self {
        Self {
            items,
            cur_idx: 0,
            cur_header_emitted: false,
            cur_bytes_read: 0,
            cur_sha: Sha256::new(),
            members: Vec::new(),
            compressor: CompressorSink::new(algo),
            out_buf: Vec::new(),
            out_pos: 0,
            md5: Md5::new(),
            sha256: Sha256::new(),
            compressed_bytes: 0,
            eof_written: false,
        }
    }

    fn pump(&mut self) -> io::Result<()> {
        while self.out_pos >= self.out_buf.len() {
            if self.eof_written {
                return Ok(());
            }
            if self.cur_idx >= self.items.len() {
                self.compressor.write_all(&[0u8; TAR_BLOCK * 2])?;
                let tail = self.compressor.finish()?;
                self.out_buf = tail;
                self.out_pos = 0;
                self.eof_written = true;
                return Ok(());
            }

            if !self.cur_header_emitted {
                let item = &self.items[self.cur_idx];
                let hdr = encode_ustar_header(
                    &item.rel_path,
                    item.size_bytes,
                    item.mode,
                    item.uid,
                    item.gid,
                )
                .map_err(io::Error::other)?;
                self.compressor.write_all(&hdr)?;
                self.cur_header_emitted = true;
                self.cur_bytes_read = 0;
                self.cur_sha = Sha256::new();
            }

            let mut chunk = [0u8; 16 * 1024];
            let n = self.items[self.cur_idx].reader.read(&mut chunk)?;
            if n > 0 {
                self.compressor.write_all(&chunk[..n])?;
                self.cur_sha.update(&chunk[..n]);
                self.cur_bytes_read += n as u64;
            } else {
                // Pad to 512-byte boundary.
                let rem = (self.cur_bytes_read % TAR_BLOCK as u64) as usize;
                if rem != 0 {
                    let pad = vec![0u8; TAR_BLOCK - rem];
                    self.compressor.write_all(&pad)?;
                }
                let item = &self.items[self.cur_idx];
                let digest = hex::encode(std::mem::take(&mut self.cur_sha).finalize());
                let safe_path = validate_safe_rel_path(&item.rel_path).map_err(io::Error::other)?;
                self.members.push(ManifestBundleMember {
                    rel_path: safe_path,
                    size_bytes: self.cur_bytes_read,
                    sha256_hex: digest,
                    uid: item.uid,
                    gid: item.gid,
                    mode: item.mode,
                    selinux_context: item.selinux_context.clone(),
                });
                self.cur_idx += 1;
                self.cur_header_emitted = false;
            }

            let produced = self.compressor.drain_available();
            if !produced.is_empty() {
                self.out_buf = produced;
                self.out_pos = 0;
                return Ok(());
            }
        }
        Ok(())
    }

    pub fn finish_digests(self) -> BundleStreamResult {
        BundleStreamResult {
            compressed_bytes: self.compressed_bytes,
            md5_hex: hex::encode(self.md5.finalize()),
            sha256_hex: hex::encode(self.sha256.finalize()),
            members: self.members,
        }
    }
}

impl Read for StreamingTarBundleReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.pump()?;
        let avail = self.out_buf.len().saturating_sub(self.out_pos);
        if avail == 0 {
            return Ok(0);
        }
        let n = avail.min(buf.len());
        buf[..n].copy_from_slice(&self.out_buf[self.out_pos..self.out_pos + n]);
        self.md5.update(&buf[..n]);
        self.sha256.update(&buf[..n]);
        self.compressed_bytes += n as u64;
        self.out_pos += n;
        Ok(n)
    }
}

/// Zero-scratch streaming bundle extractor: optional decrypt -> decompress -> POSIX `ustar` untar.
/// Every member path is validated against Path-Traversal / Zip-Slip before `on_file` is called.
pub fn extract_tar_bundle_streaming<R: Read, F>(
    mut reader: R,
    compression: CompressionAlgo,
    passphrase: Option<&ZeroizingSecret>,
    mut on_file: F,
) -> Result<Vec<ExtractedMember>, String>
where
    F: FnMut(&str, u32, u32, u32, &[u8]) -> Result<(), String>,
{
    let decrypted_opt = if let Some(pw) = passphrase {
        let mut plain = Vec::new();
        decrypt_stream_chunked(&mut reader, &mut plain, pw)?;
        Some(plain)
    } else {
        None
    };

    let boxed_src: Box<dyn Read> = match decrypted_opt {
        Some(buf) => Box::new(Cursor::new(buf)),
        None => Box::new(reader),
    };

    let mut tar_reader: Box<dyn Read> = match compression {
        CompressionAlgo::Lz4 => Box::new(lz4_flex::frame::FrameDecoder::new(boxed_src)),
        CompressionAlgo::Gzip => Box::new(GzDecoder::new(boxed_src)),
    };

    let mut extracted = Vec::new();
    let mut hdr = [0u8; TAR_BLOCK];

    loop {
        match tar_reader.read_exact(&mut hdr) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => break,
            Err(e) => return Err(format!("read tar header: {e}")),
        }
        if hdr.iter().all(|&b| b == 0) {
            break;
        }
        let name_end = hdr[..100].iter().position(|&b| b == 0).unwrap_or(100);
        let name = std::str::from_utf8(&hdr[..name_end])
            .map_err(|_| "invalid UTF-8 in tar name".to_string())?;
        let prefix_end = hdr[345..500].iter().position(|&b| b == 0).unwrap_or(155);
        let prefix = std::str::from_utf8(&hdr[345..345 + prefix_end])
            .map_err(|_| "invalid UTF-8 in tar prefix".to_string())?;
        let raw_path = if prefix.is_empty() {
            name.to_string()
        } else {
            format!("{prefix}/{name}")
        };
        let safe_path = validate_safe_rel_path(&raw_path)?;

        let mode = parse_octal(&hdr[100..108])? as u32;
        let uid = parse_octal(&hdr[108..116])? as u32;
        let gid = parse_octal(&hdr[116..124])? as u32;
        let size = parse_octal(&hdr[124..136])?;

        let mut content = vec![0u8; size as usize];
        tar_reader
            .read_exact(&mut content)
            .map_err(|e| format!("read tar entry '{safe_path}': {e}"))?;

        let rem = (size % TAR_BLOCK as u64) as usize;
        if rem != 0 {
            let mut pad = vec![0u8; TAR_BLOCK - rem];
            tar_reader
                .read_exact(&mut pad)
                .map_err(|e| format!("read tar padding for '{safe_path}': {e}"))?;
        }

        let sha = hex::encode(Sha256::digest(&content));
        on_file(&safe_path, mode, uid, gid, &content)?;
        extracted.push(ExtractedMember {
            rel_path: safe_path,
            size_bytes: size,
            mode,
            uid,
            gid,
            sha256_hex: sha,
        });
    }

    Ok(extracted)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    #[test]
    fn hybrid_tar_lz4_and_gzip_roundtrip_and_block_zip_slip() {
        assert!(validate_safe_rel_path("../etc/passwd").is_err());
        assert!(validate_safe_rel_path("/system/build.prop").is_err());
        assert!(validate_safe_rel_path("a\\b\\c").is_err());
        assert_eq!(
            validate_safe_rel_path("DCIM/Camera/photo.jpg").unwrap(),
            "DCIM/Camera/photo.jpg"
        );

        for algo in [CompressionAlgo::Lz4, CompressionAlgo::Gzip] {
            let items = vec![
                BundleInputItem {
                    rel_path: "DCIM/a.txt".into(),
                    size_bytes: 11,
                    mode: 0o660,
                    uid: 1023,
                    gid: 1023,
                    selinux_context: None,
                    reader: Box::new(Cursor::new(b"hello world".to_vec())),
                },
                BundleInputItem {
                    rel_path: "Documents/sub/b.bin".into(),
                    size_bytes: 1024,
                    mode: 0o644,
                    uid: 0,
                    gid: 0,
                    selinux_context: Some("u:object_r:media_rw_data_file:s0".into()),
                    reader: Box::new(Cursor::new(vec![0xABu8; 1024])),
                },
            ];
            let mut stream = StreamingTarBundleReader::new(items, algo);
            let mut archive = Vec::new();
            stream.read_to_end(&mut archive).unwrap();
            let res = stream.finish_digests();
            assert_eq!(res.compressed_bytes, archive.len() as u64);
            assert_eq!(res.md5_hex.len(), 32);
            assert_eq!(res.sha256_hex.len(), 64);
            assert_eq!(res.members.len(), 2);

            let mut out = BTreeMap::new();
            let extracted = extract_tar_bundle_streaming(
                Cursor::new(&archive),
                algo,
                None,
                |path, _mode, _uid, _gid, data| {
                    out.insert(path.to_string(), data.to_vec());
                    Ok(())
                },
            )
            .unwrap();
            assert_eq!(extracted.len(), 2);
            assert_eq!(out["DCIM/a.txt"], b"hello world");
            assert_eq!(out["Documents/sub/b.bin"], vec![0xABu8; 1024]);
        }

        // Craft a raw malicious tar archive containing `../evil` and confirm rejection.
        let mut evil_tar = Vec::new();
        let mut hdr = [0u8; TAR_BLOCK];
        hdr[..7].copy_from_slice(b"../evil");
        write_octal(&mut hdr[100..108], 0o644);
        write_octal(&mut hdr[124..136], 3);
        hdr[148..156].fill(b' ');
        hdr[156] = b'0';
        hdr[257..263].copy_from_slice(b"ustar\0");
        hdr[263..265].copy_from_slice(b"00");
        let chk: u32 = hdr.iter().map(|&b| u32::from(b)).sum();
        hdr[148..156].copy_from_slice(format!("{chk:06o}\0 ").as_bytes());
        evil_tar.extend_from_slice(&hdr);
        let mut block = [0u8; TAR_BLOCK];
        block[..3].copy_from_slice(b"bad");
        evil_tar.extend_from_slice(&block);
        evil_tar.extend_from_slice(&[0u8; TAR_BLOCK * 2]);

        let mut enc = lz4_flex::frame::FrameEncoder::new(Vec::new());
        enc.write_all(&evil_tar).unwrap();
        let evil_lz4 = enc.finish().unwrap();

        let err = extract_tar_bundle_streaming(
            Cursor::new(&evil_lz4),
            CompressionAlgo::Lz4,
            None,
            |_, _, _, _, _| Ok(()),
        )
        .unwrap_err();
        assert!(err.contains("path traversal"), "unexpected error: {err}");
    }
}
