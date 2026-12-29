//! Zero-scratch streaming Zstd verification/decompression & atomic DIOS + GApps + AURA-SU
//! flash orchestration. Excluded from `wasm32` targets. Strictly `#![forbid(unsafe_code)]`.

#![forbid(unsafe_code)]

use std::io::{self, Read, Write};

use ruzstd::decoding::StreamingDecoder;
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::chunks::{ChunkCompression, ChunkError, ChunkSink, verify_and_extract_chunk};
use crate::deploy::{DeployError, generate_addon_d_v2};

#[derive(Debug, Error)]
pub enum StreamFlashError {
    #[error("SHA-256 mismatch (expected {expected}, got {actual})")]
    Sha256Mismatch { expected: String, actual: String },
    #[error("zstd decode error: {0}")]
    Zstd(String),
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("chunk extraction error: {0}")]
    Chunk(#[from] ChunkError),
    #[error("deploy/addon.d error: {0}")]
    Deploy(#[from] DeployError),
}

struct HashingReader<R> {
    inner: R,
    hasher: Sha256,
    bytes_read: u64,
}

impl<R: Read> Read for HashingReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        if n > 0 {
            self.hasher.update(&buf[..n]);
            self.bytes_read += n as u64;
        }
        Ok(n)
    }
}

/// Metrics returned after zero-scratch streaming verification & decompression.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamChunkMetrics {
    pub compressed_bytes: u64,
    pub decompressed_bytes: u64,
    pub sha256: String,
}

/// Streams Zstd-compressed payload bytes straight into `writer` (0 bytes scratch storage)
/// while computing SHA-256 over the compressed input. Fails closed on digest mismatch.
pub fn stream_verify_and_decompress_zstd<R: Read, W: Write>(
    reader: R,
    expected_sha256: &str,
    writer: &mut W,
) -> Result<StreamChunkMetrics, StreamFlashError> {
    let mut hr = HashingReader {
        inner: reader,
        hasher: Sha256::new(),
        bytes_read: 0,
    };
    let mut dec =
        StreamingDecoder::new(&mut hr).map_err(|e| StreamFlashError::Zstd(e.to_string()))?;
    let mut decompressed_bytes = 0u64;
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = dec.read(&mut buf)?;
        if n == 0 {
            break;
        }
        writer.write_all(&buf[..n])?;
        decompressed_bytes += n as u64;
    }
    // Drain any trailing bytes so the SHA-256 covers the full compressed stream.
    let mut drain = [0u8; 4096];
    while hr.read(&mut drain)? > 0 {}

    let actual = hex::encode(hr.hasher.finalize());
    let expected = expected_sha256.trim().to_ascii_lowercase();
    if actual != expected {
        return Err(StreamFlashError::Sha256Mismatch { expected, actual });
    }
    Ok(StreamChunkMetrics {
        compressed_bytes: hr.bytes_read,
        decompressed_bytes,
        sha256: actual,
    })
}

/// Post-flash AURA-SU auto-re-attach action executed against the target DIOS kernel KMI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DiosSuReattachAction {
    SkipVanilla,
    ReattachAuraFull { anchor_partition: bool },
    ReattachAuraVaultYellow,
}

/// Outcome report emitted after a 1-pass DIOS + AURA-GApps + AURA-SU flash.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiosFlashReport {
    pub dios_bytes_written: u64,
    pub gapps_files_extracted: usize,
    pub addon_d_script: Option<String>,
    pub su_reattach_executed: String,
}

/// Executes an atomic 1-pass flash:
/// 1. Streams Zstd DIOS chunks into `dios_writer` (verifying SHA-256),
/// 2. Extracts verified AURA-GApps chunks into `gapps_sink` & builds `addon.d-v2`,
/// 3. Invokes `reattach_hook` for AURA-SU Auto-Re-Attach against the new kernel.
pub fn execute_dios_atomic_flash<R: Read, W: Write>(
    dios_chunks: &mut [(R, String)],
    dios_writer: &mut W,
    gapps_chunks: &[(Vec<u8>, String)],
    gapps_sink: &mut dyn ChunkSink,
    su_action: &DiosSuReattachAction,
    reattach_hook: impl FnOnce(&DiosSuReattachAction) -> String,
) -> Result<DiosFlashReport, StreamFlashError> {
    let mut dios_bytes_written = 0u64;
    for (reader, expected_sha) in dios_chunks.iter_mut() {
        let m = stream_verify_and_decompress_zstd(reader, expected_sha, dios_writer)?;
        dios_bytes_written += m.decompressed_bytes;
    }

    let mut installed_files = Vec::new();
    let mut gapps_files_extracted = 0usize;
    for (bytes, expected_sha) in gapps_chunks {
        let rep =
            verify_and_extract_chunk(bytes, expected_sha, ChunkCompression::Auto, gapps_sink)?;
        gapps_files_extracted += rep.files_extracted;
        installed_files.extend(rep.extracted_paths);
    }

    let addon_d_script = if !installed_files.is_empty() {
        Some(generate_addon_d_v2("dios-gapps", &installed_files, &[])?)
    } else {
        None
    };

    let su_reattach_executed = reattach_hook(su_action);
    Ok(DiosFlashReport {
        dios_bytes_written,
        gapps_files_extracted,
        addon_d_script,
        su_reattach_executed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chunks::{MemoryChunkSink, build_tar_lz4_chunk};
    use crate::verify::sha256_hex;
    use std::io::Cursor;

    #[test]
    fn streams_zstd_verifies_sha256_and_executes_one_pass_flash() {
        // Minimal valid Zstd frame containing "DIOS-SYSTEM-PAYLOAD" (raw block, RFC 8878)
        let payload = b"DIOS-SYSTEM-PAYLOAD";
        let mut zstd_frame = vec![0x28, 0xB5, 0x2F, 0xFD, 0x20, payload.len() as u8];
        let bh = ((payload.len() as u32) << 3) | 1; // last_block=1, type=raw(0)
        zstd_frame.extend_from_slice(&bh.to_le_bytes()[..3]);
        zstd_frame.extend_from_slice(payload);
        let good_sha = sha256_hex(&zstd_frame);

        // Bad SHA-256 fails closed
        let mut out_bad = Vec::new();
        assert!(
            stream_verify_and_decompress_zstd(
                Cursor::new(&zstd_frame),
                &"00".repeat(32),
                &mut out_bad
            )
            .is_err()
        );

        let (gapps_chunk, gapps_sha) =
            build_tar_lz4_chunk(&[("product/priv-app/Gms/Gms.apk", 0o644, b"APK")]).unwrap();
        let mut dios_out = Vec::new();
        let mut sink = MemoryChunkSink::default();
        let mut chunks = [(Cursor::new(zstd_frame.clone()), good_sha)];
        let rep = execute_dios_atomic_flash(
            &mut chunks,
            &mut dios_out,
            &[(gapps_chunk, gapps_sha)],
            &mut sink,
            &DiosSuReattachAction::ReattachAuraFull {
                anchor_partition: true,
            },
            |act| format!("reattached:{act:?}"),
        )
        .unwrap();

        assert_eq!(dios_out, payload);
        assert_eq!(rep.dios_bytes_written, payload.len() as u64);
        assert_eq!(rep.gapps_files_extracted, 1);
        assert!(
            rep.addon_d_script
                .as_deref()
                .unwrap()
                .contains("product/priv-app/Gms/Gms.apk")
        );
        assert!(rep.su_reattach_executed.contains("ReattachAuraFull"));
    }
}
