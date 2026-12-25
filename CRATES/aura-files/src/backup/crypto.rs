//! Pure-Rust Zero-Knowledge chunked `XChaCha20-Poly1305` (64-KiB frames) + `Argon2id`.
//!
//! Strictly `#![forbid(unsafe_code)]`, zero C dependencies, and `wasm32-unknown-unknown`-compatible.
//! Passphrases and derived keys live strictly in `aura_su::ZeroizingSecret`.

#![forbid(unsafe_code)]

use std::io::{self, Read, Write};

use argon2::{Algorithm, Argon2, Params, Version};
use aura_su::ZeroizingSecret;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const AURA_ENC_MAGIC: &[u8; 8] = b"AURAENC1";
pub const AURA_ENC_CHUNK_BYTES: usize = 64 * 1024;
const HEADER_LEN: usize = 8 + 4 + 4 + 4 + 16 + 16; // 52 bytes

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Argon2Params {
    pub mem_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
}

impl Default for Argon2Params {
    /// Production OWASP-aligned Argon2id parameters (64 MiB, 3 iterations, 1 lane).
    fn default() -> Self {
        Self {
            mem_kib: 64 * 1024,
            iterations: 3,
            parallelism: 1,
        }
    }
}

impl Argon2Params {
    /// Fast parameters strictly for deterministic unit tests.
    pub const fn fast_for_tests() -> Self {
        Self {
            mem_kib: 1024,
            iterations: 1,
            parallelism: 1,
        }
    }
}

/// Derive a 32-byte encryption key from a `ZeroizingSecret` passphrase using pure-Rust `Argon2id`.
pub fn derive_key_argon2id(
    passphrase: &ZeroizingSecret,
    salt: &[u8; 16],
    params: Argon2Params,
) -> Result<ZeroizingSecret, String> {
    let pw = passphrase
        .as_str()
        .map_err(|e| format!("passphrase UTF-8: {e}"))?;
    let p = Params::new(
        params.mem_kib,
        params.iterations,
        params.parallelism,
        Some(32),
    )
    .map_err(|e| format!("invalid Argon2id params: {e}"))?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, p);
    let mut key = vec![0u8; 32];
    argon
        .hash_password_into(pw.as_bytes(), salt, &mut key)
        .map_err(|e| format!("Argon2id KDF failed: {e}"))?;
    Ok(ZeroizingSecret::from_bytes(key))
}

fn build_header(params: Argon2Params, salt: &[u8; 16], base_nonce: &[u8; 16]) -> [u8; HEADER_LEN] {
    let mut hdr = [0u8; HEADER_LEN];
    hdr[0..8].copy_from_slice(AURA_ENC_MAGIC);
    hdr[8..12].copy_from_slice(&params.mem_kib.to_le_bytes());
    hdr[12..16].copy_from_slice(&params.iterations.to_le_bytes());
    hdr[16..20].copy_from_slice(&params.parallelism.to_le_bytes());
    hdr[20..36].copy_from_slice(salt);
    hdr[36..52].copy_from_slice(base_nonce);
    hdr
}

fn parse_header(hdr: &[u8; HEADER_LEN]) -> Result<(Argon2Params, [u8; 16], [u8; 16]), String> {
    if &hdr[0..8] != AURA_ENC_MAGIC {
        return Err("invalid AURAENC1 magic header".into());
    }
    let mem_kib = u32::from_le_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]);
    let iterations = u32::from_le_bytes([hdr[12], hdr[13], hdr[14], hdr[15]]);
    let parallelism = u32::from_le_bytes([hdr[16], hdr[17], hdr[18], hdr[19]]);
    let mut salt = [0u8; 16];
    let mut base_nonce = [0u8; 16];
    salt.copy_from_slice(&hdr[20..36]);
    base_nonce.copy_from_slice(&hdr[36..52]);
    Ok((
        Argon2Params {
            mem_kib,
            iterations,
            parallelism,
        },
        salt,
        base_nonce,
    ))
}

fn header_digest(hdr: &[u8; HEADER_LEN]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(hdr);
    let out = hasher.finalize();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&out);
    arr
}

fn chunk_nonce(base_nonce: &[u8; 16], chunk_idx: u64) -> XNonce {
    let mut n = [0u8; 24];
    n[0..16].copy_from_slice(base_nonce);
    n[16..24].copy_from_slice(&chunk_idx.to_le_bytes());
    *XNonce::from_slice(&n)
}

fn chunk_aad(hdr_hash: &[u8; 32], chunk_idx: u64, is_final: bool) -> [u8; 41] {
    let mut aad = [0u8; 41];
    aad[0..32].copy_from_slice(hdr_hash);
    aad[32..40].copy_from_slice(&chunk_idx.to_le_bytes());
    aad[40] = u8::from(is_final);
    aad
}

fn key_bytes_32(key: &ZeroizingSecret) -> Result<[u8; 32], String> {
    if key.len() != 32 {
        return Err(format!("expected 32-byte key, got {}", key.len()));
    }
    let mut buf = [0u8; 32];
    // Access via masked? ZeroizingSecret needs raw slice helper in aura-su OR derive directly.
    let s = key.as_bytes_slice();
    buf.copy_from_slice(s);
    Ok(buf)
}

/// Encrypt `reader` into 64-KiB authenticated `XChaCha20-Poly1305` frames written to `writer`.
pub fn encrypt_stream_chunked<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    key: &ZeroizingSecret,
    salt: [u8; 16],
    base_nonce: [u8; 16],
    params: Argon2Params,
) -> Result<u64, String> {
    let raw_key = key_bytes_32(key)?;
    let cipher = XChaCha20Poly1305::new((&raw_key).into());
    let hdr = build_header(params, &salt, &base_nonce);
    let hdr_hash = header_digest(&hdr);
    writer
        .write_all(&hdr)
        .map_err(|e| format!("write enc header: {e}"))?;
    let mut written = hdr.len() as u64;

    let mut buf = vec![0u8; AURA_ENC_CHUNK_BYTES];
    let mut next_buf = vec![0u8; AURA_ENC_CHUNK_BYTES];
    let mut chunk_idx = 0u64;

    let mut cur_len = read_full_or_eof(reader, &mut buf).map_err(|e| format!("read src: {e}"))?;
    loop {
        let next_len =
            read_full_or_eof(reader, &mut next_buf).map_err(|e| format!("read src: {e}"))?;
        let is_final = next_len == 0;
        let nonce = chunk_nonce(&base_nonce, chunk_idx);
        let aad = chunk_aad(&hdr_hash, chunk_idx, is_final);
        let ct = cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: &buf[..cur_len],
                    aad: &aad,
                },
            )
            .map_err(|_| "XChaCha20-Poly1305 encryption failed".to_string())?;
        let len_u32 = u32::try_from(ct.len()).map_err(|_| "frame too large".to_string())?;
        writer
            .write_all(&len_u32.to_be_bytes())
            .map_err(|e| format!("write frame len: {e}"))?;
        writer
            .write_all(&[u8::from(is_final)])
            .map_err(|e| format!("write final flag: {e}"))?;
        writer
            .write_all(&ct)
            .map_err(|e| format!("write ciphertext: {e}"))?;
        written += 5 + ct.len() as u64;

        if is_final {
            break;
        }
        std::mem::swap(&mut buf, &mut next_buf);
        cur_len = next_len;
        chunk_idx = chunk_idx.saturating_add(1);
    }

    Ok(written)
}

/// Decrypt an `AURAENC1` stream verifying header binding, chunk order & final sentinel.
pub fn decrypt_stream_chunked<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    passphrase: &ZeroizingSecret,
) -> Result<u64, String> {
    let mut hdr = [0u8; HEADER_LEN];
    reader
        .read_exact(&mut hdr)
        .map_err(|e| format!("read enc header: {e}"))?;
    let (params, salt, base_nonce) = parse_header(&hdr)?;
    let hdr_hash = header_digest(&hdr);
    let key = derive_key_argon2id(passphrase, &salt, params)?;
    let raw_key = key_bytes_32(&key)?;
    let cipher = XChaCha20Poly1305::new((&raw_key).into());

    let mut chunk_idx = 0u64;
    let mut total_plain = 0u64;
    let mut len_buf = [0u8; 4];
    let mut flag_buf = [0u8; 1];

    loop {
        reader
            .read_exact(&mut len_buf)
            .map_err(|_| "truncated encrypted stream (missing frame header)".to_string())?;
        reader
            .read_exact(&mut flag_buf)
            .map_err(|_| "truncated encrypted stream (missing final flag)".to_string())?;
        let ct_len = u32::from_be_bytes(len_buf) as usize;
        if ct_len > AURA_ENC_CHUNK_BYTES + 64 {
            return Err(format!("invalid encrypted frame length {ct_len}"));
        }
        let is_final = match flag_buf[0] {
            0 => false,
            1 => true,
            other => return Err(format!("invalid final flag byte {other}")),
        };
        let mut ct = vec![0u8; ct_len];
        reader
            .read_exact(&mut ct)
            .map_err(|_| "truncated encrypted frame body".to_string())?;

        let nonce = chunk_nonce(&base_nonce, chunk_idx);
        let aad = chunk_aad(&hdr_hash, chunk_idx, is_final);
        let pt = cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: &ct,
                    aad: &aad,
                },
            )
            .map_err(|_| {
                "decryption failed: wrong passphrase, tampered frame, or truncated stream"
                    .to_string()
            })?;
        writer
            .write_all(&pt)
            .map_err(|e| format!("write decrypted output: {e}"))?;
        total_plain += pt.len() as u64;

        if is_final {
            // Ensure no trailing bytes were appended after the final authenticated frame.
            let mut extra = [0u8; 1];
            if reader.read(&mut extra).unwrap_or(0) != 0 {
                return Err("unexpected trailing bytes after final encrypted frame".into());
            }
            return Ok(total_plain);
        }
        chunk_idx = chunk_idx.saturating_add(1);
    }
}

fn read_full_or_eof<R: Read>(reader: &mut R, buf: &mut [u8]) -> io::Result<usize> {
    let mut filled = 0usize;
    while filled < buf.len() {
        match reader.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(ref e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(filled)
}

/// Zero-scratch streaming `Read` adapter that encrypts chunks on demand as pulled.
pub struct EncryptingReader<R: Read> {
    inner: R,
    cipher: XChaCha20Poly1305,
    hdr_hash: [u8; 32],
    base_nonce: [u8; 16],
    chunk_idx: u64,
    pending: Vec<u8>,
    pending_pos: usize,
    lookahead: Vec<u8>,
    lookahead_len: usize,
    lookahead_loaded: bool,
    finished: bool,
}

impl<R: Read> EncryptingReader<R> {
    pub fn new(
        inner: R,
        key: &ZeroizingSecret,
        salt: [u8; 16],
        base_nonce: [u8; 16],
        params: Argon2Params,
    ) -> Result<Self, String> {
        let raw_key = key_bytes_32(key)?;
        let cipher = XChaCha20Poly1305::new((&raw_key).into());
        let hdr = build_header(params, &salt, &base_nonce);
        let hdr_hash = header_digest(&hdr);
        Ok(Self {
            inner,
            cipher,
            hdr_hash,
            base_nonce,
            chunk_idx: 0,
            pending: hdr.to_vec(),
            pending_pos: 0,
            lookahead: vec![0u8; AURA_ENC_CHUNK_BYTES],
            lookahead_len: 0,
            lookahead_loaded: false,
            finished: false,
        })
    }

    fn produce_next_frame(&mut self) -> io::Result<()> {
        if self.finished {
            return Ok(());
        }
        if !self.lookahead_loaded {
            self.lookahead_len = read_full_or_eof(&mut self.inner, &mut self.lookahead)?;
            self.lookahead_loaded = true;
        }
        let mut next_buf = vec![0u8; AURA_ENC_CHUNK_BYTES];
        let next_len = read_full_or_eof(&mut self.inner, &mut next_buf)?;
        let is_final = next_len == 0;

        let nonce = chunk_nonce(&self.base_nonce, self.chunk_idx);
        let aad = chunk_aad(&self.hdr_hash, self.chunk_idx, is_final);
        let ct = self
            .cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: &self.lookahead[..self.lookahead_len],
                    aad: &aad,
                },
            )
            .map_err(|_| io::Error::other("XChaCha20-Poly1305 encrypt failed"))?;

        self.pending.clear();
        self.pending
            .extend_from_slice(&(ct.len() as u32).to_be_bytes());
        self.pending.push(u8::from(is_final));
        self.pending.extend_from_slice(&ct);
        self.pending_pos = 0;

        if is_final {
            self.finished = true;
        } else {
            self.lookahead = next_buf;
            self.lookahead_len = next_len;
            self.chunk_idx = self.chunk_idx.saturating_add(1);
        }
        Ok(())
    }
}

impl<R: Read> Read for EncryptingReader<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if self.pending_pos >= self.pending.len() {
            if self.finished {
                return Ok(0);
            }
            self.produce_next_frame()?;
        }
        let avail = self.pending.len() - self.pending_pos;
        if avail == 0 {
            return Ok(0);
        }
        let n = avail.min(out.len());
        out[..n].copy_from_slice(&self.pending[self.pending_pos..self.pending_pos + n]);
        self.pending_pos += n;
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chunked_xchacha_argon2id_roundtrips_and_detects_tamper_and_truncation() {
        let pw = ZeroizingSecret::from_string("AURA-Strong-Pass-42".into());
        let salt = [7u8; 16];
        let nonce = [9u8; 16];
        let params = Argon2Params::fast_for_tests();
        let key = derive_key_argon2id(&pw, &salt, params).unwrap();

        // Span multiple 64-KiB chunks.
        let payload: Vec<u8> = (0..(AURA_ENC_CHUNK_BYTES * 2 + 1337))
            .map(|i| (i % 251) as u8)
            .collect();

        let mut encrypted = Vec::new();
        encrypt_stream_chunked(
            &mut payload.as_slice(),
            &mut encrypted,
            &key,
            salt,
            nonce,
            params,
        )
        .unwrap();

        // Roundtrip succeeds.
        let mut decrypted = Vec::new();
        let plain_len =
            decrypt_stream_chunked(&mut encrypted.as_slice(), &mut decrypted, &pw).unwrap();
        assert_eq!(plain_len, payload.len() as u64);
        assert_eq!(decrypted, payload);

        // Wrong passphrase rejected.
        let wrong = ZeroizingSecret::from_string("WRONG-Pass-00".into());
        assert!(
            decrypt_stream_chunked(&mut encrypted.as_slice(), &mut Vec::new(), &wrong).is_err()
        );

        // Bit-flip tamper rejected.
        let mut tampered = encrypted.clone();
        tampered[HEADER_LEN + 12] ^= 0x01;
        assert!(decrypt_stream_chunked(&mut tampered.as_slice(), &mut Vec::new(), &pw).is_err());

        // Truncated stream rejected.
        let truncated = &encrypted[..encrypted.len() - 40];
        assert!(decrypt_stream_chunked(&mut &truncated[..], &mut Vec::new(), &pw).is_err());
    }

    #[test]
    fn encrypting_reader_matches_decrypt_stream() {
        let pw = ZeroizingSecret::from_string("Streaming-Key-99".into());
        let salt = [3u8; 16];
        let nonce = [5u8; 16];
        let params = Argon2Params::fast_for_tests();
        let key = derive_key_argon2id(&pw, &salt, params).unwrap();

        let data = b"hello zero-scratch encrypted stream!".repeat(5000);
        let mut reader =
            EncryptingReader::new(std::io::Cursor::new(&data), &key, salt, nonce, params).unwrap();
        let mut enc = Vec::new();
        reader.read_to_end(&mut enc).unwrap();

        let mut dec = Vec::new();
        decrypt_stream_chunked(&mut enc.as_slice(), &mut dec, &pw).unwrap();
        assert_eq!(dec, data);
    }
}
