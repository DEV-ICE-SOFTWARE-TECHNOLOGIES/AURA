//! Pure-Rust Stealth Trigger APK Repacker & APK Signature Scheme v2 Signer.
//!
//! Takes the neutral Zero-UI `AuraTrigger.apk` stub (`a.a.A`, `Theme.NoDisplay`),
//! patches its binary `AndroidManifest.xml` (AXML StringPool) to a randomized
//! package name (`com.<rand8>.<rand6>`), custom launcher label, and randomized
//! abstract socket (`@<rand12>`), generates a per-device ECDSA-P256 keypair +
//! self-signed X.509 v3 DER certificate, aligns `resources.arsc` (4-byte Stored),
//! and signs the resulting APK with authentic APK Signature Scheme v2.

use std::io::{Cursor, Read, Write};

use p256::ecdsa::signature::{Signer, Verifier};
use p256::ecdsa::{DerSignature, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};
use thiserror::Error;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipArchive, ZipWriter};

use crate::verify::sha256_hex;

/// Neutral template placeholders embedded in `ANDROID/trigger/AndroidManifest.xml`.
pub const TEMPLATE_TRIGGER_PACKAGE: &str = "com.aura0000.trig00";
pub const LEGACY_TRIGGER_PACKAGE: &str = "dev.ice.aura.trigger";
pub const TEMPLATE_TRIGGER_LABEL: &str = "AURA";
pub const TEMPLATE_TRIGGER_SOCKET: &str = "aura00000000";

const RES_XML_TYPE: u16 = 0x0003;
const RES_STRING_POOL_TYPE: u16 = 0x0001;
const UTF8_FLAG: u32 = 1 << 8;
const SORTED_FLAG: u32 = 1;

const APK_SIG_MAGIC: &[u8; 16] = b"APK Sig Block 42";
const APK_V2_BLOCK_ID: u32 = 0x7109_871a;
const SIG_ALGO_ECDSA_WITH_SHA256: u32 = 0x0201;
const V2_CHUNK_SIZE: usize = 1024 * 1024;

#[derive(Debug, Error)]
pub enum ApkStealthError {
    #[error("invalid trigger parameter: {0}")]
    InvalidParam(String),
    #[error("AXML parse/patch error: {0}")]
    Axml(String),
    #[error("ZIP repack error: {0}")]
    Zip(#[from] zip::result::ZipError),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("CSPRNG entropy error: {0}")]
    Rng(String),
    #[error("crypto/signing error: {0}")]
    Crypto(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepackTriggerRequest {
    /// Target Android package name (e.g. `com.<rand8>.<rand6>`).
    pub package_name: String,
    /// Target launcher label (e.g. `AURA`, `System Update`, `Device Health`).
    pub label: String,
    /// Target Linux abstract socket name without leading `@` (e.g. `<rand12>`).
    pub socket_name: String,
    /// Optional deterministic 32-byte P-256 secret scalar seed (for tests); `None` uses OS CSPRNG.
    pub signing_seed: Option<[u8; 32]>,
    /// Optional deterministic 8-byte cert serial (for tests); `None` uses OS CSPRNG.
    pub cert_serial: Option<[u8; 8]>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepackTriggerResult {
    pub apk_bytes: Vec<u8>,
    pub package_name: String,
    pub label: String,
    pub socket_name: String,
    pub cert_der: Vec<u8>,
    pub cert_sha256: String,
}

fn fill_csprng(buf: &mut [u8]) -> Result<(), ApkStealthError> {
    getrandom::fill(buf).map_err(|e| ApkStealthError::Rng(e.to_string()))
}

/// Generates a valid randomized Android package name `com.<rand8>.<rand6>` (`[a-z]` only).
pub fn generate_random_package_name() -> Result<String, ApkStealthError> {
    let mut rnd = [0u8; 14];
    fill_csprng(&mut rnd)?;
    Ok(format_random_package_name(&rnd))
}

/// Formats 14 random bytes into `com.<rand8>.<rand6>` (strictly lowercase ASCII letters).
pub fn format_random_package_name(rnd: &[u8; 14]) -> String {
    const ALPHA: &[u8] = b"abcdefghijklmnopqrstuvwxyz";
    let mut out = String::with_capacity(4 + 8 + 1 + 6);
    out.push_str("com.");
    for &b in &rnd[..8] {
        out.push(ALPHA[(b as usize) % ALPHA.len()] as char);
    }
    out.push('.');
    for &b in &rnd[8..14] {
        out.push(ALPHA[(b as usize) % ALPHA.len()] as char);
    }
    out
}

/// Generates a randomized 12-character abstract socket name (`[a-z0-9]`, starting with `[a-z]`).
pub fn generate_random_socket_name() -> Result<String, ApkStealthError> {
    let mut rnd = [0u8; 12];
    fill_csprng(&mut rnd)?;
    Ok(format_random_socket_name(&rnd))
}

/// Formats 12 random bytes into a 12-char abstract socket name (`[a-z][a-z0-9]{11}`).
pub fn format_random_socket_name(rnd: &[u8; 12]) -> String {
    const ALPHA: &[u8] = b"abcdefghijklmnopqrstuvwxyz";
    const ALNUM: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
    let mut out = String::with_capacity(12);
    out.push(ALPHA[(rnd[0] as usize) % ALPHA.len()] as char);
    for &b in &rnd[1..12] {
        out.push(ALNUM[(b as usize) % ALNUM.len()] as char);
    }
    out
}

pub fn validate_package_name(pkg: &str) -> Result<(), ApkStealthError> {
    let parts: Vec<&str> = pkg.split('.').collect();
    if parts.len() < 2 {
        return Err(ApkStealthError::InvalidParam(format!(
            "package name '{pkg}' must have at least 2 segments"
        )));
    }
    for seg in parts {
        let mut chars = seg.chars();
        let Some(first) = chars.next() else {
            return Err(ApkStealthError::InvalidParam(format!(
                "empty segment in package name '{pkg}'"
            )));
        };
        if !first.is_ascii_lowercase() {
            return Err(ApkStealthError::InvalidParam(format!(
                "package segment '{seg}' must start with [a-z]"
            )));
        }
        if !chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_') {
            return Err(ApkStealthError::InvalidParam(format!(
                "invalid character in package segment '{seg}'"
            )));
        }
    }
    Ok(())
}

pub fn validate_socket_name(sock: &str) -> Result<String, ApkStealthError> {
    let clean = sock.trim().trim_start_matches('@');
    if clean.len() < 6 || clean.len() > 64 {
        return Err(ApkStealthError::InvalidParam(format!(
            "socket name '{clean}' must be 6..=64 characters"
        )));
    }
    if !clean
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.')
    {
        return Err(ApkStealthError::InvalidParam(format!(
            "socket name '{clean}' contains forbidden characters"
        )));
    }
    Ok(clean.to_string())
}

// ── Binary AndroidManifest.xml (AXML) StringPool Patcher ─────────────────────

fn read_u16_le(data: &[u8], off: usize) -> Result<u16, ApkStealthError> {
    let b = data
        .get(off..off + 2)
        .ok_or_else(|| ApkStealthError::Axml("unexpected EOF reading u16".into()))?;
    Ok(u16::from_le_bytes([b[0], b[1]]))
}

fn read_u32_le(data: &[u8], off: usize) -> Result<u32, ApkStealthError> {
    let b = data
        .get(off..off + 4)
        .ok_or_else(|| ApkStealthError::Axml("unexpected EOF reading u32".into()))?;
    Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn decode_utf8_len(data: &[u8], off: &mut usize) -> Result<usize, ApkStealthError> {
    let b0 = *data
        .get(*off)
        .ok_or_else(|| ApkStealthError::Axml("EOF reading utf8 len".into()))?;
    *off += 1;
    if (b0 & 0x80) == 0 {
        Ok(b0 as usize)
    } else {
        let b1 = *data
            .get(*off)
            .ok_or_else(|| ApkStealthError::Axml("EOF reading utf8 len hi".into()))?;
        *off += 1;
        Ok((((b0 & 0x7f) as usize) << 8) | (b1 as usize))
    }
}

fn encode_utf8_len(dst: &mut Vec<u8>, len: usize) -> Result<(), ApkStealthError> {
    if len < 0x80 {
        dst.push(len as u8);
        Ok(())
    } else if len <= 0x7fff {
        dst.push(((len >> 8) as u8) | 0x80);
        dst.push((len & 0xff) as u8);
        Ok(())
    } else {
        Err(ApkStealthError::Axml(format!(
            "AXML UTF-8 string length {len} exceeds 32767"
        )))
    }
}

fn decode_utf16_len(data: &[u8], off: &mut usize) -> Result<usize, ApkStealthError> {
    let first = read_u16_le(data, *off)? as usize;
    *off += 2;
    if (first & 0x8000) == 0 {
        Ok(first)
    } else {
        let second = read_u16_le(data, *off)? as usize;
        *off += 2;
        Ok(((first & 0x7fff) << 16) | second)
    }
}

fn encode_utf16_len(dst: &mut Vec<u8>, len: usize) {
    if len < 0x8000 {
        dst.extend_from_slice(&(len as u16).to_le_bytes());
    } else {
        let hi = ((len >> 16) as u16) | 0x8000;
        let lo = (len & 0xffff) as u16;
        dst.extend_from_slice(&hi.to_le_bytes());
        dst.extend_from_slice(&lo.to_le_bytes());
    }
}

/// Replaces exact string matches inside an Android binary XML (`AndroidManifest.xml`)
/// StringPool chunk, supporting both UTF-8 and UTF-16LE encodings and arbitrary new lengths.
///
/// Returns `(patched_axml_bytes, replacement_count)`.
pub fn patch_axml_strings(
    axml: &[u8],
    replacements: &[(&str, &str)],
) -> Result<(Vec<u8>, usize), ApkStealthError> {
    if axml.len() < 36 {
        return Err(ApkStealthError::Axml("AXML buffer too short".into()));
    }
    let root_type = read_u16_le(axml, 0)?;
    let root_hdr_size = read_u16_le(axml, 2)? as usize;
    let root_size = read_u32_le(axml, 4)? as usize;
    if root_type != RES_XML_TYPE || root_hdr_size < 8 || root_size > axml.len() {
        return Err(ApkStealthError::Axml(format!(
            "invalid AXML root chunk (type=0x{root_type:04x}, hdr={root_hdr_size}, size={root_size})"
        )));
    }

    let pool_off = root_hdr_size;
    let pool_type = read_u16_le(axml, pool_off)?;
    let pool_hdr_size = read_u16_le(axml, pool_off + 2)? as usize;
    let pool_size = read_u32_le(axml, pool_off + 4)? as usize;
    if pool_type != RES_STRING_POOL_TYPE || pool_hdr_size < 28 || pool_off + pool_size > root_size {
        return Err(ApkStealthError::Axml(format!(
            "invalid AXML string pool (type=0x{pool_type:04x}, hdr={pool_hdr_size}, size={pool_size})"
        )));
    }

    let string_count = read_u32_le(axml, pool_off + 8)? as usize;
    let style_count = read_u32_le(axml, pool_off + 12)? as usize;
    let flags = read_u32_le(axml, pool_off + 16)?;
    let strings_start = read_u32_le(axml, pool_off + 20)? as usize;
    let styles_start = read_u32_le(axml, pool_off + 24)? as usize;
    let is_utf8 = (flags & UTF8_FLAG) != 0;

    let pool_bytes = &axml[pool_off..pool_off + pool_size];
    let offsets_end = pool_hdr_size + (string_count + style_count) * 4;
    if offsets_end > pool_bytes.len() || strings_start > pool_bytes.len() {
        return Err(ApkStealthError::Axml(
            "AXML string pool header offsets out of bounds".into(),
        ));
    }

    let mut strings = Vec::with_capacity(string_count);
    for idx in 0..string_count {
        let rel = read_u32_le(pool_bytes, pool_hdr_size + idx * 4)? as usize;
        let mut cursor = strings_start
            .checked_add(rel)
            .ok_or_else(|| ApkStealthError::Axml("string offset overflow".into()))?;
        let s = if is_utf8 {
            let _utf16_len = decode_utf8_len(pool_bytes, &mut cursor)?;
            let byte_len = decode_utf8_len(pool_bytes, &mut cursor)?;
            let slice = pool_bytes
                .get(cursor..cursor + byte_len)
                .ok_or_else(|| ApkStealthError::Axml("UTF-8 string slice OOB".into()))?;
            String::from_utf8(slice.to_vec())
                .map_err(|e| ApkStealthError::Axml(format!("invalid UTF-8 in pool: {e}")))?
        } else {
            let utf16_len = decode_utf16_len(pool_bytes, &mut cursor)?;
            let byte_len = utf16_len
                .checked_mul(2)
                .ok_or_else(|| ApkStealthError::Axml("UTF-16 len overflow".into()))?;
            let slice = pool_bytes
                .get(cursor..cursor + byte_len)
                .ok_or_else(|| ApkStealthError::Axml("UTF-16 string slice OOB".into()))?;
            let units: Vec<u16> = slice
                .as_chunks::<2>()
                .0
                .iter()
                .map(|&c| u16::from_le_bytes(c))
                .collect();
            String::from_utf16(&units)
                .map_err(|e| ApkStealthError::Axml(format!("invalid UTF-16 in pool: {e}")))?
        };
        strings.push(s);
    }

    let mut replaced_count = 0usize;
    for s in &mut strings {
        for &(from, to) in replacements {
            if s == from {
                *s = to.to_string();
                replaced_count += 1;
                break;
            }
        }
    }

    // Re-encode string data
    let mut new_string_offsets: Vec<u32> = Vec::with_capacity(string_count);
    let mut new_string_data: Vec<u8> = Vec::new();
    for s in &strings {
        let off = u32::try_from(new_string_data.len())
            .map_err(|_| ApkStealthError::Axml("string data exceeds u32".into()))?;
        new_string_offsets.push(off);
        if is_utf8 {
            let utf16_len = s.encode_utf16().count();
            encode_utf8_len(&mut new_string_data, utf16_len)?;
            encode_utf8_len(&mut new_string_data, s.len())?;
            new_string_data.extend_from_slice(s.as_bytes());
            new_string_data.push(0);
        } else {
            let units: Vec<u16> = s.encode_utf16().collect();
            encode_utf16_len(&mut new_string_data, units.len());
            for u in units {
                new_string_data.extend_from_slice(&u.to_le_bytes());
            }
            new_string_data.extend_from_slice(&[0u8, 0u8]);
        }
    }
    while !new_string_data.len().is_multiple_of(4) {
        new_string_data.push(0);
    }

    let style_offsets_bytes = &pool_bytes[pool_hdr_size + string_count * 4..offsets_end];
    let styles_data: &[u8] =
        if style_count > 0 && styles_start > 0 && styles_start <= pool_bytes.len() {
            &pool_bytes[styles_start..]
        } else {
            &[]
        };

    let new_strings_start = pool_hdr_size + (string_count + style_count) * 4;
    let new_styles_start = if style_count > 0 {
        new_strings_start + new_string_data.len()
    } else {
        0
    };
    let mut new_pool_len = new_strings_start + new_string_data.len() + styles_data.len();
    let tail_pad = (4 - (new_pool_len % 4)) % 4;
    new_pool_len += tail_pad;

    let mut new_pool = Vec::with_capacity(new_pool_len);
    new_pool.extend_from_slice(&RES_STRING_POOL_TYPE.to_le_bytes());
    new_pool.extend_from_slice(&(pool_hdr_size as u16).to_le_bytes());
    new_pool.extend_from_slice(&(new_pool_len as u32).to_le_bytes());
    new_pool.extend_from_slice(&(string_count as u32).to_le_bytes());
    new_pool.extend_from_slice(&(style_count as u32).to_le_bytes());
    // Clear SORTED_FLAG because replacements may change lexicographical order.
    new_pool.extend_from_slice(&(flags & !SORTED_FLAG).to_le_bytes());
    new_pool.extend_from_slice(&(new_strings_start as u32).to_le_bytes());
    new_pool.extend_from_slice(&(new_styles_start as u32).to_le_bytes());
    if pool_hdr_size > 28 {
        new_pool.extend_from_slice(&pool_bytes[28..pool_hdr_size]);
    }
    for off in new_string_offsets {
        new_pool.extend_from_slice(&off.to_le_bytes());
    }
    new_pool.extend_from_slice(style_offsets_bytes);
    new_pool.extend_from_slice(&new_string_data);
    new_pool.extend_from_slice(styles_data);
    new_pool.resize(new_pool_len, 0);

    let rest = &axml[pool_off + pool_size..root_size];
    let new_root_size = root_hdr_size + new_pool.len() + rest.len();
    let mut out = Vec::with_capacity(new_root_size);
    out.extend_from_slice(&RES_XML_TYPE.to_le_bytes());
    out.extend_from_slice(&(root_hdr_size as u16).to_le_bytes());
    out.extend_from_slice(&(new_root_size as u32).to_le_bytes());
    if root_hdr_size > 8 {
        out.extend_from_slice(&axml[8..root_hdr_size]);
    }
    out.extend_from_slice(&new_pool);
    out.extend_from_slice(rest);

    Ok((out, replaced_count))
}

/// Reads all strings from an AXML StringPool (useful for verification and unit tests).
pub fn read_axml_strings(axml: &[u8]) -> Result<Vec<String>, ApkStealthError> {
    if axml.len() < 36 {
        return Err(ApkStealthError::Axml("AXML buffer too short".into()));
    }
    let root_hdr_size = read_u16_le(axml, 2)? as usize;
    let pool_off = root_hdr_size;
    let pool_hdr_size = read_u16_le(axml, pool_off + 2)? as usize;
    let pool_size = read_u32_le(axml, pool_off + 4)? as usize;
    let string_count = read_u32_le(axml, pool_off + 8)? as usize;
    let flags = read_u32_le(axml, pool_off + 16)?;
    let strings_start = read_u32_le(axml, pool_off + 20)? as usize;
    let is_utf8 = (flags & UTF8_FLAG) != 0;
    let pool_bytes = &axml[pool_off..pool_off + pool_size];

    let mut out = Vec::with_capacity(string_count);
    for idx in 0..string_count {
        let rel = read_u32_le(pool_bytes, pool_hdr_size + idx * 4)? as usize;
        let mut cursor = strings_start + rel;
        let s = if is_utf8 {
            let _ = decode_utf8_len(pool_bytes, &mut cursor)?;
            let byte_len = decode_utf8_len(pool_bytes, &mut cursor)?;
            String::from_utf8(pool_bytes[cursor..cursor + byte_len].to_vec())
                .map_err(|e| ApkStealthError::Axml(e.to_string()))?
        } else {
            let utf16_len = decode_utf16_len(pool_bytes, &mut cursor)?;
            let slice = &pool_bytes[cursor..cursor + utf16_len * 2];
            let units: Vec<u16> = slice
                .as_chunks::<2>()
                .0
                .iter()
                .map(|&c| u16::from_le_bytes(c))
                .collect();
            String::from_utf16(&units).map_err(|e| ApkStealthError::Axml(e.to_string()))?
        };
        out.push(s);
    }
    Ok(out)
}

// ── Pure-Rust DER X.509 v3 Self-Signed ECDSA-P256 Certificate ────────────────

fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(6 + content.len());
    out.push(tag);
    let len = content.len();
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xff {
        out.push(0x81);
        out.push(len as u8);
    } else if len <= 0xffff {
        out.push(0x82);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        out.push(0x84);
        out.extend_from_slice(&(len as u32).to_be_bytes());
    }
    out.extend_from_slice(content);
    out
}

fn der_seq(items: &[Vec<u8>]) -> Vec<u8> {
    let body: Vec<u8> = items.iter().flat_map(|v| v.iter().copied()).collect();
    der_tlv(0x30, &body)
}

fn der_set(items: &[Vec<u8>]) -> Vec<u8> {
    let body: Vec<u8> = items.iter().flat_map(|v| v.iter().copied()).collect();
    der_tlv(0x31, &body)
}

fn der_integer_positive(bytes: &[u8]) -> Vec<u8> {
    let mut trimmed = bytes;
    while trimmed.len() > 1 && trimmed[0] == 0 {
        trimmed = &trimmed[1..];
    }
    let mut body = Vec::with_capacity(trimmed.len() + 1);
    if trimmed.is_empty() || (trimmed[0] & 0x80) != 0 {
        body.push(0x00);
    }
    body.extend_from_slice(trimmed);
    der_tlv(0x02, &body)
}

fn der_bit_string(bytes: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(1 + bytes.len());
    body.push(0x00); // 0 unused bits
    body.extend_from_slice(bytes);
    der_tlv(0x03, &body)
}

fn build_p256_spki_der(verifying_key: &VerifyingKey) -> Vec<u8> {
    // OID 1.2.840.10045.2.1 (id-ecPublicKey)
    let oid_ec_pubkey = der_tlv(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01]);
    // OID 1.2.840.10045.3.1.7 (prime256v1 / secp256r1)
    let oid_p256 = der_tlv(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07]);
    let alg_id = der_seq(&[oid_ec_pubkey, oid_p256]);
    let pub_point = verifying_key.to_sec1_point(false);
    der_seq(&[alg_id, der_bit_string(pub_point.as_bytes())])
}

fn build_self_signed_x509_der(
    signing_key: &SigningKey,
    cn: &str,
    serial: &[u8; 8],
) -> (Vec<u8>, Vec<u8>) {
    let verifying_key = signing_key.verifying_key();
    let spki = build_p256_spki_der(verifying_key);

    // version = [0] EXPLICIT INTEGER 2 (X.509 v3)
    let version = der_tlv(0xa0, &der_integer_positive(&[2]));
    let mut positive_serial = *serial;
    positive_serial[0] &= 0x7f;
    if positive_serial.iter().all(|&b| b == 0) {
        positive_serial[7] = 1;
    }
    let serial_num = der_integer_positive(&positive_serial);

    // OID 1.2.840.10045.4.3.2 (ecdsa-with-SHA256)
    let ecdsa_sha256_alg = der_seq(&[der_tlv(
        0x06,
        &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02],
    )]);

    // Distinguished Name: CN=<cn> (OID 2.5.4.3)
    let atv = der_seq(&[
        der_tlv(0x06, &[0x55, 0x04, 0x03]),
        der_tlv(0x0c, cn.as_bytes()),
    ]);
    let dn = der_seq(&[der_set(&[atv])]);

    // Validity: 2024-01-01 UTCTime -> 2054-01-01 GeneralizedTime (RFC 5280 compliant)
    let validity = der_seq(&[
        der_tlv(0x17, b"240101000000Z"),
        der_tlv(0x18, b"20540101000000Z"),
    ]);

    let tbs = der_seq(&[
        version,
        serial_num,
        ecdsa_sha256_alg.clone(),
        dn.clone(),
        validity,
        dn,
        spki.clone(),
    ]);

    let sig: DerSignature = signing_key.sign(&tbs);
    let cert_der = der_seq(&[tbs, ecdsa_sha256_alg, der_bit_string(sig.as_bytes())]);
    (cert_der, spki)
}

// ── Authentic APK Signature Scheme v2 Signer & Verifier ──────────────────────

fn find_zip_cd_and_eocd(bytes: &[u8]) -> Result<(usize, usize), ApkStealthError> {
    if bytes.len() < 22 {
        return Err(ApkStealthError::Crypto("APK ZIP too short for EOCD".into()));
    }
    let min_start = bytes.len().saturating_sub(22 + 65535);
    let mut pos = bytes.len() - 22;
    loop {
        if bytes[pos..pos + 4] == [0x50, 0x4b, 0x05, 0x06] {
            let comment_len = u16::from_le_bytes([bytes[pos + 20], bytes[pos + 21]]) as usize;
            if pos + 22 + comment_len == bytes.len() {
                let cd_offset = u32::from_le_bytes([
                    bytes[pos + 16],
                    bytes[pos + 17],
                    bytes[pos + 18],
                    bytes[pos + 19],
                ]) as usize;
                if cd_offset <= pos {
                    return Ok((cd_offset, pos));
                }
            }
        }
        if pos == min_start {
            break;
        }
        pos -= 1;
    }
    Err(ApkStealthError::Crypto(
        "could not locate ZIP End of Central Directory".into(),
    ))
}

fn compute_v2_chunked_sha256(section1: &[u8], section3: &[u8], section4_eocd: &[u8]) -> [u8; 32] {
    let mut chunk_digests: Vec<[u8; 32]> = Vec::new();
    for section in [section1, section3, section4_eocd] {
        if section.is_empty() {
            continue;
        }
        for chunk in section.chunks(V2_CHUNK_SIZE) {
            let mut h = Sha256::new();
            h.update([0xa5u8]);
            h.update((chunk.len() as u32).to_le_bytes());
            h.update(chunk);
            chunk_digests.push(h.finalize().into());
        }
    }
    let mut top = Sha256::new();
    top.update([0x5au8]);
    top.update((chunk_digests.len() as u32).to_le_bytes());
    for d in &chunk_digests {
        top.update(d);
    }
    top.finalize().into()
}

fn push_len_prefixed(dst: &mut Vec<u8>, data: &[u8]) {
    dst.extend_from_slice(&(data.len() as u32).to_le_bytes());
    dst.extend_from_slice(data);
}

/// Signs an unsigned/aligned APK ZIP buffer using APK Signature Scheme v2 (`ECDSA-P256` + `SHA-256`).
pub fn sign_apk_v2(
    unsigned_zip: &[u8],
    signing_key: &SigningKey,
    cert_der: &[u8],
    spki_der: &[u8],
) -> Result<Vec<u8>, ApkStealthError> {
    let (cd_offset, eocd_pos) = find_zip_cd_and_eocd(unsigned_zip)?;
    let section1 = &unsigned_zip[..cd_offset];
    let section3 = &unsigned_zip[cd_offset..eocd_pos];
    let section4 = &unsigned_zip[eocd_pos..];

    // Per AOSP APK Signature Scheme v2: EOCD's cd_offset is set to the APK Signing Block offset
    // (= original cd_offset prior to inserting the block).
    let content_digest = compute_v2_chunked_sha256(section1, section3, section4);

    // digests = len_prefixed( len_prefixed(u32_le(0x0201) || len_prefixed(digest)) )
    let mut digest_entry = Vec::with_capacity(4 + 4 + 32);
    digest_entry.extend_from_slice(&SIG_ALGO_ECDSA_WITH_SHA256.to_le_bytes());
    push_len_prefixed(&mut digest_entry, &content_digest);
    let mut digests = Vec::new();
    push_len_prefixed(&mut digests, &digest_entry);

    // certificates = len_prefixed( len_prefixed(cert_der) )
    let mut certs = Vec::new();
    push_len_prefixed(&mut certs, cert_der);

    // signed_data = len_prefixed(digests) || len_prefixed(certs) || len_prefixed(additional_attrs)
    let mut signed_data = Vec::new();
    push_len_prefixed(&mut signed_data, &digests);
    push_len_prefixed(&mut signed_data, &certs);
    push_len_prefixed(&mut signed_data, &[]); // additional attributes (empty)

    let sig: DerSignature = signing_key.sign(&signed_data);
    let mut sig_entry = Vec::new();
    sig_entry.extend_from_slice(&SIG_ALGO_ECDSA_WITH_SHA256.to_le_bytes());
    push_len_prefixed(&mut sig_entry, sig.as_bytes());
    let mut signatures = Vec::new();
    push_len_prefixed(&mut signatures, &sig_entry);

    // signer = len_prefixed(signed_data) || len_prefixed(signatures) || len_prefixed(spki)
    let mut signer = Vec::new();
    push_len_prefixed(&mut signer, &signed_data);
    push_len_prefixed(&mut signer, &signatures);
    push_len_prefixed(&mut signer, spki_der);

    let mut signers = Vec::new();
    push_len_prefixed(&mut signers, &signer);

    let mut v2_value = Vec::new();
    push_len_prefixed(&mut v2_value, &signers);

    let pair_len = (4 + v2_value.len()) as u64;
    let mut pairs = Vec::with_capacity(12 + v2_value.len());
    pairs.extend_from_slice(&pair_len.to_le_bytes());
    pairs.extend_from_slice(&APK_V2_BLOCK_ID.to_le_bytes());
    pairs.extend_from_slice(&v2_value);

    // APK Signing Block: [u64 size_of_block][pairs][u64 size_of_block]["APK Sig Block 42"]
    let size_of_block = (pairs.len() + 8 + 16) as u64;
    let mut sig_block = Vec::with_capacity(8 + pairs.len() + 8 + 16);
    sig_block.extend_from_slice(&size_of_block.to_le_bytes());
    sig_block.extend_from_slice(&pairs);
    sig_block.extend_from_slice(&size_of_block.to_le_bytes());
    sig_block.extend_from_slice(APK_SIG_MAGIC);

    let mut out = Vec::with_capacity(unsigned_zip.len() + sig_block.len());
    out.extend_from_slice(&unsigned_zip[..cd_offset]);
    out.extend_from_slice(&sig_block);
    out.extend_from_slice(&unsigned_zip[cd_offset..]);

    let new_cd_offset = u32::try_from(cd_offset + sig_block.len())
        .map_err(|_| ApkStealthError::Crypto("signed APK exceeds 4 GiB".into()))?;
    let new_eocd_pos = eocd_pos + sig_block.len();
    out[new_eocd_pos + 16..new_eocd_pos + 20].copy_from_slice(&new_cd_offset.to_le_bytes());

    Ok(out)
}

fn read_lp<'a>(buf: &'a [u8], off: &mut usize) -> Result<&'a [u8], ApkStealthError> {
    let len = read_u32_le(buf, *off)? as usize;
    *off += 4;
    let end = off
        .checked_add(len)
        .ok_or_else(|| ApkStealthError::Crypto("length-prefixed slice overflow".into()))?;
    let slice = buf
        .get(*off..end)
        .ok_or_else(|| ApkStealthError::Crypto("length-prefixed slice OOB".into()))?;
    *off = end;
    Ok(slice)
}

/// Cryptographically verifies an APK Signature Scheme v2 (`ECDSA-P256` / `SHA-256`) block
/// and returns the signing certificate SHA-256 hex digest.
pub fn verify_apk_v2_signature(signed_apk: &[u8]) -> Result<String, ApkStealthError> {
    let (cd_offset, eocd_pos) = find_zip_cd_and_eocd(signed_apk)?;
    if cd_offset < 32 || &signed_apk[cd_offset - 16..cd_offset] != APK_SIG_MAGIC {
        return Err(ApkStealthError::Crypto(
            "APK Signing Block 42 magic missing".into(),
        ));
    }
    let size_footer = u64::from_le_bytes(
        signed_apk[cd_offset - 24..cd_offset - 16]
            .try_into()
            .map_err(|_| ApkStealthError::Crypto("bad footer".into()))?,
    );
    let total_block = usize::try_from(size_footer + 8)
        .map_err(|_| ApkStealthError::Crypto("block size overflow".into()))?;
    let block_start = cd_offset
        .checked_sub(total_block)
        .ok_or_else(|| ApkStealthError::Crypto("block start underflow".into()))?;
    let size_header = u64::from_le_bytes(
        signed_apk[block_start..block_start + 8]
            .try_into()
            .map_err(|_| ApkStealthError::Crypto("bad header".into()))?,
    );
    if size_header != size_footer {
        return Err(ApkStealthError::Crypto(
            "APK Sig Block header/footer size mismatch".into(),
        ));
    }

    let pairs = &signed_apk[block_start + 8..cd_offset - 24];
    let mut cur = 0usize;
    let mut v2_value: Option<&[u8]> = None;
    while cur + 8 <= pairs.len() {
        let plen = u64::from_le_bytes(pairs[cur..cur + 8].try_into().unwrap()) as usize;
        cur += 8;
        if plen < 4 || cur + plen > pairs.len() {
            return Err(ApkStealthError::Crypto("corrupt sig block pair".into()));
        }
        let id = u32::from_le_bytes(pairs[cur..cur + 4].try_into().unwrap());
        if id == APK_V2_BLOCK_ID {
            v2_value = Some(&pairs[cur + 4..cur + plen]);
            break;
        }
        cur += plen;
    }
    let v2_block = v2_value.ok_or_else(|| ApkStealthError::Crypto("missing v2 block".into()))?;

    let mut off = 0usize;
    let signers = read_lp(v2_block, &mut off)?;
    let mut s_off = 0usize;
    let signer = read_lp(signers, &mut s_off)?;

    let mut si_off = 0usize;
    let signed_data = read_lp(signer, &mut si_off)?;
    let signatures = read_lp(signer, &mut si_off)?;
    let spki = read_lp(signer, &mut si_off)?;

    // Parse digests & first cert from signed_data
    let mut sd_off = 0usize;
    let digests = read_lp(signed_data, &mut sd_off)?;
    let certs = read_lp(signed_data, &mut sd_off)?;

    let mut d_off = 0usize;
    let first_digest = read_lp(digests, &mut d_off)?;
    let mut fd_off = 0usize;
    let digest_algo = read_u32_le(first_digest, fd_off)?;
    fd_off += 4;
    let expected_digest = read_lp(first_digest, &mut fd_off)?;
    if digest_algo != SIG_ALGO_ECDSA_WITH_SHA256 || expected_digest.len() != 32 {
        return Err(ApkStealthError::Crypto(format!(
            "unsupported digest algorithm 0x{digest_algo:04x}"
        )));
    }

    let mut c_off = 0usize;
    let first_cert = read_lp(certs, &mut c_off)?;

    // Parse ECDSA signature
    let mut sg_off = 0usize;
    let first_sig = read_lp(signatures, &mut sg_off)?;
    let mut fs_off = 0usize;
    let sig_algo = read_u32_le(first_sig, fs_off)?;
    fs_off += 4;
    let sig_der_bytes = read_lp(first_sig, &mut fs_off)?;
    if sig_algo != SIG_ALGO_ECDSA_WITH_SHA256 {
        return Err(ApkStealthError::Crypto(format!(
            "unsupported signature algorithm 0x{sig_algo:04x}"
        )));
    }

    // Extract uncompressed 65-byte SEC1 point from end of SPKI BIT STRING
    if spki.len() < 65 {
        return Err(ApkStealthError::Crypto("SPKI too short for P-256".into()));
    }
    let sec1_point = &spki[spki.len() - 65..];
    let verifying_key = VerifyingKey::from_sec1_bytes(sec1_point)
        .map_err(|e| ApkStealthError::Crypto(format!("invalid P-256 SPKI key: {e}")))?;
    let der_sig = DerSignature::from_bytes(sig_der_bytes)
        .map_err(|e| ApkStealthError::Crypto(format!("invalid ECDSA DER signature: {e}")))?;
    verifying_key
        .verify(signed_data, &der_sig)
        .map_err(|e| ApkStealthError::Crypto(format!("ECDSA v2 signature invalid: {e}")))?;

    // Verify chunked content digest with EOCD cd_offset patched back to block_start
    let mut eocd_for_hash = signed_apk[eocd_pos..].to_vec();
    eocd_for_hash[16..20].copy_from_slice(&(block_start as u32).to_le_bytes());
    let actual_digest = compute_v2_chunked_sha256(
        &signed_apk[..block_start],
        &signed_apk[cd_offset..eocd_pos],
        &eocd_for_hash,
    );
    if actual_digest.as_slice() != expected_digest {
        return Err(ApkStealthError::Crypto(
            "APK v2 chunked SHA-256 content digest mismatch".into(),
        ));
    }

    Ok(sha256_hex(first_cert))
}

fn is_v1_signature_entry(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    upper == "META-INF/MANIFEST.MF"
        || (upper.starts_with("META-INF/")
            && (upper.ends_with(".SF")
                || upper.ends_with(".RSA")
                || upper.ends_with(".DSA")
                || upper.ends_with(".EC")))
}

/// Repacks the template Zero-UI `AuraTrigger.apk` in Pure Rust with randomized package name,
/// custom label, randomized abstract socket, and a fresh per-device ECDSA-P256 APK v2 signature.
pub fn repack_and_sign_trigger_apk(
    template_apk_bytes: &[u8],
    req: &RepackTriggerRequest,
) -> Result<RepackTriggerResult, ApkStealthError> {
    validate_package_name(&req.package_name)?;
    let socket_clean = validate_socket_name(&req.socket_name)?;
    let label_clean = req.label.trim();
    if label_clean.is_empty() || label_clean.len() > 64 {
        return Err(ApkStealthError::InvalidParam(
            "trigger app label must be 1..=64 chars".into(),
        ));
    }

    let mut archive = ZipArchive::new(Cursor::new(template_apk_bytes))?;
    let mut out_cursor = Cursor::new(Vec::with_capacity(template_apk_bytes.len() + 4096));
    let mut found_manifest = false;

    {
        let mut writer = ZipWriter::new(&mut out_cursor);
        for idx in 0..archive.len() {
            let mut entry = archive.by_index(idx)?;
            let name = entry.name()?.into_owned();
            if is_v1_signature_entry(&name) {
                continue;
            }
            let mut data = Vec::with_capacity(entry.size() as usize);
            entry.read_to_end(&mut data)?;

            let orig_method = entry.compression();
            let final_data = if name == "AndroidManifest.xml" {
                found_manifest = true;
                let replacements = [
                    (TEMPLATE_TRIGGER_PACKAGE, req.package_name.as_str()),
                    (LEGACY_TRIGGER_PACKAGE, req.package_name.as_str()),
                    (TEMPLATE_TRIGGER_SOCKET, socket_clean.as_str()),
                    (TEMPLATE_TRIGGER_LABEL, label_clean),
                ];
                let (patched, count) = patch_axml_strings(&data, &replacements)?;
                if count == 0 {
                    return Err(ApkStealthError::Axml(
                        "template AndroidManifest.xml contained no patchable placeholders".into(),
                    ));
                }
                patched
            } else {
                data
            };

            // Android 11+ (API 30+) requires resources.arsc to be Stored & 4-byte aligned.
            let (method, align) =
                if name == "resources.arsc" || orig_method == CompressionMethod::Stored {
                    (CompressionMethod::Stored, 4u16)
                } else {
                    (CompressionMethod::Deflated, 1u16)
                };

            let opts = SimpleFileOptions::default()
                .compression_method(method)
                .with_alignment(align);
            writer.start_file(&name, opts)?;
            writer.write_all(&final_data)?;
        }
        writer.finish()?;
    }

    if !found_manifest {
        return Err(ApkStealthError::Axml(
            "template APK is missing AndroidManifest.xml".into(),
        ));
    }

    let unsigned_zip = out_cursor.into_inner();

    // Generate per-device ECDSA-P256 keypair (CSPRNG or test seed)
    let signing_key = if let Some(seed) = req.signing_seed {
        SigningKey::from_bytes(&seed.into())
            .map_err(|e| ApkStealthError::Crypto(format!("invalid P-256 seed: {e}")))?
    } else {
        let mut attempts = 0;
        loop {
            let mut seed = [0u8; 32];
            fill_csprng(&mut seed)?;
            if let Ok(key) = SigningKey::from_bytes(&seed.into()) {
                break key;
            }
            attempts += 1;
            if attempts > 16 {
                return Err(ApkStealthError::Crypto(
                    "failed to generate valid P-256 private scalar".into(),
                ));
            }
        }
    };

    let serial = match req.cert_serial {
        Some(s) => s,
        None => {
            let mut s = [0u8; 8];
            fill_csprng(&mut s)?;
            s
        }
    };

    let cn = req.package_name.split('.').nth(1).unwrap_or("device");
    let (cert_der, spki_der) = build_self_signed_x509_der(&signing_key, cn, &serial);
    let cert_sha256 = sha256_hex(&cert_der);
    let signed_apk = sign_apk_v2(&unsigned_zip, &signing_key, &cert_der, &spki_der)?;

    Ok(RepackTriggerResult {
        apk_bytes: signed_apk,
        package_name: req.package_name.clone(),
        label: label_clean.to_string(),
        socket_name: socket_clean,
        cert_der,
        cert_sha256,
    })
}

/// Helper to construct a minimal valid binary AXML containing a StringPool (for tests).
#[cfg(test)]
fn build_test_axml(strings: &[&str], utf8: bool) -> Vec<u8> {
    let mut str_offsets = Vec::new();
    let mut str_data = Vec::new();
    for s in strings {
        str_offsets.push(str_data.len() as u32);
        if utf8 {
            encode_utf8_len(&mut str_data, s.encode_utf16().count()).unwrap();
            encode_utf8_len(&mut str_data, s.len()).unwrap();
            str_data.extend_from_slice(s.as_bytes());
            str_data.push(0);
        } else {
            let units: Vec<u16> = s.encode_utf16().collect();
            encode_utf16_len(&mut str_data, units.len());
            for u in units {
                str_data.extend_from_slice(&u.to_le_bytes());
            }
            str_data.extend_from_slice(&[0, 0]);
        }
    }
    while !str_data.len().is_multiple_of(4) {
        str_data.push(0);
    }
    let strings_start = 28 + strings.len() * 4;
    let pool_size = strings_start + str_data.len();
    let tail_chunk = [0x80u8, 0x01, 0x08, 0x00, 0x08, 0x00, 0x00, 0x00]; // dummy RES_XML_RESOURCE_MAP
    let root_size = 8 + pool_size + tail_chunk.len();

    let mut out = Vec::with_capacity(root_size);
    out.extend_from_slice(&RES_XML_TYPE.to_le_bytes());
    out.extend_from_slice(&8u16.to_le_bytes());
    out.extend_from_slice(&(root_size as u32).to_le_bytes());

    out.extend_from_slice(&RES_STRING_POOL_TYPE.to_le_bytes());
    out.extend_from_slice(&28u16.to_le_bytes());
    out.extend_from_slice(&(pool_size as u32).to_le_bytes());
    out.extend_from_slice(&(strings.len() as u32).to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // style_count
    out.extend_from_slice(&(if utf8 { UTF8_FLAG } else { 0 }).to_le_bytes());
    out.extend_from_slice(&(strings_start as u32).to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // styles_start
    for off in str_offsets {
        out.extend_from_slice(&off.to_le_bytes());
    }
    out.extend_from_slice(&str_data);
    out.extend_from_slice(&tail_chunk);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_template_apk(utf8_axml: bool) -> Vec<u8> {
        let axml = build_test_axml(
            &[
                "manifest",
                TEMPLATE_TRIGGER_PACKAGE,
                TEMPLATE_TRIGGER_LABEL,
                "a.a.A",
                "s",
                TEMPLATE_TRIGGER_SOCKET,
            ],
            utf8_axml,
        );
        let mut cursor = Cursor::new(Vec::new());
        {
            let mut writer = ZipWriter::new(&mut cursor);
            let stored = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
            let deflated =
                SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
            writer.start_file("AndroidManifest.xml", deflated).unwrap();
            writer.write_all(&axml).unwrap();
            writer.start_file("resources.arsc", stored).unwrap();
            writer
                .write_all(&[0x02, 0x00, 0x0c, 0x00, 0x10, 0x00, 0x00, 0x00])
                .unwrap();
            writer.start_file("classes.dex", deflated).unwrap();
            writer.write_all(b"dex\n035\0AURA_TEST_DEX").unwrap();
            writer.start_file("META-INF/MANIFEST.MF", deflated).unwrap();
            writer.write_all(b"Manifest-Version: 1.0\n").unwrap();
            writer.finish().unwrap();
        }
        cursor.into_inner()
    }

    #[test]
    fn random_package_and_socket_names_match_strict_patterns() {
        let pkg = generate_random_package_name().unwrap();
        assert!(pkg.starts_with("com."));
        let parts: Vec<&str> = pkg.split('.').collect();
        assert_eq!(parts.len(), 3);
        assert_eq!(parts[1].len(), 8);
        assert_eq!(parts[2].len(), 6);
        validate_package_name(&pkg).unwrap();

        let sock = generate_random_socket_name().unwrap();
        assert_eq!(sock.len(), 12);
        assert!(sock.chars().next().unwrap().is_ascii_lowercase());
        validate_socket_name(&sock).unwrap();
    }

    #[test]
    fn repacks_utf16_and_utf8_axml_and_signs_verifiable_apk_v2() {
        for utf8 in [false, true] {
            let tpl = build_template_apk(utf8);
            let req = RepackTriggerRequest {
                package_name: "com.qxzmplka.vbnrty".into(),
                label: "System Update".into(),
                socket_name: "k9m2x7p4q1w8".into(),
                signing_seed: Some([0x42u8; 32]),
                cert_serial: Some([0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88]),
            };
            let res = repack_and_sign_trigger_apk(&tpl, &req).unwrap();
            assert_eq!(res.package_name, "com.qxzmplka.vbnrty");
            assert_eq!(res.label, "System Update");
            assert_eq!(res.socket_name, "k9m2x7p4q1w8");
            assert_eq!(res.cert_sha256.len(), 64);

            // Cryptographically verify APK Signature Scheme v2 digest + ECDSA signature
            let verified_sha = verify_apk_v2_signature(&res.apk_bytes).unwrap();
            assert_eq!(verified_sha, res.cert_sha256);

            // Inspect repacked ZIP: no stale META-INF v1 files, patched AXML strings, Stored resources.arsc
            let mut z = ZipArchive::new(Cursor::new(&res.apk_bytes)).unwrap();
            assert!(z.by_name("META-INF/MANIFEST.MF").is_err());
            {
                let arsc = z.by_name("resources.arsc").unwrap();
                assert_eq!(arsc.compression(), CompressionMethod::Stored);
                assert_eq!(arsc.data_start().expect("data_start") % 4, 0);
            }
            let mut manifest_bytes = Vec::new();
            z.by_name("AndroidManifest.xml")
                .unwrap()
                .read_to_end(&mut manifest_bytes)
                .unwrap();
            let strings = read_axml_strings(&manifest_bytes).unwrap();
            assert!(strings.iter().any(|s| s == "com.qxzmplka.vbnrty"));
            assert!(strings.iter().any(|s| s == "System Update"));
            assert!(strings.iter().any(|s| s == "k9m2x7p4q1w8"));
            assert!(strings.iter().any(|s| s == "a.a.A"));
            assert!(!strings.iter().any(|s| s == TEMPLATE_TRIGGER_PACKAGE));
            assert!(!strings.iter().any(|s| s == TEMPLATE_TRIGGER_SOCKET));

            // Tampering with signed APK must fail V2 verification
            let mut tampered = res.apk_bytes.clone();
            tampered[12] ^= 0xff;
            assert!(verify_apk_v2_signature(&tampered).is_err());
        }
    }
}
