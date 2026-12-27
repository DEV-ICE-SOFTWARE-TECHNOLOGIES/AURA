//! Pure-Rust self-signed X.509 v3 OTA certificate, `otacerts.zip`, and Android whole-file
//! OTA ZIP signer (PKCS#7 / CMS `SignedData` + EOCD 6-byte footer).

use base64::Engine;
use rsa::pkcs8::EncodePublicKey;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::key::AvbKeyPair;
use crate::{AvbError, AvbResult};

const OID_RSA_ENCRYPTION: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
const OID_SHA256_WITH_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];
const OID_SHA256: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];
const OID_COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];
const OID_PKCS7_DATA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01];
const OID_PKCS7_SIGNED_DATA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OtaZipVerifyReport {
    pub valid: bool,
    pub signed_region_len: usize,
    pub cms_len: usize,
    pub comment_len: usize,
}

fn der_len(len: usize) -> Vec<u8> {
    if len < 0x80 {
        return vec![len as u8];
    }
    let mut tmp = Vec::new();
    let mut v = len;
    while v > 0 {
        tmp.push((v & 0xff) as u8);
        v >>= 8;
    }
    tmp.reverse();
    let mut out = Vec::with_capacity(1 + tmp.len());
    out.push(0x80 | tmp.len() as u8);
    out.extend_from_slice(&tmp);
    out
}

fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let len_bytes = der_len(body.len());
    let mut out = Vec::with_capacity(1 + len_bytes.len() + body.len());
    out.push(tag);
    out.extend_from_slice(&len_bytes);
    out.extend_from_slice(body);
    out
}

fn der_seq(items: &[&[u8]]) -> Vec<u8> {
    let body: Vec<u8> = items.iter().flat_map(|s| s.iter().copied()).collect();
    der_tlv(0x30, &body)
}

fn der_set(items: &[&[u8]]) -> Vec<u8> {
    let body: Vec<u8> = items.iter().flat_map(|s| s.iter().copied()).collect();
    der_tlv(0x31, &body)
}

fn der_int_unsigned(val: &[u8]) -> Vec<u8> {
    let mut start = 0;
    while start + 1 < val.len() && val[start] == 0 {
        start += 1;
    }
    let trimmed = &val[start..];
    let mut body = Vec::with_capacity(trimmed.len() + 1);
    if trimmed[0] & 0x80 != 0 {
        body.push(0);
    }
    body.extend_from_slice(trimmed);
    der_tlv(0x02, &body)
}

fn der_oid(oid: &[u8]) -> Vec<u8> {
    der_tlv(0x06, oid)
}

fn der_oct(data: &[u8]) -> Vec<u8> {
    der_tlv(0x04, data)
}

fn der_bitstr(data: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(1 + data.len());
    body.push(0);
    body.extend_from_slice(data);
    der_tlv(0x03, &body)
}

fn der_null() -> Vec<u8> {
    vec![0x05, 0x00]
}

fn der_alg_id(oid: &[u8]) -> Vec<u8> {
    let o = der_oid(oid);
    let n = der_null();
    der_seq(&[&o, &n])
}

fn der_cn_name(common_name: &str) -> Vec<u8> {
    let oid = der_oid(OID_COMMON_NAME);
    let val = der_tlv(0x0c, common_name.as_bytes());
    let atv = der_seq(&[&oid, &val]);
    let rdn = der_set(&[&atv]);
    der_seq(&[&rdn])
}

/// Builds a self-signed X.509 v3 certificate (DER) signed with `sha256WithRSAEncryption`.
pub fn build_self_signed_ota_x509_der(
    key: &AvbKeyPair,
    common_name: &str,
    serial: u64,
) -> AvbResult<Vec<u8>> {
    let ver_inner = der_int_unsigned(&[2]); // v3
    let version = der_tlv(0xa0, &ver_inner);
    let serial_der = der_int_unsigned(&serial.to_be_bytes());
    let sig_alg = der_alg_id(OID_SHA256_WITH_RSA);
    let name = der_cn_name(common_name);
    let not_before = der_tlv(0x17, b"260101000000Z");
    let not_after = der_tlv(0x17, b"491231235959Z");
    let validity = der_seq(&[&not_before, &not_after]);
    let spki = key
        .public_key()
        .to_public_key_der()
        .map_err(|e| AvbError::Crypto(format!("SPKI DER encode failed: {e}")))?;

    let tbs = der_seq(&[
        &version,
        &serial_der,
        &sig_alg,
        &name,
        &validity,
        &name,
        spki.as_bytes(),
    ]);
    let sig = key.sign_pkcs1v15_sha256(&tbs)?;
    let sig_bits = der_bitstr(&sig);
    Ok(der_seq(&[&tbs, &sig_alg, &sig_bits]))
}

/// Standard CRC-32 IEEE (`0xEDB8_8320`) used by ZIP headers.
fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xffff_ffff;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0xedb8_8320;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}

/// Packs an X.509 certificate (PEM-armored) into a stored `otacerts.zip` archive
/// using zero external ZIP crates (keeps `aura-wasm` strictly at 0 imports).
pub fn build_otacerts_zip(cert_der: &[u8], cert_name: &str) -> AvbResult<Vec<u8>> {
    let b64 = base64::engine::general_purpose::STANDARD.encode(cert_der);
    let mut pem = String::from("-----BEGIN CERTIFICATE-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        pem.push_str(std::str::from_utf8(chunk).unwrap_or(""));
        pem.push('\n');
    }
    pem.push_str("-----END CERTIFICATE-----\n");

    let name = format!("{cert_name}.x509.pem");
    let name_bytes = name.as_bytes();
    let payload = pem.as_bytes();
    let crc = crc32_ieee(payload);
    let len_u32 = u32::try_from(payload.len())
        .map_err(|_| AvbError::InvalidFormat("otacerts entry exceeds u32".into()))?;
    let name_len = u16::try_from(name_bytes.len())
        .map_err(|_| AvbError::InvalidFormat("otacerts name exceeds u16".into()))?;

    let mut out =
        Vec::with_capacity(30 + name_bytes.len() + payload.len() + 46 + name_bytes.len() + 22);
    // Local file header (PK\x03\x04)
    out.extend_from_slice(b"PK\x03\x04");
    out.extend_from_slice(&20u16.to_le_bytes()); // version needed
    out.extend_from_slice(&0u16.to_le_bytes()); // flags
    out.extend_from_slice(&0u16.to_le_bytes()); // method = Stored
    out.extend_from_slice(&0u16.to_le_bytes()); // mod time
    out.extend_from_slice(&0u16.to_le_bytes()); // mod date
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&len_u32.to_le_bytes()); // compressed size
    out.extend_from_slice(&len_u32.to_le_bytes()); // uncompressed size
    out.extend_from_slice(&name_len.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // extra len
    out.extend_from_slice(name_bytes);
    out.extend_from_slice(payload);

    // Central directory header (PK\x01\x02)
    let cd_offset = out.len() as u32;
    out.extend_from_slice(b"PK\x01\x02");
    out.extend_from_slice(&20u16.to_le_bytes()); // version made by
    out.extend_from_slice(&20u16.to_le_bytes()); // version needed
    out.extend_from_slice(&0u16.to_le_bytes()); // flags
    out.extend_from_slice(&0u16.to_le_bytes()); // method = Stored
    out.extend_from_slice(&0u16.to_le_bytes()); // mod time
    out.extend_from_slice(&0u16.to_le_bytes()); // mod date
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&len_u32.to_le_bytes());
    out.extend_from_slice(&len_u32.to_le_bytes());
    out.extend_from_slice(&name_len.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // extra len
    out.extend_from_slice(&0u16.to_le_bytes()); // comment len
    out.extend_from_slice(&0u16.to_le_bytes()); // disk number start
    out.extend_from_slice(&0u16.to_le_bytes()); // internal file attrs
    out.extend_from_slice(&0u32.to_le_bytes()); // external file attrs
    out.extend_from_slice(&0u32.to_le_bytes()); // relative offset of local header
    out.extend_from_slice(name_bytes);
    let cd_size = (out.len() as u32) - cd_offset;

    // End of central directory record (PK\x05\x06)
    out.extend_from_slice(b"PK\x05\x06");
    out.extend_from_slice(&0u16.to_le_bytes()); // disk number
    out.extend_from_slice(&0u16.to_le_bytes()); // cd disk
    out.extend_from_slice(&1u16.to_le_bytes()); // entries on disk
    out.extend_from_slice(&1u16.to_le_bytes()); // total entries
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // comment len
    Ok(out)
}

fn find_eocd_offset(zip_bytes: &[u8]) -> AvbResult<usize> {
    let min_len = 22usize;
    if zip_bytes.len() < min_len {
        return Err(AvbError::InvalidFormat("ZIP shorter than 22 bytes".into()));
    }
    let search_start = zip_bytes.len().saturating_sub(65557);
    for i in (search_start..=zip_bytes.len() - min_len).rev() {
        if &zip_bytes[i..i + 4] == b"PK\x05\x06" {
            let comment_len = u16::from_le_bytes([zip_bytes[i + 20], zip_bytes[i + 21]]) as usize;
            if i + 22 + comment_len == zip_bytes.len() {
                return Ok(i);
            }
        }
    }
    Err(AvbError::InvalidFormat("ZIP EOCD record not found".into()))
}

fn build_cms_signed_data(
    cert_der: &[u8],
    issuer_cn: &str,
    serial: u64,
    sig_bytes: &[u8],
) -> Vec<u8> {
    let version = der_int_unsigned(&[1]);
    let sha256_alg = der_alg_id(OID_SHA256);
    let digest_algs = der_set(&[&sha256_alg]);
    let encap_oid = der_oid(OID_PKCS7_DATA);
    let encap = der_seq(&[&encap_oid]);
    let certs = der_tlv(0xa0, cert_der);

    let issuer = der_cn_name(issuer_cn);
    let serial_der = der_int_unsigned(&serial.to_be_bytes());
    let sid = der_seq(&[&issuer, &serial_der]);
    let sig_alg = der_alg_id(OID_RSA_ENCRYPTION);
    let sig_oct = der_oct(sig_bytes);
    let signer_info = der_seq(&[&version, &sid, &sha256_alg, &sig_alg, &sig_oct]);
    let signer_infos = der_set(&[&signer_info]);

    let signed_data = der_seq(&[&version, &digest_algs, &encap, &certs, &signer_infos]);
    let sd_oid = der_oid(OID_PKCS7_SIGNED_DATA);
    let sd_wrapped = der_tlv(0xa0, &signed_data);
    der_seq(&[&sd_oid, &sd_wrapped])
}

/// Signs an Android whole-file OTA ZIP by appending a PKCS#7/CMS `SignedData` signature inside
/// the EOCD comment with the official 6-byte footer (`[sig_start_from_end, 0xFF, 0xFF, comment_len]`).
pub fn sign_whole_file_ota_zip(
    zip_bytes: &[u8],
    key: &AvbKeyPair,
    cert_der: &[u8],
) -> AvbResult<Vec<u8>> {
    let eocd_off = find_eocd_offset(zip_bytes)?;
    let unsigned_prefix = &zip_bytes[..eocd_off + 20];
    let sig_bytes = key.sign_pkcs1v15_sha256(unsigned_prefix)?;
    let cms = build_cms_signed_data(cert_der, "AURA Vault OTA", 1, &sig_bytes);

    let comment_len = cms.len() + 6;
    if comment_len > u16::MAX as usize {
        return Err(AvbError::SizeLimitExceeded {
            need: comment_len,
            limit: u16::MAX as usize,
        });
    }
    let sig_start_from_end = comment_len as u16;
    let comment_len_u16 = comment_len as u16;

    let mut out = Vec::with_capacity(unsigned_prefix.len() + 2 + comment_len);
    out.extend_from_slice(unsigned_prefix);
    out.extend_from_slice(&comment_len_u16.to_le_bytes());
    out.extend_from_slice(&cms);
    out.extend_from_slice(&sig_start_from_end.to_le_bytes());
    out.extend_from_slice(&[0xff, 0xff]);
    out.extend_from_slice(&comment_len_u16.to_le_bytes());
    Ok(out)
}

/// Parses a DER TLV element returning `(tag, value_slice, next_offset)`.
fn parse_der_tlv(buf: &[u8], off: usize) -> AvbResult<(u8, &[u8], usize)> {
    let tag = *buf
        .get(off)
        .ok_or_else(|| AvbError::InvalidFormat("DER truncated tag".into()))?;
    let l0 = *buf
        .get(off + 1)
        .ok_or_else(|| AvbError::InvalidFormat("DER truncated len".into()))?;
    let (len, hdr_len) = if l0 & 0x80 == 0 {
        (l0 as usize, 2usize)
    } else {
        let count = (l0 & 0x7f) as usize;
        if count == 0 || count > 4 {
            return Err(AvbError::InvalidFormat("DER invalid len bytes".into()));
        }
        let mut val = 0usize;
        for i in 0..count {
            val = (val << 8)
                | (*buf
                    .get(off + 2 + i)
                    .ok_or_else(|| AvbError::InvalidFormat("DER truncated long len".into()))?
                    as usize);
        }
        (val, 2 + count)
    };
    let start = off + hdr_len;
    let end = start
        .checked_add(len)
        .ok_or_else(|| AvbError::InvalidFormat("DER len overflow".into()))?;
    let body = buf
        .get(start..end)
        .ok_or_else(|| AvbError::InvalidFormat("DER value out of bounds".into()))?;
    Ok((tag, body, end))
}

fn extract_sig_from_cms(cms: &[u8]) -> AvbResult<Vec<u8>> {
    let (t0, content_info, _) = parse_der_tlv(cms, 0)?;
    if t0 != 0x30 {
        return Err(AvbError::InvalidFormat("CMS ContentInfo not SEQ".into()));
    }
    let (_, _, p) = parse_der_tlv(content_info, 0)?; // oid
    let (tw, wrapped, _) = parse_der_tlv(content_info, p)?;
    if tw != 0xa0 {
        return Err(AvbError::InvalidFormat("CMS missing [0] SignedData".into()));
    }
    let (_, sd, _) = parse_der_tlv(wrapped, 0)?;
    let mut pos = 0usize;
    let mut last_body = &[][..];
    while pos < sd.len() {
        let (_, body, next) = parse_der_tlv(sd, pos)?;
        last_body = body;
        pos = next;
    }
    let (_, signer_info, _) = parse_der_tlv(last_body, 0)?;
    let mut sp = 0usize;
    let mut sig = &[][..];
    while sp < signer_info.len() {
        let (tg, body, next) = parse_der_tlv(signer_info, sp)?;
        if tg == 0x04 {
            sig = body;
        }
        sp = next;
    }
    if sig.is_empty() {
        return Err(AvbError::InvalidFormat("CMS signature octet empty".into()));
    }
    Ok(sig.to_vec())
}

/// Verifies an Android whole-file OTA ZIP signature against `pub_key`.
pub fn verify_whole_file_ota_zip(
    signed_zip: &[u8],
    pub_key: &rsa::PublicKey,
) -> AvbResult<OtaZipVerifyReport> {
    if signed_zip.len() < 28 {
        return Err(AvbError::InvalidFormat("signed OTA ZIP too small".into()));
    }
    let n = signed_zip.len();
    let footer = &signed_zip[n - 6..];
    if footer[2] != 0xff || footer[3] != 0xff {
        return Err(AvbError::InvalidFormat(
            "missing Android OTA 0xFFFF footer marker".into(),
        ));
    }
    let sig_start_from_end = u16::from_le_bytes([footer[0], footer[1]]) as usize;
    let comment_len = u16::from_le_bytes([footer[4], footer[5]]) as usize;
    if comment_len < 6 || comment_len > n - 22 || sig_start_from_end > comment_len {
        return Err(AvbError::InvalidFormat("invalid OTA footer offsets".into()));
    }
    let eocd_off = n - 22 - comment_len;
    if &signed_zip[eocd_off..eocd_off + 4] != b"PK\x05\x06" {
        return Err(AvbError::InvalidFormat(
            "signed OTA EOCD magic mismatch".into(),
        ));
    }
    let cms_start = n - sig_start_from_end;
    let cms = &signed_zip[cms_start..n - 6];
    let sig = extract_sig_from_cms(cms)?;
    let signed_region = &signed_zip[..eocd_off + 20];
    AvbKeyPair::verify_pkcs1v15_sha256(pub_key, signed_region, &sig)?;
    let _digest_len = Sha256::digest(signed_region).len();

    Ok(OtaZipVerifyReport {
        valid: true,
        signed_region_len: signed_region.len(),
        cms_len: cms.len(),
        comment_len,
    })
}

#[cfg(test)]
mod tests {
    use std::io::{Cursor, Write};
    use zip::ZipWriter;
    use zip::write::SimpleFileOptions;

    use super::*;

    #[test]
    fn x509_otacerts_and_whole_file_ota_zip_sign_and_verify() {
        let kp = AvbKeyPair::generate_with_seed(2048, [0x61u8; 32]).unwrap();
        let cert = build_self_signed_ota_x509_der(&kp, "AURA Vault OTA", 42).unwrap();
        assert_eq!(cert[0], 0x30);

        let otacerts = build_otacerts_zip(&cert, "aura_vault").unwrap();
        let mut zr = zip::ZipArchive::new(Cursor::new(&otacerts)).unwrap();
        assert_eq!(zr.len(), 1);
        assert_eq!(
            zr.by_index(0).unwrap().name().unwrap().as_ref(),
            "aura_vault.x509.pem"
        );

        // Build a minimal valid ZIP to sign.
        let mut cur = Cursor::new(Vec::new());
        {
            let mut w = ZipWriter::new(&mut cur);
            w.start_file("payload.bin", SimpleFileOptions::default())
                .unwrap();
            w.write_all(b"CrAU_DUMMY_OTA_PAYLOAD").unwrap();
            w.finish().unwrap();
        }
        let unsigned = cur.into_inner();
        let signed = sign_whole_file_ota_zip(&unsigned, &kp, &cert).unwrap();
        let rep = verify_whole_file_ota_zip(&signed, &kp.public_key()).unwrap();
        assert!(rep.valid);

        let mut tampered = signed;
        tampered[40] ^= 0x01;
        assert!(verify_whole_file_ota_zip(&tampered, &kp.public_key()).is_err());
    }
}
