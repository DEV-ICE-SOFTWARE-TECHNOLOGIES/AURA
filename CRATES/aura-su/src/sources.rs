use aura_pkg::{PackageArchive, sha256_hex, verify_sha256};
use sha2::{Digest, Sha256};

use crate::error::{RootError, RootResult};

pub const MIN_MAGISK_APK_BYTES: usize = 100 * 1024;
pub const MIN_AARCH64_ELF_BYTES: usize = 4 * 1024;
const EM_AARCH64: u16 = 183;

pub fn verify_artifact_sha256(bytes: &[u8], expected_hex: &str) -> RootResult<String> {
    verify_sha256(bytes, expected_hex)?;
    Ok(sha256_hex(bytes))
}

/// Verifies a downloaded Magisk APK artifact (`>= 100 KB`, valid ZIP, contains
/// `AndroidManifest.xml` and `META-INF/com/google/android/update-binary`).
pub fn verify_magisk_apk(bytes: &[u8]) -> RootResult<()> {
    if bytes.len() < MIN_MAGISK_APK_BYTES {
        return Err(RootError::ArtifactVerificationFailed(format!(
            "Magisk APK smaller than {MIN_MAGISK_APK_BYTES} bytes ({} bytes)",
            bytes.len()
        )));
    }
    let archive = PackageArchive::from_bytes(bytes.to_vec())?;
    let entries = archive.list_entries()?;
    let has_manifest = entries.iter().any(|e| e == "AndroidManifest.xml");
    let has_update_binary = entries
        .iter()
        .any(|e| e == "META-INF/com/google/android/update-binary");
    if !has_manifest || !has_update_binary {
        return Err(RootError::ArtifactVerificationFailed(
            "Magisk APK missing AndroidManifest.xml or META-INF/com/google/android/update-binary"
                .into(),
        ));
    }
    Ok(())
}

/// Verifies an AArch64 ELF binary (`ksud`, `kptools`, `*_kernelsu.ko`):
/// `>= 4 KB`, `\x7fELF` magic, 64-bit little-endian, `e_machine == 183` (`EM_AARCH64`).
pub fn verify_aarch64_elf(bytes: &[u8]) -> RootResult<()> {
    if bytes.len() < MIN_AARCH64_ELF_BYTES {
        return Err(RootError::ArtifactVerificationFailed(format!(
            "ELF binary smaller than {MIN_AARCH64_ELF_BYTES} bytes ({} bytes)",
            bytes.len()
        )));
    }
    if &bytes[0..4] != b"\x7fELF" {
        return Err(RootError::ArtifactVerificationFailed(
            "missing \\x7fELF magic header".into(),
        ));
    }
    // EI_CLASS == 2 (ELF64), EI_DATA == 1 (little-endian)
    if bytes[4] != 2 || bytes[5] != 1 {
        return Err(RootError::ArtifactVerificationFailed(format!(
            "unsupported ELF class/endianness (class={}, data={})",
            bytes[4], bytes[5]
        )));
    }
    let e_machine = u16::from_le_bytes([bytes[18], bytes[19]]);
    if e_machine != EM_AARCH64 {
        return Err(RootError::ArtifactVerificationFailed(format!(
            "ELF e_machine is {e_machine}, expected {EM_AARCH64} (EM_AARCH64)"
        )));
    }
    Ok(())
}

/// Computes a deterministic SHA-256 bundle fingerprint sorted by artifact ID.
pub fn bundle_fingerprint(artifacts: &[(&str, &str)]) -> String {
    let mut sorted: Vec<(&str, String)> = artifacts
        .iter()
        .map(|(id, hash)| (*id, hash.trim().to_ascii_lowercase()))
        .collect();
    sorted.sort_by(|a, b| a.0.cmp(b.0).then_with(|| a.1.cmp(&b.1)));

    let mut hasher = Sha256::new();
    for (id, hash) in sorted {
        hasher.update(id.as_bytes());
        hasher.update(b":");
        hasher.update(hash.as_bytes());
        hasher.update(b"\n");
    }
    hex::encode(hasher.finalize())
}

#[cfg(test)]
mod tests {
    use std::io::{Cursor, Write};

    use zip::write::SimpleFileOptions;
    use zip::{CompressionMethod, ZipWriter};

    use super::*;

    fn build_test_apk(with_manifest: bool, with_updater: bool, padding: usize) -> Vec<u8> {
        let mut cursor = Cursor::new(Vec::new());
        {
            let mut writer = ZipWriter::new(&mut cursor);
            let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
            if with_manifest {
                writer.start_file("AndroidManifest.xml", opts).unwrap();
                writer.write_all(b"manifest").unwrap();
            }
            if with_updater {
                writer
                    .start_file("META-INF/com/google/android/update-binary", opts)
                    .unwrap();
                writer.write_all(b"#!/sbin/sh\n").unwrap();
            }
            if padding > 0 {
                writer.start_file("classes.dex", opts).unwrap();
                writer.write_all(&vec![0xAAu8; padding]).unwrap();
            }
            writer.finish().unwrap();
        }
        cursor.into_inner()
    }

    fn build_elf(machine: u16, size: usize) -> Vec<u8> {
        let mut buf = vec![0u8; size];
        buf[0..4].copy_from_slice(b"\x7fELF");
        buf[4] = 2; // ELFCLASS64
        buf[5] = 1; // ELFDATA2LSB
        buf[18..20].copy_from_slice(&machine.to_le_bytes());
        buf
    }

    #[test]
    fn verifies_valid_and_rejects_invalid_magisk_apks() {
        let valid = build_test_apk(true, true, 110 * 1024);
        assert!(verify_magisk_apk(&valid).is_ok());

        let too_small = build_test_apk(true, true, 128);
        assert!(verify_magisk_apk(&too_small).is_err());

        let missing_updater = build_test_apk(true, false, 110 * 1024);
        assert!(verify_magisk_apk(&missing_updater).is_err());

        let missing_manifest = build_test_apk(false, true, 110 * 1024);
        assert!(verify_magisk_apk(&missing_manifest).is_err());
    }

    #[test]
    fn verifies_aarch64_elf_and_rejects_x86_or_truncated() {
        let arm64 = build_elf(EM_AARCH64, 8192);
        assert!(verify_aarch64_elf(&arm64).is_ok());

        let x86_64 = build_elf(62, 8192);
        assert!(verify_aarch64_elf(&x86_64).is_err());

        let too_small = build_elf(EM_AARCH64, 1024);
        assert!(verify_aarch64_elf(&too_small).is_err());

        let mut bad_magic = build_elf(EM_AARCH64, 8192);
        bad_magic[0] = b'X';
        assert!(verify_aarch64_elf(&bad_magic).is_err());
    }

    #[test]
    fn bundle_fingerprint_is_order_independent() {
        let f1 = bundle_fingerprint(&[("ksud", "ABCD"), ("magisk", "1234")]);
        let f2 = bundle_fingerprint(&[("magisk", "1234"), ("ksud", "abcd")]);
        assert_eq!(f1, f2);
        assert_eq!(f1.len(), 64);
    }
}
