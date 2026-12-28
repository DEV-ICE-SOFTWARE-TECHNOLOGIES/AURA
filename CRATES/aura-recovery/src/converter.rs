//! Clean-room Pure-Rust donor recovery converter:
//! - Repacks donor `boot.img` / `recovery.img` ramdisk via `aura-su::boot_img_core`.
//! - Preserves the original donor recovery binary at `sbin/recovery_legacy`.
//! - Preserves all `prepdecrypt` / FBE / Vendor HAL assets untouched.
//! - Injects the AURA Recovery launcher hook and `/etc/aura/seamless.pub`.

use aura_pkg::sha256_hex;
use aura_su::seamless::{SEAMLESS_PUBLIC_KEY_PATH, ensure_seamless_keypair};
use aura_su::{
    BootImageHeader, CpioEntry, FsOps, build_newc_cpio, decompress_ramdisk,
    inspect_boot_image_bytes, parse_newc_cpio, rebuild_boot_image_preserving_sections,
    recompress_ramdisk,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::donor::{DonorFlavor, DonorInspection, detect_donor_flavor, find_fbe_decrypt_assets};

pub const LEGACY_RECOVERY_PATH: &str = "sbin/recovery_legacy";
pub const AURA_RECOVERY_BIN_PATH: &str = "sbin/aura";
pub const AURA_RECOVERY_HOOK_PATH: &str = "etc/init/aura_recovery.rc";
pub const AURA_RECOVERY_MANIFEST_PATH: &str = "etc/aura/recovery.json";
pub const AURA_SEAMLESS_PUB_RAMDISK_PATH: &str = "etc/aura/seamless.pub";

pub type RecoveryResult<T> = Result<T, RecoveryError>;

#[derive(Debug, Error)]
pub enum RecoveryError {
    #[error("donor image has an unsupported ramdisk: {0}")]
    UnsupportedRamdisk(String),
    #[error("invalid seamless Ed25519 public key: {0}")]
    InvalidPublicKey(String),
    #[error("invalid AURA recovery binary: {0}")]
    InvalidAuraBinary(String),
    #[error("root engine error: {0}")]
    Root(#[from] aura_su::RootError),
    #[error("serialization error: {0}")]
    Serde(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConversionRequest {
    /// Hex-encoded Ed25519 public key injected at `/etc/aura/seamless.pub`.
    pub seamless_pubkey_hex: String,
    /// Optional label stored in `/etc/aura/recovery.json`.
    pub device_codename: Option<String>,
    /// Optional ARM64/Linux ELF binary embedded at `/sbin/aura` (mode `0755`).
    #[serde(default)]
    pub aura_binary_bytes: Option<Vec<u8>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConversionReport {
    pub donor_flavor: DonorFlavor,
    pub input_sha256: String,
    pub output_sha256: String,
    pub output_size: usize,
    pub legacy_fallback_preserved: bool,
    pub aura_binary_embedded: bool,
    pub fbe_assets_preserved: Vec<String>,
    pub injected_paths: Vec<String>,
    pub output_bytes: Vec<u8>,
}

/// Inspects a raw donor recovery image buffer (100% OS-free).
pub fn inspect_donor_recovery(bytes: &[u8]) -> RecoveryResult<DonorInspection> {
    let info = inspect_boot_image_bytes(bytes)?;
    let (entries, _compression) = extract_cpio_entries(bytes, &info.header)?;
    let flavor = detect_donor_flavor(&entries);
    let fbe_assets = find_fbe_decrypt_assets(&entries);
    let has_legacy_recovery_bin = entries
        .iter()
        .any(|e| e.name == "sbin/recovery" || e.name == "system/bin/recovery");
    let has_existing_seamless_pub = entries
        .iter()
        .any(|e| e.name == AURA_SEAMLESS_PUB_RAMDISK_PATH);

    Ok(DonorInspection {
        flavor,
        total_size: bytes.len(),
        sha256: info.sha256,
        header_version: info.header.header_version,
        entry_count: entries.len(),
        has_legacy_recovery_bin,
        has_fbe_decrypt_assets: !fbe_assets.is_empty(),
        fbe_assets_found: fbe_assets,
        has_existing_seamless_pub,
    })
}

/// Converts a donor recovery image into an AURA Recovery image while preserving
/// the donor binary at `sbin/recovery_legacy`, all FBE decryption assets,
/// ramdisk compression (plain/GZIP), and v0–v4 auxiliary sections (`second`, `recovery_dtbo`, `dtb`, `boot_signature`).
pub fn convert_donor_recovery(
    donor_bytes: &[u8],
    req: &ConversionRequest,
) -> RecoveryResult<ConversionReport> {
    let pubkey_clean = req.seamless_pubkey_hex.trim().to_ascii_lowercase();
    if pubkey_clean.len() != 64 || !pubkey_clean.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(RecoveryError::InvalidPublicKey(
            "expected 64-character hex Ed25519 public key".into(),
        ));
    }

    let info = inspect_boot_image_bytes(donor_bytes)?;
    let (mut entries, compression) = extract_cpio_entries(donor_bytes, &info.header)?;
    let donor_flavor = detect_donor_flavor(&entries);
    let fbe_assets_preserved = find_fbe_decrypt_assets(&entries);

    // 1. Preserve the donor recovery binary at `sbin/recovery_legacy` (never overwrite an existing one).
    let mut legacy_fallback_preserved = entries.iter().any(|e| e.name == LEGACY_RECOVERY_PATH);
    if !legacy_fallback_preserved
        && let Some(donor_bin) = entries
            .iter()
            .find(|e| e.name == "sbin/recovery" || e.name == "system/bin/recovery")
            .cloned()
    {
        entries.push(CpioEntry {
            name: LEGACY_RECOVERY_PATH.to_string(),
            ..donor_bin
        });
        legacy_fallback_preserved = true;
    }

    let mut injected_paths = Vec::new();
    if legacy_fallback_preserved {
        injected_paths.push(LEGACY_RECOVERY_PATH.to_string());
    }

    // 2. Optionally embed `/sbin/aura` binary (validated as non-empty ELF).
    if let Some(bin) = &req.aura_binary_bytes {
        if bin.is_empty() || !bin.starts_with(b"\x7fELF") {
            return Err(RecoveryError::InvalidAuraBinary(
                "expected non-empty ELF binary (magic 0x7f ELF)".into(),
            ));
        }
        upsert_entry(&mut entries, AURA_RECOVERY_BIN_PATH, 0o100_755, bin.clone());
        injected_paths.push(AURA_RECOVERY_BIN_PATH.to_string());
    }
    let aura_binary_embedded = entries.iter().any(|e| e.name == AURA_RECOVERY_BIN_PATH);

    // 3. Inject `/etc/aura/seamless.pub` (exact key pairing with Android's `/data/adb/aura/seamless.key`).
    upsert_entry(
        &mut entries,
        AURA_SEAMLESS_PUB_RAMDISK_PATH,
        0o100_644,
        format!("{pubkey_clean}\n").into_bytes(),
    );
    injected_paths.push(AURA_SEAMLESS_PUB_RAMDISK_PATH.to_string());

    // 4. Inject AURA Recovery metadata JSON.
    let meta_json = serde_json::json!({
        "aura_recovery": true,
        "donor_flavor": donor_flavor,
        "legacy_fallback": format!("/{LEGACY_RECOVERY_PATH}"),
        "aura_binary": format!("/{AURA_RECOVERY_BIN_PATH}"),
        "aura_binary_embedded": aura_binary_embedded,
        "seamless_pubkey": SEAMLESS_PUBLIC_KEY_PATH,
        "device_codename": req.device_codename,
        "fbe_assets_count": fbe_assets_preserved.len(),
    });
    upsert_entry(
        &mut entries,
        AURA_RECOVERY_MANIFEST_PATH,
        0o100_644,
        serde_json::to_vec_pretty(&meta_json).map_err(|e| RecoveryError::Serde(e.to_string()))?,
    );
    injected_paths.push(AURA_RECOVERY_MANIFEST_PATH.to_string());

    // 5. Inject init rc hook starting AURA Recovery DRM/KMS UI with legacy fallback comment.
    let rc = format!(
        "# AURA Recovery launcher (MIT OR Apache-2.0)\n\
         # Preserves donor recovery at /{LEGACY_RECOVERY_PATH}\n\
         service aura_recovery /{AURA_RECOVERY_BIN_PATH} run --backend recovery\n\
         \tclass main\n\
         \tuser root\n\
         \tgroup root graphics input\n\
         \tseclabel u:r:recovery:s0\n\
         \toneshot\n"
    );
    upsert_entry(
        &mut entries,
        AURA_RECOVERY_HOOK_PATH,
        0o100_644,
        rc.into_bytes(),
    );
    injected_paths.push(AURA_RECOVERY_HOOK_PATH.to_string());

    // 6. Repack ramdisk (preserving compression format) and preserve all v0-v4 auxiliary sections.
    let new_cpio = build_newc_cpio(&entries)?;
    let new_ramdisk = recompress_ramdisk(&new_cpio, compression)?;
    let output_bytes =
        rebuild_boot_image_preserving_sections(donor_bytes, &info.header, &new_ramdisk, false)?;
    let output_sha256 = sha256_hex(&output_bytes);

    Ok(ConversionReport {
        donor_flavor,
        input_sha256: info.sha256,
        output_sha256,
        output_size: output_bytes.len(),
        legacy_fallback_preserved,
        aura_binary_embedded,
        fbe_assets_preserved,
        injected_paths,
        output_bytes,
    })
}

/// Ensures the host device's Ed25519 Seamless keypair exists (`0600`) and converts the donor image,
/// automatically embedding `/data/adb/aura/bin/aura` or `/sbin/aura` when present as a valid ELF.
pub fn convert_donor_recovery_with_host_key<F: FsOps>(
    fs: &F,
    donor_bytes: &[u8],
    device_codename: Option<String>,
) -> RecoveryResult<ConversionReport> {
    let auto_bin = ["/data/adb/aura/bin/aura", "/sbin/aura"]
        .iter()
        .find_map(|cand| {
            let bytes = fs.read_bytes(std::path::Path::new(cand)).ok()?;
            bytes.starts_with(b"\x7fELF").then_some(bytes)
        });
    convert_donor_recovery_with_host_key_and_bin(fs, donor_bytes, device_codename, auto_bin)
}

/// Ensures the host device's Ed25519 Seamless keypair exists (`0600`) and converts the donor image
/// with an explicitly supplied `/sbin/aura` ELF binary.
pub fn convert_donor_recovery_with_host_key_and_bin<F: FsOps>(
    fs: &F,
    donor_bytes: &[u8],
    device_codename: Option<String>,
    aura_binary_bytes: Option<Vec<u8>>,
) -> RecoveryResult<ConversionReport> {
    let pub_hex = ensure_seamless_keypair(
        fs,
        std::path::Path::new(aura_su::seamless::SEAMLESS_PRIVATE_KEY_PATH),
        std::path::Path::new(SEAMLESS_PUBLIC_KEY_PATH),
    )?;
    convert_donor_recovery(
        donor_bytes,
        &ConversionRequest {
            seamless_pubkey_hex: pub_hex,
            device_codename,
            aura_binary_bytes,
        },
    )
}

/// Flashes a converted recovery image to its raw block device.
/// Requires a compile-time `&WritePermit` for `ProtectedOperation::RecoveryPartitionFlash`.
pub fn flash_recovery<F: FsOps>(
    fs: &F,
    recovery_block: &std::path::Path,
    image_bytes: &[u8],
    permit: &aura_su::WritePermit,
) -> RecoveryResult<usize> {
    permit
        .ensure_matches(
            aura_su::ProtectedOperation::RecoveryPartitionFlash,
            "Recovery partition flash requires RecoveryPartitionFlash permit",
        )
        .map_err(aura_su::RootError::from)?;
    fs.write_bytes(recovery_block, image_bytes)?;
    fs.sync_file(recovery_block)?;
    Ok(image_bytes.len())
}

fn extract_cpio_entries(
    bytes: &[u8],
    header: &BootImageHeader,
) -> RecoveryResult<(Vec<CpioEntry>, aura_su::RamdiskCompression)> {
    let start = header.ramdisk_offset;
    let end = start
        .checked_add(header.ramdisk_size as usize)
        .filter(|&e| e <= bytes.len())
        .ok_or_else(|| RecoveryError::UnsupportedRamdisk("ramdisk exceeds image bounds".into()))?;
    if header.ramdisk_size == 0 {
        return Err(RecoveryError::UnsupportedRamdisk(
            "donor image contains no ramdisk".into(),
        ));
    }
    let (cpio_bytes, compression) = decompress_ramdisk(&bytes[start..end])
        .map_err(|e| RecoveryError::UnsupportedRamdisk(e.to_string()))?;
    let entries = parse_newc_cpio(&cpio_bytes)
        .map_err(|e| RecoveryError::UnsupportedRamdisk(e.to_string()))?;
    Ok((entries, compression))
}

fn upsert_entry(entries: &mut Vec<CpioEntry>, name: &str, mode: u32, data: Vec<u8>) {
    let clean = name.trim_start_matches('/');
    if let Some(existing) = entries.iter_mut().find(|e| e.name == clean) {
        existing.mode = mode;
        existing.data = data;
    } else {
        entries.push(CpioEntry::new(clean, mode, data));
    }
}
