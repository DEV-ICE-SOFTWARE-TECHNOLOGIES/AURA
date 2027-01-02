//! OS-free AURA Recovery core operations: Wipe, Format Data, Flash ZIP inspection & planning.
//!
//! Strictly `#![forbid(unsafe_code)]` and `wasm32-unknown-unknown`-compatible.
//! All destructive operations require explicit plan validation; Factory Reset strictly preserves
//! `/data/media` (TWRP semantics), while Format Data requires explicit double confirmation.

#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};

/// Supported wipe targets in AURA Recovery.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WipeTarget {
    /// Wipe `/cache` and `/data/cache`.
    Cache,
    /// Wipe `/data/dalvik-cache`.
    DalvikArtCache,
    /// Wipe `/metadata` while preserving `/metadata/aura` and `/metadata/ota`.
    Metadata,
    /// TWRP-style Factory Reset: wipe `/data/*` while strictly preserving `/data/media`.
    FactoryResetPreserveMedia,
}

impl WipeTarget {
    pub fn slug(self) -> &'static str {
        match self {
            Self::Cache => "cache",
            Self::DalvikArtCache => "dalvik",
            Self::Metadata => "metadata",
            Self::FactoryResetPreserveMedia => "factory_reset",
        }
    }

    pub fn requires_confirmation(self) -> bool {
        matches!(self, Self::FactoryResetPreserveMedia)
    }
}

/// Validated OS-free wipe execution plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WipePlan {
    pub target: WipeTarget,
    pub roots: Vec<String>,
    pub preserve_paths: Vec<String>,
    pub confirmed: bool,
}

/// Filesystem format for full `/data` reformat (removes FBE metadata keys cleanly).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FormatDataFsKind {
    #[default]
    Auto,
    F2fs,
    Ext4,
}

impl FormatDataFsKind {
    pub fn slug(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::F2fs => "f2fs",
            Self::Ext4 => "ext4",
        }
    }
}

/// Validated Format Data execution plan (destructive: erases `/data` + `/data/media` + FBE keys).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FormatDataPlan {
    pub fs_kind: FormatDataFsKind,
    pub erase_fbe_metadata_keys: bool,
    pub confirmed: bool,
}

/// Classification of a flashable `.zip` package detected in Recovery.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ZipFlashKind {
    /// A/B OTA ZIP with `payload.bin` (flashed via `update_engine_sideload`).
    AndroidAbPayload,
    /// DIOS release bundle or OTA containing `dios-*-manifest.toml` + payload.
    DiosOtaPackage,
    /// Standard TWRP / AnyKernel3 / Magisk flashable ZIP (`META-INF/com/google/android/update-binary`).
    LegacyUpdateBinary,
    /// Native AURA Schema v2/v3 package (`aura.toml` / `module.toml`).
    AuraPackage,
    /// Unrecognized ZIP archive (rejected safely before execution).
    Unknown,
}

impl ZipFlashKind {
    pub fn badge(self) -> &'static str {
        match self {
            Self::AndroidAbPayload => "A/B OTA",
            Self::DiosOtaPackage => "DIOS OTA",
            Self::LegacyUpdateBinary => "FLASH ZIP",
            Self::AuraPackage => "AURA PKG",
            Self::Unknown => "UNSUPPORTED",
        }
    }
}

/// Metadata summary of a scanned flashable `.zip` candidate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryZipCandidate {
    pub path: String,
    pub filename: String,
    pub size_bytes: u64,
    pub kind: ZipFlashKind,
    pub payload_bin_offset: Option<u64>,
    pub payload_bin_size: Option<u64>,
    pub summary: String,
}

/// Validated ZIP flash plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZipFlashPlan {
    pub zip_path: String,
    pub kind: ZipFlashKind,
    pub payload_bin_offset: Option<u64>,
    pub payload_bin_size: Option<u64>,
}

/// Structured result returned by Recovery Wipe / Format / Flash / FBE operations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryOpReport {
    pub operation: String,
    pub ok: bool,
    pub summary: String,
    pub log_lines: Vec<String>,
}

/// Parsed Central Directory entry metadata (zero-copy friendly for `update_engine_sideload`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZipCentralEntry {
    pub name: String,
    pub compression_method: u16,
    pub compressed_size: u64,
    pub uncompressed_size: u64,
    pub local_header_offset: u64,
}

/// Parsed progress/log directive emitted by a TWRP `update-binary` over `OUTFD`.
#[derive(Debug, Clone, PartialEq)]
pub enum UpdateBinaryEvent {
    UiPrint(String),
    SetProgress(f32),
    Progress { fraction: f32, duration_secs: f32 },
    Other(String),
}

/// Allowed safe prefixes for scanning/flashing ZIP files in Recovery.
pub const ALLOWED_RECOVERY_ZIP_DIRS: &[&str] = &[
    "/data/ota_package",
    "/sdcard/Download",
    "/sdcard",
    "/data/media/0/Download",
    "/data/media/0",
    "/cache/aura_ota",
    "/tmp",
    "/usb-otg",
];

/// Builds a validated wipe plan. Destructive Factory Reset requires `confirmed == true`.
pub fn plan_wipe(target: WipeTarget, confirmed: bool) -> Result<WipePlan, String> {
    if target.requires_confirmation() && !confirmed {
        return Err("factory reset requires explicit confirmation".into());
    }
    let (roots, preserve_paths) = match target {
        WipeTarget::Cache => (
            vec!["/cache".into(), "/data/cache".into()],
            vec!["/cache/recovery/last_log".into()],
        ),
        WipeTarget::DalvikArtCache => (vec!["/data/dalvik-cache".into()], Vec::new()),
        WipeTarget::Metadata => (
            vec!["/metadata".into()],
            vec![
                "/metadata/aura".into(),
                "/metadata/ota".into(),
                "/metadata/vold".into(),
            ],
        ),
        WipeTarget::FactoryResetPreserveMedia => (
            vec!["/data".into(), "/cache".into()],
            vec!["/data/media".into()],
        ),
    };
    Ok(WipePlan {
        target,
        roots,
        preserve_paths,
        confirmed,
    })
}

/// Builds a validated Format Data plan. Strictly requires `confirmed == true`.
pub fn plan_format_data(
    fs_kind: FormatDataFsKind,
    confirmed: bool,
) -> Result<FormatDataPlan, String> {
    if !confirmed {
        return Err("format data is destructive and requires explicit confirmation".into());
    }
    Ok(FormatDataPlan {
        fs_kind,
        erase_fbe_metadata_keys: true,
        confirmed: true,
    })
}

/// Validates a recovery ZIP path against path traversal and unsafe control characters.
pub fn validate_flashable_zip_path(path: &str) -> Result<(), String> {
    let p = path.trim();
    if p.is_empty() || !p.starts_with('/') {
        return Err("ZIP path must be an absolute path".into());
    }
    if p.contains('\0') || p.contains('\n') || p.contains('\r') {
        return Err("ZIP path contains illegal control characters".into());
    }
    if p.split('/').any(|seg| seg == "..") {
        return Err("ZIP path must not contain '..' traversal segments".into());
    }
    if !p.to_ascii_lowercase().ends_with(".zip") {
        return Err("flashable archive must have .zip extension".into());
    }
    Ok(())
}

/// Filters top-level `/data` child names for Factory Reset, strictly preserving `media`.
pub fn filter_factory_reset_entries<'a>(entries: &'a [&'a str]) -> Vec<&'a str> {
    entries
        .iter()
        .copied()
        .filter(|name| {
            let clean = name.trim_matches('/');
            !clean.is_empty() && clean != "media" && clean != "." && clean != ".."
        })
        .collect()
}

/// Classifies a flashable ZIP from its Central Directory entry list.
pub fn classify_zip_entries(entries: &[ZipCentralEntry]) -> ZipFlashKind {
    let mut has_payload_bin = false;
    let mut has_dios_manifest = false;
    let mut has_aura_manifest = false;
    let mut has_update_binary = false;

    for e in entries {
        let name = e.name.trim_start_matches("./");
        if name == "payload.bin" {
            has_payload_bin = true;
        }
        if name == "aura.toml" || name == "module.toml" {
            has_aura_manifest = true;
        }
        if name.starts_with("dios-") && name.ends_with("-manifest.toml") {
            has_dios_manifest = true;
        }
        if name == "META-INF/com/google/android/update-binary" {
            has_update_binary = true;
        }
    }

    if has_dios_manifest {
        ZipFlashKind::DiosOtaPackage
    } else if has_payload_bin {
        ZipFlashKind::AndroidAbPayload
    } else if has_aura_manifest {
        ZipFlashKind::AuraPackage
    } else if has_update_binary {
        ZipFlashKind::LegacyUpdateBinary
    } else {
        ZipFlashKind::Unknown
    }
}

/// Parses ZIP Central Directory entries from a tail buffer containing the EOCD + CD.
/// Returns entries (including local header offsets for zero-copy `payload.bin` calculation).
pub fn parse_zip_central_directory_from_slice(buf: &[u8]) -> Result<Vec<ZipCentralEntry>, String> {
    const EOCD_SIG: [u8; 4] = [0x50, 0x4b, 0x05, 0x06];
    const CD_SIG: [u8; 4] = [0x50, 0x4b, 0x01, 0x02];

    if buf.len() < 22 {
        return Err("buffer too small to contain ZIP EOCD".into());
    }
    let min_eocd_pos = buf.len().saturating_sub(65_557);
    let mut eocd_pos = None;
    for pos in (min_eocd_pos..=buf.len() - 22).rev() {
        if buf[pos..pos + 4] == EOCD_SIG {
            eocd_pos = Some(pos);
            break;
        }
    }
    let eocd = eocd_pos.ok_or_else(|| "ZIP End-of-Central-Directory not found".to_string())?;
    let cd_size = u32::from_le_bytes([
        buf[eocd + 12],
        buf[eocd + 13],
        buf[eocd + 14],
        buf[eocd + 15],
    ]) as usize;
    let cd_offset = u32::from_le_bytes([
        buf[eocd + 16],
        buf[eocd + 17],
        buf[eocd + 18],
        buf[eocd + 19],
    ]) as usize;

    if cd_offset.saturating_add(cd_size) > buf.len() {
        return Err("ZIP central directory outside buffer bounds".into());
    }

    let mut entries = Vec::new();
    let mut cursor = cd_offset;
    let end = cd_offset + cd_size;
    while cursor + 46 <= end {
        if buf[cursor..cursor + 4] != CD_SIG {
            return Err("corrupt ZIP central directory header".into());
        }
        let compression_method = u16::from_le_bytes([buf[cursor + 10], buf[cursor + 11]]);
        let compressed_size = u32::from_le_bytes([
            buf[cursor + 20],
            buf[cursor + 21],
            buf[cursor + 22],
            buf[cursor + 23],
        ]) as u64;
        let uncompressed_size = u32::from_le_bytes([
            buf[cursor + 24],
            buf[cursor + 25],
            buf[cursor + 26],
            buf[cursor + 27],
        ]) as u64;
        let name_len = u16::from_le_bytes([buf[cursor + 28], buf[cursor + 29]]) as usize;
        let extra_len = u16::from_le_bytes([buf[cursor + 30], buf[cursor + 31]]) as usize;
        let comment_len = u16::from_le_bytes([buf[cursor + 32], buf[cursor + 33]]) as usize;
        let local_header_offset = u32::from_le_bytes([
            buf[cursor + 42],
            buf[cursor + 43],
            buf[cursor + 44],
            buf[cursor + 45],
        ]) as u64;

        let name_start = cursor + 46;
        let name_end = name_start + name_len;
        if name_end > end {
            return Err("truncated ZIP entry filename".into());
        }
        let name = String::from_utf8_lossy(&buf[name_start..name_end]).into_owned();
        entries.push(ZipCentralEntry {
            name,
            compression_method,
            compressed_size,
            uncompressed_size,
            local_header_offset,
        });
        cursor = name_end + extra_len + comment_len;
    }
    Ok(entries)
}

/// Computes the exact byte offset of the raw data payload from a 30-byte ZIP Local File Header.
pub fn compute_local_entry_data_offset(
    local_header_offset: u64,
    local_header_30: &[u8],
) -> Result<u64, String> {
    if local_header_30.len() < 30 || local_header_30[0..4] != [0x50, 0x4b, 0x03, 0x04] {
        return Err("invalid ZIP local file header".into());
    }
    let name_len = u16::from_le_bytes([local_header_30[26], local_header_30[27]]) as u64;
    let extra_len = u16::from_le_bytes([local_header_30[28], local_header_30[29]]) as u64;
    Ok(local_header_offset + 30 + name_len + extra_len)
}

/// Parses one line emitted by a TWRP-compatible `update-binary` over `OUTFD`.
pub fn parse_update_binary_line(line: &str) -> UpdateBinaryEvent {
    let trimmed = line.trim_end_matches(['\r', '\n']);
    if let Some(rest) = trimmed.strip_prefix("ui_print ") {
        UpdateBinaryEvent::UiPrint(rest.to_string())
    } else if trimmed == "ui_print" {
        UpdateBinaryEvent::UiPrint(String::new())
    } else if let Some(rest) = trimmed.strip_prefix("set_progress ") {
        if let Ok(v) = rest.trim().parse::<f32>() {
            UpdateBinaryEvent::SetProgress(v.clamp(0.0, 1.0))
        } else {
            UpdateBinaryEvent::Other(trimmed.to_string())
        }
    } else if let Some(rest) = trimmed.strip_prefix("progress ") {
        let mut parts = rest.split_whitespace();
        if let (Some(f), Some(d)) = (
            parts.next().and_then(|s| s.parse::<f32>().ok()),
            parts.next().and_then(|s| s.parse::<f32>().ok()),
        ) {
            UpdateBinaryEvent::Progress {
                fraction: f.clamp(0.0, 1.0),
                duration_secs: d.max(0.0),
            }
        } else {
            UpdateBinaryEvent::Other(trimmed.to_string())
        }
    } else {
        UpdateBinaryEvent::Other(trimmed.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_minimal_stored_zip(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut cd = Vec::new();
        for (name, data) in files {
            let offset = out.len() as u32;
            let name_bytes = name.as_bytes();
            let sz = data.len() as u32;
            // Local file header
            out.extend_from_slice(&[0x50, 0x4b, 0x03, 0x04]);
            out.extend_from_slice(&20u16.to_le_bytes()); // version
            out.extend_from_slice(&0u16.to_le_bytes()); // flags
            out.extend_from_slice(&0u16.to_le_bytes()); // stored
            out.extend_from_slice(&0u32.to_le_bytes()); // time/date
            out.extend_from_slice(&0u32.to_le_bytes()); // crc
            out.extend_from_slice(&sz.to_le_bytes()); // comp
            out.extend_from_slice(&sz.to_le_bytes()); // uncomp
            out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes()); // extra
            out.extend_from_slice(name_bytes);
            out.extend_from_slice(data);

            // Central directory header
            cd.extend_from_slice(&[0x50, 0x4b, 0x01, 0x02]);
            cd.extend_from_slice(&20u16.to_le_bytes());
            cd.extend_from_slice(&20u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u32.to_le_bytes());
            cd.extend_from_slice(&0u32.to_le_bytes());
            cd.extend_from_slice(&sz.to_le_bytes());
            cd.extend_from_slice(&sz.to_le_bytes());
            cd.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u32.to_le_bytes());
            cd.extend_from_slice(&offset.to_le_bytes());
            cd.extend_from_slice(name_bytes);
        }
        let cd_offset = out.len() as u32;
        let cd_size = cd.len() as u32;
        out.extend_from_slice(&cd);
        // EOCD
        out.extend_from_slice(&[0x50, 0x4b, 0x05, 0x06]);
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&(files.len() as u16).to_le_bytes());
        out.extend_from_slice(&(files.len() as u16).to_le_bytes());
        out.extend_from_slice(&cd_size.to_le_bytes());
        out.extend_from_slice(&cd_offset.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    #[test]
    fn wipe_and_format_plans_enforce_confirmation_and_preserve_media() {
        assert!(plan_wipe(WipeTarget::Cache, false).is_ok());
        assert!(plan_wipe(WipeTarget::DalvikArtCache, false).is_ok());
        assert!(plan_wipe(WipeTarget::FactoryResetPreserveMedia, false).is_err());
        let fr = plan_wipe(WipeTarget::FactoryResetPreserveMedia, true).unwrap();
        assert!(fr.preserve_paths.contains(&"/data/media".to_string()));

        assert!(plan_format_data(FormatDataFsKind::Auto, false).is_err());
        let fmt = plan_format_data(FormatDataFsKind::F2fs, true).unwrap();
        assert!(fmt.erase_fbe_metadata_keys);

        let kept = filter_factory_reset_entries(&["app", "data", "media", "system", "user_de"]);
        assert_eq!(kept, vec!["app", "data", "system", "user_de"]);
    }

    #[test]
    fn validates_zip_paths_and_classifies_all_recovery_zip_kinds() {
        assert!(validate_flashable_zip_path("/sdcard/Download/dios-myron.zip").is_ok());
        assert!(validate_flashable_zip_path("/sdcard/../etc/passwd.zip").is_err());
        assert!(validate_flashable_zip_path("relative.zip").is_err());
        assert!(validate_flashable_zip_path("/sdcard/image.img").is_err());

        let ab_zip = build_minimal_stored_zip(&[
            ("payload.bin", b"CrAU-SYNTH-PAYLOAD"),
            ("payload_properties.txt", b"FILE_HASH=abc\n"),
        ]);
        let ab_entries = parse_zip_central_directory_from_slice(&ab_zip).unwrap();
        assert_eq!(
            classify_zip_entries(&ab_entries),
            ZipFlashKind::AndroidAbPayload
        );
        let p_ent = ab_entries.iter().find(|e| e.name == "payload.bin").unwrap();
        let data_off = compute_local_entry_data_offset(
            p_ent.local_header_offset,
            &ab_zip[p_ent.local_header_offset as usize..p_ent.local_header_offset as usize + 30],
        )
        .unwrap();
        assert_eq!(
            &ab_zip[data_off as usize..data_off as usize + p_ent.uncompressed_size as usize],
            b"CrAU-SYNTH-PAYLOAD"
        );

        let legacy_zip = build_minimal_stored_zip(&[(
            "META-INF/com/google/android/update-binary",
            b"#!/sbin/sh\n",
        )]);
        assert_eq!(
            classify_zip_entries(&parse_zip_central_directory_from_slice(&legacy_zip).unwrap()),
            ZipFlashKind::LegacyUpdateBinary
        );

        let dios_zip = build_minimal_stored_zip(&[
            ("dios-myron-manifest.toml", b"schema_version = 2\n"),
            ("payload.bin", b"CrAU"),
        ]);
        assert_eq!(
            classify_zip_entries(&parse_zip_central_directory_from_slice(&dios_zip).unwrap()),
            ZipFlashKind::DiosOtaPackage
        );
    }

    #[test]
    fn parses_update_binary_outfd_events() {
        assert_eq!(
            parse_update_binary_line("ui_print Flashing kernel..."),
            UpdateBinaryEvent::UiPrint("Flashing kernel...".into())
        );
        assert_eq!(
            parse_update_binary_line("set_progress 0.75"),
            UpdateBinaryEvent::SetProgress(0.75)
        );
        assert_eq!(
            parse_update_binary_line("progress 0.5 10"),
            UpdateBinaryEvent::Progress {
                fraction: 0.5,
                duration_secs: 10.0,
            }
        );
    }
}
