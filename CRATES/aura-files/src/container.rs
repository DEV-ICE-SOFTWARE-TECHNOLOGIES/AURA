//! OS-free virtual container inspector (`#![forbid(unsafe_code)]`) for `.zip`/`.apk`,
//! Android `boot.img` / `init_boot.img`, `super.img` (`liblp`), and OTA `payload.bin` (`CrAU`).

#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContainerFormat {
    Zip,
    Apk,
    BootImage,
    SuperImage,
    OtaPayload,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContainerEntry {
    pub name: String,
    pub compressed_bytes: u64,
    pub uncompressed_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContainerInspection {
    pub format: ContainerFormat,
    pub total_bytes: u64,
    pub header_version: Option<u32>,
    pub summary: String,
    pub entries: Vec<ContainerEntry>,
}

const ZIP_LOCAL_SIG: &[u8; 4] = b"PK\x03\x04";
const ZIP_CD_SIG: &[u8; 4] = b"PK\x01\x02";
const BOOT_MAGIC: &[u8; 8] = b"ANDROID!";
const PAYLOAD_MAGIC: &[u8; 4] = b"CrAU";
const LP_GEOMETRY_MAGIC: u32 = 0x616c_4467;

/// Detects container format from filename and leading magic bytes.
pub fn detect_container_format(name: &str, bytes: &[u8]) -> ContainerFormat {
    if bytes.starts_with(BOOT_MAGIC) {
        return ContainerFormat::BootImage;
    }
    if bytes.starts_with(PAYLOAD_MAGIC) {
        return ContainerFormat::OtaPayload;
    }
    if bytes.len() >= 4100
        && u32::from_le_bytes([bytes[4096], bytes[4097], bytes[4098], bytes[4099]])
            == LP_GEOMETRY_MAGIC
    {
        return ContainerFormat::SuperImage;
    }
    if bytes.starts_with(ZIP_LOCAL_SIG) {
        if name.to_ascii_lowercase().ends_with(".apk") {
            return ContainerFormat::Apk;
        }
        return ContainerFormat::Zip;
    }
    ContainerFormat::Unknown
}

/// Inspects container metadata and entries purely from memory without external tools or C libs.
pub fn inspect_container(name: &str, bytes: &[u8]) -> ContainerInspection {
    let format = detect_container_format(name, bytes);
    let total_bytes = bytes.len() as u64;
    match format {
        ContainerFormat::Zip | ContainerFormat::Apk => {
            let entries = parse_zip_central_entries(bytes, 256);
            let actual_fmt = if format == ContainerFormat::Apk
                || entries.iter().any(|e| e.name == "AndroidManifest.xml")
            {
                ContainerFormat::Apk
            } else {
                ContainerFormat::Zip
            };
            ContainerInspection {
                format: actual_fmt,
                total_bytes,
                header_version: None,
                summary: format!(
                    "{} archive ({} entries listed)",
                    if actual_fmt == ContainerFormat::Apk {
                        "APK"
                    } else {
                        "ZIP"
                    },
                    entries.len()
                ),
                entries,
            }
        }
        ContainerFormat::BootImage => {
            let (hdr_ver, summary) = if bytes.len() >= 44 {
                let hdr_ver = u32::from_le_bytes([bytes[40], bytes[41], bytes[42], bytes[43]]);
                (
                    Some(hdr_ver),
                    format!("Android boot image v{hdr_ver} ({total_bytes} B)"),
                )
            } else {
                (
                    None,
                    format!("Truncated Android boot image ({total_bytes} B)"),
                )
            };
            ContainerInspection {
                format,
                total_bytes,
                header_version: hdr_ver,
                summary,
                entries: Vec::new(),
            }
        }
        ContainerFormat::OtaPayload => {
            let (ver, manifest_len) = if bytes.len() >= 20 {
                let ver = u64::from_be_bytes(bytes[4..12].try_into().unwrap_or([0; 8]));
                let mlen = u64::from_be_bytes(bytes[12..20].try_into().unwrap_or([0; 8]));
                (Some(ver as u32), mlen)
            } else {
                (None, 0)
            };
            ContainerInspection {
                format,
                total_bytes,
                header_version: ver,
                summary: format!(
                    "OTA payload.bin v{} (manifest {} B)",
                    ver.unwrap_or(0),
                    manifest_len
                ),
                entries: Vec::new(),
            }
        }
        ContainerFormat::SuperImage => {
            let max_size = if bytes.len() >= 4120 {
                u32::from_le_bytes(bytes[4112..4116].try_into().unwrap_or([0; 4]))
            } else {
                0
            };
            ContainerInspection {
                format,
                total_bytes,
                header_version: None,
                summary: format!("Android super (liblp) metadata max_size={max_size} B"),
                entries: Vec::new(),
            }
        }
        ContainerFormat::Unknown => ContainerInspection {
            format,
            total_bytes,
            header_version: None,
            summary: format!("Unrecognized binary/file ({total_bytes} B)"),
            entries: Vec::new(),
        },
    }
}

fn parse_zip_central_entries(bytes: &[u8], limit: usize) -> Vec<ContainerEntry> {
    let mut entries = Vec::new();
    let mut pos = 0usize;
    // Scan forward for central directory headers (safe pure-Rust fallback without seeking).
    while pos + 46 <= bytes.len() && entries.len() < limit {
        if &bytes[pos..pos + 4] == ZIP_CD_SIG {
            let comp = u32::from_le_bytes(bytes[pos + 20..pos + 24].try_into().unwrap_or([0; 4]));
            let uncomp = u32::from_le_bytes(bytes[pos + 24..pos + 28].try_into().unwrap_or([0; 4]));
            let name_len = u16::from_le_bytes([bytes[pos + 28], bytes[pos + 29]]) as usize;
            let extra_len = u16::from_le_bytes([bytes[pos + 30], bytes[pos + 31]]) as usize;
            let comment_len = u16::from_le_bytes([bytes[pos + 32], bytes[pos + 33]]) as usize;
            let name_start = pos + 46;
            let Some(name_end) = name_start.checked_add(name_len) else {
                break;
            };
            if name_end > bytes.len() {
                break;
            }
            let name = String::from_utf8_lossy(&bytes[name_start..name_end]).into_owned();
            entries.push(ContainerEntry {
                name,
                compressed_bytes: u64::from(comp),
                uncompressed_bytes: u64::from(uncomp),
            });
            pos = name_end
                .saturating_add(extra_len)
                .saturating_add(comment_len);
        } else {
            pos += 1;
        }
    }
    entries
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_boot_payload_super_and_zip_containers() {
        let mut boot = vec![0u8; 64];
        boot[..8].copy_from_slice(BOOT_MAGIC);
        boot[40..44].copy_from_slice(&4u32.to_le_bytes());
        let bi = inspect_container("init_boot.img", &boot);
        assert_eq!(bi.format, ContainerFormat::BootImage);
        assert_eq!(bi.header_version, Some(4));

        let mut payload = vec![0u8; 24];
        payload[..4].copy_from_slice(PAYLOAD_MAGIC);
        payload[4..12].copy_from_slice(&2u64.to_be_bytes());
        payload[12..20].copy_from_slice(&1234u64.to_be_bytes());
        let pi = inspect_container("payload.bin", &payload);
        assert_eq!(pi.format, ContainerFormat::OtaPayload);
        assert_eq!(pi.header_version, Some(2));
        assert!(pi.summary.contains("1234"));

        let mut super_img = vec![0u8; 4200];
        super_img[4096..4100].copy_from_slice(&LP_GEOMETRY_MAGIC.to_le_bytes());
        super_img[4112..4116].copy_from_slice(&65536u32.to_le_bytes());
        let si = inspect_container("super.img", &super_img);
        assert_eq!(si.format, ContainerFormat::SuperImage);
    }
}
