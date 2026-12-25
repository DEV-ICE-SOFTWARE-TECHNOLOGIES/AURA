//! Donor recovery flavor detection and FBE decryption inventory.

use aura_su::CpioEntry;
use serde::{Deserialize, Serialize};

/// Supported donor recovery environments converted into AURA Recovery.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DonorFlavor {
    Twrp,
    OrangeFox,
    Pbrp,
    LineageRecovery,
    #[default]
    Unknown,
}

impl DonorFlavor {
    pub fn label(self) -> &'static str {
        match self {
            Self::Twrp => "TWRP",
            Self::OrangeFox => "OrangeFox",
            Self::Pbrp => "PitchBlack (PBRP)",
            Self::LineageRecovery => "Lineage Recovery",
            Self::Unknown => "Generic Recovery",
        }
    }
}

/// Summary of a parsed donor recovery image prior to conversion.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DonorInspection {
    pub flavor: DonorFlavor,
    pub total_size: usize,
    pub sha256: String,
    pub header_version: u32,
    pub entry_count: usize,
    pub has_legacy_recovery_bin: bool,
    pub has_fbe_decrypt_assets: bool,
    pub fbe_assets_found: Vec<String>,
    pub has_existing_seamless_pub: bool,
}

/// Detects the donor flavor from its ramdisk CPIO entry paths.
pub fn detect_donor_flavor(entries: &[CpioEntry]) -> DonorFlavor {
    let has_any = |needle: &str| {
        entries
            .iter()
            .any(|e| e.name.to_ascii_lowercase().contains(needle))
    };
    if has_any("foxres") || has_any("orangefox") || has_any("twres/of_") {
        DonorFlavor::OrangeFox
    } else if has_any("pbrp") || has_any("pitchblack") {
        DonorFlavor::Pbrp
    } else if has_any("twres") || has_any("sbin/twrp") || has_any("system/bin/twrp") {
        DonorFlavor::Twrp
    } else if has_any("lineage") || has_any("system/bin/recovery") {
        DonorFlavor::LineageRecovery
    } else {
        DonorFlavor::Unknown
    }
}

/// Lists preserved FBE decryption assets (`prepdecrypt`, keymaster/gatekeeper HALs, vendor props).
pub fn find_fbe_decrypt_assets(entries: &[CpioEntry]) -> Vec<String> {
    let mut found = Vec::new();
    for entry in entries {
        let low = entry.name.to_ascii_lowercase();
        if low.contains("prepdecrypt")
            || low.contains("keymaster")
            || low.contains("keymint")
            || low.contains("gatekeeper")
            || low.contains("qseecomd")
            || low.contains("keystore")
            || low.contains("fbe")
        {
            found.push(entry.name.clone());
        }
    }
    found.sort();
    found.dedup();
    found
}
