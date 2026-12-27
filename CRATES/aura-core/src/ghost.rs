//! AURA Ghost — OS-free Stealth Audit report model & backend-specific 1-tap remediation mapper.

use serde::{Deserialize, Serialize};

use crate::settings::RootVariant;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingSeverity {
    Clean,
    Warning,
    Leak,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GhostFinding {
    pub id: String,
    pub category: String,
    pub severity: FindingSeverity,
    pub detail: String,
    pub remediation: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GhostAuditReport {
    pub target_package: String,
    pub target_pid: Option<u32>,
    pub findings: Vec<GhostFinding>,
}

impl GhostAuditReport {
    pub fn leak_count(&self) -> usize {
        self.findings
            .iter()
            .filter(|f| f.severity == FindingSeverity::Leak)
            .count()
    }

    pub fn warning_count(&self) -> usize {
        self.findings
            .iter()
            .filter(|f| f.severity == FindingSeverity::Warning)
            .count()
    }

    pub fn is_clean(&self) -> bool {
        self.leak_count() == 0 && self.warning_count() == 0
    }
}

/// Maps a finding category to a concrete 1-tap remediation matching the active root backend.
pub fn map_remediation(category: &str, variant: RootVariant, package: &str) -> String {
    match (variant, category) {
        (RootVariant::AuraSuNative, _) => {
            format!(
                "Keep {package} ungranted (AURA-SU Zero-Touch isolates ungranted UIDs automatically)"
            )
        }
        (RootVariant::KitsuneMask, _) => {
            format!("Add {package} to Kitsune SuList / MagiskHide enforce list")
        }
        (RootVariant::MagiskOfficial | RootVariant::MagiskAlpha | RootVariant::MagiskCanary, _) => {
            format!("Add {package} to Magisk DenyList and enforce unmount")
        }
        (RootVariant::SukiSuUltra, "mount") => {
            format!("Enable SUSFS mount hiding & KSU umount for {package}")
        }
        (
            RootVariant::KernelSuOfficial | RootVariant::KernelSuNext | RootVariant::SukiSuUltra,
            _,
        ) => {
            format!("Enable KernelSU App Profile 'Umount modules' for {package}")
        }
        (RootVariant::APatch, _) => {
            format!("Add {package} to APatch Exclude List")
        }
        (RootVariant::RecoveryOffline | RootVariant::Unrooted, _) => {
            format!("Configure root hiding for {package} once booted into Android")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_remediation_per_root_variant() {
        assert!(map_remediation("mount", RootVariant::KitsuneMask, "com.bank").contains("SuList"));
        assert!(map_remediation("mount", RootVariant::SukiSuUltra, "com.bank").contains("SUSFS"));
        assert!(
            map_remediation("maps", RootVariant::MagiskOfficial, "com.bank").contains("DenyList")
        );
        assert!(map_remediation("prop", RootVariant::APatch, "com.bank").contains("Exclude"));
    }
}
