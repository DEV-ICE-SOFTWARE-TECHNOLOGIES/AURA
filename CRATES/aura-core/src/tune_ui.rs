//! OS-free IBM Carbon UI state model for AURA Tune (Stage 1 Profiles & Per-App Auto-Switch).
//!
//! Strictly `#![forbid(unsafe_code)]` and `wasm32-unknown-unknown`-compatible.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::i18n::Language;

/// Profile selector matching `aura_tune::TuneProfileKind`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TuneProfileUi {
    Battery,
    #[default]
    Balanced,
    Performance,
    Gaming,
}

impl TuneProfileUi {
    pub const ALL: [Self; 4] = [
        Self::Battery,
        Self::Balanced,
        Self::Performance,
        Self::Gaming,
    ];

    pub const fn slug(self) -> &'static str {
        match self {
            Self::Battery => "battery",
            Self::Balanced => "balanced",
            Self::Performance => "performance",
            Self::Gaming => "gaming",
        }
    }

    pub fn from_slug(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "battery" | "eco" => Some(Self::Battery),
            "balanced" | "default" => Some(Self::Balanced),
            "performance" | "perf" => Some(Self::Performance),
            "gaming" | "game" => Some(Self::Gaming),
            _ => None,
        }
    }

    pub const fn label(self, lang: Language) -> &'static str {
        match (self, lang) {
            (Self::Battery, Language::En) => "Battery",
            (Self::Battery, Language::De) => "Akku",
            (Self::Balanced, Language::En) => "Balanced",
            (Self::Balanced, Language::De) => "Ausgewogen",
            (Self::Performance, Language::En) => "Performance",
            (Self::Performance, Language::De) => "Leistung",
            (Self::Gaming, _) => "Gaming",
        }
    }

    pub const fn description(self, lang: Language) -> &'static str {
        match (self, lang) {
            (Self::Battery, Language::En) => "75% ZRAM · Efficiency cap",
            (Self::Battery, Language::De) => "75 % ZRAM · Effizienz-Cap",
            (Self::Balanced, Language::En) => "60% ZRAM · BBR · mq-deadline",
            (Self::Balanced, Language::De) => "60 % ZRAM · BBR · mq-deadline",
            (Self::Performance, Language::En) => "50% ZRAM · BBR2 · kyber",
            (Self::Performance, Language::De) => "50 % ZRAM · BBR2 · kyber",
            (Self::Gaming, Language::En) => "uclamp top-app 40% · BBR3",
            (Self::Gaming, Language::De) => "uclamp top-app 40 % · BBR3",
        }
    }
}

/// Cycles `None -> Battery -> Balanced -> Performance -> Gaming -> None`.
pub fn cycle_optional_profile(current: Option<TuneProfileUi>) -> Option<TuneProfileUi> {
    match current {
        None => Some(TuneProfileUi::Battery),
        Some(TuneProfileUi::Battery) => Some(TuneProfileUi::Balanced),
        Some(TuneProfileUi::Balanced) => Some(TuneProfileUi::Performance),
        Some(TuneProfileUi::Performance) => Some(TuneProfileUi::Gaming),
        Some(TuneProfileUi::Gaming) => None,
    }
}

/// Snapshot returned by `aurad` (`IpcRequest::TuneGetStatus`) and displayed honestly in the UI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TuneUiStatus {
    pub active_profile: TuneProfileUi,
    pub default_profile: TuneProfileUi,
    pub auto_switch_enabled: bool,
    pub foreground_package: Option<String>,
    pub matched_nodes: usize,
    pub total_nodes: usize,
    pub skipped_nodes: usize,
    pub failed_nodes: usize,
    pub ram_mb: u64,
    #[serde(default)]
    pub app_profiles: BTreeMap<String, TuneProfileUi>,
    pub live_probed: bool,
}

impl Default for TuneUiStatus {
    fn default() -> Self {
        Self {
            active_profile: TuneProfileUi::Balanced,
            default_profile: TuneProfileUi::Balanced,
            auto_switch_enabled: false,
            foreground_package: None,
            matched_nodes: 0,
            total_nodes: 0,
            skipped_nodes: 0,
            failed_nodes: 0,
            ram_mb: 0,
            app_profiles: BTreeMap::new(),
            live_probed: false,
        }
    }
}

/// State of the `Root -> AURA Tune` IBM Carbon view.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct TuneUiState {
    pub status: TuneUiStatus,
    pub applying: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profile_slugs_and_cycle_roundtrip() {
        for p in TuneProfileUi::ALL {
            assert_eq!(TuneProfileUi::from_slug(p.slug()), Some(p));
        }
        assert_eq!(cycle_optional_profile(None), Some(TuneProfileUi::Battery));
        assert_eq!(cycle_optional_profile(Some(TuneProfileUi::Gaming)), None);
    }
}
