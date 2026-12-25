//! Cancelable 3-step First-Run Onboarding & Workspace Profile filtering for AURA.
//!
//! Strictly OS-free (`wasm32`-compatible). Defaults to `active = false` and
//! `WorkspaceProfile::FullWorkstation` so existing callers/tests stay unaffected.

use serde::{Deserialize, Serialize};

use crate::app::NavTab;
use crate::i18n::Language;
use crate::motion::{IbmCurve, Tween};
use crate::theme::ThemeId;

/// Selectable workspace density controlling which SideNav routes are shown upfront.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkspaceProfile {
    /// Clean essentials (`Overview`, `Installer`, `Root`, `Modules`, `System`);
    /// power modules move neatly under the expandable `More` drawer section.
    #[default]
    RootEssentials,
    /// Root + Terminal, Files, Slots, Recovery & Security (`Linux` & `Desk` under `More`).
    PowerModder,
    /// All 12 routes visible immediately.
    FullWorkstation,
}

impl WorkspaceProfile {
    pub const ALL: [WorkspaceProfile; 3] = [
        Self::RootEssentials,
        Self::PowerModder,
        Self::FullWorkstation,
    ];

    pub fn from_index(idx: usize) -> Self {
        Self::ALL[idx % Self::ALL.len()]
    }

    pub fn is_primary_tab(self, tab: NavTab) -> bool {
        match self {
            Self::FullWorkstation => true,
            Self::PowerModder => !matches!(tab, NavTab::Linux | NavTab::DeskInstrument),
            Self::RootEssentials => matches!(
                tab,
                NavTab::Overview | NavTab::Rescue | NavTab::Root | NavTab::Modules | NavTab::System
            ),
        }
    }

    pub fn hidden_tabs(self) -> Vec<NavTab> {
        NavTab::ALL
            .iter()
            .copied()
            .filter(|t| !self.is_primary_tab(*t))
            .collect()
    }

    pub fn label(self, lang: Language) -> &'static str {
        match (self, lang) {
            (Self::RootEssentials, Language::En) => "Root Essentials",
            (Self::RootEssentials, Language::De) => "Root Basis",
            (Self::PowerModder, Language::En) => "Power Modder",
            (Self::PowerModder, Language::De) => "Power-Modder",
            (Self::FullWorkstation, Language::En) => "Full Workstation",
            (Self::FullWorkstation, Language::De) => "Volle Workstation",
        }
    }

    pub fn description(self, lang: Language) -> &'static str {
        match (self, lang) {
            (Self::RootEssentials, Language::En) => {
                "Overview, Installer, Root, Modules & System. Extra tools tuck under More."
            }
            (Self::RootEssentials, Language::De) => {
                "Übersicht, Installer, Root, Module & System. Weitere Tools unter Mehr."
            }
            (Self::PowerModder, Language::En) => {
                "Adds Terminal, Files, Slots, Recovery & Security. Linux & Desk under More."
            }
            (Self::PowerModder, Language::De) => {
                "Zusätzlich Terminal, Dateien, Slots, Recovery & Sicherheit. Linux & Desk unter Mehr."
            }
            (Self::FullWorkstation, Language::En) => {
                "All 12 routes visible immediately — Desk, Ghost, Sentinel, Linux & Files."
            }
            (Self::FullWorkstation, Language::De) => {
                "Alle 12 Routen sofort sichtbar — Desk, Ghost, Sentinel, Linux & Dateien."
            }
        }
    }
}

/// Ordered 3-step First-Run Onboarding flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OnboardingStep {
    #[default]
    LanguageAndTheme,
    HardwarePreflight,
    WorkspaceProfile,
}

impl OnboardingStep {
    pub const ALL: [OnboardingStep; 3] = [
        Self::LanguageAndTheme,
        Self::HardwarePreflight,
        Self::WorkspaceProfile,
    ];

    pub fn index(self) -> usize {
        match self {
            Self::LanguageAndTheme => 0,
            Self::HardwarePreflight => 1,
            Self::WorkspaceProfile => 2,
        }
    }

    pub fn next(self) -> Option<Self> {
        match self {
            Self::LanguageAndTheme => Some(Self::HardwarePreflight),
            Self::HardwarePreflight => Some(Self::WorkspaceProfile),
            Self::WorkspaceProfile => None,
        }
    }

    pub fn prev(self) -> Option<Self> {
        match self {
            Self::LanguageAndTheme => None,
            Self::HardwarePreflight => Some(Self::LanguageAndTheme),
            Self::WorkspaceProfile => Some(Self::HardwarePreflight),
        }
    }
}

/// Persistent preferences snapshot saved after completing or skipping onboarding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OnboardingPreferences {
    pub completed: bool,
    pub profile: WorkspaceProfile,
    pub language: Language,
    pub theme: ThemeId,
}

impl OnboardingPreferences {
    pub fn to_json(&self) -> Result<String, String> {
        serde_json::to_string_pretty(self).map_err(|e| format!("serialize onboarding prefs: {e}"))
    }

    pub fn from_json(raw: &str) -> Result<Self, String> {
        serde_json::from_str(raw).map_err(|e| format!("parse onboarding prefs: {e}"))
    }
}

/// Runtime state of the First-Run Onboarding overlay and SideNav `More` group.
#[derive(Debug, Clone)]
pub struct OnboardingState {
    pub active: bool,
    pub completed: bool,
    pub step: OnboardingStep,
    pub profile: WorkspaceProfile,
    pub sidenav_more_expanded: bool,
    pub anim: Tween,
}

impl Default for OnboardingState {
    fn default() -> Self {
        Self {
            active: false,
            completed: false,
            step: OnboardingStep::LanguageAndTheme,
            profile: WorkspaceProfile::RootEssentials,
            sidenav_more_expanded: false,
            anim: Tween::settled(0.0),
        }
    }
}

impl OnboardingState {
    pub fn open(&mut self) {
        self.active = true;
        self.step = OnboardingStep::LanguageAndTheme;
        self.anim.start(1.0, 0.24, IbmCurve::ExpressiveEntrance);
    }

    pub fn skip(&mut self) {
        self.active = false;
        self.completed = true;
        self.anim.start(0.0, 0.18, IbmCurve::ProductiveStandard);
    }

    pub fn finish(&mut self) {
        self.active = false;
        self.completed = true;
        self.sidenav_more_expanded = false;
        self.anim.start(0.0, 0.20, IbmCurve::ProductiveStandard);
    }

    pub fn next_step(&mut self) -> bool {
        if let Some(next) = self.step.next() {
            self.step = next;
            true
        } else {
            self.finish();
            false
        }
    }

    pub fn prev_step(&mut self) -> bool {
        if let Some(prev) = self.step.prev() {
            self.step = prev;
            true
        } else {
            false
        }
    }

    pub fn to_preferences(&self, language: Language, theme: ThemeId) -> OnboardingPreferences {
        OnboardingPreferences {
            completed: self.completed,
            profile: self.profile,
            language,
            theme,
        }
    }

    pub fn apply_preferences(&mut self, prefs: &OnboardingPreferences) {
        self.completed = prefs.completed;
        self.profile = prefs.profile;
        self.active = false;
        self.anim = Tween::settled(0.0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn workspace_profiles_filter_tabs_predictably() {
        assert!(WorkspaceProfile::FullWorkstation.hidden_tabs().is_empty());

        let pm_hidden = WorkspaceProfile::PowerModder.hidden_tabs();
        assert_eq!(pm_hidden, vec![NavTab::Linux, NavTab::DeskInstrument]);
        assert!(WorkspaceProfile::PowerModder.is_primary_tab(NavTab::Root));
        assert!(WorkspaceProfile::PowerModder.is_primary_tab(NavTab::Terminal));

        let re_hidden = WorkspaceProfile::RootEssentials.hidden_tabs();
        assert_eq!(re_hidden.len(), 7);
        assert!(WorkspaceProfile::RootEssentials.is_primary_tab(NavTab::Overview));
        assert!(WorkspaceProfile::RootEssentials.is_primary_tab(NavTab::Rescue));
        assert!(WorkspaceProfile::RootEssentials.is_primary_tab(NavTab::Root));
        assert!(WorkspaceProfile::RootEssentials.is_primary_tab(NavTab::Modules));
        assert!(WorkspaceProfile::RootEssentials.is_primary_tab(NavTab::System));
        assert!(!WorkspaceProfile::RootEssentials.is_primary_tab(NavTab::Linux));
    }

    #[test]
    fn onboarding_flow_steps_skips_and_roundtrips_prefs() {
        let mut st = OnboardingState::default();
        assert!(!st.active);
        assert!(!st.completed);

        st.open();
        assert!(st.active);
        assert_eq!(st.step, OnboardingStep::LanguageAndTheme);
        assert!(!st.prev_step());

        assert!(st.next_step());
        assert_eq!(st.step, OnboardingStep::HardwarePreflight);
        assert!(st.next_step());
        assert_eq!(st.step, OnboardingStep::WorkspaceProfile);

        st.profile = WorkspaceProfile::PowerModder;
        assert!(!st.next_step());
        assert!(!st.active);
        assert!(st.completed);

        let prefs = st.to_preferences(Language::De, ThemeId::Gray90);
        let json = prefs.to_json().unwrap();
        let back = OnboardingPreferences::from_json(&json).unwrap();
        assert_eq!(back, prefs);

        let mut st2 = OnboardingState::default();
        st2.apply_preferences(&back);
        assert!(st2.completed);
        assert!(!st2.active);
        assert_eq!(st2.profile, WorkspaceProfile::PowerModder);

        st2.open();
        assert!(st2.active);
        st2.skip();
        assert!(!st2.active);
        assert!(st2.completed);
    }
}
