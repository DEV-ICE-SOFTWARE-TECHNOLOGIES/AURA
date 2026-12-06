use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Language {
    #[default]
    En,
    De,
}

impl Language {
    pub fn toggle(self) -> Self {
        match self {
            Language::En => Language::De,
            Language::De => Language::En,
        }
    }

    pub fn code(self) -> &'static str {
        match self {
            Language::En => "EN",
            Language::De => "DE",
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Strings {
    pub next: &'static str,
    pub back: &'static str,
    pub finish: &'static str,
    pub theme: &'static str,
    pub phase_done: &'static str,
    pub phase_running: &'static str,
}

impl Strings {
    pub const fn for_lang(lang: Language) -> Self {
        match lang {
            Language::En => Self {
                next: "Next",
                back: "Back",
                finish: "Finish",
                theme: "Theme",
                phase_done: "COMPLETE",
                phase_running: "RUNNING",
            },
            Language::De => Self {
                next: "Weiter",
                back: "Zurueck",
                finish: "Fertig",
                theme: "Design",
                phase_done: "FERTIG",
                phase_running: "LAEUFT",
            },
        }
    }
}
