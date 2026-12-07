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

    pub fn label(self) -> &'static str {
        match self {
            Language::En => "English",
            Language::De => "Deutsch",
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Strings {
    pub nav_overview: &'static str,
    pub nav_modules: &'static str,
    pub nav_rescue: &'static str,
    pub nav_system: &'static str,
    pub overview_eyebrow: &'static str,
    pub overview_title: &'static str,
    pub overview_sub: &'static str,
    pub modules_title: &'static str,
    pub modules_sub: &'static str,
    pub rescue_title: &'static str,
    pub rescue_sub: &'static str,
    pub system_title: &'static str,
    pub system_sub: &'static str,
    pub inspect_modules: &'static str,
    pub open_system: &'static str,
    pub active: &'static str,
    pub disabled: &'static str,
    pub toggle_module: &'static str,
    pub theme_section: &'static str,
    pub rotation_section: &'static str,
    pub scale_section: &'static str,
    pub language_section: &'static str,
    pub kinetic_section: &'static str,
    pub kinetic_dynamic: &'static str,
    pub kinetic_minimal: &'static str,
    pub open_showcase: &'static str,
    pub showcase_return: &'static str,
    pub screensaver_section: &'static str,
    pub screensaver_on: &'static str,
    pub screensaver_off: &'static str,
    pub screensaver_preview: &'static str,
    pub screensaver_wake_hint: &'static str,
    pub audio_section: &'static str,
    pub audio_master: &'static str,
    pub audio_splash: &'static str,
    pub audio_touch: &'static str,
    pub audio_transitions: &'static str,
    pub audio_screensaver: &'static str,
    pub exit_aura: &'static str,
    pub exit_modal_title: &'static str,
    pub exit_modal_body: &'static str,
    pub cancel: &'static str,
    pub confirm_exit: &'static str,
    pub installer_templates_section: &'static str,
    pub replay_splash: &'static str,
    pub no_modules: &'static str,
    pub no_downloads: &'static str,
}

impl Strings {
    pub const fn for_lang(lang: Language) -> Self {
        match lang {
            Language::En => Self {
                nav_overview: "Overview",
                nav_modules: "Modules",
                nav_rescue: "Installer",
                nav_system: "System",
                overview_eyebrow: "ALL-IN-ONE UNIVERSAL RUNTIME FOR ANDROID",
                overview_title: "Runtime Overview",
                overview_sub: "Pure-Rust hardware runtime adhering strictly to the IBM Design Language.",
                modules_title: "Systemless Modules",
                modules_sub: "Live inventory from /data/adb/modules with safe toggle inspection.",
                rescue_title: "Universal Installer",
                rescue_sub: "Flash ROMs, Mods & Systemless Modules with IBM Pre-Flight safety.",
                system_title: "System & IBM Design",
                system_sub: "Official IBM Carbon themes, live display orientation, density, and exit.",
                inspect_modules: "Inspect modules",
                open_system: "Display & theme",
                active: "ACTIVE",
                disabled: "DISABLED",
                toggle_module: "Toggle module state",
                theme_section: "IBM Carbon Theme",
                rotation_section: "Display Orientation",
                scale_section: "Interface Scale",
                language_section: "Language",
                kinetic_section: "IBM Kinetic Canvas",
                kinetic_dynamic: "Dynamic 120Hz",
                kinetic_minimal: "Static Carbon",
                open_showcase: "Fullscreen canvas",
                showcase_return: "Return to AURA",
                screensaver_section: "IBM Kinetic Screensaver",
                screensaver_on: "Screensaver ON",
                screensaver_off: "Screensaver OFF",
                screensaver_preview: "Preview",
                screensaver_wake_hint: "TOUCH ANYWHERE TO WAKE",
                audio_section: "IBM Sonic Brand Audio",
                audio_master: "Master Sound",
                audio_splash: "Splashscreen",
                audio_touch: "Touch & Tap",
                audio_transitions: "Transitions",
                audio_screensaver: "Screensaver",
                exit_aura: "Exit AURA runtime",
                exit_modal_title: "Exit AURA Runtime?",
                exit_modal_body: "Return control to the Android display & hardware buttons cleanly.",
                cancel: "Cancel",
                confirm_exit: "Exit AURA",
                installer_templates_section: "AURA PACKAGE TEMPLATES",
                replay_splash: "Replay IBM splash",
                no_modules: "No systemless modules detected in /data/adb/modules.",
                no_downloads: "No flashable ZIP archives found in /sdcard/Download.",
            },
            Language::De => Self {
                nav_overview: "Übersicht",
                nav_modules: "Module",
                nav_rescue: "Installer",
                nav_system: "System",
                overview_eyebrow: "ALL-IN-ONE UNIVERSAL RUNTIME FOR ANDROID",
                overview_title: "Laufzeit-Übersicht",
                overview_sub: "Reine Rust-Laufzeitumgebung streng nach der IBM Design Language.",
                modules_title: "Systemlose Module",
                modules_sub: "Live-Bestand aus /data/adb/modules mit sicherer Status-Prüfung.",
                rescue_title: "Universal-Installer",
                rescue_sub: "ROMs, Mods & Systemless-Module mit IBM Pre-Flight-Sicherheit installieren.",
                system_title: "System & IBM Design",
                system_sub: "Offizielle IBM-Carbon-Themes, Live-Ausrichtung, Skalierung und Beenden.",
                inspect_modules: "Module prüfen",
                open_system: "Display & Theme",
                active: "AKTIV",
                disabled: "INAKTIV",
                toggle_module: "Modulstatus umschalten",
                theme_section: "IBM Carbon Theme",
                rotation_section: "Display-Ausrichtung",
                scale_section: "UI-Skalierung",
                language_section: "Sprache",
                kinetic_section: "IBM Kinetic Canvas",
                kinetic_dynamic: "Dynamisch 120Hz",
                kinetic_minimal: "Statisch Carbon",
                open_showcase: "Vollbild-Canvas",
                showcase_return: "Zurück zu AURA",
                screensaver_section: "IBM Kinetic Bildschirmschoner",
                screensaver_on: "Schoner EIN",
                screensaver_off: "Schoner AUS",
                screensaver_preview: "Vorschau",
                screensaver_wake_hint: "BERÜHREN ZUM AUFWECKEN",
                audio_section: "IBM Sonic Brand Audio",
                audio_master: "Ton gesamt",
                audio_splash: "Splashscreen",
                audio_touch: "Berührung",
                audio_transitions: "Übergänge",
                audio_screensaver: "Bildschirmschoner",
                exit_aura: "AURA beenden",
                exit_modal_title: "AURA wirklich beenden?",
                exit_modal_body: "Gibt Display und Hardware-Tasten sauber an Android / Recovery zurück.",
                cancel: "Abbrechen",
                confirm_exit: "AURA beenden",
                installer_templates_section: "AURA PAKET-TEMPLATES",
                replay_splash: "IBM-Splash abspielen",
                no_modules: "Keine systemlosen Module in /data/adb/modules gefunden.",
                no_downloads: "Keine ZIP-Archive in /sdcard/Download gefunden.",
            },
        }
    }
}
