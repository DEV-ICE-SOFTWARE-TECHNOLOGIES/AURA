//! Global IBM Carbon Command Palette (`⌘K` / Long-Press on `AURA` header).
//!
//! Pure-Rust, OS-free (`wasm32`-compatible) fuzzy search over all 12 routes,
//! settings/quick-actions, active modules, and curated Linux profiles.

use crate::app::{AuraApp, NavTab};
use crate::i18n::Language;
use crate::motion::{IbmCurve, Tween};

/// Quick-filter chips shown inside the Command Palette for 1-tap touch/WASM filtering.
pub const QUICK_FILTER_CHIPS: [&str; 6] = [
    "root",
    "modules",
    "installer",
    "system",
    "theme",
    "screenshot",
];

/// Executable action bound to a Command Palette result row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PaletteAction {
    OpenTab(NavTab),
    ToggleBypassCharging,
    SwitchSlotB,
    RunGhostScan,
    OpenDeskInstrument,
    OpenRo2Rw,
    CaptureScreenshot,
    RebootRecovery,
    ToggleStrictMode,
    CycleTheme,
    OpenOnboarding,
    ToggleModule(usize),
    OpenLinuxProfile(String),
}

/// Single searchable entry in the IBM Carbon Command Palette.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PaletteItem {
    pub id: String,
    pub title: String,
    pub subtitle: String,
    pub category: &'static str,
    pub keywords: String,
    pub action: PaletteAction,
}

/// Interactive state for the global Command Palette overlay.
#[derive(Debug, Clone)]
pub struct CommandPaletteState {
    pub open: bool,
    pub query: String,
    pub selected_index: usize,
    pub anim: Tween,
}

impl Default for CommandPaletteState {
    fn default() -> Self {
        Self {
            open: false,
            query: String::new(),
            selected_index: 0,
            anim: Tween::settled(0.0),
        }
    }
}

impl CommandPaletteState {
    pub fn open_palette(&mut self) {
        self.open = true;
        self.selected_index = 0;
        self.anim.start(1.0, 0.18, IbmCurve::ExpressiveEntrance);
    }

    pub fn close_palette(&mut self) {
        self.open = false;
        self.anim.start(0.0, 0.14, IbmCurve::ProductiveStandard);
    }

    pub fn toggle(&mut self) {
        if self.open {
            self.close_palette();
        } else {
            self.open_palette();
        }
    }

    pub fn set_query(&mut self, query: impl Into<String>) {
        self.query = query.into();
        self.selected_index = 0;
    }

    pub fn push_char(&mut self, ch: char) {
        if self.query.len() < 48 && (ch.is_ascii_graphic() || ch == ' ') {
            self.query.push(ch);
            self.selected_index = 0;
        }
    }

    pub fn pop_char(&mut self) {
        self.query.pop();
        self.selected_index = 0;
    }

    pub fn move_selection(&mut self, delta: i32, count: usize) {
        if count == 0 {
            self.selected_index = 0;
            return;
        }
        let n = count as i32;
        self.selected_index = ((self.selected_index as i32 + delta).rem_euclid(n)) as usize;
    }
}

/// Deterministic fuzzy matcher scoring prefix > word-boundary > substring > subsequence.
pub fn fuzzy_score(query: &str, text: &str) -> Option<i32> {
    let q = query.trim().to_ascii_lowercase();
    if q.is_empty() {
        return Some(0);
    }
    let t = text.to_ascii_lowercase();
    if t.starts_with(&q) {
        return Some(1000 - (t.len() as i32).min(200));
    }
    if let Some(pos) = t.find(&q) {
        let boundary_bonus = if pos == 0
            || t.as_bytes()
                .get(pos.saturating_sub(1))
                .is_some_and(|b| !b.is_ascii_alphanumeric())
        {
            180
        } else {
            0
        };
        return Some(600 + boundary_bonus - (pos as i32).min(200));
    }

    let mut score = 100i32;
    let mut ti = 0usize;
    let t_bytes = t.as_bytes();
    let mut streak = 0i32;
    let mut prev_pos: Option<usize> = None;

    for qb in q.bytes() {
        if qb == b' ' {
            continue;
        }
        let mut found = None;
        while ti < t_bytes.len() {
            if t_bytes[ti] == qb {
                found = Some(ti);
                ti += 1;
                break;
            }
            ti += 1;
        }
        let pos = found?;
        if let Some(pp) = prev_pos {
            if pos == pp + 1 {
                streak += 1;
                score += 24 + streak * 8;
            } else {
                streak = 0;
                score -= ((pos - pp) as i32).min(12);
            }
        }
        if pos == 0 || !t_bytes[pos - 1].is_ascii_alphanumeric() {
            score += 32;
        }
        prev_pos = Some(pos);
    }
    Some(score.max(1))
}

/// Build the contextual command catalog for `app` (enabled routes, quick actions, modules).
pub fn build_command_catalog(app: &AuraApp) -> Vec<PaletteItem> {
    let s = app.strings();
    let de = app.language == Language::De;
    let mut items = Vec::new();
    if NavTab::SecurityAndHardware.is_enabled_in_ui() {
        items.push(PaletteItem {
            id: "action.bypass".into(),
            title: if de {
                "Bypass-Charging umschalten"
            } else {
                "Toggle Bypass Charging"
            }
            .into(),
            subtitle: "AURA Sentinel · Hardware Battery Protection".into(),
            category: "ACTION",
            keywords: "bypass charging battery sentinel power limit hysteresis".into(),
            action: PaletteAction::ToggleBypassCharging,
        });
    }
    if NavTab::SlotsAndStorage.is_enabled_in_ui() {
        items.push(PaletteItem {
            id: "action.slot_b".into(),
            title: if de {
                "Slot B / A/B Dual-Boot öffnen"
            } else {
                "Switch to Slot B (A/B Dual-Boot)"
            }
            .into(),
            subtitle: "Slots & Storage · CRC32 Try-Once BCB Switch".into(),
            category: "ACTION",
            keywords: "slot b slot a dual boot ab bcb try-once".into(),
            action: PaletteAction::SwitchSlotB,
        });
    }
    if NavTab::SecurityAndHardware.is_enabled_in_ui() {
        items.push(PaletteItem {
            id: "action.ghost".into(),
            title: if de {
                "AURA Ghost Stealth-Scan starten"
            } else {
                "Run AURA Ghost Stealth Scan"
            }
            .into(),
            subtitle: "Root & Ghost · Read-only setns mount-namespace audit".into(),
            category: "ACTION",
            keywords: "ghost stealth audit setns root hide susfs".into(),
            action: PaletteAction::RunGhostScan,
        });
    }
    if NavTab::DeskInstrument.is_enabled_in_ui() {
        items.push(PaletteItem {
            id: "action.desk".into(),
            title: "Desk Instrument — Live Oscilloscopes".into(),
            subtitle: "AURA Desk · True Watt Meter & OLED Pixel Shift".into(),
            category: "ACTION",
            keywords: "desk instrument dock oscilloscope watt dreamservice".into(),
            action: PaletteAction::OpenDeskInstrument,
        });
    }
    if NavTab::SlotsAndStorage.is_enabled_in_ui() {
        items.push(PaletteItem {
            id: "action.ro2rw".into(),
            title: if de {
                "Dynamic Super / RO2RW öffnen"
            } else {
                "Open Super / RO2RW Pipeline"
            }
            .into(),
            subtitle: "aura-super · liblp v10.0–10.2 & opt-in DFE".into(),
            category: "ACTION",
            keywords: "ro2rw super liblp dfe dynamic partitions storage".into(),
            action: PaletteAction::OpenRo2Rw,
        });
    }
    items.push(PaletteItem {
        id: "action.screenshot".into(),
        title: if de {
            "PNG-Screenshot aufnehmen"
        } else {
            "Capture Atomic PNG Screenshot"
        }
        .into(),
        subtitle: "Power + Vol- (< 600ms) · Saves native framebuffer".into(),
        category: "ACTION",
        keywords: "screenshot snap png capture image".into(),
        action: PaletteAction::CaptureScreenshot,
    });
    if NavTab::RecoveryAndSeamless.is_enabled_in_ui() {
        items.push(PaletteItem {
            id: "action.reboot_recovery".into(),
            title: if de {
                "Recovery & Seamless öffnen"
            } else {
                "Reboot to Recovery / Seamless Handover"
            }
            .into(),
            subtitle: "3-Tier Escalation · Kinetic Curtain & Native Recovery".into(),
            category: "ACTION",
            keywords: "reboot recovery seamless curtain soft boot".into(),
            action: PaletteAction::RebootRecovery,
        });
    }
    items.push(PaletteItem {
        id: "action.strict".into(),
        title: if de {
            "Zero-Trust Strict Mode umschalten"
        } else {
            "Toggle Zero-Trust Strict Mode"
        }
        .into(),
        subtitle: "Blocks Path B RAM Soft-Recovery handover".into(),
        category: "SETTING",
        keywords: "strict mode security zero trust path b".into(),
        action: PaletteAction::ToggleStrictMode,
    });
    items.push(PaletteItem {
        id: "action.theme".into(),
        title: if de {
            "IBM Carbon Theme wechseln"
        } else {
            "Cycle IBM Carbon Theme"
        }
        .into(),
        subtitle: "Gray 100 / Gray 90 / Gray 10 / White".into(),
        category: "SETTING",
        keywords: "theme dark light gray white carbon color".into(),
        action: PaletteAction::CycleTheme,
    });
    items.push(PaletteItem {
        id: "action.onboarding".into(),
        title: if de {
            "First-Run-Setup neu starten"
        } else {
            "Restart First-Run Onboarding"
        }
        .into(),
        subtitle: "Language, Theme, Pre-Flight & Workspace Profile".into(),
        category: "SETTING",
        keywords: "onboarding setup wizard profile first run".into(),
        action: PaletteAction::OpenOnboarding,
    });
    items.push(PaletteItem {
        id: "action.vault".into(),
        title: if de {
            "AURA Vault (AVB Yellow Sperre)"
        } else {
            "AURA Vault (AVB Yellow Relock)"
        }
        .into(),
        subtitle: "pkmd.bin · flags=0 · FRP-Write-Guard · Auto-OTA".into(),
        category: "TRUST",
        keywords: "vault avb yellow relock pkmd vbmeta ota frp".into(),
        action: PaletteAction::OpenTab(NavTab::Root),
    });
    items.push(PaletteItem {
        id: "action.ghost_session".into(),
        title: if de {
            "Ghost-Session-Übergabe (Sesame)"
        } else {
            "Ghost-Session Handoff (Sesame)"
        }
        .into(),
        subtitle: "Locked BL GREEN · Temp-Root RAM · Write-Guard".into(),
        category: "TRUST",
        keywords: "ghost session sesame handoff temp root locked".into(),
        action: PaletteAction::OpenTab(NavTab::Root),
    });
    items.push(PaletteItem {
        id: "action.tune_stage2".into(),
        title: if de {
            "AURA Tune Stufe 2 (Adreno DTBO)"
        } else {
            "AURA Tune Stage 2 (Adreno DTBO)"
        }
        .into(),
        subtitle: "Pure-Rust FDT OPP Rewriter · WritePermit · Try-Once".into(),
        category: "TUNE",
        keywords: "tune stage 2 dtbo adreno fdt opp gpu".into(),
        action: PaletteAction::OpenTab(NavTab::Root),
    });
    if NavTab::ENABLED.contains(&NavTab::RecoveryAndSeamless) {
        items.push(PaletteItem {
            id: "action.blackbox".into(),
            title: if de {
                "Blackbox Crash-Timeline (pstore)"
            } else {
                "Blackbox Crash Timeline (pstore)"
            }
            .into(),
            subtitle: "ramoops · dmesg · Privacy-Scrubbed Report".into(),
            category: "RECOVERY",
            keywords: "blackbox crash pstore ramoops dmesg report".into(),
            action: PaletteAction::OpenTab(NavTab::RecoveryAndSeamless),
        });
    }
    if NavTab::ENABLED.contains(&NavTab::System) {
        items.push(PaletteItem {
            id: "action.webui".into(),
            title: if de {
                "Lokale WebUI (127.0.0.1)"
            } else {
                "Localhost WebUI (127.0.0.1)"
            }
            .into(),
            subtitle: "Default OFF · 0600 Bearer Token · Loopback Only".into(),
            category: "SYSTEM",
            keywords: "webui localhost loopback token browser rpc".into(),
            action: PaletteAction::OpenTab(NavTab::System),
        });
    }

    for tab in NavTab::ENABLED {
        let (title, kw) = match tab {
            NavTab::Overview => (s.nav_overview, "overview home dashboard status"),
            NavTab::Rescue => (s.nav_rescue, "installer wizard hub zip flash"),
            NavTab::Root => (s.nav_root, "root magisk ksu apatch susfs kitsune"),
            NavTab::Modules => (s.nav_modules, "modules systemless ittk automation"),
            NavTab::Terminal => (s.nav_terminal, "terminal shell vt100 ansi osk"),
            NavTab::Linux => (s.nav_linux, "linux debian arch sway alpine nixos"),
            NavTab::Files => (s.nav_files, "files vfs dual pane storage sftp"),
            NavTab::DeskInstrument => ("Desk Instrument", "desk dock oscilloscope telemetry"),
            NavTab::SlotsAndStorage => (s.nav_slots, "slots dna time machine super ro2rw"),
            NavTab::RecoveryAndSeamless => (
                s.nav_recovery,
                "recovery seamless blackbox medic rescue arsk",
            ),
            NavTab::SecurityAndHardware => (
                if de {
                    "Sicherheit & Hardware"
                } else {
                    "Security & Hardware"
                },
                "security sentinel firewall usb duress bypass",
            ),
            NavTab::System => (s.nav_system, "system settings audio haptics theme webui"),
        };
        items.push(PaletteItem {
            id: format!("route.{}", tab.index()),
            title: title.into(),
            subtitle: format!("Route #{} · IBM Carbon SideNav", tab.index() + 1),
            category: "ROUTE",
            keywords: kw.into(),
            action: PaletteAction::OpenTab(tab),
        });
    }

    for (idx, m) in app.telemetry.modules.iter().enumerate() {
        items.push(PaletteItem {
            id: format!("module.{}", m.id),
            title: format!(
                "{} ({})",
                m.name,
                if m.enabled { "ACTIVE" } else { "DISABLED" }
            ),
            subtitle: format!("Module {} · v{} · Tap to toggle", m.id, m.version),
            category: "MODULE",
            keywords: format!("module {} {} {}", m.id, m.name, m.author),
            action: PaletteAction::ToggleModule(idx),
        });
    }

    if NavTab::Linux.is_enabled_in_ui() {
        for (pid, pname) in [
            ("debian-arm64-dev", "Debian 13 ARM64 Dev"),
            ("arch-arm-sway", "Arch ARM + Sway Wayland"),
            ("alpine-minimal", "Alpine ARM64 Minimal"),
            ("nixos-aarch64", "NixOS ARM64 Workstation"),
            ("ubuntu-2404-server", "Ubuntu 24.04 ARM64 Server"),
            ("void-arm64-musl", "Void Linux ARM64 musl"),
        ] {
            items.push(PaletteItem {
                id: format!("linux.{pid}"),
                title: pname.into(),
                subtitle: format!("AURA Linux Profile · {pid}"),
                category: "LINUX",
                keywords: format!("linux profile {pid} {pname}"),
                action: PaletteAction::OpenLinuxProfile(pid.into()),
            });
        }
    }

    items
}

/// Filter and rank Command Palette entries by fuzzy match against `query`.
pub fn search_commands(app: &AuraApp, query: &str) -> Vec<PaletteItem> {
    let q = query.trim();
    let catalog = build_command_catalog(app);
    if q.is_empty() {
        return catalog;
    }
    let mut scored: Vec<(i32, usize, PaletteItem)> = catalog
        .into_iter()
        .enumerate()
        .filter_map(|(idx, item)| {
            let best = fuzzy_score(q, &item.title)
                .into_iter()
                .chain(fuzzy_score(q, &item.keywords).map(|s| s - 40))
                .chain(fuzzy_score(q, &item.subtitle).map(|s| s - 80))
                .max()?;
            Some((best, idx, item))
        })
        .collect();
    scored.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    scored.into_iter().map(|(_, _, item)| item).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema::WizardManifest;

    #[test]
    fn fuzzy_score_ranks_prefix_above_substring_and_subsequence() {
        let p = fuzzy_score("ghost", "Ghost Stealth Scan").unwrap();
        let s = fuzzy_score("ghost", "AURA Ghost Stealth Scan").unwrap();
        let sq = fuzzy_score("gst", "Ghost Stealth Scan").unwrap();
        assert!(p > s);
        assert!(s > sq);
        assert!(fuzzy_score("zzz_nope", "Ghost Stealth Scan").is_none());
    }

    #[test]
    fn search_commands_finds_all_required_quick_actions() {
        let app = AuraApp::new(WizardManifest::builtin_demo(), 720, 1560);
        for (q, expected_id) in [
            ("screenshot", "action.screenshot"),
            ("strict", "action.strict"),
            ("theme", "action.theme"),
            ("root", "route.2"),
            ("modules", "route.3"),
        ] {
            let res = search_commands(&app, q);
            assert!(!res.is_empty(), "empty results for '{q}'");
            assert_eq!(res[0].id, expected_id, "top hit mismatch for '{q}'");
        }
        // Hidden unfinished/non-core routes & actions must never appear in the command palette.
        let catalog = build_command_catalog(&app);
        let ids: Vec<&str> = catalog.iter().map(|i| i.id.as_str()).collect();
        for forbidden in [
            "action.bypass",
            "action.slot_b",
            "action.ghost",
            "action.desk",
            "action.ro2rw",
            "action.reboot_recovery",
            "route.4",
            "route.5",
            "route.6",
            "route.7",
            "route.8",
            "route.9",
            "route.10",
        ] {
            assert!(
                !ids.contains(&forbidden),
                "hidden item '{forbidden}' should be omitted while disabled"
            );
        }
        assert!(
            !ids.iter().any(|id| id.starts_with("linux.")),
            "linux profile entries should be omitted while disabled"
        );
    }

    #[test]
    fn palette_state_handles_typing_and_wrapping() {
        let mut st = CommandPaletteState::default();
        st.open_palette();
        assert!(st.open);
        for ch in "desk".chars() {
            st.push_char(ch);
        }
        assert_eq!(st.query, "desk");
        st.pop_char();
        assert_eq!(st.query, "des");
        st.move_selection(-1, 5);
        assert_eq!(st.selected_index, 4);
        st.move_selection(1, 5);
        assert_eq!(st.selected_index, 0);
        st.close_palette();
        assert!(!st.open);
    }

    #[test]
    fn palette_finds_wave_a_and_b_commands() {
        let app = AuraApp::new(WizardManifest::builtin_demo(), 720, 1560);
        for q in ["vault", "sesame", "dtbo"] {
            let hits = search_commands(&app, q);
            assert!(!hits.is_empty(), "expected command palette hit for '{q}'");
        }
    }
}
