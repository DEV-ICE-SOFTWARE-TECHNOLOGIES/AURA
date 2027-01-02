//! Pure-Rust IBM Carbon v11 On-Screen Keyboard (OSK) for AURA Vault, Command Palette, and Terminal.
//!
//! Strictly `#![forbid(unsafe_code)]`, OS-free, and `wasm32-unknown-unknown`-compatible.
//! Works identically across Android 120 Hz `SurfaceControl` (no Activity IME focus required),
//! DRM/KMS Recovery, and the WASM browser simulator.

#![forbid(unsafe_code)]

use crate::app::{AuraApp, UiAction};
use crate::display_list::DisplayList;
use crate::i18n::Language;
use crate::layout::{Rect, ShellMetrics};
use crate::motion::{IbmCurve, Tween};
use crate::renderer::alpha_scale;
use crate::theme::{Palette, ibm};
use crate::typography::{FontFace, measure_text, truncate_to_width};

/// Active text-input destination receiving OSK keystrokes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OskTarget {
    VaultPassphrase,
    WifiPassword,
    RecoveryFbePin,
    CommandPalette,
    Terminal,
}

/// Active keyboard character layer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OskLayer {
    #[default]
    Alpha,
    Symbols,
    MoreSymbols,
}

/// Shift / CapsLock state for the `Alpha` layer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OskShift {
    #[default]
    Off,
    Once,
    CapsLock,
}

/// Semantic key emitted by the IBM Carbon OSK.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OskKey {
    Char(char),
    Shift,
    Backspace,
    Space,
    Enter,
    SwitchLayer(OskLayer),
    Dismiss,
}

/// Persistent state of the built-in IBM Carbon OSK overlay.
#[derive(Debug, Clone)]
pub struct OskState {
    pub open: bool,
    pub target: Option<OskTarget>,
    pub layer: OskLayer,
    pub shift: OskShift,
    pub anim: Tween,
}

impl Default for OskState {
    fn default() -> Self {
        Self {
            open: false,
            target: None,
            layer: OskLayer::Alpha,
            shift: OskShift::Off,
            anim: Tween::settled(0.0),
        }
    }
}

impl OskState {
    /// Open the OSK for `target`. Resets layer/shift if switching targets or opening fresh.
    pub fn open_for(&mut self, target: OskTarget, instant: bool) {
        if !self.open || self.target != Some(target) {
            self.layer = OskLayer::Alpha;
            self.shift = OskShift::Off;
        }
        self.open = true;
        self.target = Some(target);
        if instant {
            self.anim = Tween::settled(1.0);
        } else {
            self.anim.start(1.0, 0.16, IbmCurve::ExpressiveEntrance);
        }
    }

    /// Close the OSK overlay.
    pub fn close(&mut self, instant: bool) {
        self.open = false;
        self.target = None;
        self.shift = OskShift::Off;
        if instant {
            self.anim = Tween::settled(0.0);
        } else {
            self.anim.start(0.0, 0.14, IbmCurve::ProductiveStandard);
        }
    }

    /// Returns true while open or animating closed.
    pub fn is_visible(&self) -> bool {
        self.open || self.anim.value() > 0.01
    }

    /// Cycles Shift: `Off -> Once -> CapsLock -> Off`.
    pub fn toggle_shift(&mut self) {
        self.shift = match self.shift {
            OskShift::Off => OskShift::Once,
            OskShift::Once => OskShift::CapsLock,
            OskShift::CapsLock => OskShift::Off,
        };
    }

    /// Switches keyboard layer and resets shift.
    pub fn set_layer(&mut self, layer: OskLayer) {
        self.layer = layer;
        self.shift = OskShift::Off;
    }

    /// Applies active shift state to `raw` and auto-resets `Once` back to `Off`.
    pub fn resolve_char(&mut self, raw: char) -> char {
        let out = if self.layer == OskLayer::Alpha
            && self.shift != OskShift::Off
            && raw.is_ascii_alphabetic()
        {
            raw.to_ascii_uppercase()
        } else {
            raw
        };
        if self.shift == OskShift::Once && self.layer == OskLayer::Alpha {
            self.shift = OskShift::Off;
        }
        out
    }
}

/// Layout geometry for one rendered OSK panel.
#[derive(Debug, Clone, Copy)]
struct OskMetrics {
    panel: Rect,
    header_h: f32,
    top_pad: f32,
    row_h: f32,
    row_gap: f32,
}

fn compute_osk_metrics(m: ShellMetrics) -> OskMetrics {
    let dp = m.dp;
    let header_h = (34.0 * dp).round();
    let top_pad = (6.0 * dp).round();
    let bottom_pad = (14.0 * dp).round();
    let row_gap = (5.0 * dp).round();
    let base_row_h = (46.0 * dp).round();
    let rows_count = 4.0;
    let natural_h = header_h + top_pad + rows_count * base_row_h + 3.0 * row_gap + bottom_pad;
    let max_h = (m.height as f32 * 0.46).max(160.0);
    let (panel_h, row_h) = if natural_h > max_h {
        let avail = (max_h - header_h - top_pad - 3.0 * row_gap - bottom_pad).max(80.0);
        (max_h, (avail / rows_count).floor())
    } else {
        (natural_h, base_row_h)
    };
    let panel = Rect::new(0.0, m.height as f32 - panel_h, m.width as f32, panel_h);
    OskMetrics {
        panel,
        header_h,
        top_pad,
        row_h,
        row_gap,
    }
}

/// Bounding rect of the OSK panel docked flush at the bottom of the screen.
pub fn osk_panel_rect(m: ShellMetrics) -> Rect {
    compute_osk_metrics(m).panel
}

#[derive(Clone, Copy)]
struct KeySpec {
    key: OskKey,
    weight: f32,
    label: Option<&'static str>,
}

const fn ck(ch: char) -> KeySpec {
    KeySpec {
        key: OskKey::Char(ch),
        weight: 1.0,
        label: None,
    }
}

const fn sk(key: OskKey, weight: f32, label: &'static str) -> KeySpec {
    KeySpec {
        key,
        weight,
        label: Some(label),
    }
}

fn layer_rows(
    layer: OskLayer,
    shift: OskShift,
    lang: Language,
    target: Option<OskTarget>,
) -> (Vec<KeySpec>, Vec<KeySpec>, Vec<KeySpec>, Vec<KeySpec>, bool) {
    let shift_lbl = if shift == OskShift::CapsLock {
        "CAPS"
    } else {
        "SHFT"
    };
    let space_lbl = if lang == Language::De {
        "LEER"
    } else {
        "SPACE"
    };
    let enter_lbl = match target {
        Some(OskTarget::VaultPassphrase | OskTarget::WifiPassword | OskTarget::RecoveryFbePin) => {
            "OK"
        }
        Some(OskTarget::CommandPalette) => "GO",
        Some(OskTarget::Terminal) | None => "↵",
    };

    match layer {
        OskLayer::Alpha => (
            vec![
                ck('q'),
                ck('w'),
                ck('e'),
                ck('r'),
                ck('t'),
                ck('y'),
                ck('u'),
                ck('i'),
                ck('o'),
                ck('p'),
            ],
            vec![
                ck('a'),
                ck('s'),
                ck('d'),
                ck('f'),
                ck('g'),
                ck('h'),
                ck('j'),
                ck('k'),
                ck('l'),
            ],
            vec![
                sk(OskKey::Shift, 1.5, shift_lbl),
                ck('z'),
                ck('x'),
                ck('c'),
                ck('v'),
                ck('b'),
                ck('n'),
                ck('m'),
                sk(OskKey::Backspace, 1.5, "DEL"),
            ],
            vec![
                sk(OskKey::SwitchLayer(OskLayer::Symbols), 1.5, "123"),
                ck('-'),
                sk(OskKey::Space, 4.0, space_lbl),
                ck('.'),
                sk(OskKey::Enter, 2.5, enter_lbl),
            ],
            true,
        ),
        OskLayer::Symbols => (
            vec![
                ck('1'),
                ck('2'),
                ck('3'),
                ck('4'),
                ck('5'),
                ck('6'),
                ck('7'),
                ck('8'),
                ck('9'),
                ck('0'),
            ],
            vec![
                ck('@'),
                ck('#'),
                ck('$'),
                ck('_'),
                ck('&'),
                ck('-'),
                ck('+'),
                ck('('),
                ck(')'),
                ck('/'),
            ],
            vec![
                sk(OskKey::SwitchLayer(OskLayer::MoreSymbols), 1.5, "#+="),
                ck('*'),
                ck('"'),
                ck('\''),
                ck(':'),
                ck(';'),
                ck('!'),
                ck('?'),
                sk(OskKey::Backspace, 1.5, "DEL"),
            ],
            vec![
                sk(OskKey::SwitchLayer(OskLayer::Alpha), 1.5, "ABC"),
                ck(','),
                sk(OskKey::Space, 4.0, space_lbl),
                ck('.'),
                sk(OskKey::Enter, 2.5, enter_lbl),
            ],
            false,
        ),
        OskLayer::MoreSymbols => (
            vec![
                ck('['),
                ck(']'),
                ck('{'),
                ck('}'),
                ck('#'),
                ck('%'),
                ck('^'),
                ck('*'),
                ck('+'),
                ck('='),
            ],
            vec![
                ck('_'),
                ck('\\'),
                ck('|'),
                ck('~'),
                ck('<'),
                ck('>'),
                ck('$'),
                ck('&'),
                ck('@'),
                ck('!'),
            ],
            vec![
                sk(OskKey::SwitchLayer(OskLayer::Symbols), 1.5, "123"),
                ck('?'),
                ck('/'),
                ck(':'),
                ck(';'),
                ck('\''),
                ck('"'),
                ck('`'),
                sk(OskKey::Backspace, 1.5, "DEL"),
            ],
            vec![
                sk(OskKey::SwitchLayer(OskLayer::Alpha), 1.5, "ABC"),
                ck('-'),
                sk(OskKey::Space, 4.0, space_lbl),
                ck('_'),
                sk(OskKey::Enter, 2.5, enter_lbl),
            ],
            false,
        ),
    }
}

/// Renders the IBM Carbon v11 On-Screen Keyboard overlay and appends its hit regions on top.
pub(crate) fn render_osk_overlay(
    dl: &mut DisplayList,
    app: &AuraApp,
    pal: Palette,
    hits: &mut Vec<(Rect, UiAction)>,
) {
    let t = app.osk.anim.value().clamp(0.0, 1.0);
    if t <= 0.01 {
        return;
    }
    let m = app.metrics;
    let dp = m.dp;
    let om = compute_osk_metrics(m);
    let slide_y = ((1.0 - t) * om.panel.h).round();
    let panel = Rect::new(om.panel.x, om.panel.y + slide_y, om.panel.w, om.panel.h);

    // Opaque Carbon layer backing + 2dp interactive top accent rail.
    dl.fill_rect(panel, alpha_scale(pal.layer_01, t));
    dl.fill_rect(
        Rect::new(panel.x, panel.y, panel.w, (2.0 * dp).max(2.0)),
        alpha_scale(pal.interactive, t),
    );
    dl.stroke_rect(
        panel,
        (1.0 * dp).max(1.0),
        alpha_scale(pal.border_strong, t),
    );

    // Swallow taps anywhere on the OSK background / gaps between keys.
    hits.push((panel, UiAction::OskNoop));

    let side_pad = (6.0 * dp).round();
    let key_gap = (4.0 * dp).round();

    // Header / live preview strip inside the OSK.
    let hdr = Rect::new(panel.x, panel.y + (2.0 * dp).max(2.0), panel.w, om.header_h);
    dl.fill_rect(hdr, alpha_scale(pal.background, t));
    dl.fill_rect(
        Rect::new(
            hdr.x,
            hdr.y + hdr.h - (1.0 * dp).max(1.0),
            hdr.w,
            (1.0 * dp).max(1.0),
        ),
        alpha_scale(pal.border_subtle, t),
    );

    let dismiss_w = (36.0 * dp).round();
    let btn_h = (om.header_h - 8.0 * dp).max(20.0 * dp).round();
    let btn_y = hdr.y + ((hdr.h - btn_h) * 0.5).round();
    let dismiss_r = Rect::new(
        hdr.x + hdr.w - side_pad - dismiss_w,
        btn_y,
        dismiss_w,
        btn_h,
    );
    let dismiss_pressed = app.pressed_action == Some(UiAction::OskDismiss);
    dl.fill_rect(
        dismiss_r,
        alpha_scale(
            if dismiss_pressed {
                pal.layer_selected
            } else {
                pal.layer_02
            },
            t,
        ),
    );
    dl.stroke_rect(dismiss_r, 1.0, alpha_scale(pal.border_subtle, t));
    let x_sz = (11.0 * dp).round();
    let x_w = measure_text("X", FontFace::PlexMonoRegular, x_sz);
    dl.draw_text(
        "X",
        dismiss_r.x + ((dismiss_r.w - x_w) * 0.5).round(),
        dismiss_r.y + ((dismiss_r.h - x_sz * 1.1) * 0.5).round(),
        FontFace::PlexMonoRegular,
        x_sz,
        alpha_scale(pal.text_primary, t),
    );
    hits.push((dismiss_r, UiAction::OskDismiss));

    let mut right_edge = dismiss_r.x - (6.0 * dp).round();
    let mono_sz = (10.5 * dp).round();

    let preview_text = match app.osk.target {
        Some(OskTarget::VaultPassphrase) => {
            let reveal_lbl = if app.vault_ui.passphrase_visible {
                "HIDE"
            } else {
                "SHOW"
            };
            let reveal_w = (48.0 * dp).round();
            let reveal_r = Rect::new(right_edge - reveal_w, btn_y, reveal_w, btn_h);
            right_edge = reveal_r.x - (8.0 * dp).round();
            let rev_pressed = app.pressed_action == Some(UiAction::VaultTogglePassphraseReveal);
            dl.fill_rect(
                reveal_r,
                alpha_scale(
                    if rev_pressed {
                        pal.layer_selected
                    } else if app.vault_ui.passphrase_visible {
                        pal.interactive
                    } else {
                        pal.layer_02
                    },
                    t,
                ),
            );
            dl.stroke_rect(reveal_r, 1.0, alpha_scale(pal.border_subtle, t));
            let rw = measure_text(reveal_lbl, FontFace::PlexMonoRegular, (9.5 * dp).round());
            dl.draw_text(
                reveal_lbl,
                reveal_r.x + ((reveal_r.w - rw) * 0.5).round(),
                reveal_r.y + ((reveal_r.h - 9.5 * dp * 1.1) * 0.5).round(),
                FontFace::PlexMonoRegular,
                (9.5 * dp).round(),
                alpha_scale(
                    if app.vault_ui.passphrase_visible {
                        ibm::WHITE
                    } else {
                        pal.text_primary
                    },
                    t,
                ),
            );
            hits.push((reveal_r, UiAction::VaultTogglePassphraseReveal));

            let len = app.vault_ui.passphrase_input.chars().count();
            if len == 0 {
                "PASSPHRASE (0) _".to_string()
            } else if app.vault_ui.passphrase_visible {
                format!("({len}) {}_", app.vault_ui.passphrase_input)
            } else {
                let dots: String = std::iter::repeat_n('•', len.min(24)).collect();
                format!("({len}) {dots}_")
            }
        }
        Some(OskTarget::WifiPassword) => {
            let reveal_lbl = if app.wifi_ui.password_visible {
                "HIDE"
            } else {
                "SHOW"
            };
            let reveal_w = (48.0 * dp).round();
            let reveal_r = Rect::new(right_edge - reveal_w, btn_y, reveal_w, btn_h);
            right_edge = reveal_r.x - (8.0 * dp).round();
            let rev_pressed = app.pressed_action == Some(UiAction::WifiTogglePasswordReveal);
            dl.fill_rect(
                reveal_r,
                alpha_scale(
                    if rev_pressed {
                        pal.layer_selected
                    } else if app.wifi_ui.password_visible {
                        pal.interactive
                    } else {
                        pal.layer_02
                    },
                    t,
                ),
            );
            dl.stroke_rect(reveal_r, 1.0, alpha_scale(pal.border_subtle, t));
            let rw = measure_text(reveal_lbl, FontFace::PlexMonoRegular, (9.5 * dp).round());
            dl.draw_text(
                reveal_lbl,
                reveal_r.x + ((reveal_r.w - rw) * 0.5).round(),
                reveal_r.y + ((reveal_r.h - 9.5 * dp * 1.1) * 0.5).round(),
                FontFace::PlexMonoRegular,
                (9.5 * dp).round(),
                alpha_scale(
                    if app.wifi_ui.password_visible {
                        ibm::WHITE
                    } else {
                        pal.text_primary
                    },
                    t,
                ),
            );
            hits.push((reveal_r, UiAction::WifiTogglePasswordReveal));

            let len = app.wifi_ui.password_input.chars().count();
            if len == 0 {
                if app.language == Language::De {
                    "WLAN-PASSWORT (0) _".to_string()
                } else {
                    "WI-FI PSK (0) _".to_string()
                }
            } else if app.wifi_ui.password_visible {
                format!("({len}) {}_", app.wifi_ui.password_input)
            } else {
                let dots: String = std::iter::repeat_n('•', len.min(24)).collect();
                format!("({len}) {dots}_")
            }
        }
        Some(OskTarget::RecoveryFbePin) => {
            let reveal_lbl = if app.recovery_tools_ui.fbe_pin_visible {
                "HIDE"
            } else {
                "SHOW"
            };
            let reveal_w = (48.0 * dp).round();
            let reveal_r = Rect::new(right_edge - reveal_w, btn_y, reveal_w, btn_h);
            right_edge = reveal_r.x - (8.0 * dp).round();
            let rev_pressed = app.pressed_action == Some(UiAction::RecoveryToggleFbePinReveal);
            dl.fill_rect(
                reveal_r,
                alpha_scale(
                    if rev_pressed {
                        pal.layer_selected
                    } else if app.recovery_tools_ui.fbe_pin_visible {
                        pal.interactive
                    } else {
                        pal.layer_02
                    },
                    t,
                ),
            );
            dl.stroke_rect(reveal_r, 1.0, alpha_scale(pal.border_subtle, t));
            let rw = measure_text(reveal_lbl, FontFace::PlexMonoRegular, (9.5 * dp).round());
            dl.draw_text(
                reveal_lbl,
                reveal_r.x + ((reveal_r.w - rw) * 0.5).round(),
                reveal_r.y + ((reveal_r.h - 9.5 * dp * 1.1) * 0.5).round(),
                FontFace::PlexMonoRegular,
                (9.5 * dp).round(),
                alpha_scale(
                    if app.recovery_tools_ui.fbe_pin_visible {
                        ibm::WHITE
                    } else {
                        pal.text_primary
                    },
                    t,
                ),
            );
            hits.push((reveal_r, UiAction::RecoveryToggleFbePinReveal));

            let len = app.recovery_tools_ui.fbe_pin_input.chars().count();
            if len == 0 {
                if app.language == Language::De {
                    "FBE PIN / PASSWORT (0) _".to_string()
                } else {
                    "FBE PIN / PASSWORD (0) _".to_string()
                }
            } else if app.recovery_tools_ui.fbe_pin_visible {
                format!("({len}) {}_", app.recovery_tools_ui.fbe_pin_input)
            } else {
                let dots: String = std::iter::repeat_n('•', len.min(24)).collect();
                format!("({len}) {dots}_")
            }
        }
        Some(OskTarget::CommandPalette) => {
            if app.language == Language::De {
                format!("SUCHE · {}_", app.command_palette.query)
            } else {
                format!("SEARCH · {}_", app.command_palette.query)
            }
        }
        Some(OskTarget::Terminal) => {
            let mut flags = Vec::new();
            if app.terminal_ui.ctrl_latched {
                flags.push("CTRL");
            }
            if app.terminal_ui.alt_latched {
                flags.push("ALT");
            }
            if flags.is_empty() {
                "TERMINAL PTY".to_string()
            } else {
                format!("TERMINAL PTY · {}", flags.join("+"))
            }
        }
        None => "KEYBOARD".to_string(),
    };

    let preview_max_w = (right_edge - (hdr.x + side_pad + 6.0 * dp)).max(60.0);
    dl.draw_text(
        &truncate_to_width(
            &preview_text,
            FontFace::PlexMonoRegular,
            mono_sz,
            preview_max_w,
        ),
        hdr.x + side_pad + 4.0 * dp,
        hdr.y + ((hdr.h - mono_sz * 1.15) * 0.5).round(),
        FontFace::PlexMonoRegular,
        mono_sz,
        alpha_scale(pal.text_secondary, t),
    );

    // 4 key rows.
    let (r0, r1, r2, r3, inset_row1) =
        layer_rows(app.osk.layer, app.osk.shift, app.language, app.osk.target);
    let rows = [r0, r1, r2, r3];
    let inner_w = (panel.w - side_pad * 2.0).max(120.0);
    let mut ry = hdr.y + hdr.h + om.top_pad;
    let is_alpha = app.osk.layer == OskLayer::Alpha;
    let upper = is_alpha && app.osk.shift != OskShift::Off;

    for (row_idx, row) in rows.iter().enumerate() {
        let total_weight: f32 = row.iter().map(|k| k.weight).sum();
        let (row_x, row_w) = if row_idx == 1 && inset_row1 {
            let unit = inner_w / 10.0;
            (panel.x + side_pad + unit * 0.5, inner_w - unit)
        } else {
            (panel.x + side_pad, inner_w)
        };
        let total_gaps = key_gap * (row.len().saturating_sub(1)) as f32;
        let usable_w = (row_w - total_gaps).max(40.0);
        let mut kx = row_x;

        for (i, spec) in row.iter().enumerate() {
            let kw = if i + 1 == row.len() {
                (row_x + row_w - kx).max(16.0)
            } else {
                (usable_w * (spec.weight / total_weight)).round()
            };
            let kr = Rect::new(kx, ry, kw, om.row_h);
            let act = UiAction::OskKey(spec.key);
            let pressed = app.pressed_action.as_ref() == Some(&act);
            let is_enter = matches!(spec.key, OskKey::Enter);
            let is_shift_active =
                matches!(spec.key, OskKey::Shift) && app.osk.shift != OskShift::Off;
            let is_special = !matches!(spec.key, OskKey::Char(_) | OskKey::Space);

            let (bg, fg) = if pressed {
                (pal.layer_selected, pal.text_primary)
            } else if is_enter || is_shift_active {
                (pal.interactive, ibm::WHITE)
            } else if is_special {
                (pal.background, pal.text_secondary)
            } else {
                (pal.layer_02, pal.text_primary)
            };

            dl.fill_rect(kr, alpha_scale(bg, t));
            dl.stroke_rect(
                kr,
                (1.0 * dp).max(1.0),
                alpha_scale(
                    if is_enter || is_shift_active {
                        pal.interactive
                    } else {
                        pal.border_subtle
                    },
                    t,
                ),
            );

            let mut buf = [0u8; 4];
            let label = if let Some(lbl) = spec.label {
                lbl
            } else if let OskKey::Char(ch) = spec.key {
                let disp = if upper && ch.is_ascii_alphabetic() {
                    ch.to_ascii_uppercase()
                } else {
                    ch
                };
                disp.encode_utf8(&mut buf)
            } else {
                ""
            };
            let sz = if (is_special && label.len() > 2) || matches!(spec.key, OskKey::Space) {
                (10.0 * dp).round()
            } else {
                (15.0 * dp).round()
            };
            let face = if is_special {
                FontFace::PlexMonoRegular
            } else {
                FontFace::PlexSansMedium
            };
            let lw = measure_text(label, face, sz);
            dl.draw_text(
                label,
                kr.x + ((kr.w - lw) * 0.5).round(),
                kr.y + ((kr.h - sz * 1.15) * 0.5).round(),
                face,
                sz,
                alpha_scale(fg, t),
            );
            hits.push((kr, act));
            kx += kw + key_gap;
        }
        ry += om.row_h + om.row_gap;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::{FrameOutcome, NavTab};
    use crate::grants_ui::RootSubtab;
    use crate::input::InputEvent;
    use crate::renderer::render_shell;
    use crate::theme::ThemeId;

    fn tap_action(app: &mut AuraApp, action: UiAction) -> FrameOutcome {
        let (_, hits, _) = render_shell(app).expect("render_shell");
        app.hit_regions = hits.clone();
        let (rect, _) = hits
            .into_iter()
            .rev()
            .find(|(_, a)| *a == action)
            .unwrap_or_else(|| panic!("missing hit region for {action:?}"));
        let cx = (rect.x + rect.w * 0.5).round() as i32;
        let cy = (rect.y + rect.h * 0.5).round() as i32;
        let _ = app.handle_event(InputEvent::TouchDown { x: cx, y: cy });
        app.handle_event(InputEvent::TouchUp { x: cx, y: cy })
    }

    #[test]
    fn osk_state_layers_and_shift_cycle() {
        let mut st = OskState::default();
        assert!(!st.is_visible());
        st.open_for(OskTarget::VaultPassphrase, true);
        assert!(st.is_visible());
        assert_eq!(st.layer, OskLayer::Alpha);
        assert_eq!(st.shift, OskShift::Off);

        st.toggle_shift();
        assert_eq!(st.shift, OskShift::Once);
        assert_eq!(st.resolve_char('a'), 'A');
        assert_eq!(st.shift, OskShift::Off);
        assert_eq!(st.resolve_char('b'), 'b');

        st.toggle_shift();
        st.toggle_shift();
        assert_eq!(st.shift, OskShift::CapsLock);
        assert_eq!(st.resolve_char('x'), 'X');
        assert_eq!(st.resolve_char('y'), 'Y');
        st.toggle_shift();
        assert_eq!(st.shift, OskShift::Off);

        st.set_layer(OskLayer::Symbols);
        assert_eq!(st.layer, OskLayer::Symbols);
        st.set_layer(OskLayer::MoreSymbols);
        assert_eq!(st.layer, OskLayer::MoreSymbols);
        st.set_layer(OskLayer::Alpha);
        assert_eq!(st.layer, OskLayer::Alpha);
    }

    #[test]
    fn vault_passphrase_tap_to_type_end_to_end() {
        let mut app = AuraApp::new(crate::schema::WizardManifest::builtin_demo(), 1080, 2400);
        app.nav_animation = crate::nav::NavAnimationMode::Instant;
        app.switch_tab(NavTab::Root);
        app.root_subtab = RootSubtab::Vault;
        app.vault_ui.wizard_step = crate::vault_ui::VaultWizardStep::Step1Key;

        assert_eq!(
            tap_action(&mut app, UiAction::VaultTogglePassphraseFocus),
            FrameOutcome::Redraw
        );
        assert!(app.osk.open);
        assert_eq!(app.osk.target, Some(OskTarget::VaultPassphrase));
        assert!(app.vault_ui.passphrase_focused);

        tap_action(&mut app, UiAction::OskKey(OskKey::Shift));
        tap_action(&mut app, UiAction::OskKey(OskKey::Char('a')));
        tap_action(&mut app, UiAction::OskKey(OskKey::Char('b')));
        tap_action(
            &mut app,
            UiAction::OskKey(OskKey::SwitchLayer(OskLayer::Symbols)),
        );
        tap_action(&mut app, UiAction::OskKey(OskKey::Char('1')));
        tap_action(&mut app, UiAction::OskKey(OskKey::Char('!')));
        tap_action(&mut app, UiAction::OskKey(OskKey::Backspace));
        assert_eq!(app.vault_ui.passphrase_input, "Ab1");

        // Reveal toggle inside OSK header works.
        assert!(!app.vault_ui.passphrase_visible);
        tap_action(&mut app, UiAction::VaultTogglePassphraseReveal);
        assert!(app.vault_ui.passphrase_visible);

        // Enter closes OSK cleanly without discarding passphrase.
        tap_action(&mut app, UiAction::OskKey(OskKey::Enter));
        assert!(!app.osk.open);
        assert!(!app.vault_ui.passphrase_focused);
        assert_eq!(app.vault_ui.passphrase_input, "Ab1");

        // Generate key returns passphrase, hides visibility, and keeps it masked for Step 2.
        assert_eq!(
            tap_action(&mut app, UiAction::VaultGenerateKey),
            FrameOutcome::VaultGenerateKey("Ab1".to_string())
        );
        assert_eq!(app.vault_ui.passphrase_input, "Ab1");
        assert!(!app.vault_ui.passphrase_visible);

        // Navigating away from Root clears the passphrase from UI memory.
        app.switch_tab(NavTab::Overview);
        assert!(app.vault_ui.passphrase_input.is_empty());

        // Empty dry-run flash opens OSK instead of sending an empty passphrase.
        app.switch_tab(NavTab::Root);
        app.root_subtab = RootSubtab::Vault;
        app.vault_ui.wizard_step = crate::vault_ui::VaultWizardStep::Step2DryRun;
        assert_eq!(
            tap_action(&mut app, UiAction::VaultDryRunFlash),
            FrameOutcome::Redraw
        );
        assert!(app.osk.open);
        assert_eq!(app.osk.target, Some(OskTarget::VaultPassphrase));
    }

    #[test]
    fn command_palette_and_terminal_osk_work() {
        let mut app = AuraApp::new(crate::schema::WizardManifest::builtin_demo(), 1080, 2400);
        app.nav_animation = crate::nav::NavAnimationMode::Instant;

        // Command palette flow.
        let _ = app.handle_event(InputEvent::ToggleCommandPalette);
        app.command_palette.anim = Tween::settled(1.0);
        assert!(app.command_palette.open);
        tap_action(&mut app, UiAction::PaletteOpenOsk);
        assert!(app.osk.open);
        assert_eq!(app.osk.target, Some(OskTarget::CommandPalette));
        for ch in ['s', 'l', 'o', 't'] {
            tap_action(&mut app, UiAction::OskKey(OskKey::Char(ch)));
        }
        assert_eq!(app.command_palette.query, "slot");
        let _ = tap_action(&mut app, UiAction::OskKey(OskKey::Enter));
        assert!(!app.osk.open);
        assert!(!app.command_palette.open);
        app.command_palette.anim = Tween::settled(0.0);

        // Terminal flow.
        app.switch_tab(NavTab::Terminal);
        assert_eq!(
            tap_action(&mut app, UiAction::TermToggleIme),
            FrameOutcome::TermToggleIme(true)
        );
        assert!(app.osk.open);
        assert_eq!(app.osk.target, Some(OskTarget::Terminal));
        assert_eq!(
            tap_action(&mut app, UiAction::OskKey(OskKey::Char('l'))),
            FrameOutcome::TermWrite {
                session_id: "main".into(),
                data: b"l".to_vec(),
            }
        );
        assert_eq!(
            tap_action(&mut app, UiAction::OskKey(OskKey::Char('s'))),
            FrameOutcome::TermWrite {
                session_id: "main".into(),
                data: b"s".to_vec(),
            }
        );
        assert_eq!(
            tap_action(&mut app, UiAction::OskKey(OskKey::Enter)),
            FrameOutcome::TermWrite {
                session_id: "main".into(),
                data: b"\r".to_vec(),
            }
        );
        assert!(app.osk.open);

        app.terminal_ui.ctrl_latched = true;
        assert_eq!(
            tap_action(&mut app, UiAction::OskKey(OskKey::Char('c'))),
            FrameOutcome::TermWrite {
                session_id: "main".into(),
                data: vec![3u8],
            }
        );
        assert!(!app.terminal_ui.ctrl_latched);
    }

    #[test]
    fn osk_renders_across_all_four_carbon_themes() {
        for theme in ThemeId::ALL {
            let mut app = AuraApp::new(crate::schema::WizardManifest::builtin_demo(), 1080, 2400);
            app.theme = theme;
            app.nav_animation = crate::nav::NavAnimationMode::Instant;
            app.switch_tab(NavTab::Root);
            app.root_subtab = RootSubtab::Vault;
            app.vault_ui.passphrase_focused = true;
            app.osk.open_for(OskTarget::VaultPassphrase, true);

            let (pix, hits, _) = render_shell(&app).expect("render_shell");
            assert_eq!(pix.width(), 1080);
            assert!(hits.iter().any(|(_, a)| *a == UiAction::OskDismiss));
            assert!(
                hits.iter()
                    .any(|(_, a)| *a == UiAction::OskKey(OskKey::Enter))
            );
            assert!(
                hits.iter()
                    .any(|(_, a)| *a == UiAction::OskKey(OskKey::Space))
            );
            assert!(
                hits.iter()
                    .any(|(_, a)| *a == UiAction::OskKey(OskKey::Backspace))
            );
        }
    }

    #[test]
    fn wifi_password_osk_tap_reveal_and_connect_clears_secret() {
        let mut app = AuraApp::new(crate::schema::WizardManifest::builtin_demo(), 1080, 2400);
        app.nav_animation = crate::nav::NavAnimationMode::Instant;
        app.wifi_ui = crate::wifi_ui::RecoveryWifiUiState::preview_sample();
        app.enter_kiosk_install(
            crate::schema::WizardManifest::builtin_demo(),
            None,
            None,
            crate::resolver::DeviceStorageState::simulated(),
        );
        assert_eq!(
            tap_action(&mut app, UiAction::WifiTogglePasswordFocus),
            FrameOutcome::Redraw
        );
        assert_eq!(app.osk.target, Some(OskTarget::WifiPassword));
        tap_action(&mut app, UiAction::OskKey(OskKey::Shift));
        tap_action(&mut app, UiAction::OskKey(OskKey::Char('w')));
        tap_action(&mut app, UiAction::OskKey(OskKey::Char('i')));
        tap_action(&mut app, UiAction::WifiTogglePasswordReveal);
        assert!(app.wifi_ui.password_visible);
        assert_eq!(app.wifi_ui.password_input, "Wi");
        tap_action(&mut app, UiAction::OskKey(OskKey::Enter));
        assert!(!app.osk.open);

        match tap_action(&mut app, UiAction::WifiConnect) {
            FrameOutcome::WifiConnect { ssid, password, .. } => {
                assert_eq!(ssid, "AuraLab-5G");
                assert_eq!(password, "Wi");
            }
            other => panic!("unexpected outcome: {other:?}"),
        }
        assert!(app.wifi_ui.password_input.is_empty());
        assert!(!app.wifi_ui.password_visible);
    }
}
