//! Dedicated 120-Hz IBM Carbon v11 renderer for the interactive AURA-SU Root Prompt modal
//! and the `Root -> Grants` mode switcher card.
//!
//! Strictly `#![forbid(unsafe_code)]`, `0px` corners, `1px` hairlines, `3px` accent bar, EN/DE i18n.

#![forbid(unsafe_code)]

use crate::app::{AuraApp, UiAction};
use crate::display_list::DisplayList;
use crate::i18n::Language;
use crate::icons::CarbonIcon;
use crate::layout::Rect;
use crate::renderer::{
    alpha_scale, badge_colors, draw_carbon_button, draw_carbon_tag, draw_text_wrapped_dl,
    is_visible,
};
use crate::settings::BadgeTone;
use crate::su_prompt_ui::{SuPromptDecisionUi, SuPromptModeUi};
use crate::theme::{Palette, Rgba, ibm};
use crate::typography::{FontFace, measure_text, truncate_to_width};

/// Renders the `Interactive Prompt` vs `Strict Zero-Touch` mode card + missed prompts banner
/// inside `Root -> Grants`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn render_su_prompt_mode_card(
    dl: &mut DisplayList,
    app: &AuraApp,
    pal: Palette,
    x0: f32,
    mut y: f32,
    cw: f32,
    card_bg: Rgba,
    dp: f32,
    clip: (f32, f32),
    ss_alpha: f32,
    hits: &mut Vec<(Rect, UiAction)>,
) -> f32 {
    let sp = &app.su_prompt_ui;
    let is_de = app.language == Language::De;
    let is_interactive = sp.mode == SuPromptModeUi::Interactive;
    let h = (92.0 * dp).round();
    let card = Rect::new(x0, y, cw, h);
    if ss_alpha > 0.01 && is_visible(card, clip) {
        let accent = if is_interactive {
            pal.support_success
        } else {
            pal.support_info
        };
        dl.fill_rect(card, alpha_scale(card_bg, ss_alpha));
        dl.stroke_rect(card, 1.0, alpha_scale(pal.border_subtle, ss_alpha));
        dl.fill_rect(
            Rect::new(card.x, card.y, (3.0 * dp).round(), card.h),
            alpha_scale(accent, ss_alpha),
        );
        let title = if is_de {
            "Root-Anfrage-Modus"
        } else {
            "Root Prompt Mode"
        };
        dl.draw_text(
            title,
            card.x + 12.0 * dp,
            card.y + 10.0 * dp,
            FontFace::PlexSansMedium,
            (12.5 * dp).round(),
            alpha_scale(pal.text_primary, ss_alpha),
        );
        let badge = if is_interactive {
            if is_de {
                "INTERAKTIV (DEFAULT)"
            } else {
                "INTERACTIVE (DEFAULT)"
            }
        } else {
            "STRICT ZERO-TOUCH"
        };
        let (tbg, tfg) = badge_colors(
            if is_interactive {
                BadgeTone::Success
            } else {
                BadgeTone::Info
            },
            pal,
        );
        let bw = measure_text(badge, FontFace::PlexMonoRegular, (9.0 * dp).round()) + 12.0 * dp;
        draw_carbon_tag(
            dl,
            Rect::new(
                card.x + card.w - bw - 10.0 * dp,
                card.y + 9.0 * dp,
                bw,
                (19.0 * dp).round(),
            ),
            badge,
            alpha_scale(tbg, ss_alpha),
            alpha_scale(tfg, ss_alpha),
            dp,
        );
        let sub = if is_interactive {
            if is_de {
                format!(
                    "Prompts für normale Apps · {} Apps auf Zero-Touch-Schutzliste (0% su)",
                    sp.zero_touch_count
                )
            } else {
                format!(
                    "Prompts for normal apps · {} apps Zero-Touch protected (0% su)",
                    sp.zero_touch_count
                )
            }
        } else if is_de {
            "su global vor allen Apps ohne Vorab-Grant versteckt (Experten-Opt-In)".into()
        } else {
            "su globally hidden from all ungranted apps (expert opt-in)".into()
        };
        dl.draw_text(
            &truncate_to_width(
                &sub,
                FontFace::PlexMonoRegular,
                (9.5 * dp).round(),
                cw - 24.0 * dp,
            ),
            card.x + 12.0 * dp,
            card.y + 32.0 * dp,
            FontFace::PlexMonoRegular,
            (9.5 * dp).round(),
            alpha_scale(pal.text_secondary, ss_alpha),
        );
        let bgap = (6.0 * dp).round();
        let btn_w = ((cw - 24.0 * dp - bgap) * 0.5).floor();
        let btn_h = (30.0 * dp).round();
        draw_carbon_button(
            dl,
            app,
            Rect::new(card.x + 12.0 * dp, card.y + 52.0 * dp, btn_w, btn_h),
            if is_de { "Interaktiv" } else { "Interactive" },
            CarbonIcon::Shield,
            alpha_scale(
                if is_interactive {
                    pal.interactive
                } else {
                    pal.layer_02
                },
                ss_alpha,
            ),
            alpha_scale(pal.interactive_hover, ss_alpha),
            alpha_scale(
                if is_interactive {
                    pal.text_on_color
                } else {
                    pal.text_primary
                },
                ss_alpha,
            ),
            dp,
            clip,
            hits,
            UiAction::SetSuPromptMode(SuPromptModeUi::Interactive),
        );
        draw_carbon_button(
            dl,
            app,
            Rect::new(
                card.x + 12.0 * dp + btn_w + bgap,
                card.y + 52.0 * dp,
                btn_w,
                btn_h,
            ),
            "Strict Zero-Touch",
            CarbonIcon::Shield,
            alpha_scale(
                if !is_interactive {
                    pal.interactive
                } else {
                    pal.layer_02
                },
                ss_alpha,
            ),
            alpha_scale(pal.interactive_hover, ss_alpha),
            alpha_scale(
                if !is_interactive {
                    pal.text_on_color
                } else {
                    pal.text_primary
                },
                ss_alpha,
            ),
            dp,
            clip,
            hits,
            UiAction::SetSuPromptMode(SuPromptModeUi::StrictZeroTouch),
        );
    }
    y += h + 8.0 * dp;

    if let Some(missed) = sp.missed_prompts.first() {
        let mh = (46.0 * dp).round();
        let mr = Rect::new(x0, y, cw, mh);
        if ss_alpha > 0.01 && is_visible(mr, clip) {
            dl.fill_rect(mr, alpha_scale(card_bg, ss_alpha));
            dl.stroke_rect(mr, 1.0, alpha_scale(pal.support_warning, ss_alpha));
            dl.fill_rect(
                Rect::new(mr.x, mr.y, (3.0 * dp).round(), mr.h),
                alpha_scale(pal.support_warning, ss_alpha),
            );
            let txt = if is_de {
                format!(
                    "Verpasste Anfrage: {} (UID {}) · {}",
                    missed.package_name, missed.uid, missed.reason
                )
            } else {
                format!(
                    "Missed request: {} (UID {}) · {}",
                    missed.package_name, missed.uid, missed.reason
                )
            };
            dl.draw_text(
                &truncate_to_width(
                    &txt,
                    FontFace::PlexMonoRegular,
                    (10.0 * dp).round(),
                    cw - 24.0 * dp,
                ),
                mr.x + 12.0 * dp,
                mr.y + 16.0 * dp,
                FontFace::PlexMonoRegular,
                (10.0 * dp).round(),
                alpha_scale(pal.support_warning, ss_alpha),
            );
        }
        y += mh + 8.0 * dp;
    }

    y
}

/// Renders the compact, focus-safe 120-Hz IBM Carbon v11 interactive root permission modal.
pub(crate) fn render_su_prompt_modal(
    dl: &mut DisplayList,
    app: &AuraApp,
    pal: Palette,
    hits: &mut Vec<(Rect, UiAction)>,
) {
    let Some(ref prompt) = app.su_prompt_ui.active_prompt else {
        return;
    };
    let is_de = app.language == Language::De;
    let dp = app.metrics.dp;
    let w = app.metrics.width as f32;
    let h = app.metrics.height as f32;
    dl.fill_rect(Rect::new(0.0, 0.0, w, h), Rgba::from_rgba(0, 0, 0, 196));

    let mw = (w - 28.0 * dp).clamp(260.0, 440.0 * dp);
    let mh = (368.0 * dp).round();
    let modal = Rect::new(((w - mw) * 0.5).round(), ((h - mh) * 0.5).round(), mw, mh);
    dl.fill_rect(modal, pal.layer_01);
    dl.stroke_rect(modal, (1.0 * dp).max(1.0), pal.support_warning);
    dl.fill_rect(
        Rect::new(modal.x, modal.y, modal.w, (3.0 * dp).round()),
        pal.support_warning,
    );

    // Timeout progress bar right beneath top accent
    let frac = if prompt.timeout_secs > 0 {
        (prompt.remaining_secs as f32 / prompt.timeout_secs as f32).clamp(0.0, 1.0)
    } else {
        0.0
    };
    dl.fill_rect(
        Rect::new(
            modal.x,
            modal.y + (3.0 * dp).round(),
            modal.w * frac,
            (3.0 * dp).round(),
        ),
        pal.interactive,
    );

    let title = if is_de {
        "AURA-SU Root-Anfrage"
    } else {
        "AURA-SU Root Request"
    };
    dl.draw_text(
        title,
        modal.x + 16.0 * dp,
        modal.y + 18.0 * dp,
        FontFace::PlexSansMedium,
        (16.0 * dp).round(),
        pal.text_primary,
    );
    let timer_txt = format!("{}s", prompt.remaining_secs);
    let tw = measure_text(&timer_txt, FontFace::PlexMonoRegular, (12.0 * dp).round());
    dl.draw_text(
        &timer_txt,
        modal.x + modal.w - tw - 16.0 * dp,
        modal.y + 20.0 * dp,
        FontFace::PlexMonoRegular,
        (12.0 * dp).round(),
        pal.support_warning,
    );

    dl.draw_text(
        &truncate_to_width(
            &prompt.app_label,
            FontFace::PlexSansMedium,
            (15.0 * dp).round(),
            modal.w - 32.0 * dp,
        ),
        modal.x + 16.0 * dp,
        modal.y + 48.0 * dp,
        FontFace::PlexSansMedium,
        (15.0 * dp).round(),
        pal.text_primary,
    );
    let meta = format!(
        "{} · UID {} · PID {}",
        prompt.package_name, prompt.uid, prompt.pid
    );
    dl.draw_text(
        &truncate_to_width(
            &meta,
            FontFace::PlexMonoRegular,
            (10.5 * dp).round(),
            modal.w - 32.0 * dp,
        ),
        modal.x + 16.0 * dp,
        modal.y + 72.0 * dp,
        FontFace::PlexMonoRegular,
        (10.5 * dp).round(),
        pal.link_primary,
    );
    let cmd_box = Rect::new(
        modal.x + 16.0 * dp,
        modal.y + 96.0 * dp,
        modal.w - 32.0 * dp,
        (40.0 * dp).round(),
    );
    dl.fill_rect(cmd_box, pal.layer_02);
    dl.stroke_rect(cmd_box, 1.0, pal.border_subtle);
    draw_text_wrapped_dl(
        dl,
        &prompt.argv_preview,
        cmd_box.x + 10.0 * dp,
        cmd_box.y + 10.0 * dp,
        cmd_box.w - 20.0 * dp,
        FontFace::PlexMonoRegular,
        (10.5 * dp).round(),
        pal.text_secondary,
        Some(2),
    );

    let clip = (0.0, h);
    let bw = modal.w - 32.0 * dp;
    let bx = modal.x + 16.0 * dp;
    let bh = (38.0 * dp).round();
    let mut by = modal.y + 148.0 * dp;
    let gap = (6.0 * dp).round();
    let rid = prompt.request_id;

    // Primary decision rows
    draw_carbon_button(
        dl,
        app,
        Rect::new(bx, by, bw, bh),
        if is_de {
            "Einmalig erlauben (10 Min.)"
        } else {
            "Allow Once (10 min TTL)"
        },
        CarbonIcon::Shield,
        pal.interactive,
        pal.interactive_hover,
        pal.text_on_color,
        dp,
        clip,
        hits,
        UiAction::SubmitSuPromptDecision {
            request_id: rid,
            decision: SuPromptDecisionUi::AllowOneShot,
        },
    );
    by += bh + gap;

    let half_w = ((bw - gap) * 0.5).floor();
    draw_carbon_button(
        dl,
        app,
        Rect::new(bx, by, half_w, bh),
        "SYSFS Role",
        CarbonIcon::Chip,
        pal.layer_02,
        pal.layer_hover,
        pal.text_primary,
        dp,
        clip,
        hits,
        UiAction::SubmitSuPromptDecision {
            request_id: rid,
            decision: SuPromptDecisionUi::AllowScopedSysfs,
        },
    );
    draw_carbon_button(
        dl,
        app,
        Rect::new(bx + half_w + gap, by, half_w, bh),
        "NET Role",
        CarbonIcon::Shield,
        pal.layer_02,
        pal.layer_hover,
        pal.text_primary,
        dp,
        clip,
        hits,
        UiAction::SubmitSuPromptDecision {
            request_id: rid,
            decision: SuPromptDecisionUi::AllowScopedNet,
        },
    );
    by += bh + gap;

    draw_carbon_button(
        dl,
        app,
        Rect::new(bx, by, bw, bh),
        if is_de {
            "Full Root erlauben (dauerhaft)"
        } else {
            "Allow Full Root (Permanent)"
        },
        CarbonIcon::Shield,
        pal.support_warning,
        pal.support_warning,
        ibm::GRAY_100,
        dp,
        clip,
        hits,
        UiAction::SubmitSuPromptDecision {
            request_id: rid,
            decision: SuPromptDecisionUi::AllowFull,
        },
    );
    by += bh + gap;

    draw_carbon_button(
        dl,
        app,
        Rect::new(bx, by, half_w, bh),
        if is_de {
            "Ablehnen (1×)"
        } else {
            "Deny (Once)"
        },
        CarbonIcon::Exit,
        pal.button_secondary,
        pal.layer_hover,
        pal.text_on_color,
        dp,
        clip,
        hits,
        UiAction::SubmitSuPromptDecision {
            request_id: rid,
            decision: SuPromptDecisionUi::DenyOnce,
        },
    );
    draw_carbon_button(
        dl,
        app,
        Rect::new(bx + half_w + gap, by, half_w, bh),
        if is_de {
            "Dauerhaft sperren"
        } else {
            "Deny Permanently"
        },
        CarbonIcon::Exit,
        pal.button_danger,
        ibm::RED_50,
        pal.text_on_color,
        dp,
        clip,
        hits,
        UiAction::SubmitSuPromptDecision {
            request_id: rid,
            decision: SuPromptDecisionUi::DenyPerm,
        },
    );
}
