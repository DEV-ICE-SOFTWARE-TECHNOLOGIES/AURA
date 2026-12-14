//! Pure IBM Design Language / Carbon v11 Vector Renderer emitting compact GPU `DisplayList`s.
//!
//! Features:
//! - Endless 5-chapter generative IBM Kinetic Canvas background (and Fullscreen Showcase mode)
//! - Playful IBM 8-Bar + monumental `A U R A` Splashscreen with Expressive curtain handoff
//! - Strictly architectural `0px` corners, IBM 2x Grid (`8dp` mini-unit), `3dp` IBM Blue 60 rails
//! - Smooth animated IBM theme cross-morph (`Gray 100` / `Gray 90` / `Gray 10` / `White`)
//! - Staggered Expressive card cascades, gliding selection rails, tactile press highlights,
//!   and playful IBM geometric touch pulses.

use tiny_skia::Pixmap;

use crate::app::{AuraApp, InstallerSection, NavTab, UiAction};
use crate::audio::SoundCategory;
use crate::display_list::DisplayList;
use crate::haptics::{HapticCategory, HapticStrength};
use crate::i18n::Language;
use crate::icons::{CarbonIcon, draw_icon};
use crate::installer::{CheckStatus, InstallerSession, InstallerStep};
use crate::layout::{NavPlacement, Rect, Rotation};
use crate::motion::{IbmCurve, stagger_progress};
use crate::schema::PackageKind;
use crate::settings::{
    AppListMode, BadgeTone, ExecutionContext, RebootRequirement, RootFamily, RootVariant,
    SettingAvailability, SettingControl, SettingItem, SettingValue,
};
use crate::theme::{Palette, Rgba, ThemeId, ibm};
use crate::typography::{FontFace, line_height, measure_text, truncate_to_width, wrap_lines};

/// Complete rendered CPU frame plus exact hit-test regions & scroll ceiling.
pub type RenderOutput = (Pixmap, Vec<(Rect, UiAction)>, f32);

/// Convenience wrapper returning an owned `Pixmap` (backward-compatible API for CLI/tests).
pub fn render_shell(app: &AuraApp) -> Option<RenderOutput> {
    let mut dl = DisplayList::new(app.metrics.width, app.metrics.height);
    let (hits, max_scroll) = render_shell_to_display_list(app, &mut dl);
    let mut pix = Pixmap::new(app.metrics.width, app.metrics.height)?;
    dl.rasterize_into(&mut pix);
    Some((pix, hits, max_scroll))
}

/// Emit the entire IBM Carbon UI Shell (plus generative kinetic canvas, splash overlay & pulses)
/// into `dl`, returning hit-test regions and scroll ceiling.
pub fn render_shell_to_display_list(
    app: &AuraApp,
    dl: &mut DisplayList,
) -> (Vec<(Rect, UiAction)>, f32) {
    let m = app.metrics;
    let pal = app.active_palette();
    dl.reset(m.width, m.height);
    dl.clear(pal.background);

    let mut hits: Vec<(Rect, UiAction)> = Vec::with_capacity(48);
    let dp = m.dp;
    let clip_content = (
        m.content_viewport.y,
        m.content_viewport.y + m.content_viewport.h,
    );

    let splash_opaque = app.splash.active && app.splash.exit_t() <= 0.001;
    let mut max_scroll = 0.0f32;

    if !splash_opaque {
        // 0. Endless Generative IBM Design Philosophy Kinetic Canvas behind/in front of the UI
        app.kinetic.render(
            dl,
            m.width as f32,
            m.height as f32,
            dp,
            pal,
            app.theme.is_dark(),
        );

        let ss = app.screensaver_choreo.value().clamp(0.0, 1.0);
        let ui_visible = ss < 0.995;

        if ui_visible {
            let scroll_y = app.scroll.offset;

            // 1. Main scrollable content view (parts playfully outward when ss > 0!)
            dl.push_clip(m.content_viewport);
            let content_total_h = match app.active_tab {
                NavTab::Overview => {
                    render_overview(dl, app, pal, scroll_y, clip_content, ss, &mut hits)
                }
                NavTab::Root => render_root(dl, app, pal, scroll_y, clip_content, ss, &mut hits),
                NavTab::Modules => {
                    render_modules(dl, app, pal, scroll_y, clip_content, ss, &mut hits)
                }
                NavTab::Rescue => {
                    render_rescue(dl, app, pal, scroll_y, clip_content, ss, &mut hits)
                }
                NavTab::System => {
                    render_system(dl, app, pal, scroll_y, clip_content, ss, &mut hits)
                }
            };
            dl.pop_clip();
            max_scroll = (content_total_h - m.content_viewport.h).max(0.0);

            // 2. Crisp Carbon scrollbar indicator when scrollable
            if max_scroll > 4.0 && ss < 0.2 {
                let sb_w = (3.0 * dp).max(2.0);
                let track_h = m.content_viewport.h - 16.0 * dp;
                let thumb_h =
                    (track_h * (m.content_viewport.h / content_total_h)).clamp(28.0 * dp, track_h);
                let ratio = (app.scroll.offset / max_scroll).clamp(0.0, 1.0);
                let thumb_y = m.content_viewport.y + 8.0 * dp + (track_h - thumb_h) * ratio;
                dl.fill_rect(
                    Rect::new(
                        m.content_viewport.x + m.content_viewport.w - sb_w - 2.0 * dp,
                        thumb_y,
                        sb_w,
                        thumb_h,
                    ),
                    alpha_scale(pal.border_strong, 1.0 - ss * 5.0),
                );
            }

            // 3. IBM Carbon UI Shell Navigation (glides smoothly off-screen during Screensaver)
            render_navigation(dl, app, pal, ss, &mut hits);

            // 4. IBM Carbon UI Shell Top Header (glides upward off-screen during Screensaver)
            render_top_shell(dl, app, pal, ss, &mut hits);

            // 5. Playful IBM geometric touch feedback pulses
            draw_touch_pulses(dl, app, dp);
        }

        // Foreground HUD once UI has playfully parted out of the way
        if ss > 0.55 {
            let hud_k = ((ss - 0.55) / 0.45).clamp(0.0, 1.0);
            if app.kinetic.showcase_fullscreen {
                render_showcase_hud(dl, app, pal, hud_k, &mut hits);
            } else if app.screensaver_active {
                render_screensaver_signature(dl, app, pal, hud_k);
            }
        }
    }

    // 6. Playful IBM Splashscreen overlay (full screen or dissolving Expressive exit curtain)
    if app.splash.active {
        render_splash_overlay(dl, app, pal);
    }

    // 7. IBM Carbon Exit Confirmation Modal ("Sicher ist Sicher")
    if app.exit_confirm_anim.value() > 0.01 {
        render_exit_confirm_modal(dl, app, pal, &mut hits);
    }

    // 7a. IBM Carbon "USE AURA SU MANAGER?" Modal (shown when opening Root tab under another root app)
    if app.su_manager_modal_anim.value() > 0.01 {
        render_su_manager_modal(dl, app, pal, &mut hits);
    }

    // 7b. IBM Carbon Root / Rollback Confirmation Modal
    if app.root_confirm_anim.value() > 0.01 {
        render_root_confirm_modal(dl, app, pal, &mut hits);
    }

    // 8. IBM Carbon Live Volume HUD overlay (appears smoothly on Volume Up/Down in Android & Recovery)
    if app.volume_hud_anim.value() > 0.01 {
        render_volume_hud(dl, app, pal);
    }

    (hits, max_scroll)
}

#[inline]
fn alpha_scale(c: Rgba, k: f32) -> Rgba {
    let a = ((c.a as f32) * k.clamp(0.0, 1.0)).round().clamp(0.0, 255.0) as u8;
    c.with_alpha(a)
}

/// Symmetric, pop-free IBM outward-parting curve (`(slide_frac, alpha_mul)`).
/// Every staggered row completes its exit cleanly by `ss = 0.92`, so going OUT into
/// Screensaver is 100% mirror-smooth compared to flying BACK IN!
#[inline]
fn part_curve(ss: f32, row: usize) -> (f32, f32) {
    if ss <= 0.001 {
        return (0.0, 1.0);
    }
    let delay = (row.min(5) as f32) * 0.030;
    let local = ((ss - delay) / 0.76).clamp(0.0, 1.0);
    let slide = IbmCurve::ExpressiveStandard.sample(local);
    let fade = (1.0 - local * 1.12).clamp(0.0, 1.0);
    (slide, fade)
}

#[inline]
fn card_surface(pal: Palette, app: &AuraApp) -> Rgba {
    if app.kinetic.enabled {
        let a = if app.theme.is_dark() { 222 } else { 232 };
        pal.layer_01.with_alpha(a)
    } else {
        pal.layer_01
    }
}

/// IBM Carbon Danger Confirmation Modal for exiting AURA safely ("Sicher ist Sicher").
fn render_exit_confirm_modal(
    dl: &mut DisplayList,
    app: &AuraApp,
    pal: Palette,
    hits: &mut Vec<(Rect, UiAction)>,
) {
    let ss = app.screensaver_choreo.value().clamp(0.0, 1.0);
    let (_, ss_alpha) = part_curve(ss, 0);
    let k = app.exit_confirm_anim.value().clamp(0.0, 1.0) * ss_alpha;
    if k <= 0.01 {
        return;
    }
    let interactive = app.exit_confirm_open && !app.screensaver_active && ss < 0.25;
    if interactive {
        // Block background taps while modal is active
        hits.clear();
    }

    let m = app.metrics;
    let dp = m.dp;
    let w = m.width as f32;
    let h = m.height as f32;
    let s = app.strings();

    // Translucent dark Carbon modal scrim
    dl.fill_rect(
        Rect::new(0.0, 0.0, w, h),
        alpha_scale(ibm::GRAY_100.with_alpha(198), k),
    );

    let install_busy = app
        .installer
        .as_ref()
        .is_some_and(|i| i.step == InstallerStep::Executing);
    let modal_w = (w - 36.0 * dp).min(420.0 * dp);
    let modal_h = if install_busy {
        (246.0 * dp).round()
    } else {
        (216.0 * dp).round()
    };
    let mx = ((w - modal_w) * 0.5).round();
    let my = ((h - modal_h) * 0.5).round() + (1.0 - k) * (20.0 * dp) + ss * (32.0 * dp);
    let card = Rect::new(mx, my, modal_w, modal_h);

    let bg = if app.theme.is_dark() {
        ibm::GRAY_90
    } else {
        ibm::WHITE
    };
    dl.fill_rect(card, alpha_scale(bg, k));
    dl.stroke_rect(
        card,
        (1.0 * dp).max(1.0),
        alpha_scale(pal.border_strong, k * 0.9),
    );
    // Crisp 3dp IBM Red 60 danger rail along top edge
    dl.fill_rect(
        Rect::new(card.x, card.y, card.w, (3.0 * dp).round()),
        alpha_scale(ibm::RED_60, k),
    );

    let pad = 20.0 * dp;
    let isz = (18.0 * dp).round();
    draw_icon(
        dl,
        CarbonIcon::Exit,
        card.x + pad,
        card.y + 20.0 * dp,
        isz,
        alpha_scale(ibm::RED_50, k),
    );
    dl.draw_text(
        "CONFIRM EXIT",
        card.x + pad + isz + 10.0 * dp,
        card.y + 22.0 * dp,
        FontFace::PlexMonoRegular,
        (11.5 * dp).round(),
        alpha_scale(ibm::RED_50, k),
    );

    dl.draw_text(
        &truncate_to_width(
            s.exit_modal_title,
            FontFace::PlexSansLight,
            (22.0 * dp).round(),
            card.w - pad * 2.0,
        ),
        card.x + pad,
        card.y + 52.0 * dp,
        FontFace::PlexSansLight,
        (22.0 * dp).round(),
        alpha_scale(pal.text_primary, k),
    );

    let next_y = draw_text_wrapped_dl(
        dl,
        s.exit_modal_body,
        card.x + pad,
        card.y + 88.0 * dp,
        card.w - pad * 2.0,
        FontFace::PlexSansRegular,
        (13.5 * dp).round(),
        alpha_scale(pal.text_secondary, k),
        Some(3),
    );

    if install_busy {
        dl.draw_text(
            "Warning: an installer session is currently running.",
            card.x + pad,
            next_y + 6.0 * dp,
            FontFace::PlexMonoRegular,
            (11.0 * dp).round(),
            alpha_scale(pal.support_warning, k),
        );
    }

    // Authentic IBM Carbon Modal flush 50/50 footer buttons
    let btn_h = (52.0 * dp).round();
    let btn_y = card.y + card.h - btn_h;
    let half_w = (card.w * 0.5).floor();
    let cancel_rect = Rect::new(card.x, btn_y, half_w, btn_h);
    let confirm_rect = Rect::new(card.x + half_w, btn_y, card.w - half_w, btn_h);
    let modal_clip = (0.0, h);

    if interactive {
        draw_carbon_button(
            dl,
            app,
            cancel_rect,
            s.cancel,
            CarbonIcon::ArrowRight,
            alpha_scale(pal.button_secondary, k),
            alpha_scale(pal.layer_hover, k),
            alpha_scale(pal.text_on_color, k),
            dp,
            modal_clip,
            hits,
            UiAction::CancelExit,
        );
        draw_carbon_button(
            dl,
            app,
            confirm_rect,
            s.confirm_exit,
            CarbonIcon::Exit,
            alpha_scale(pal.button_danger, k),
            alpha_scale(ibm::RED_50, k),
            alpha_scale(pal.text_on_color, k),
            dp,
            modal_clip,
            hits,
            UiAction::ConfirmExit,
        );
    } else {
        dl.fill_rect(cancel_rect, alpha_scale(pal.button_secondary, k));
        dl.fill_rect(confirm_rect, alpha_scale(pal.button_danger, k));
    }
}

/// Architectural IBM Carbon Live Volume HUD overlay (respects dynamic 15/25/100 volume steps).
fn render_volume_hud(dl: &mut DisplayList, app: &AuraApp, pal: Palette) {
    let k = app.volume_hud_anim.value().clamp(0.0, 1.0);
    if k <= 0.01 {
        return;
    }
    let m = app.metrics;
    let dp = m.dp;
    let w = m.width as f32;
    let hud_w = (w - 32.0 * dp).min(340.0 * dp);
    let hud_h = (60.0 * dp).round();
    let hud_x = ((w - hud_w) * 0.5).round();
    let base_y = m.top_bar.h + (14.0 * dp).round();
    let hud_y = base_y - (1.0 - k) * (26.0 * dp);
    let rect = Rect::new(hud_x, hud_y, hud_w, hud_h);

    let bg = if app.theme.is_dark() {
        ibm::GRAY_90.with_alpha(242)
    } else {
        ibm::WHITE.with_alpha(245)
    };
    dl.fill_rect(rect, alpha_scale(bg, k));
    dl.stroke_rect(
        rect,
        (1.0 * dp).max(1.0),
        alpha_scale(pal.border_strong, k * 0.85),
    );
    let accent = if app.volume_current == 0 {
        pal.text_helper
    } else {
        pal.interactive
    };
    dl.fill_rect(
        Rect::new(rect.x, rect.y, (3.0 * dp).round(), rect.h),
        alpha_scale(accent, k),
    );

    let lsz = (11.5 * dp).round();
    let pad_x = 16.0 * dp;
    let title = if app.volume_current == 0 {
        "AUDIO · MUTED"
    } else {
        "MEDIA VOLUME"
    };
    dl.draw_text(
        title,
        rect.x + pad_x,
        rect.y + 12.0 * dp,
        FontFace::PlexMonoRegular,
        lsz,
        alpha_scale(pal.text_secondary, k),
    );

    let val_str = format!("{} / {}", app.volume_current, app.volume_max);
    let vw = measure_text(&val_str, FontFace::PlexMonoRegular, lsz);
    dl.draw_text(
        &val_str,
        rect.x + rect.w - pad_x - vw,
        rect.y + 12.0 * dp,
        FontFace::PlexMonoRegular,
        lsz,
        alpha_scale(pal.text_primary, k),
    );

    let track_h = (6.0 * dp).round().max(4.0);
    let track = Rect::new(
        rect.x + pad_x,
        rect.y + 38.0 * dp,
        rect.w - pad_x * 2.0,
        track_h,
    );
    dl.fill_rect(track, alpha_scale(pal.layer_02, k));
    let ratio = if app.volume_max > 0 {
        (app.volume_current as f32 / app.volume_max as f32).clamp(0.0, 1.0)
    } else {
        0.0
    };
    if ratio > 0.001 {
        dl.fill_rect(
            Rect::new(track.x, track.y, track.w * ratio, track.h),
            alpha_scale(accent, k),
        );
    }
}

/// Ultra-minimal, gently breathing gallery caption for the automatic IBM Kinetic Screensaver.
fn render_screensaver_signature(dl: &mut DisplayList, app: &AuraApp, pal: Palette, hud_k: f32) {
    let m = app.metrics;
    let w = m.width as f32;
    let h = m.height as f32;
    let dp = m.dp;
    let s = app.strings();
    let rise = (1.0 - hud_k) * (24.0 * dp);
    let breathe = 0.50 + 0.40 * ((app.kinetic.time as f32) * 1.35).sin().abs();

    let ch_lbl = format!("AURA · {}", app.kinetic.current_chapter_name());
    let lsz = (11.5 * dp).round();
    let cw = measure_text(&ch_lbl, FontFace::PlexMonoRegular, lsz);
    dl.draw_text(
        &ch_lbl,
        (w - cw) * 0.5,
        h - (66.0 * dp) + rise,
        FontFace::PlexMonoRegular,
        lsz,
        alpha_scale(pal.link_primary, hud_k * 0.85),
    );

    let hsz = (10.5 * dp).round();
    let hw = measure_text(s.screensaver_wake_hint, FontFace::PlexMonoRegular, hsz);
    dl.draw_text(
        s.screensaver_wake_hint,
        (w - hw) * 0.5,
        h - (44.0 * dp) + rise,
        FontFace::PlexMonoRegular,
        hsz,
        alpha_scale(pal.text_helper, hud_k * breathe),
    );
}

/// Minimal translucent IBM Carbon HUD pills shown in Fullscreen Kinetic Canvas showcase mode.
fn render_showcase_hud(
    dl: &mut DisplayList,
    app: &AuraApp,
    pal: Palette,
    hud_k: f32,
    hits: &mut Vec<(Rect, UiAction)>,
) {
    let m = app.metrics;
    let w = m.width as f32;
    let h = m.height as f32;
    let dp = m.dp;
    let s = app.strings();
    let pad = (16.0 * dp).round();
    let hud_h = (44.0 * dp).round();
    let slide = (1.0 - hud_k) * (hud_h + pad * 2.0);
    let hud_y = h - pad - hud_h + slide;
    let hud_bg = if app.theme.is_dark() {
        alpha_scale(ibm::GRAY_100.with_alpha(204), hud_k)
    } else {
        alpha_scale(ibm::WHITE.with_alpha(214), hud_k)
    };

    // Bottom-left: Live Chapter pill (tap to skip immediately to next IBM generative chapter)
    let ch_lbl = format!("IBM · {}", app.kinetic.current_chapter_name());
    let lsz = (11.5 * dp).round();
    let ch_w = (measure_text(&ch_lbl, FontFace::PlexMonoRegular, lsz) + 28.0 * dp).min(w * 0.56);
    let ch_rect = Rect::new(pad, hud_y, ch_w, hud_h);
    dl.fill_rect(ch_rect, hud_bg);
    dl.stroke_rect(
        ch_rect,
        (1.0 * dp).max(1.0),
        alpha_scale(pal.border_subtle, hud_k),
    );
    dl.fill_rect(
        Rect::new(ch_rect.x, ch_rect.y, (3.0 * dp).round(), ch_rect.h),
        alpha_scale(pal.interactive, hud_k),
    );
    dl.draw_text(
        &truncate_to_width(&ch_lbl, FontFace::PlexMonoRegular, lsz, ch_w - 22.0 * dp),
        ch_rect.x + 14.0 * dp,
        ch_rect.y + ((ch_rect.h - lsz * 1.25) * 0.5).round(),
        FontFace::PlexMonoRegular,
        lsz,
        alpha_scale(pal.text_primary, hud_k),
    );
    if hud_k > 0.5 {
        hits.push((ch_rect, UiAction::NextKineticChapter));
    }

    // Bottom-right: Return to AURA UI button
    let ret_sz = (12.5 * dp).round();
    let ret_w = (measure_text(s.showcase_return, FontFace::PlexSansMedium, ret_sz) + 44.0 * dp)
        .min(w * 0.42);
    let ret_rect = Rect::new(w - pad - ret_w, hud_y, ret_w, hud_h);
    let pressed = app.pressed_action.as_ref() == Some(&UiAction::ToggleShowcase);
    dl.fill_rect(
        ret_rect,
        alpha_scale(
            if pressed {
                pal.interactive_hover
            } else {
                pal.interactive
            },
            hud_k,
        ),
    );
    dl.draw_text(
        &truncate_to_width(
            s.showcase_return,
            FontFace::PlexSansMedium,
            ret_sz,
            ret_w - 38.0 * dp,
        ),
        ret_rect.x + 12.0 * dp,
        ret_rect.y + ((ret_rect.h - ret_sz * 1.25) * 0.5).round(),
        FontFace::PlexSansMedium,
        ret_sz,
        alpha_scale(pal.text_on_color, hud_k),
    );
    let isz = (16.0 * dp).round();
    draw_icon(
        dl,
        CarbonIcon::ArrowRight,
        ret_rect.x + ret_rect.w - isz - 10.0 * dp,
        ret_rect.y + ((ret_rect.h - isz) * 0.5).round(),
        isz,
        alpha_scale(pal.text_on_color, hud_k),
    );
    if hud_k > 0.5 {
        hits.push((ret_rect, UiAction::ToggleShowcase));
    }

    // Top-right minimal IBM Theme cycle button (test all 4 IBM Carbon palettes in Showcase!)
    let t_sz = (42.0 * dp).round();
    let t_rect = Rect::new(w - pad - t_sz, pad - slide, t_sz, t_sz);
    dl.fill_rect(t_rect, hud_bg);
    dl.stroke_rect(
        t_rect,
        (1.0 * dp).max(1.0),
        alpha_scale(pal.border_subtle, hud_k),
    );
    let t_isz = (18.0 * dp).round();
    draw_icon(
        dl,
        CarbonIcon::Contrast,
        t_rect.x + ((t_rect.w - t_isz) * 0.5).round(),
        t_rect.y + ((t_rect.h - t_isz) * 0.5).round(),
        t_isz,
        alpha_scale(pal.text_primary, hud_k),
    );
    if hud_k > 0.5 {
        hits.push((t_rect, UiAction::CycleTheme));
    }
}

/// Playful IBM Design Language Splashscreen:
/// - Architectural 2x Grid hairlines + animated IBM color accent blocks
/// - Paul Rand-inspired 8-Bar kinetic IBM emblem sweeping in staggered cascade
/// - Monumental `A U R A` IBM Plex typography rising letter-by-letter
/// - Gliding IBM Blue 60 rule line + Cyan 40 spark square + live device signature
fn render_splash_overlay(dl: &mut DisplayList, app: &AuraApp, pal: Palette) {
    let m = app.metrics;
    let w = m.width as f32;
    let h = m.height as f32;
    let dp = m.dp;
    let intro_t = app.splash.intro_t();
    let exit_t = app.splash.exit_t();
    let master_a = (1.0 - exit_t).clamp(0.0, 1.0);
    if master_a <= 0.005 {
        return;
    }

    let lift_y = -exit_t * (38.0 * dp);

    let bg = if app.theme.is_dark() {
        ibm::GRAY_100
    } else {
        pal.background
    };
    dl.fill_rect(Rect::new(0.0, 0.0, w, h), alpha_scale(bg, master_a));

    // 1. Subtle architectural IBM 2x Grid background hairlines
    let grid_k = IbmCurve::ExpressiveEntrance.sample((intro_t / 0.45).clamp(0.0, 1.0)) * master_a;
    let grid_col = if app.theme.is_dark() {
        alpha_scale(ibm::GRAY_80, grid_k * 0.42)
    } else {
        alpha_scale(ibm::GRAY_20, grid_k * 0.7)
    };
    let step = (64.0 * dp).round().max(32.0);
    let mut gx = step;
    while gx < w {
        dl.fill_rect(Rect::new(gx, 0.0, (1.0 * dp).max(1.0), h), grid_col);
        gx += step;
    }
    let mut gy = step;
    while gy < h {
        dl.fill_rect(
            Rect::new(0.0, gy + lift_y * 0.25, w, (1.0 * dp).max(1.0)),
            grid_col,
        );
        gy += step;
    }

    // 2. Playful geometric IBM color accent blocks sliding into architectural corners
    let blk_t = IbmCurve::ExpressiveEntrance.sample(((intro_t - 0.06) / 0.48).clamp(0.0, 1.0));
    let u = (16.0 * dp).round();
    let top_blocks = [
        (0.0, 0.0, u * 4.0, u * 0.5, ibm::BLUE_60),
        (u * 4.0, 0.0, u * 2.0, u * 0.5, ibm::CYAN_40),
        (u * 6.0, 0.0, u * 1.0, u * 0.5, ibm::TEAL_40),
    ];
    for (bx, by, bw, bh, col) in top_blocks {
        let slide = (1.0 - blk_t) * (-u * 3.0);
        dl.fill_rect(
            Rect::new(bx + slide, by + lift_y, bw, bh),
            alpha_scale(col, master_a * blk_t),
        );
    }
    let br_slide = (1.0 - blk_t) * (u * 3.0);
    dl.fill_rect(
        Rect::new(w - u * 3.0 + br_slide, u * 2.0 + lift_y, u * 1.5, u * 1.5),
        alpha_scale(ibm::BLUE_60, master_a * blk_t * 0.9),
    );
    dl.fill_rect(
        Rect::new(w - u * 1.5 + br_slide, u * 3.5 + lift_y, u * 1.5, u * 1.5),
        alpha_scale(ibm::PURPLE_50, master_a * blk_t * 0.75),
    );

    // Center hero stage + subtle orbiting IBM hairline halo behind emblem
    let cx = w * 0.5;
    let cy = h * 0.45 + lift_y;
    let halo_r = (118.0 * dp) * (0.85 + 0.15 * blk_t);
    dl.stroke_arc(
        cx,
        cy - 18.0 * dp,
        halo_r,
        -90.0 + intro_t * 140.0,
        210.0 * blk_t,
        (1.25 * dp).max(1.0),
        alpha_scale(ibm::BLUE_60, master_a * blk_t * 0.35),
    );

    // 3. Playful Paul Rand-inspired IBM 8-Bar kinetic emblem
    let emblem_w = (128.0 * dp).round();
    let bar_h = (5.0 * dp).round().max(3.0);
    let bar_gap = (4.0 * dp).round().max(2.0);
    let emblem_h = 8.0 * bar_h + 7.0 * bar_gap;
    let emblem_y = cy - emblem_h - (44.0 * dp);

    let bars: [(f32, Rgba); 8] = [
        (0.24, ibm::CYAN_40),
        (0.38, ibm::BLUE_40),
        (0.52, ibm::BLUE_50),
        (0.66, ibm::BLUE_60),
        (0.80, ibm::BLUE_60),
        (0.92, ibm::BLUE_50),
        (1.00, ibm::TEAL_40),
        (1.00, ibm::BLUE_60),
    ];
    for (i, (wf, col)) in bars.iter().enumerate() {
        let bt = stagger_progress(intro_t, i, 0.045, 0.36, IbmCurve::ExpressiveEntrance);
        if bt <= 0.005 {
            continue;
        }
        let target_w = (emblem_w * wf).round();
        let cur_w = (target_w * bt).max(2.0);
        let dir = if i % 2 == 0 { -1.0 } else { 1.0 };
        let offset_x = (1.0 - bt) * dir * (28.0 * dp);
        let rx = cx - target_w * 0.5 + offset_x + if dir > 0.0 { target_w - cur_w } else { 0.0 };
        let ry = emblem_y + i as f32 * (bar_h + bar_gap);
        dl.fill_rect(
            Rect::new(rx, ry, cur_w, bar_h),
            alpha_scale(*col, master_a * bt),
        );
        if i >= 5 {
            let cut_w = (target_w * 0.28).round();
            dl.fill_rect(
                Rect::new(cx - cut_w * 0.5, ry, cut_w, bar_h),
                alpha_scale(bg, master_a),
            );
        }
    }

    // 4. Monumental `A U R A` wordmark — staggered letter-by-letter Expressive rise
    let letters = ["A", "U", "R", "A"];
    let word_sz = (64.0 * dp).round();
    let tracking = (16.0 * dp).round();
    let widths: Vec<f32> = letters
        .iter()
        .map(|l| measure_text(l, FontFace::PlexSansMedium, word_sz))
        .collect();
    let total_word_w: f32 =
        widths.iter().sum::<f32>() + tracking * (letters.len().saturating_sub(1) as f32);
    let mut lx = cx - total_word_w * 0.5;
    let word_y = cy - (18.0 * dp);
    let word_color = if app.theme.is_dark() {
        ibm::WHITE
    } else {
        ibm::GRAY_100
    };

    for (i, (ch, &cw)) in letters.iter().zip(widths.iter()).enumerate() {
        let lt = stagger_progress(
            (intro_t - 0.14).max(0.0),
            i,
            0.07,
            0.38,
            IbmCurve::ExpressiveEntrance,
        );
        if lt > 0.01 {
            let rise = (1.0 - lt) * (26.0 * dp);
            dl.draw_text(
                ch,
                lx,
                word_y + rise,
                FontFace::PlexSansMedium,
                word_sz,
                alpha_scale(word_color, master_a * lt),
            );
        }
        lx += cw + tracking;
    }

    // 5. Gliding IBM Blue 60 structural rule line + Cyan 40 leading accent square
    let rule_t = IbmCurve::ExpressiveStandard.sample(((intro_t - 0.36) / 0.38).clamp(0.0, 1.0));
    let rule_full_w = total_word_w.max(220.0 * dp);
    let rule_y = word_y + word_sz * 1.18 + (10.0 * dp);
    let rule_x0 = cx - rule_full_w * 0.5;
    if rule_t > 0.01 {
        let rw = rule_full_w * rule_t;
        dl.fill_rect(
            Rect::new(rule_x0, rule_y, rw, (2.5 * dp).max(2.0)),
            alpha_scale(ibm::BLUE_60, master_a),
        );
        let tip = (7.0 * dp).round();
        dl.fill_rect(
            Rect::new(rule_x0 + rw - tip * 0.5, rule_y - tip * 0.35, tip, tip),
            alpha_scale(ibm::CYAN_40, master_a),
        );
    }

    // 6. Subtitle & live device signature
    let sub_t = IbmCurve::ExpressiveEntrance.sample(((intro_t - 0.48) / 0.34).clamp(0.0, 1.0));
    if sub_t > 0.01 {
        let sub_text = "ALL-IN-ONE UNIVERSAL RUNTIME FOR ANDROID";
        let sub_sz = (12.0 * dp).round();
        let sub_fit = truncate_to_width(sub_text, FontFace::PlexMonoRegular, sub_sz, w - 48.0 * dp);
        let sub_w = measure_text(&sub_fit, FontFace::PlexMonoRegular, sub_sz);
        let sub_col = if app.theme.is_dark() {
            ibm::GRAY_30
        } else {
            ibm::GRAY_70
        };
        dl.draw_text(
            &sub_fit,
            cx - sub_w * 0.5,
            rule_y + (20.0 * dp) + (1.0 - sub_t) * (10.0 * dp),
            FontFace::PlexMonoRegular,
            sub_sz,
            alpha_scale(sub_col, master_a * sub_t),
        );

        let sub2 = format!(
            "{} · ANDROID {} · {}HZ",
            app.telemetry.model.to_uppercase(),
            app.telemetry.android_version,
            app.telemetry.refresh_hz
        );
        let sub2_sz = (11.0 * dp).round();
        let sub2_w = measure_text(&sub2, FontFace::PlexMonoRegular, sub2_sz);
        dl.draw_text(
            &sub2,
            cx - sub2_w * 0.5,
            rule_y + (42.0 * dp) + (1.0 - sub_t) * (10.0 * dp),
            FontFace::PlexMonoRegular,
            sub2_sz,
            alpha_scale(ibm::BLUE_40, master_a * sub_t),
        );
    }

    // 7. Bottom IBM brand footer & crisp 3dp progress bar
    let foot_t = IbmCurve::ExpressiveEntrance.sample(((intro_t - 0.25) / 0.35).clamp(0.0, 1.0));
    let pad = (20.0 * dp).round();
    let foot_sz = (11.0 * dp).round();
    let foot_col = if app.theme.is_dark() {
        ibm::GRAY_50
    } else {
        ibm::GRAY_60
    };
    let dev_label = "DEV-ICE SOFTWARE TECHNOLOGIES";
    let dev_w = measure_text(dev_label, FontFace::PlexMonoRegular, foot_sz);
    dl.draw_text(
        dev_label,
        pad,
        h - (36.0 * dp) + lift_y * 0.5,
        FontFace::PlexMonoRegular,
        foot_sz,
        alpha_scale(foot_col, master_a * foot_t),
    );
    let ver_full = format!("v{} · IBM DESIGN", env!("CARGO_PKG_VERSION"));
    let ver_short = "IBM DESIGN".to_string();
    let ver = if pad * 2.0
        + dev_w
        + measure_text(&ver_full, FontFace::PlexMonoRegular, foot_sz)
        + (16.0 * dp)
        < w
    {
        ver_full
    } else {
        ver_short
    };
    let vw = measure_text(&ver, FontFace::PlexMonoRegular, foot_sz);
    if pad * 2.0 + dev_w + vw + (12.0 * dp) < w {
        dl.draw_text(
            &ver,
            w - pad - vw,
            h - (36.0 * dp) + lift_y * 0.5,
            FontFace::PlexMonoRegular,
            foot_sz,
            alpha_scale(foot_col, master_a * foot_t),
        );
    }
    let bar_h_bot = (3.0 * dp).round().max(2.0);
    let bar_y = h - bar_h_bot;
    dl.fill_rect(
        Rect::new(0.0, bar_y, w, bar_h_bot),
        alpha_scale(pal.border_subtle, master_a),
    );
    let prog = IbmCurve::ExpressiveStandard.sample(intro_t);
    dl.fill_rect(
        Rect::new(0.0, bar_y, w * prog, bar_h_bot),
        alpha_scale(ibm::BLUE_60, master_a),
    );
}

/// Draw playful IBM geometric touch pulses (expanding sharp square perimeter + center dot).
fn draw_touch_pulses(dl: &mut DisplayList, app: &AuraApp, dp: f32) {
    for p in &app.pulses {
        let t = p.progress();
        let alpha = ((1.0 - t) * 0.85).clamp(0.0, 1.0);
        if alpha <= 0.01 {
            continue;
        }
        let half = (8.0 + t * 24.0) * dp;
        let thick = (1.8 * dp).max(1.2);
        let col = alpha_scale(p.color, alpha);
        dl.stroke_rect(
            Rect::new(p.x - half, p.y - half, half * 2.0, half * 2.0),
            thick,
            col,
        );
        let inner = (3.0 * dp * (1.0 - t * 0.6)).max(1.5);
        dl.fill_rect(
            Rect::new(p.x - inner * 0.5, p.y - inner * 0.5, inner, inner),
            alpha_scale(p.color, alpha * 0.9),
        );
    }
}

fn render_top_shell(
    dl: &mut DisplayList,
    app: &AuraApp,
    _pal: Palette,
    ss: f32,
    hits: &mut Vec<(Rect, UiAction)>,
) {
    let m = app.metrics;
    let dp = m.dp;
    let bar_k = (ss / 0.85).clamp(0.0, 1.0);
    let dy = -bar_k * (m.top_bar.h + 24.0 * dp);
    let alpha = (1.0 - bar_k * 1.15).clamp(0.0, 1.0);
    if alpha <= 0.005 {
        return;
    }
    let bar = Rect::new(m.top_bar.x, m.top_bar.y + dy, m.top_bar.w, m.top_bar.h);
    dl.fill_rect(bar, alpha_scale(ibm::GRAY_100, alpha));
    dl.fill_rect(
        Rect::new(
            0.0,
            bar.y + bar.h - (1.0 * dp).max(1.0),
            bar.w,
            (1.0 * dp).max(1.0),
        ),
        alpha_scale(ibm::GRAY_80, alpha),
    );

    let title_sz = (15.0 * dp).round();
    let text_y = bar.y + ((bar.h - title_sz * 1.25) * 0.5).round();
    let x0 = (16.0 * dp).round();
    dl.draw_text(
        "DEV-ICE",
        x0,
        text_y,
        FontFace::PlexSansRegular,
        title_sz,
        alpha_scale(ibm::GRAY_30, alpha),
    );
    let x1 = x0 + measure_text("DEV-ICE", FontFace::PlexSansRegular, title_sz) + 6.0 * dp;
    dl.draw_text(
        "AURA",
        x1,
        text_y,
        FontFace::PlexSansMedium,
        title_sz,
        alpha_scale(ibm::WHITE, alpha),
    );
    let x2 = x1 + measure_text("AURA", FontFace::PlexSansMedium, title_sz);

    let right_limit = m.top_canvas_btn.x - 12.0 * dp;
    let mut meta = format!(
        "SLOT {}",
        app.telemetry
            .active_slot
            .trim_start_matches('_')
            .to_uppercase()
    );
    if let Some(bat) = app.telemetry.battery_pct {
        meta.push_str(&format!(" · {bat}%"));
    }
    meta.push_str(&format!(" · {}HZ", app.telemetry.refresh_hz));
    let meta_sz = (11.5 * dp).round();
    let meta_w = measure_text(&meta, FontFace::PlexMonoRegular, meta_sz);
    if x2 + 20.0 * dp + meta_w < right_limit {
        let div_x = x2 + 12.0 * dp;
        dl.fill_rect(
            Rect::new(
                div_x,
                bar.y + (14.0 * dp).round(),
                (1.0 * dp).max(1.0),
                m.top_bar.h - 28.0 * dp,
            ),
            alpha_scale(ibm::GRAY_70, alpha),
        );
        dl.draw_text(
            &meta,
            div_x + 12.0 * dp,
            bar.y + ((m.top_bar.h - meta_sz * 1.25) * 0.5).round(),
            FontFace::PlexMonoRegular,
            meta_sz,
            alpha_scale(ibm::GRAY_30, alpha),
        );
    }

    let icon_sz = (20.0 * dp).round();
    for (orig_rect, icon, action, color) in [
        (
            m.top_canvas_btn,
            CarbonIcon::Orbit,
            UiAction::ToggleShowcase,
            if app.kinetic.enabled {
                ibm::BLUE_40
            } else {
                ibm::GRAY_30
            },
        ),
        (
            m.top_theme_btn,
            CarbonIcon::Contrast,
            UiAction::CycleTheme,
            ibm::GRAY_10,
        ),
        (
            m.top_rotate_btn,
            CarbonIcon::Rotate,
            UiAction::CycleRotation,
            ibm::GRAY_10,
        ),
        (
            m.top_exit_btn,
            CarbonIcon::Exit,
            UiAction::RequestExit,
            ibm::RED_50,
        ),
    ] {
        let rect = Rect::new(orig_rect.x, orig_rect.y + dy, orig_rect.w, orig_rect.h);
        let pressed = app.pressed_action.as_ref() == Some(&action);
        if pressed {
            dl.fill_rect(rect, alpha_scale(ibm::GRAY_80, alpha));
        }
        dl.fill_rect(
            Rect::new(rect.x, rect.y, (1.0 * dp).max(1.0), rect.h),
            alpha_scale(ibm::GRAY_80, alpha),
        );
        draw_icon(
            dl,
            icon,
            rect.x + ((rect.w - icon_sz) * 0.5).round(),
            rect.y + ((rect.h - icon_sz) * 0.5).round(),
            icon_sz,
            alpha_scale(color, alpha),
        );
        if ss < 0.25 {
            hits.push((rect, action));
        }
    }
}

fn render_navigation(
    dl: &mut DisplayList,
    app: &AuraApp,
    pal: Palette,
    ss: f32,
    hits: &mut Vec<(Rect, UiAction)>,
) {
    let m = app.metrics;
    let dp = m.dp;
    let s = app.strings();
    let nav_k = (ss / 0.85).clamp(0.0, 1.0);
    let alpha = (1.0 - nav_k * 1.15).clamp(0.0, 1.0);
    if alpha <= 0.005 {
        return;
    }
    let (nx, ny) = match m.nav_placement {
        NavPlacement::BottomBar => (0.0, nav_k * (m.nav_bar.h + 28.0 * dp)),
        NavPlacement::LeftCompactRail | NavPlacement::LeftExpandedSideNav => {
            (-nav_k * (m.nav_bar.w + 28.0 * dp), 0.0)
        }
    };
    let nav_bar = Rect::new(m.nav_bar.x + nx, m.nav_bar.y + ny, m.nav_bar.w, m.nav_bar.h);

    dl.fill_rect(nav_bar, alpha_scale(pal.layer_01.with_alpha(242), alpha));
    match m.nav_placement {
        NavPlacement::BottomBar => {
            dl.fill_rect(
                Rect::new(nav_bar.x, nav_bar.y, nav_bar.w, (1.0 * dp).max(1.0)),
                alpha_scale(pal.border_subtle, alpha),
            );
        }
        NavPlacement::LeftCompactRail | NavPlacement::LeftExpandedSideNav => {
            dl.fill_rect(
                Rect::new(
                    nav_bar.x + nav_bar.w - (1.0 * dp).max(1.0),
                    nav_bar.y,
                    (1.0 * dp).max(1.0),
                    nav_bar.h,
                ),
                alpha_scale(pal.border_subtle, alpha),
            );
        }
    }

    let tabs = [
        (NavTab::Overview, s.nav_overview, CarbonIcon::Dashboard),
        (NavTab::Root, s.nav_root, CarbonIcon::Shield),
        (NavTab::Modules, s.nav_modules, CarbonIcon::Modules),
        (NavTab::Rescue, s.nav_rescue, CarbonIcon::Install),
        (NavTab::System, s.nav_system, CarbonIcon::Settings),
    ];
    let rects: Vec<Rect> = m
        .nav_item_rects(tabs.len())
        .into_iter()
        .map(|r| Rect::new(r.x + nx, r.y + ny, r.w, r.h))
        .collect();

    let pos = app
        .nav_indicator
        .value()
        .clamp(0.0, (tabs.len() - 1) as f32);
    let idx_a = pos.floor() as usize;
    let idx_b = (idx_a + 1).min(tabs.len() - 1);
    let frac = pos - idx_a as f32;
    let ra = rects[idx_a];
    let rb = rects[idx_b];
    let ind_thick = (3.0 * dp).round();

    for ((tab, label, icon), rect) in tabs.iter().zip(rects.iter()) {
        let active = app.active_tab == *tab;
        let pressed = app.pressed_action.as_ref() == Some(&UiAction::SelectTab(*tab));
        if pressed {
            dl.fill_rect(*rect, alpha_scale(pal.layer_hover, alpha));
        } else if active {
            dl.fill_rect(*rect, alpha_scale(pal.layer_selected, alpha));
        }
        let fg = alpha_scale(
            if active {
                pal.text_primary
            } else {
                pal.text_secondary
            },
            alpha,
        );
        let icon_color = alpha_scale(
            if active {
                pal.link_primary
            } else {
                pal.text_secondary
            },
            alpha,
        );

        match m.nav_placement {
            NavPlacement::BottomBar => {
                let isz = (20.0 * dp).round();
                draw_icon(
                    dl,
                    *icon,
                    rect.x + ((rect.w - isz) * 0.5).round(),
                    rect.y + 10.0 * dp,
                    isz,
                    icon_color,
                );
                let lsz = (11.0 * dp).round();
                let fit_lbl = truncate_to_width(
                    label,
                    FontFace::PlexSansMedium,
                    lsz,
                    (rect.w - 8.0 * dp).max(20.0),
                );
                let lw = measure_text(&fit_lbl, FontFace::PlexSansMedium, lsz);
                dl.draw_text(
                    &fit_lbl,
                    rect.x + ((rect.w - lw) * 0.5).round(),
                    rect.y + 35.0 * dp,
                    if active {
                        FontFace::PlexSansMedium
                    } else {
                        FontFace::PlexSansRegular
                    },
                    lsz,
                    fg,
                );
            }
            NavPlacement::LeftCompactRail => {
                let isz = (20.0 * dp).round();
                draw_icon(
                    dl,
                    *icon,
                    rect.x + ((rect.w - isz) * 0.5).round(),
                    rect.y + 10.0 * dp,
                    isz,
                    icon_color,
                );
                let lsz = (10.5 * dp).round();
                let lw = measure_text(label, FontFace::PlexSansRegular, lsz);
                dl.draw_text(
                    label,
                    rect.x + ((rect.w - lw) * 0.5).round(),
                    rect.y + 36.0 * dp,
                    if active {
                        FontFace::PlexSansMedium
                    } else {
                        FontFace::PlexSansRegular
                    },
                    lsz,
                    fg,
                );
            }
            NavPlacement::LeftExpandedSideNav => {
                let isz = (18.0 * dp).round();
                draw_icon(
                    dl,
                    *icon,
                    rect.x + 16.0 * dp,
                    rect.y + ((rect.h - isz) * 0.5).round(),
                    isz,
                    icon_color,
                );
                let lsz = (14.0 * dp).round();
                dl.draw_text(
                    label,
                    rect.x + 46.0 * dp,
                    rect.y + ((rect.h - lsz * 1.25) * 0.5).round(),
                    if active {
                        FontFace::PlexSansMedium
                    } else {
                        FontFace::PlexSansRegular
                    },
                    lsz,
                    fg,
                );
            }
        }
        if ss < 0.25 {
            hits.push((*rect, UiAction::SelectTab(*tab)));
        }
    }

    match m.nav_placement {
        NavPlacement::BottomBar => {
            let ix = ra.x + (rb.x - ra.x) * frac;
            dl.fill_rect(
                Rect::new(ix, ra.y, ra.w, ind_thick),
                alpha_scale(pal.interactive, alpha),
            );
        }
        NavPlacement::LeftCompactRail | NavPlacement::LeftExpandedSideNav => {
            let iy = ra.y + (rb.y - ra.y) * frac;
            dl.fill_rect(
                Rect::new(ra.x, iy, ind_thick, ra.h),
                alpha_scale(pal.interactive, alpha),
            );
        }
    }
}

fn render_overview(
    dl: &mut DisplayList,
    app: &AuraApp,
    pal: Palette,
    scroll_y: f32,
    clip: (f32, f32),
    ss: f32,
    hits: &mut Vec<(Rect, UiAction)>,
) -> f32 {
    let m = app.metrics;
    let dp = m.dp;
    let pad = (16.0 * dp).round();
    let vp = m.content_viewport;
    let x0 = vp.x + pad;
    let cw = (vp.w - pad * 2.0).max(160.0);
    let vt = app.view_transition.raw_progress();
    let hdr_k = stagger_progress(vt, 0, 0.0, 0.55, IbmCurve::ExpressiveEntrance);
    let mut y = vp.y + pad - scroll_y;
    let s = app.strings();
    let t = &app.telemetry;
    let card_bg = card_surface(pal, app);
    let ss_alpha = (1.0 - ss * 0.92).clamp(0.0, 1.0);

    let hx = x0 + (1.0 - hdr_k) * app.tab_direction * (14.0 * dp);
    y = draw_page_header(
        dl,
        hx,
        y + (1.0 - hdr_k) * (10.0 * dp) - ss * (110.0 * dp),
        cw,
        s.overview_eyebrow,
        s.overview_title,
        s.overview_sub,
        pal,
        dp,
        hdr_k * ss_alpha,
    );

    if let Some(msg) = &app.status_banner {
        let (bs, ba) = part_curve(ss, 0);
        if ba > 0.01 {
            y = draw_inline_notice(
                dl,
                x0 - bs * (vp.w * 0.65),
                y,
                cw,
                msg,
                alpha_scale(pal.support_info, ba),
                pal,
                alpha_scale(card_bg, ba),
                dp,
                clip,
            );
            y += 12.0 * dp;
        }
    }

    let metrics_data: [(&str, String, String, CarbonIcon, Rgba); 8] = [
        (
            "DEVICE",
            t.model.clone(),
            format!("{} · {}", t.codename, t.abi),
            CarbonIcon::Chip,
            pal.link_primary,
        ),
        (
            "ANDROID RUNTIME",
            format!("Android {}", t.android_version),
            format!("API {} · {}", t.api_level, t.runtime_env),
            CarbonIcon::Dashboard,
            pal.link_primary,
        ),
        (
            "ROOT & SLOT",
            t.root_provider.clone(),
            format!("Active slot {}", t.active_slot),
            CarbonIcon::Shield,
            pal.support_success,
        ),
        (
            "DISPLAY",
            format!("{}×{}", m.width, m.height),
            format!(
                "{} Hz · {}° · {:?}",
                t.refresh_hz,
                app.rotation.degrees(),
                m.viewport
            ),
            CarbonIcon::Rotate,
            pal.link_primary,
        ),
        (
            "BATTERY",
            t.battery_pct.map_or("N/A".into(), |b| format!("{b}%")),
            "PowerManager WakeLock active".into(),
            CarbonIcon::Power,
            pal.support_success,
        ),
        (
            "MODULES",
            format!("{} installed", t.modules.len()),
            format!("{} active", t.modules.iter().filter(|x| x.enabled).count()),
            CarbonIcon::Modules,
            pal.link_primary,
        ),
        (
            "STORAGE",
            format!("{} / {} GB", t.storage_used_gb, t.storage_total_gb),
            "Internal /data partition".into(),
            CarbonIcon::Storage,
            pal.link_primary,
        ),
        (
            "KERNEL",
            truncate_to_width(
                &t.kernel_release,
                FontFace::PlexMonoRegular,
                (13.0 * dp).round(),
                cw / m.grid_cols as f32 - 32.0 * dp,
            ),
            "Pure-Rust musl · GPU DisplayList".into(),
            CarbonIcon::Settings,
            pal.text_secondary,
        ),
    ];

    let cols = m.grid_cols;
    let gap = (2.0 * dp).max(1.0);
    let tile_w = (cw - gap * (cols as f32 - 1.0)) / cols as f32;
    let tile_h = (104.0 * dp).round();

    for (idx, (eyebrow, big_val, sub, icon, accent)) in metrics_data.iter().enumerate() {
        let tk_in = stagger_progress(vt, idx + 1, 0.045, 0.52, IbmCurve::ExpressiveEntrance);
        let col = idx % cols;
        let row = idx / cols;
        let (part_slide, part_fade) = part_curve(ss, row);
        let tk = tk_in * part_fade;
        if tk <= 0.01 {
            continue;
        }
        let side = if col * 2 < cols { -1.0 } else { 1.0 };
        let part_dx = side * part_slide * (vp.w * 0.78 + 48.0 * dp);
        let rx = x0
            + col as f32 * (tile_w + gap)
            + (1.0 - tk_in) * app.tab_direction * (10.0 * dp)
            + part_dx;
        let ry = y + row as f32 * (tile_h + gap) + (1.0 - tk_in) * (16.0 * dp);
        let rect = Rect::new(rx, ry, tile_w, tile_h);
        if is_visible(rect, clip) {
            dl.fill_rect(rect, alpha_scale(card_bg, tk));
            if app.kinetic.enabled {
                dl.stroke_rect(
                    rect,
                    (1.0 * dp).max(1.0),
                    alpha_scale(pal.border_subtle, tk * 0.65),
                );
            }
            if idx < 2 {
                dl.fill_rect(
                    Rect::new(rect.x, rect.y, rect.w * tk, (2.0 * dp).max(1.0)),
                    alpha_scale(*accent, tk),
                );
            }
            let ip = 14.0 * dp;
            dl.draw_text(
                eyebrow,
                rect.x + ip,
                rect.y + 12.0 * dp,
                FontFace::PlexMonoRegular,
                (10.5 * dp).round(),
                alpha_scale(pal.text_helper, tk),
            );
            let isz = (16.0 * dp).round();
            draw_icon(
                dl,
                *icon,
                rect.x + rect.w - ip - isz,
                rect.y + 12.0 * dp,
                isz,
                alpha_scale(*accent, tk),
            );

            let val_sz = (18.5 * dp).round();
            let val_fit =
                truncate_to_width(big_val, FontFace::PlexSansLight, val_sz, rect.w - ip * 2.0);
            dl.draw_text(
                &val_fit,
                rect.x + ip,
                rect.y + 34.0 * dp,
                FontFace::PlexSansLight,
                val_sz,
                alpha_scale(pal.text_primary, tk),
            );
            let sub_sz = (11.5 * dp).round();
            let sub_fit =
                truncate_to_width(sub, FontFace::PlexSansRegular, sub_sz, rect.w - ip * 2.0);
            dl.draw_text(
                &sub_fit,
                rect.x + ip,
                rect.y + 68.0 * dp,
                FontFace::PlexSansRegular,
                sub_sz,
                alpha_scale(pal.text_secondary, tk),
            );
        }
    }

    let rows = metrics_data.len().div_ceil(cols);
    y += rows as f32 * (tile_h + gap) + 16.0 * dp;

    // Animated Data Partition Utilization Bar (glides smoothly downward & fades out)
    let (bar_slide, bar_fade) = part_curve(ss, 4);
    let bar_k = stagger_progress(vt, 8, 0.04, 0.50, IbmCurve::ExpressiveEntrance) * bar_fade;
    let bar_tile = Rect::new(
        x0,
        y + (1.0 - stagger_progress(vt, 8, 0.04, 0.50, IbmCurve::ExpressiveEntrance)) * (12.0 * dp)
            + bar_slide * (180.0 * dp),
        cw,
        (64.0 * dp).round(),
    );
    if bar_k > 0.01 && is_visible(bar_tile, clip) {
        dl.fill_rect(bar_tile, alpha_scale(card_bg, bar_k));
        let pct = if t.storage_total_gb > 0 {
            (t.storage_used_gb as f32 / t.storage_total_gb as f32).clamp(0.0, 1.0)
        } else {
            0.0
        };
        let anim_pct = pct * app.storage_fill.value();
        let lbl = format!(
            "DATA PARTITION UTILIZATION — {} GB / {} GB ({:.0}%)",
            t.storage_used_gb,
            t.storage_total_gb,
            pct * 100.0
        );
        dl.draw_text(
            &truncate_to_width(
                &lbl,
                FontFace::PlexMonoRegular,
                (11.0 * dp).round(),
                cw - 28.0 * dp,
            ),
            bar_tile.x + 14.0 * dp,
            bar_tile.y + 14.0 * dp,
            FontFace::PlexMonoRegular,
            (11.0 * dp).round(),
            alpha_scale(pal.text_secondary, bar_k),
        );
        let track = Rect::new(
            bar_tile.x + 14.0 * dp,
            bar_tile.y + 40.0 * dp,
            bar_tile.w - 28.0 * dp,
            (6.0 * dp).round(),
        );
        dl.fill_rect(track, alpha_scale(pal.layer_02, bar_k));
        dl.fill_rect(
            Rect::new(track.x, track.y, track.w * anim_pct, track.h),
            alpha_scale(pal.interactive, bar_k),
        );
    }
    y += bar_tile.h + 20.0 * dp;

    let btn_h = (48.0 * dp).round();
    let btn_gap = (8.0 * dp).round();
    let btn_w = if cw >= 420.0 * dp {
        ((cw - btn_gap) * 0.5).min(260.0 * dp)
    } else {
        (cw - btn_gap) * 0.5
    };
    let (btn_slide, btn_fade) = part_curve(ss, 5);
    let btn_part_y = btn_slide * (140.0 * dp);
    let b1 = Rect::new(
        x0 - btn_slide * (vp.w * 0.72 + 40.0 * dp),
        y + btn_part_y,
        btn_w,
        btn_h,
    );
    let b2 = Rect::new(
        x0 + btn_w + btn_gap + btn_slide * (vp.w * 0.72 + 40.0 * dp),
        y + btn_part_y,
        btn_w,
        btn_h,
    );
    if btn_fade > 0.01 {
        draw_carbon_button(
            dl,
            app,
            b1,
            s.inspect_modules,
            CarbonIcon::ArrowRight,
            alpha_scale(pal.interactive, btn_fade),
            alpha_scale(pal.interactive_hover, btn_fade),
            alpha_scale(pal.text_on_color, btn_fade),
            dp,
            clip,
            hits,
            UiAction::SelectTab(NavTab::Modules),
        );
        draw_carbon_button(
            dl,
            app,
            b2,
            s.open_system,
            CarbonIcon::Settings,
            alpha_scale(pal.button_secondary, btn_fade),
            alpha_scale(pal.layer_hover, btn_fade),
            alpha_scale(pal.text_on_color, btn_fade),
            dp,
            clip,
            hits,
            UiAction::SelectTab(NavTab::System),
        );
    }
    y += btn_h + 24.0 * dp;

    (y + scroll_y) - vp.y
}

fn root_eyebrow_label(app: &AuraApp) -> &'static str {
    let caps = &app.root_schema.capabilities;
    match caps.variant {
        Some(RootVariant::KitsuneMask) => "MAGISK · KITSUNE MASK",
        Some(RootVariant::MagiskAlpha) => "MAGISK · ALPHA",
        Some(RootVariant::MagiskCanary) => "MAGISK · CANARY",
        Some(RootVariant::MagiskOfficial) => "MAGISK · OFFICIAL",
        Some(RootVariant::SukiSuUltra) if caps.susfs_detected => "SUKISU ULTRA · SUSFS",
        Some(RootVariant::SukiSuUltra) => "SUKISU ULTRA",
        Some(RootVariant::KernelSuNext) if caps.susfs_detected => "KERNELSU NEXT · SUSFS",
        Some(RootVariant::KernelSuNext) => "KERNELSU NEXT",
        Some(RootVariant::KernelSuOfficial) if caps.susfs_detected => "KERNELSU · SUSFS",
        Some(RootVariant::KernelSuOfficial) => "KERNELSU",
        Some(RootVariant::APatch) => "APATCH · KERNELPATCH",
        Some(RootVariant::RecoveryOffline) => "RECOVERY OFFLINE",
        Some(RootVariant::Unrooted) | None => match caps.family {
            Some(RootFamily::Magisk) => "MAGISK",
            Some(RootFamily::KernelSu) => "KERNELSU",
            Some(RootFamily::APatch) => "APATCH",
            _ => app.strings().root_eyebrow,
        },
    }
}

fn context_badge_label(ctx: ExecutionContext) -> &'static str {
    match ctx {
        ExecutionContext::BootedAndroid => "BOOTED ANDROID",
        ExecutionContext::CustomRecovery => "CUSTOM RECOVERY",
        ExecutionContext::LocalhostWebUi => "LOCALHOST WEBUI",
        ExecutionContext::DesktopSimulator => "SIMULATOR",
    }
}

fn app_list_mode_label(mode: AppListMode) -> &'static str {
    match mode {
        AppListMode::MagiskDenyList => "DENYLIST",
        AppListMode::MagiskSuList => "SULIST",
        AppListMode::KernelSuAppProfiles => "APP PROFILES",
        AppListMode::APatchExcludeList => "EXCLUDE LIST",
    }
}

fn badge_colors(tone: BadgeTone, pal: Palette) -> (Rgba, Rgba) {
    match tone {
        BadgeTone::Neutral => (pal.layer_02, pal.text_secondary),
        BadgeTone::Info => (pal.interactive.with_alpha(44), pal.link_primary),
        BadgeTone::Success => (pal.support_success.with_alpha(46), pal.support_success),
        BadgeTone::Warning => (pal.support_warning.with_alpha(48), pal.support_warning),
        BadgeTone::Danger => (pal.support_error.with_alpha(48), pal.support_error),
    }
}

fn render_su_manager_modal(
    dl: &mut DisplayList,
    app: &AuraApp,
    pal: Palette,
    hits: &mut Vec<(Rect, UiAction)>,
) {
    let ss = app.screensaver_choreo.value().clamp(0.0, 1.0);
    let (_, ss_alpha) = part_curve(ss, 0);
    let k = app.su_manager_modal_anim.value().clamp(0.0, 1.0) * ss_alpha;
    if k <= 0.01 {
        return;
    }
    let interactive = app.su_manager_modal_open && !app.screensaver_active && ss < 0.25;
    if interactive {
        hits.clear();
    }

    let m = app.metrics;
    let dp = m.dp;
    let w = m.width as f32;
    let h = m.height as f32;
    let s = app.strings();

    // Translucent dark Carbon modal scrim
    dl.fill_rect(
        Rect::new(0.0, 0.0, w, h),
        alpha_scale(ibm::GRAY_100.with_alpha(198), k),
    );

    let modal_w = (w - 36.0 * dp).min(420.0 * dp);
    let modal_h = (248.0 * dp).round();
    let mx = ((w - modal_w) * 0.5).round();
    let my = ((h - modal_h) * 0.5).round() + (1.0 - k) * (20.0 * dp) + ss * (32.0 * dp);
    let card = Rect::new(mx, my, modal_w, modal_h);

    let bg = if app.theme.is_dark() {
        ibm::GRAY_90
    } else {
        ibm::WHITE
    };
    dl.fill_rect(card, alpha_scale(bg, k));
    dl.stroke_rect(
        card,
        (1.0 * dp).max(1.0),
        alpha_scale(pal.border_strong, k * 0.9),
    );
    // Crisp 3dp IBM Red 60 rail along top edge (matching CONFIRM EXIT)
    dl.fill_rect(
        Rect::new(card.x, card.y, card.w, (3.0 * dp).round()),
        alpha_scale(ibm::RED_60, k),
    );

    let pad = 20.0 * dp;
    let isz = (18.0 * dp).round();
    draw_icon(
        dl,
        CarbonIcon::Shield,
        card.x + pad,
        card.y + 20.0 * dp,
        isz,
        alpha_scale(ibm::RED_50, k),
    );
    dl.draw_text(
        s.su_manager_modal_eyebrow,
        card.x + pad + isz + 10.0 * dp,
        card.y + 22.0 * dp,
        FontFace::PlexMonoRegular,
        (11.5 * dp).round(),
        alpha_scale(ibm::RED_50, k),
    );

    dl.draw_text(
        &truncate_to_width(
            s.su_manager_modal_title,
            FontFace::PlexSansLight,
            (22.0 * dp).round(),
            card.w - pad * 2.0,
        ),
        card.x + pad,
        card.y + 52.0 * dp,
        FontFace::PlexSansLight,
        (22.0 * dp).round(),
        alpha_scale(pal.text_primary, k),
    );

    let method = app.root_schema.capabilities.display_root_method();
    let body = format!(
        "{}{method}{}",
        s.su_manager_modal_body_prefix, s.su_manager_modal_body_suffix
    );
    draw_text_wrapped_dl(
        dl,
        &body,
        card.x + pad,
        card.y + 88.0 * dp,
        card.w - pad * 2.0,
        FontFace::PlexSansRegular,
        (13.5 * dp).round(),
        alpha_scale(pal.text_secondary, k),
        Some(4),
    );

    // Authentic IBM Carbon Modal flush 50/50 footer buttons (identical to CONFIRM EXIT)
    let btn_h = (52.0 * dp).round();
    let btn_y = card.y + card.h - btn_h;
    let half_w = (card.w * 0.5).floor();
    let cancel_rect = Rect::new(card.x, btn_y, half_w, btn_h);
    let confirm_rect = Rect::new(card.x + half_w, btn_y, card.w - half_w, btn_h);
    let modal_clip = (0.0, h);

    if interactive {
        draw_carbon_button(
            dl,
            app,
            cancel_rect,
            s.cancel,
            CarbonIcon::ArrowRight,
            alpha_scale(pal.button_secondary, k),
            alpha_scale(pal.layer_hover, k),
            alpha_scale(pal.text_on_color, k),
            dp,
            modal_clip,
            hits,
            UiAction::CancelSuManagerTakeover,
        );
        draw_carbon_button(
            dl,
            app,
            confirm_rect,
            s.su_manager_confirm,
            CarbonIcon::Exit,
            alpha_scale(pal.button_danger, k),
            alpha_scale(ibm::RED_50, k),
            alpha_scale(pal.text_on_color, k),
            dp,
            modal_clip,
            hits,
            UiAction::ConfirmSuManagerTakeover,
        );
    }
}

fn render_root_confirm_modal(
    dl: &mut DisplayList,
    app: &AuraApp,
    pal: Palette,
    hits: &mut Vec<(Rect, UiAction)>,
) {
    let ss = app.screensaver_choreo.value().clamp(0.0, 1.0);
    let (_, ss_alpha) = part_curve(ss, 0);
    let k = app.root_confirm_anim.value().clamp(0.0, 1.0) * ss_alpha;
    if k <= 0.01 {
        return;
    }
    let Some((_, title, prompt)) = &app.pending_confirm_action else {
        return;
    };
    let interactive = !app.screensaver_active && ss < 0.25;
    if interactive {
        hits.clear();
    }

    let m = app.metrics;
    let dp = m.dp;
    let w = m.width as f32;
    let h = m.height as f32;
    let s = app.strings();

    dl.fill_rect(
        Rect::new(0.0, 0.0, w, h),
        alpha_scale(ibm::GRAY_100.with_alpha(198), k),
    );

    let modal_w = (w - 36.0 * dp).min(420.0 * dp);
    let modal_h = (224.0 * dp).round();
    let mx = ((w - modal_w) * 0.5).round();
    let my = ((h - modal_h) * 0.5).round() + (1.0 - k) * (20.0 * dp) + ss * (32.0 * dp);
    let card = Rect::new(mx, my, modal_w, modal_h);

    let bg = if app.theme.is_dark() {
        ibm::GRAY_90
    } else {
        ibm::WHITE
    };
    dl.fill_rect(card, alpha_scale(bg, k));
    dl.stroke_rect(
        card,
        (1.0 * dp).max(1.0),
        alpha_scale(pal.border_strong, k * 0.9),
    );
    dl.fill_rect(
        Rect::new(card.x, card.y, card.w, (3.0 * dp).round()),
        alpha_scale(pal.support_warning, k),
    );

    let pad = 20.0 * dp;
    let isz = (18.0 * dp).round();
    draw_icon(
        dl,
        CarbonIcon::Shield,
        card.x + pad,
        card.y + 20.0 * dp,
        isz,
        alpha_scale(pal.support_warning, k),
    );
    dl.draw_text(
        &s.confirm_action_title.to_uppercase(),
        card.x + pad + isz + 10.0 * dp,
        card.y + 22.0 * dp,
        FontFace::PlexMonoRegular,
        (11.5 * dp).round(),
        alpha_scale(pal.support_warning, k),
    );

    dl.draw_text(
        &truncate_to_width(
            title,
            FontFace::PlexSansLight,
            (20.0 * dp).round(),
            card.w - pad * 2.0,
        ),
        card.x + pad,
        card.y + 52.0 * dp,
        FontFace::PlexSansLight,
        (20.0 * dp).round(),
        alpha_scale(pal.text_primary, k),
    );

    draw_text_wrapped_dl(
        dl,
        prompt,
        card.x + pad,
        card.y + 86.0 * dp,
        card.w - pad * 2.0,
        FontFace::PlexSansRegular,
        (13.5 * dp).round(),
        alpha_scale(pal.text_secondary, k),
        Some(3),
    );

    let btn_h = (52.0 * dp).round();
    let btn_y = card.y + card.h - btn_h;
    let half_w = (card.w * 0.5).floor();
    let cancel_rect = Rect::new(card.x, btn_y, half_w, btn_h);
    let confirm_rect = Rect::new(card.x + half_w, btn_y, card.w - half_w, btn_h);
    let modal_clip = (0.0, h);

    if interactive {
        draw_carbon_button(
            dl,
            app,
            cancel_rect,
            s.cancel,
            CarbonIcon::ArrowRight,
            alpha_scale(pal.button_secondary, k),
            alpha_scale(pal.layer_hover, k),
            alpha_scale(pal.text_on_color, k),
            dp,
            modal_clip,
            hits,
            UiAction::CancelConfirmSettingAction,
        );
        draw_carbon_button(
            dl,
            app,
            confirm_rect,
            s.confirm_action_btn,
            CarbonIcon::Checkmark,
            alpha_scale(pal.interactive, k),
            alpha_scale(pal.interactive_hover, k),
            alpha_scale(pal.text_on_color, k),
            dp,
            modal_clip,
            hits,
            UiAction::ConfirmSettingAction,
        );
    }
}

fn render_root(
    dl: &mut DisplayList,
    app: &AuraApp,
    pal: Palette,
    scroll_y: f32,
    clip: (f32, f32),
    ss: f32,
    hits: &mut Vec<(Rect, UiAction)>,
) -> f32 {
    let m = app.metrics;
    let dp = m.dp;
    let pad = (16.0 * dp).round();
    let vp = m.content_viewport;
    let x0 = vp.x + pad;
    let cw = (vp.w - pad * 2.0).max(160.0);
    let vt = app.view_transition.raw_progress();
    let hdr_k = stagger_progress(vt, 0, 0.0, 0.55, IbmCurve::ExpressiveEntrance);
    let (s_slide, ss_alpha) = part_curve(ss, 1);
    let part_l = -s_slide * (vp.w * 0.78 + 48.0 * dp);
    let part_r = s_slide * (vp.w * 0.78 + 48.0 * dp);
    let mut y = vp.y + pad - scroll_y;
    let s = app.strings();
    let card_bg = card_surface(pal, app);
    let schema = &app.root_schema;

    y = draw_page_header(
        dl,
        x0 + (1.0 - hdr_k) * app.tab_direction * (14.0 * dp),
        y - ss * (110.0 * dp),
        cw,
        root_eyebrow_label(app),
        s.root_title,
        s.root_sub,
        pal,
        dp,
        hdr_k * ss_alpha,
    );

    // Custom Recovery: SU / Root management requires booted Android — show clean empty notice.
    if schema.context == ExecutionContext::CustomRecovery {
        let nk = stagger_progress(vt, 1, 0.04, 0.50, IbmCurve::ExpressiveEntrance) * ss_alpha;
        let card_h = (156.0 * dp).round();
        let r = Rect::new(x0 + part_l, y, cw, card_h);
        if nk > 0.01 && is_visible(r, clip) {
            dl.fill_rect(r, alpha_scale(card_bg, nk));
            dl.stroke_rect(r, (1.0 * dp).max(1.0), alpha_scale(pal.border_subtle, nk));
            dl.fill_rect(
                Rect::new(r.x, r.y, (3.0 * dp).round(), r.h),
                alpha_scale(pal.support_warning, nk),
            );
            let isz = (18.0 * dp).round();
            draw_icon(
                dl,
                CarbonIcon::Shield,
                r.x + 18.0 * dp,
                r.y + 18.0 * dp,
                isz,
                alpha_scale(pal.support_warning, nk),
            );
            dl.draw_text(
                s.root_recovery_eyebrow,
                r.x + 18.0 * dp + isz + 10.0 * dp,
                r.y + 20.0 * dp,
                FontFace::PlexMonoRegular,
                (11.0 * dp).round(),
                alpha_scale(pal.support_warning, nk),
            );
            dl.draw_text(
                &truncate_to_width(
                    s.root_recovery_title,
                    FontFace::PlexSansLight,
                    (19.0 * dp).round(),
                    r.w - 36.0 * dp,
                ),
                r.x + 18.0 * dp,
                r.y + 48.0 * dp,
                FontFace::PlexSansLight,
                (19.0 * dp).round(),
                alpha_scale(pal.text_primary, nk),
            );
            draw_text_wrapped_dl(
                dl,
                s.root_recovery_body,
                r.x + 18.0 * dp,
                r.y + 82.0 * dp,
                r.w - 36.0 * dp,
                FontFace::PlexSansRegular,
                (13.0 * dp).round(),
                alpha_scale(pal.text_secondary, nk),
                Some(3),
            );
        }
        y += card_h + (12.0 * dp).round();

        // Companion IBM Carbon info card: AURA-SU universal root patching & switching (local or Online Hub)
        let ak = stagger_progress(vt, 2, 0.06, 0.52, IbmCurve::ExpressiveEntrance) * ss_alpha;
        let aurasu_h = (216.0 * dp).round();
        let r2 = Rect::new(x0 + part_r, y, cw, aurasu_h);
        if ak > 0.01 && is_visible(r2, clip) {
            dl.fill_rect(r2, alpha_scale(card_bg, ak));
            dl.stroke_rect(r2, (1.0 * dp).max(1.0), alpha_scale(pal.border_subtle, ak));
            dl.fill_rect(
                Rect::new(r2.x, r2.y, (3.0 * dp).round(), r2.h),
                alpha_scale(pal.interactive, ak),
            );
            let isz = (18.0 * dp).round();
            draw_icon(
                dl,
                CarbonIcon::Install,
                r2.x + 18.0 * dp,
                r2.y + 18.0 * dp,
                isz,
                alpha_scale(pal.interactive, ak),
            );
            dl.draw_text(
                s.root_recovery_aurasu_eyebrow,
                r2.x + 18.0 * dp + isz + 10.0 * dp,
                r2.y + 20.0 * dp,
                FontFace::PlexMonoRegular,
                (11.0 * dp).round(),
                alpha_scale(pal.interactive, ak),
            );
            dl.draw_text(
                &truncate_to_width(
                    s.root_recovery_aurasu_title,
                    FontFace::PlexSansLight,
                    (19.0 * dp).round(),
                    r2.w - 36.0 * dp,
                ),
                r2.x + 18.0 * dp,
                r2.y + 48.0 * dp,
                FontFace::PlexSansLight,
                (19.0 * dp).round(),
                alpha_scale(pal.text_primary, ak),
            );
            draw_text_wrapped_dl(
                dl,
                s.root_recovery_aurasu_body,
                r2.x + 18.0 * dp,
                r2.y + 82.0 * dp,
                r2.w - 36.0 * dp,
                FontFace::PlexSansRegular,
                (13.0 * dp).round(),
                alpha_scale(pal.text_secondary, ak),
                Some(3),
            );
            let btn_h = (44.0 * dp).round();
            let btn_rect = Rect::new(
                r2.x + 18.0 * dp,
                r2.y + r2.h - btn_h - 16.0 * dp,
                (r2.w - 36.0 * dp).min(300.0 * dp),
                btn_h,
            );
            draw_carbon_button(
                dl,
                app,
                btn_rect,
                s.root_recovery_open_installer,
                CarbonIcon::ArrowRight,
                alpha_scale(pal.interactive, ak),
                alpha_scale(pal.interactive_hover, ak),
                alpha_scale(pal.text_on_color, ak),
                dp,
                clip,
                hits,
                UiAction::SelectTab(NavTab::Rescue),
            );
        }
        return (y + aurasu_h + pad) - (vp.y - scroll_y);
    }

    // Companion mode under another Android root manager: keep Root tab empty until user confirms takeover.
    if app.root_requires_manager_takeover() {
        return (y + pad) - (vp.y - scroll_y);
    }

    // 1. Capability summary strip (Backend/Version, Context, KMI/GKI 2.0)
    let sum_cols = if m.grid_cols >= 3 { 3 } else { 2 };
    let gap = (4.0 * dp).round();
    let tile_w = (cw - gap * (sum_cols as f32 - 1.0)) / sum_cols as f32;
    let tile_h = (66.0 * dp).round();
    let backend_ver = if schema.capabilities.version_name.is_empty() {
        "UNROOTED".to_string()
    } else {
        schema.capabilities.version_name.clone()
    };
    let kmi_val =
        schema
            .capabilities
            .kmi_string
            .as_deref()
            .unwrap_or(if schema.capabilities.is_gki2 {
                "GKI 2.0"
            } else {
                "Legacy / N/A"
            });
    let summary_tiles = [
        ("ROOT BACKEND", backend_ver, pal.interactive),
        (
            "CONTEXT",
            context_badge_label(schema.context).to_string(),
            if schema.context == ExecutionContext::CustomRecovery {
                pal.support_warning
            } else {
                pal.support_success
            },
        ),
        (
            "KMI / KERNEL",
            kmi_val.to_string(),
            if schema.capabilities.is_gki2 {
                pal.link_primary
            } else {
                pal.text_helper
            },
        ),
    ];
    for (idx, (lbl, val, accent)) in summary_tiles.iter().enumerate() {
        let tk = stagger_progress(vt, idx + 1, 0.04, 0.50, IbmCurve::ExpressiveEntrance) * ss_alpha;
        let col = idx % sum_cols;
        let row = idx / sum_cols;
        let side_dx = if col == 0 { part_l } else { part_r };
        let r = Rect::new(
            x0 + col as f32 * (tile_w + gap) + side_dx,
            y + row as f32 * (tile_h + gap),
            tile_w,
            tile_h,
        );
        if tk > 0.01 && is_visible(r, clip) {
            dl.fill_rect(r, alpha_scale(card_bg, tk));
            dl.fill_rect(
                Rect::new(r.x, r.y, (3.0 * dp).round(), r.h),
                alpha_scale(*accent, tk),
            );
            dl.draw_text(
                lbl,
                r.x + 12.0 * dp,
                r.y + 12.0 * dp,
                FontFace::PlexMonoRegular,
                (10.5 * dp).round(),
                alpha_scale(pal.text_helper, tk),
            );
            dl.draw_text(
                &truncate_to_width(
                    val,
                    FontFace::PlexSansMedium,
                    (14.5 * dp).round(),
                    r.w - 22.0 * dp,
                ),
                r.x + 12.0 * dp,
                r.y + 34.0 * dp,
                FontFace::PlexSansMedium,
                (14.5 * dp).round(),
                alpha_scale(pal.text_primary, tk),
            );
        }
    }
    let sum_rows = summary_tiles.len().div_ceil(sum_cols);
    y += sum_rows as f32 * tile_h + (sum_rows.saturating_sub(1)) as f32 * gap + 12.0 * dp;

    // 2. Reboot-required banner if any change requires device restart
    if schema.pending_reboot && ss_alpha > 0.01 {
        y = draw_inline_notice(
            dl,
            x0 + part_l,
            y,
            cw,
            s.reboot_required_banner,
            pal.support_warning,
            pal,
            alpha_scale(card_bg, ss_alpha),
            dp,
            clip,
        );
        y += 10.0 * dp;
    }

    // 3. Status feedback banner
    if let Some(msg) = &app.status_banner
        && ss_alpha > 0.01
    {
        y = draw_inline_notice(
            dl,
            x0 + part_r,
            y,
            cw,
            msg,
            pal.link_primary,
            pal,
            alpha_scale(card_bg, ss_alpha),
            dp,
            clip,
        );
        y += 12.0 * dp;
    }

    if schema.groups.is_empty() && ss_alpha > 0.01 {
        y = draw_inline_notice(
            dl,
            x0 + part_l,
            y,
            cw,
            s.no_root_schema,
            pal.support_info,
            pal,
            alpha_scale(card_bg, ss_alpha),
            dp,
            clip,
        );
        y += 16.0 * dp;
        return (y + scroll_y) - vp.y;
    }

    // 4. Dynamic capability-driven SettingGroups
    let mut anim_step = 4usize;
    for group in &schema.groups {
        let gk = stagger_progress(
            vt,
            anim_step.min(8),
            0.035,
            0.50,
            IbmCurve::ExpressiveEntrance,
        ) * ss_alpha;
        anim_step += 1;

        let hdr_rect = Rect::new(x0 + part_l, y, cw, (38.0 * dp).round());
        if gk > 0.01 && is_visible(hdr_rect, clip) {
            dl.draw_text(
                &truncate_to_width(
                    &group.eyebrow.to_uppercase(),
                    FontFace::PlexMonoRegular,
                    (10.5 * dp).round(),
                    cw,
                ),
                hdr_rect.x,
                y,
                FontFace::PlexMonoRegular,
                (10.5 * dp).round(),
                alpha_scale(pal.link_primary, gk),
            );
            dl.draw_text(
                &truncate_to_width(
                    &group.title,
                    FontFace::PlexSansMedium,
                    (16.0 * dp).round(),
                    cw,
                ),
                hdr_rect.x,
                y + 15.0 * dp,
                FontFace::PlexSansMedium,
                (16.0 * dp).round(),
                alpha_scale(pal.text_primary, gk),
            );
            dl.fill_rect(
                Rect::new(hdr_rect.x, y + 36.0 * dp, cw * gk, (1.0 * dp).max(1.0)),
                alpha_scale(pal.border_subtle, gk),
            );
        }
        y += 44.0 * dp;

        for (item_idx, item) in group.items.iter().enumerate() {
            let ik = stagger_progress(
                vt,
                anim_step.min(8),
                0.03,
                0.48,
                IbmCurve::ExpressiveEntrance,
            ) * ss_alpha;
            anim_step += 1;
            let side_dx = if item_idx % 2 == 0 { part_l } else { part_r };
            y = render_setting_item_card(
                dl,
                app,
                item,
                schema.context,
                x0 + side_dx,
                y,
                cw,
                pal,
                card_bg,
                dp,
                ik,
                clip,
                hits,
            );
            y += 6.0 * dp;
        }
        y += 14.0 * dp;
    }

    y += 12.0 * dp;
    (y + scroll_y) - vp.y
}

#[allow(clippy::too_many_arguments)]
fn render_setting_item_card(
    dl: &mut DisplayList,
    app: &AuraApp,
    item: &SettingItem,
    ctx: ExecutionContext,
    x: f32,
    y: f32,
    w: f32,
    pal: Palette,
    card_bg: Rgba,
    dp: f32,
    alpha: f32,
    clip: (f32, f32),
    hits: &mut Vec<(Rect, UiAction)>,
) -> f32 {
    let s = app.strings();
    let interactive = item.availability.is_interactive_in(ctx);
    let pad_x = 14.0 * dp;
    let desc_lines = wrap_lines(
        &item.description,
        w - pad_x * 2.0,
        FontFace::PlexSansRegular,
        (12.0 * dp).round(),
        Some(2),
    );
    let desc_h = (desc_lines.len().max(1) as f32) * line_height((12.0 * dp).round());

    let expanded = app.expanded_app_list.as_deref() == Some(item.key.as_str());
    let control_h = match &item.control {
        SettingControl::Toggle { .. } => (36.0 * dp).round(),
        SettingControl::Select { options, .. } => {
            let cols = options.len().clamp(1, 3);
            let rows = options.len().div_ceil(cols);
            (rows as f32) * (38.0 * dp).round()
                + (rows.saturating_sub(1) as f32) * (4.0 * dp).round()
        }
        SettingControl::Action { .. } => (44.0 * dp).round(),
        SettingControl::Secret { allow_generate, .. } => {
            if *allow_generate && interactive {
                (76.0 * dp).round()
            } else {
                (34.0 * dp).round()
            }
        }
        SettingControl::AppList { entries, .. } => {
            let base = (44.0 * dp).round();
            if expanded {
                let row_h = (52.0 * dp).round();
                let list_rows = entries.len().min(8);
                base + 8.0 * dp + (list_rows as f32) * (row_h + 2.0 * dp)
            } else {
                base
            }
        }
        SettingControl::ReadOnlyBadge { .. } => (30.0 * dp).round(),
    };

    let card_h = (42.0 * dp + desc_h + 10.0 * dp + control_h + 14.0 * dp).round();
    let card = Rect::new(x, y, w, card_h);
    if alpha <= 0.01 || !is_visible(card, clip) {
        return y + card_h;
    }

    let bg = if interactive {
        card_bg
    } else {
        pal.layer_01.with_alpha(170)
    };
    dl.fill_rect(card, alpha_scale(bg, alpha));

    let rail_color = if !interactive {
        pal.text_helper
    } else {
        match &item.control {
            SettingControl::Toggle { value: true } => pal.support_success,
            SettingControl::Action {
                destructive: true, ..
            } => pal.support_error,
            SettingControl::ReadOnlyBadge { tone, .. } => badge_colors(*tone, pal).1,
            _ => pal.interactive,
        }
    };
    dl.fill_rect(
        Rect::new(card.x, card.y, (3.0 * dp).round(), card.h),
        alpha_scale(rail_color, alpha),
    );

    // Status tags (top-right): availability + reboot requirement
    let mut tag_right = card.x + card.w - pad_x;
    if item.reboot != RebootRequirement::None {
        let lbl = match item.reboot {
            RebootRequirement::Required => "REBOOT",
            RebootRequirement::Recommended => "REBOOT REC",
            RebootRequirement::None => "",
        };
        let tw = (measure_text(lbl, FontFace::PlexMonoRegular, (10.5 * dp).round()) + 14.0 * dp)
            .max(66.0 * dp);
        let tr = Rect::new(tag_right - tw, card.y + 10.0 * dp, tw, (20.0 * dp).round());
        draw_carbon_tag(
            dl,
            tr,
            lbl,
            alpha_scale(pal.support_warning.with_alpha(44), alpha),
            alpha_scale(pal.support_warning, alpha),
            dp,
        );
        tag_right -= tw + 6.0 * dp;
    }
    if !interactive {
        let lbl = match item.availability {
            SettingAvailability::BootmodeOnly => s.bootmode_only_badge,
            SettingAvailability::RecoveryOnly => s.recovery_only_badge,
            SettingAvailability::Available => "",
        };
        if !lbl.is_empty() {
            let tw = (measure_text(lbl, FontFace::PlexMonoRegular, (10.5 * dp).round())
                + 14.0 * dp)
                .max(96.0 * dp);
            let tr = Rect::new(tag_right - tw, card.y + 10.0 * dp, tw, (20.0 * dp).round());
            draw_carbon_tag(
                dl,
                tr,
                lbl,
                alpha_scale(pal.layer_02, alpha),
                alpha_scale(pal.text_helper, alpha),
                dp,
            );
            tag_right -= tw + 6.0 * dp;
        }
    }

    let title_max_w = (tag_right - (card.x + pad_x) - 8.0 * dp).max(80.0 * dp);
    let title_sz = (14.5 * dp).round();
    dl.draw_text(
        &truncate_to_width(&item.title, FontFace::PlexSansMedium, title_sz, title_max_w),
        card.x + pad_x,
        card.y + 12.0 * dp,
        FontFace::PlexSansMedium,
        title_sz,
        alpha_scale(
            if interactive {
                pal.text_primary
            } else {
                pal.text_secondary
            },
            alpha,
        ),
    );

    let mut cy = card.y + 38.0 * dp;
    for line in desc_lines {
        dl.draw_text(
            &line,
            card.x + pad_x,
            cy,
            FontFace::PlexSansRegular,
            (12.0 * dp).round(),
            alpha_scale(pal.text_secondary, alpha),
        );
        cy += line_height((12.0 * dp).round());
    }
    cy += 10.0 * dp;

    let ctrl_w = w - pad_x * 2.0;
    match &item.control {
        SettingControl::Toggle { value } => {
            let row = Rect::new(card.x + pad_x, cy, ctrl_w, (36.0 * dp).round());
            let action = UiAction::ApplySetting {
                key: item.key.clone(),
                value: SettingValue::Bool(!*value),
            };
            let pressed = interactive && app.pressed_action.as_ref() == Some(&action);
            dl.fill_rect(
                row,
                alpha_scale(
                    if pressed {
                        pal.layer_hover
                    } else {
                        pal.layer_02
                    },
                    alpha,
                ),
            );

            let state_lbl = if *value { "ENABLED" } else { "DISABLED" };
            dl.draw_text(
                state_lbl,
                row.x + 12.0 * dp,
                row.y + 11.0 * dp,
                FontFace::PlexMonoRegular,
                (11.5 * dp).round(),
                alpha_scale(
                    if *value && interactive {
                        pal.support_success
                    } else {
                        pal.text_secondary
                    },
                    alpha,
                ),
            );

            let sw_w = (48.0 * dp).round();
            let sw_h = (22.0 * dp).round();
            let sw_x = row.x + row.w - sw_w - 10.0 * dp;
            let sw_y = row.y + ((row.h - sw_h) * 0.5).round();
            let track_col = if !interactive {
                pal.border_subtle
            } else if *value {
                pal.support_success
            } else {
                pal.border_strong
            };
            dl.fill_rect(
                Rect::new(sw_x, sw_y, sw_w, sw_h),
                alpha_scale(track_col, alpha),
            );
            let knob_sz = (16.0 * dp).round();
            let knob_x = if *value {
                sw_x + sw_w - knob_sz - 3.0 * dp
            } else {
                sw_x + 3.0 * dp
            };
            dl.fill_rect(
                Rect::new(knob_x, sw_y + 3.0 * dp, knob_sz, knob_sz),
                alpha_scale(pal.text_on_color, alpha),
            );

            if interactive {
                hits.push((clip_rect(row, clip), action));
            }
        }
        SettingControl::Select { value, options } => {
            let cols = options.len().clamp(1, 3);
            let gap = (4.0 * dp).round();
            let ow = (ctrl_w - gap * (cols as f32 - 1.0)) / cols as f32;
            let oh = (38.0 * dp).round();
            for (idx, opt) in options.iter().enumerate() {
                let col = idx % cols;
                let row = idx / cols;
                let r = Rect::new(
                    card.x + pad_x + col as f32 * (ow + gap),
                    cy + row as f32 * (oh + gap),
                    ow,
                    oh,
                );
                let active = *value == opt.id;
                let action = UiAction::ApplySetting {
                    key: item.key.clone(),
                    value: SettingValue::String(opt.id.clone()),
                };
                let pressed = interactive && app.pressed_action.as_ref() == Some(&action);
                let bg = if !interactive {
                    pal.layer_02
                } else if pressed {
                    pal.layer_hover
                } else if active {
                    pal.interactive
                } else {
                    pal.layer_02
                };
                dl.fill_rect(r, alpha_scale(bg, alpha));
                let lsz = (12.0 * dp).round();
                let lbl =
                    truncate_to_width(&opt.label, FontFace::PlexSansMedium, lsz, r.w - 14.0 * dp);
                let tw = measure_text(&lbl, FontFace::PlexSansMedium, lsz);
                dl.draw_text(
                    &lbl,
                    r.x + ((r.w - tw) * 0.5).max(6.0 * dp),
                    r.y + ((r.h - lsz * 1.2) * 0.5).round(),
                    FontFace::PlexSansMedium,
                    lsz,
                    alpha_scale(
                        if active && interactive {
                            pal.text_on_color
                        } else if interactive {
                            pal.text_primary
                        } else {
                            pal.text_helper
                        },
                        alpha,
                    ),
                );
                if interactive {
                    hits.push((clip_rect(r, clip), action));
                }
            }
        }
        SettingControl::Action {
            button_label,
            destructive,
            confirm_prompt,
        } => {
            let btn = Rect::new(
                card.x + pad_x,
                cy,
                ctrl_w.min(300.0 * dp),
                (44.0 * dp).round(),
            );
            if interactive {
                let action = if let Some(prompt) = confirm_prompt {
                    UiAction::RequestConfirmSettingAction {
                        key: item.key.clone(),
                        title: item.title.clone(),
                        prompt: prompt.clone(),
                    }
                } else {
                    UiAction::ApplySetting {
                        key: item.key.clone(),
                        value: SettingValue::Trigger,
                    }
                };
                let (bg, pressed_bg) = if *destructive {
                    (pal.button_danger, ibm::RED_50)
                } else {
                    (pal.interactive, pal.interactive_hover)
                };
                draw_carbon_button(
                    dl,
                    app,
                    btn,
                    button_label,
                    if *destructive {
                        CarbonIcon::Warning
                    } else {
                        CarbonIcon::ArrowRight
                    },
                    alpha_scale(bg, alpha),
                    alpha_scale(pressed_bg, alpha),
                    alpha_scale(pal.text_on_color, alpha),
                    dp,
                    clip,
                    hits,
                    action,
                );
            } else {
                dl.fill_rect(btn, alpha_scale(pal.layer_02, alpha));
                dl.draw_text(
                    &truncate_to_width(
                        button_label,
                        FontFace::PlexSansRegular,
                        (13.0 * dp).round(),
                        btn.w - 24.0 * dp,
                    ),
                    btn.x + 14.0 * dp,
                    btn.y + 13.0 * dp,
                    FontFace::PlexSansRegular,
                    (13.0 * dp).round(),
                    alpha_scale(pal.text_helper, alpha),
                );
            }
        }
        SettingControl::Secret {
            configured,
            masked_preview,
            allow_generate,
        } => {
            let preview_rect = Rect::new(card.x + pad_x, cy, ctrl_w, (34.0 * dp).round());
            dl.fill_rect(preview_rect, alpha_scale(pal.layer_02, alpha));
            dl.draw_text(
                &truncate_to_width(
                    masked_preview,
                    FontFace::PlexMonoRegular,
                    (12.0 * dp).round(),
                    ctrl_w - 96.0 * dp,
                ),
                preview_rect.x + 12.0 * dp,
                preview_rect.y + 10.0 * dp,
                FontFace::PlexMonoRegular,
                (12.0 * dp).round(),
                alpha_scale(
                    if *configured {
                        pal.text_primary
                    } else {
                        pal.text_helper
                    },
                    alpha,
                ),
            );
            let status_lbl = if *configured { "SET" } else { "UNSET" };
            let (tbg, tfg) = badge_colors(
                if *configured {
                    BadgeTone::Success
                } else {
                    BadgeTone::Warning
                },
                pal,
            );
            draw_carbon_tag(
                dl,
                Rect::new(
                    preview_rect.x + preview_rect.w - 64.0 * dp,
                    preview_rect.y + 7.0 * dp,
                    56.0 * dp,
                    (20.0 * dp).round(),
                ),
                status_lbl,
                alpha_scale(tbg, alpha),
                alpha_scale(tfg, alpha),
                dp,
            );

            if *allow_generate && interactive {
                let btn = Rect::new(
                    card.x + pad_x,
                    cy + 38.0 * dp,
                    ctrl_w.min(260.0 * dp),
                    (38.0 * dp).round(),
                );
                draw_carbon_button(
                    dl,
                    app,
                    btn,
                    s.secret_rotate_btn,
                    CarbonIcon::Shield,
                    alpha_scale(pal.button_secondary, alpha),
                    alpha_scale(pal.layer_hover, alpha),
                    alpha_scale(pal.text_on_color, alpha),
                    dp,
                    clip,
                    hits,
                    UiAction::ApplySetting {
                        key: item.key.clone(),
                        value: SettingValue::SecretRotate {
                            new_secret: String::new(),
                        },
                    },
                );
            }
        }
        SettingControl::AppList {
            mode,
            selected_count,
            entries,
        } => {
            let hdr = Rect::new(card.x + pad_x, cy, ctrl_w, (44.0 * dp).round());
            dl.fill_rect(hdr, alpha_scale(pal.layer_02, alpha));
            let mode_lbl = format!(
                "{} · {}/{} SELECTED",
                app_list_mode_label(*mode),
                selected_count,
                entries.len()
            );
            dl.draw_text(
                &truncate_to_width(
                    &mode_lbl,
                    FontFace::PlexMonoRegular,
                    (11.0 * dp).round(),
                    hdr.w - 150.0 * dp,
                ),
                hdr.x + 12.0 * dp,
                hdr.y + 15.0 * dp,
                FontFace::PlexMonoRegular,
                (11.0 * dp).round(),
                alpha_scale(pal.text_primary, alpha),
            );

            let exp_btn = Rect::new(
                hdr.x + hdr.w - 134.0 * dp,
                hdr.y + 4.0 * dp,
                130.0 * dp,
                (36.0 * dp).round(),
            );
            draw_carbon_button(
                dl,
                app,
                exp_btn,
                if expanded {
                    s.app_list_collapse
                } else {
                    s.app_list_manage
                },
                CarbonIcon::ChevronRight,
                alpha_scale(pal.button_secondary, alpha),
                alpha_scale(pal.layer_hover, alpha),
                alpha_scale(pal.text_on_color, alpha),
                dp,
                clip,
                hits,
                UiAction::ToggleAppListExpanded(item.key.clone()),
            );

            if expanded {
                let mut ry = cy + hdr.h + 8.0 * dp;
                let row_h = (52.0 * dp).round();
                for entry in entries.iter().take(8) {
                    let row = Rect::new(card.x + pad_x, ry, ctrl_w, row_h);
                    if is_visible(row, clip) {
                        let action = UiAction::ApplySetting {
                            key: item.key.clone(),
                            value: SettingValue::AppToggle {
                                package_name: entry.package_name.clone(),
                                enabled: !entry.selected,
                            },
                        };
                        let pressed = interactive && app.pressed_action.as_ref() == Some(&action);
                        dl.fill_rect(
                            row,
                            alpha_scale(
                                if pressed {
                                    pal.layer_hover
                                } else {
                                    pal.layer_02
                                },
                                alpha,
                            ),
                        );
                        if entry.selected {
                            dl.fill_rect(
                                Rect::new(row.x, row.y, (3.0 * dp).round(), row.h),
                                alpha_scale(pal.support_success, alpha),
                            );
                        }
                        dl.draw_text(
                            &truncate_to_width(
                                &entry.label,
                                FontFace::PlexSansMedium,
                                (13.0 * dp).round(),
                                row.w - 100.0 * dp,
                            ),
                            row.x + 12.0 * dp,
                            row.y + 8.0 * dp,
                            FontFace::PlexSansMedium,
                            (13.0 * dp).round(),
                            alpha_scale(pal.text_primary, alpha),
                        );
                        let sub = if let Some(prof) = &entry.profile_summary {
                            format!("{} · {}", entry.package_name, prof)
                        } else {
                            format!("{} · uid {}", entry.package_name, entry.uid)
                        };
                        dl.draw_text(
                            &truncate_to_width(
                                &sub,
                                FontFace::PlexMonoRegular,
                                (10.5 * dp).round(),
                                row.w - 100.0 * dp,
                            ),
                            row.x + 12.0 * dp,
                            row.y + 28.0 * dp,
                            FontFace::PlexMonoRegular,
                            (10.5 * dp).round(),
                            alpha_scale(pal.text_secondary, alpha),
                        );

                        let tag_lbl = if entry.selected { "ACTIVE" } else { "OFF" };
                        let (tbg, tfg) = badge_colors(
                            if entry.selected {
                                BadgeTone::Success
                            } else {
                                BadgeTone::Neutral
                            },
                            pal,
                        );
                        draw_carbon_tag(
                            dl,
                            Rect::new(
                                row.x + row.w - 72.0 * dp,
                                row.y + 15.0 * dp,
                                62.0 * dp,
                                (22.0 * dp).round(),
                            ),
                            tag_lbl,
                            alpha_scale(tbg, alpha),
                            alpha_scale(tfg, alpha),
                            dp,
                        );

                        if interactive {
                            hits.push((clip_rect(row, clip), action));
                        }
                    }
                    ry += row_h + 2.0 * dp;
                }
            }
        }
        SettingControl::ReadOnlyBadge { value, tone } => {
            let (tbg, tfg) = badge_colors(*tone, pal);
            let sz = (11.0 * dp).round();
            let bw = (measure_text(value, FontFace::PlexMonoRegular, sz) + 20.0 * dp)
                .clamp(84.0 * dp, ctrl_w);
            let badge_rect = Rect::new(card.x + pad_x, cy, bw, (28.0 * dp).round());
            draw_carbon_tag(
                dl,
                badge_rect,
                &truncate_to_width(value, FontFace::PlexMonoRegular, sz, bw - 12.0 * dp),
                alpha_scale(tbg, alpha),
                alpha_scale(tfg, alpha),
                dp,
            );
        }
    }

    y + card_h
}

fn render_modules(
    dl: &mut DisplayList,
    app: &AuraApp,
    pal: Palette,
    scroll_y: f32,
    clip: (f32, f32),
    ss: f32,
    hits: &mut Vec<(Rect, UiAction)>,
) -> f32 {
    let m = app.metrics;
    let dp = m.dp;
    let pad = (16.0 * dp).round();
    let vp = m.content_viewport;
    let x0 = vp.x + pad;
    let cw = (vp.w - pad * 2.0).max(160.0);
    let vt = app.view_transition.raw_progress();
    let hdr_k = stagger_progress(vt, 0, 0.0, 0.55, IbmCurve::ExpressiveEntrance);
    let ss_alpha = (1.0 - ss * 0.92).clamp(0.0, 1.0);
    let mut y = vp.y + pad - scroll_y;
    let s = app.strings();
    let card_bg = card_surface(pal, app);

    y = draw_page_header(
        dl,
        x0 + (1.0 - hdr_k) * app.tab_direction * (14.0 * dp),
        y - ss * (110.0 * dp),
        cw,
        "MAGISK / KSU / APATCH",
        s.modules_title,
        s.modules_sub,
        pal,
        dp,
        hdr_k * ss_alpha,
    );

    if app.telemetry.modules.is_empty() {
        y = draw_inline_notice(
            dl,
            x0,
            y,
            cw,
            s.no_modules,
            pal.support_info,
            pal,
            card_bg,
            dp,
            clip,
        );
        return (y + 24.0 * dp + scroll_y) - vp.y;
    }

    let list_w = if m.split_detail {
        (cw * 0.54).round()
    } else {
        cw
    };
    let detail_x = x0 + list_w + 16.0 * dp;
    let detail_w = (cw - list_w - 16.0 * dp).max(120.0);
    let start_y = y;

    let row_h = (74.0 * dp).round();
    for (idx, module) in app.telemetry.modules.iter().enumerate() {
        let rk_in = stagger_progress(
            vt,
            idx.min(8) + 1,
            0.035,
            0.52,
            IbmCurve::ExpressiveEntrance,
        );
        let (part_slide, part_fade) = part_curve(ss, idx.min(5));
        let rk = rk_in * part_fade;
        let part_dx = if idx % 2 == 0 { -1.0 } else { 1.0 } * part_slide * (vp.w * 0.8 + 48.0 * dp);
        let row = Rect::new(x0 + part_dx, y + (1.0 - rk_in) * (12.0 * dp), list_w, row_h);
        let selected = idx == app.selected_module;
        let pressed = app.pressed_action.as_ref() == Some(&UiAction::SelectModule(idx));
        if rk > 0.01 && is_visible(row, clip) {
            let row_bg = if pressed {
                pal.layer_hover
            } else if selected {
                pal.layer_selected
            } else {
                card_bg
            };
            dl.fill_rect(row, alpha_scale(row_bg, rk));
            dl.fill_rect(
                Rect::new(
                    row.x,
                    row.y + row.h - (1.0 * dp).max(1.0),
                    row.w,
                    (1.0 * dp).max(1.0),
                ),
                alpha_scale(pal.border_subtle, rk),
            );

            let tag_lbl = if module.enabled { s.active } else { s.disabled };
            let (tbg, tfg) = if module.enabled {
                (pal.tag_green_bg, pal.tag_green_fg)
            } else {
                (pal.tag_gray_bg, pal.tag_gray_fg)
            };
            let tag_w = (72.0 * dp).round();
            let tag_h = (22.0 * dp).round();
            let tag_rect = Rect::new(
                row.x + row.w - tag_w - 14.0 * dp,
                row.y + 14.0 * dp,
                tag_w,
                tag_h,
            );
            draw_carbon_tag(
                dl,
                tag_rect,
                tag_lbl,
                alpha_scale(tbg, rk),
                alpha_scale(tfg, rk),
                dp,
            );

            let text_w = (tag_rect.x - row.x - 26.0 * dp).max(80.0);
            let name_fit = truncate_to_width(
                &module.name,
                FontFace::PlexSansMedium,
                (14.5 * dp).round(),
                text_w,
            );
            dl.draw_text(
                &name_fit,
                row.x + 16.0 * dp,
                row.y + 14.0 * dp,
                FontFace::PlexSansMedium,
                (14.5 * dp).round(),
                alpha_scale(pal.text_primary, rk),
            );
            let meta = format!("{} · {}", module.version, module.author);
            let meta_fit = truncate_to_width(
                &meta,
                FontFace::PlexMonoRegular,
                (11.5 * dp).round(),
                text_w,
            );
            dl.draw_text(
                &meta_fit,
                row.x + 16.0 * dp,
                row.y + 40.0 * dp,
                FontFace::PlexMonoRegular,
                (11.5 * dp).round(),
                alpha_scale(pal.text_secondary, rk),
            );
            hits.push((clip_rect(row, clip), UiAction::SelectModule(idx)));
        }
        y += row_h;
    }

    let (ind_slide, ind_fade) = part_curve(ss, 1);
    let ind_y = start_y + app.module_indicator.value() * row_h;
    let ind_rect = Rect::new(
        x0 - ind_slide * (vp.w * 0.8 + 48.0 * dp),
        ind_y,
        (3.0 * dp).round(),
        row_h,
    );
    if is_visible(ind_rect, clip) && ind_fade > 0.02 {
        dl.fill_rect(ind_rect, alpha_scale(pal.interactive, ind_fade));
    }

    let sel_idx = app.selected_module.min(app.telemetry.modules.len() - 1);
    let mod_ref = &app.telemetry.modules[sel_idx];
    let (pan_slide, pan_fade) = part_curve(ss, 3);
    let ik = app.inspector_transition.value() * pan_fade;
    let (dx, dy, dw) = if m.split_detail {
        (
            detail_x + pan_slide * (vp.w * 0.78 + 48.0 * dp),
            start_y + (1.0 - app.inspector_transition.value()) * (10.0 * dp),
            detail_w,
        )
    } else {
        (x0, y + 16.0 * dp + pan_slide * (180.0 * dp), cw)
    };
    let panel_h = (224.0 * dp).round();
    let panel = Rect::new(dx, dy, dw, panel_h);
    if pan_fade > 0.01 && is_visible(panel, clip) {
        dl.fill_rect(panel, alpha_scale(card_bg, pan_fade));
        dl.fill_rect(
            Rect::new(panel.x, panel.y, panel.w * ik, (2.0 * dp).max(1.0)),
            alpha_scale(pal.interactive, pan_fade),
        );

        let ip = 16.0 * dp;
        dl.draw_text(
            "MODULE INSPECTOR",
            panel.x + ip,
            panel.y + 14.0 * dp,
            FontFace::PlexMonoRegular,
            (11.0 * dp).round(),
            alpha_scale(pal.text_helper, ik),
        );
        dl.draw_text(
            &truncate_to_width(
                &mod_ref.name,
                FontFace::PlexSansLight,
                (20.0 * dp).round(),
                dw - ip * 2.0,
            ),
            panel.x + ip,
            panel.y + 34.0 * dp,
            FontFace::PlexSansLight,
            (20.0 * dp).round(),
            alpha_scale(pal.text_primary, ik),
        );
        let id_line = format!("ID: {}  |  VERSION: {}", mod_ref.id, mod_ref.version);
        dl.draw_text(
            &truncate_to_width(
                &id_line,
                FontFace::PlexMonoRegular,
                (11.5 * dp).round(),
                dw - ip * 2.0,
            ),
            panel.x + ip,
            panel.y + 66.0 * dp,
            FontFace::PlexMonoRegular,
            (11.5 * dp).round(),
            alpha_scale(pal.link_primary, ik),
        );
        draw_text_wrapped_dl(
            dl,
            &mod_ref.description,
            panel.x + ip,
            panel.y + 92.0 * dp,
            dw - ip * 2.0,
            FontFace::PlexSansRegular,
            (13.0 * dp).round(),
            alpha_scale(pal.text_secondary, ik),
            Some(3),
        );

        let btn = Rect::new(
            panel.x + ip,
            panel.y + panel.h - (58.0 * dp).round(),
            (dw - ip * 2.0).min(260.0 * dp),
            (44.0 * dp).round(),
        );
        draw_carbon_button(
            dl,
            app,
            btn,
            s.toggle_module,
            if mod_ref.enabled {
                CarbonIcon::Checkmark
            } else {
                CarbonIcon::Warning
            },
            if mod_ref.enabled {
                pal.button_secondary
            } else {
                pal.interactive
            },
            pal.interactive_hover,
            pal.text_on_color,
            dp,
            clip,
            hits,
            UiAction::ToggleModule(sel_idx),
        );
    }

    let bottom = if m.split_detail {
        y.max(dy + panel_h)
    } else {
        dy + panel_h
    };
    (bottom + 24.0 * dp + scroll_y) - vp.y
}

fn render_rescue(
    dl: &mut DisplayList,
    app: &AuraApp,
    pal: Palette,
    scroll_y: f32,
    clip: (f32, f32),
    ss: f32,
    hits: &mut Vec<(Rect, UiAction)>,
) -> f32 {
    if let Some(session) = &app.installer {
        return render_installer_wizard(dl, app, session, pal, scroll_y, clip, ss, hits);
    }

    let m = app.metrics;
    let dp = m.dp;
    let pad = (16.0 * dp).round();
    let vp = m.content_viewport;
    let x0 = vp.x + pad;
    let cw = (vp.w - pad * 2.0).max(160.0);
    let vt = app.view_transition.raw_progress();
    let hdr_k = stagger_progress(vt, 0, 0.0, 0.55, IbmCurve::ExpressiveEntrance);
    let ss_alpha = (1.0 - ss * 0.92).clamp(0.0, 1.0);
    let mut y = vp.y + pad - scroll_y;
    let s = app.strings();
    let card_bg = card_surface(pal, app);

    y = draw_page_header(
        dl,
        x0 + (1.0 - hdr_k) * app.tab_direction * (14.0 * dp),
        y - ss * (110.0 * dp),
        cw,
        "AURA UNIVERSAL INSTALLER",
        s.rescue_title,
        s.rescue_sub,
        pal,
        dp,
        hdr_k * ss_alpha,
    );

    let (g_slide, g_fade) = part_curve(ss, 0);
    let guard_msg = format!(
        "A/B Slot Guard active — booted on slot {} ({}) with Pre-Flight, Zip-Slip & SHA-256 verification.",
        app.telemetry.active_slot, app.telemetry.root_provider
    );
    if g_fade > 0.01 {
        y = draw_inline_notice(
            dl,
            x0 - g_slide * (vp.w * 0.75 + 48.0 * dp),
            y,
            cw,
            &guard_msg,
            alpha_scale(pal.support_success, g_fade),
            pal,
            alpha_scale(card_bg, g_fade),
            dp,
            clip,
        );
    } else {
        y += (52.0 * dp).round();
    }
    y += 18.0 * dp;

    // ── Section 1: AURA Online Hub (Ecosystem Registry — top, collapsed by default) ─
    let acc_h = (48.0 * dp).round();
    let hub_hdr = Rect::new(x0 + g_slide * (vp.w * 0.65), y, cw, acc_h);
    y = draw_installer_accordion_header(
        dl,
        app,
        hub_hdr,
        s.installer_hub_section,
        app.hub_projects.len(),
        app.installer_hub_expanded,
        InstallerSection::OnlineHub,
        pal,
        card_bg,
        g_fade,
        dp,
        clip,
        hits,
    );
    // Overlay SYNC HUB button & ONLINE/CACHED tag cleanly to the left of the accordion chevron
    if g_fade > 0.01 && is_visible(hub_hdr, clip) {
        let chev_reserve = (40.0 * dp).round();
        let sync_w = (82.0 * dp).round();
        let sync_h = (26.0 * dp).round();
        let sync_btn = Rect::new(
            hub_hdr.x + hub_hdr.w - chev_reserve - sync_w,
            hub_hdr.y + ((hub_hdr.h - sync_h) * 0.5).round(),
            sync_w,
            sync_h,
        );
        let sync_pressed = app.pressed_action.as_ref() == Some(&UiAction::RefreshOnlineHub);
        dl.fill_rect(
            sync_btn,
            alpha_scale(
                if sync_pressed {
                    pal.interactive_hover
                } else {
                    pal.interactive
                },
                g_fade,
            ),
        );
        let sync_lbl = "SYNC HUB";
        let sw = measure_text(sync_lbl, FontFace::PlexMonoRegular, (10.5 * dp).round());
        dl.draw_text(
            sync_lbl,
            sync_btn.x + ((sync_btn.w - sw) * 0.5).round(),
            sync_btn.y + (7.0 * dp).round(),
            FontFace::PlexMonoRegular,
            (10.5 * dp).round(),
            alpha_scale(pal.text_on_color, g_fade),
        );
        hits.push((clip_rect(sync_btn, clip), UiAction::RefreshOnlineHub));

        let badge_w = (60.0 * dp).round();
        let badge_h = (22.0 * dp).round();
        if cw >= 380.0 * dp {
            draw_carbon_tag(
                dl,
                Rect::new(
                    sync_btn.x - badge_w - (8.0 * dp).round(),
                    hub_hdr.y + ((hub_hdr.h - badge_h) * 0.5).round(),
                    badge_w,
                    badge_h,
                ),
                if app.hub_synced_online {
                    "ONLINE"
                } else {
                    "CACHED"
                },
                alpha_scale(
                    if app.hub_synced_online {
                        pal.support_success
                    } else {
                        pal.layer_02
                    },
                    g_fade,
                ),
                alpha_scale(
                    if app.hub_synced_online {
                        pal.text_on_color
                    } else {
                        pal.text_secondary
                    },
                    g_fade,
                ),
                dp,
            );
        }
    }

    if app.installer_hub_expanded {
        let hub_row_h = (82.0 * dp).round();
        for (idx, proj) in app.hub_projects.iter().enumerate() {
            let rk_in =
                stagger_progress(vt, idx.min(8) + 1, 0.04, 0.52, IbmCurve::ExpressiveEntrance);
            let (part_slide, part_fade) = part_curve(ss, idx.min(5) + 1);
            let rk = rk_in * part_fade;
            let part_dx =
                if idx % 2 == 0 { -1.0 } else { 1.0 } * part_slide * (vp.w * 0.8 + 48.0 * dp);
            let row = Rect::new(x0 + part_dx, y + (1.0 - rk_in) * (12.0 * dp), cw, hub_row_h);
            let pressed = app.pressed_action.as_ref() == Some(&UiAction::InstallHubProject(idx));
            if rk > 0.01 && is_visible(row, clip) {
                dl.fill_rect(
                    row,
                    alpha_scale(if pressed { pal.layer_hover } else { card_bg }, rk),
                );
                dl.fill_rect(
                    Rect::new(row.x, row.y, (3.0 * dp).max(2.0), row.h),
                    alpha_scale(pal.interactive, rk),
                );
                dl.fill_rect(
                    Rect::new(
                        row.x,
                        row.y + row.h - (1.0 * dp).max(1.0),
                        row.w,
                        (1.0 * dp).max(1.0),
                    ),
                    alpha_scale(pal.border_subtle, rk),
                );

                let tag_w = (72.0 * dp).round();
                let tag_h = (22.0 * dp).round();
                draw_carbon_tag(
                    dl,
                    Rect::new(
                        row.x + row.w - tag_w - 14.0 * dp,
                        row.y + 12.0 * dp,
                        tag_w,
                        tag_h,
                    ),
                    "GET ZIP",
                    alpha_scale(pal.interactive, rk),
                    alpha_scale(pal.text_on_color, rk),
                    dp,
                );

                let meta_right = format!("{} · {} MB", proj.tag, proj.size_mb);
                let mr_w =
                    measure_text(&meta_right, FontFace::PlexMonoRegular, (10.5 * dp).round());
                dl.draw_text(
                    &meta_right,
                    row.x + row.w - mr_w - 14.0 * dp,
                    row.y + 42.0 * dp,
                    FontFace::PlexMonoRegular,
                    (10.5 * dp).round(),
                    alpha_scale(pal.text_secondary, rk),
                );

                let title_w = (row.w - tag_w - 42.0 * dp).max(80.0);
                let title_line = format!("{}  [{}]", proj.name, proj.template.to_uppercase());
                dl.draw_text(
                    &truncate_to_width(
                        &title_line,
                        FontFace::PlexSansMedium,
                        (14.0 * dp).round(),
                        title_w,
                    ),
                    row.x + 16.0 * dp,
                    row.y + 11.0 * dp,
                    FontFace::PlexSansMedium,
                    (14.0 * dp).round(),
                    alpha_scale(pal.text_primary, rk),
                );
                dl.draw_text(
                    &truncate_to_width(
                        &proj.repo,
                        FontFace::PlexMonoRegular,
                        (11.0 * dp).round(),
                        title_w,
                    ),
                    row.x + 16.0 * dp,
                    row.y + 34.0 * dp,
                    FontFace::PlexMonoRegular,
                    (11.0 * dp).round(),
                    alpha_scale(pal.link_primary, rk),
                );
                dl.draw_text(
                    &truncate_to_width(
                        &proj.description,
                        FontFace::PlexSansRegular,
                        (11.5 * dp).round(),
                        (row.w - 32.0 * dp).max(80.0),
                    ),
                    row.x + 16.0 * dp,
                    row.y + 56.0 * dp,
                    FontFace::PlexSansRegular,
                    (11.5 * dp).round(),
                    alpha_scale(pal.text_helper, rk),
                );
                hits.push((clip_rect(row, clip), UiAction::InstallHubProject(idx)));
            }
            y += hub_row_h;
        }
    }

    // ── Section 2: Local Flashable ZIP Packages (`/sdcard/Download`, expanded by default) ─
    y += (14.0 * dp).round();
    y = draw_installer_accordion_header(
        dl,
        app,
        Rect::new(x0 + g_slide * (vp.w * 0.65), y, cw, acc_h),
        s.installer_local_section,
        app.telemetry.downloads.len(),
        app.installer_local_expanded,
        InstallerSection::LocalPackages,
        pal,
        card_bg,
        g_fade,
        dp,
        clip,
        hits,
    );

    if app.installer_local_expanded {
        if app.telemetry.downloads.is_empty() {
            if g_fade > 0.01 {
                y = draw_inline_notice(
                    dl,
                    x0 + g_slide * (vp.w * 0.75 + 48.0 * dp),
                    y,
                    cw,
                    s.no_downloads,
                    alpha_scale(pal.support_warning, g_fade),
                    pal,
                    alpha_scale(card_bg, g_fade),
                    dp,
                    clip,
                );
            }
        } else {
            let row_h = (68.0 * dp).round();
            for (idx, item) in app.telemetry.downloads.iter().enumerate() {
                let rk_in =
                    stagger_progress(vt, idx.min(8) + 2, 0.04, 0.52, IbmCurve::ExpressiveEntrance);
                let (part_slide, part_fade) = part_curve(ss, idx.min(5) + 2);
                let rk = rk_in * part_fade;
                let part_dx =
                    if idx % 2 == 0 { -1.0 } else { 1.0 } * part_slide * (vp.w * 0.8 + 48.0 * dp);
                let row = Rect::new(x0 + part_dx, y + (1.0 - rk_in) * (12.0 * dp), cw, row_h);
                let pressed = app.pressed_action.as_ref() == Some(&UiAction::OpenZipPackage(idx));
                if rk > 0.01 && is_visible(row, clip) {
                    dl.fill_rect(
                        row,
                        alpha_scale(if pressed { pal.layer_hover } else { card_bg }, rk),
                    );
                    dl.fill_rect(
                        Rect::new(
                            row.x,
                            row.y + row.h - (1.0 * dp).max(1.0),
                            row.w,
                            (1.0 * dp).max(1.0),
                        ),
                        alpha_scale(pal.border_subtle, rk),
                    );
                    let isz = (18.0 * dp).round();
                    draw_icon(
                        dl,
                        CarbonIcon::Install,
                        row.x + 14.0 * dp,
                        row.y + ((row.h - isz) * 0.5).round(),
                        isz,
                        alpha_scale(pal.link_primary, rk),
                    );

                    let tag_w = (68.0 * dp).round();
                    let tag_h = (22.0 * dp).round();
                    draw_carbon_tag(
                        dl,
                        Rect::new(
                            row.x + row.w - tag_w - 14.0 * dp,
                            row.y + 12.0 * dp,
                            tag_w,
                            tag_h,
                        ),
                        "INSTALL",
                        alpha_scale(pal.interactive, rk),
                        alpha_scale(pal.text_on_color, rk),
                        dp,
                    );

                    let mb = item.size_bytes as f64 / 1_048_576.0;
                    let size_str = if mb >= 0.1 {
                        format!("{mb:.2} MB")
                    } else {
                        format!("{} KB", (item.size_bytes / 1024).max(1))
                    };
                    let sz_w =
                        measure_text(&size_str, FontFace::PlexMonoRegular, (11.0 * dp).round());
                    dl.draw_text(
                        &size_str,
                        row.x + row.w - sz_w - 14.0 * dp,
                        row.y + 42.0 * dp,
                        FontFace::PlexMonoRegular,
                        (11.0 * dp).round(),
                        alpha_scale(pal.text_secondary, rk),
                    );

                    let name_w = (row.w - tag_w - 72.0 * dp).max(80.0);
                    dl.draw_text(
                        &truncate_to_width(
                            &item.name,
                            FontFace::PlexSansMedium,
                            (14.0 * dp).round(),
                            name_w,
                        ),
                        row.x + 44.0 * dp,
                        row.y + 13.0 * dp,
                        FontFace::PlexSansMedium,
                        (14.0 * dp).round(),
                        alpha_scale(pal.text_primary, rk),
                    );
                    dl.draw_text(
                        &truncate_to_width(
                            &item.path,
                            FontFace::PlexMonoRegular,
                            (11.0 * dp).round(),
                            name_w,
                        ),
                        row.x + 44.0 * dp,
                        row.y + 39.0 * dp,
                        FontFace::PlexMonoRegular,
                        (11.0 * dp).round(),
                        alpha_scale(pal.text_helper, rk),
                    );
                    hits.push((clip_rect(row, clip), UiAction::OpenZipPackage(idx)));
                }
                y += row_h;
            }
        }
    }

    // ── Section 3: Built-in Interactive Package Templates (bottom, collapsible) ─
    let templates: [(PackageKind, &str, &str, Rgba); 3] = [
        (
            PackageKind::SystemlessModule,
            "Systemless Module Template",
            "Magisk / KernelSU / APatch · system.prop & interactive wizard",
            pal.interactive,
        ),
        (
            PackageKind::SystemMod,
            "System Mod Pack Template",
            "Selective audio/UI tweaks with checkboxes & radio profiles",
            ibm::CYAN_40,
        ),
        (
            PackageKind::CustomRom,
            "Custom ROM / OTA Template",
            "A/B inactive slot guard, GApps tier & clean-flash options",
            ibm::TEAL_40,
        ),
    ];

    y += (14.0 * dp).round();
    y = draw_installer_accordion_header(
        dl,
        app,
        Rect::new(x0 + g_slide * (vp.w * 0.65), y, cw, acc_h),
        s.installer_templates_section,
        templates.len(),
        app.installer_templates_expanded,
        InstallerSection::Templates,
        pal,
        card_bg,
        g_fade,
        dp,
        clip,
        hits,
    );

    if app.installer_templates_expanded {
        let gap = (4.0 * dp).round();
        let tpl_cols = if cw >= 620.0 * dp { 3 } else { 1 };
        let tpl_w = (cw - gap * (tpl_cols as f32 - 1.0)) / tpl_cols as f32;
        let tpl_h = (82.0 * dp).round();
        for (idx, (kind, title, desc, accent)) in templates.iter().enumerate() {
            let rk_in = stagger_progress(vt, idx + 5, 0.04, 0.50, IbmCurve::ExpressiveEntrance);
            let (part_slide, part_fade) = part_curve(ss, idx + 3);
            let rk = rk_in * part_fade;
            let col = idx % tpl_cols;
            let row_i = idx / tpl_cols;
            let part_dx =
                if idx % 2 == 0 { -1.0 } else { 1.0 } * part_slide * (vp.w * 0.8 + 48.0 * dp);
            let rect = Rect::new(
                x0 + col as f32 * (tpl_w + gap) + part_dx,
                y + row_i as f32 * (tpl_h + gap) + (1.0 - rk_in) * (12.0 * dp),
                tpl_w,
                tpl_h,
            );
            let pressed = app.pressed_action.as_ref() == Some(&UiAction::OpenTemplate(*kind));
            if rk > 0.01 && is_visible(rect, clip) {
                dl.fill_rect(
                    rect,
                    alpha_scale(if pressed { pal.layer_hover } else { card_bg }, rk),
                );
                dl.fill_rect(
                    Rect::new(rect.x, rect.y, (3.0 * dp).round(), rect.h),
                    alpha_scale(*accent, rk),
                );
                dl.fill_rect(
                    Rect::new(
                        rect.x,
                        rect.y + rect.h - (1.0 * dp).max(1.0),
                        rect.w,
                        (1.0 * dp).max(1.0),
                    ),
                    alpha_scale(pal.border_subtle, rk),
                );

                let badge_w = (76.0 * dp).round();
                let badge_h = (22.0 * dp).round();
                draw_carbon_tag(
                    dl,
                    Rect::new(
                        rect.x + rect.w - badge_w - 14.0 * dp,
                        rect.y + 14.0 * dp,
                        badge_w,
                        badge_h,
                    ),
                    kind.badge(),
                    alpha_scale(pal.tag_blue_bg, rk),
                    alpha_scale(pal.tag_blue_fg, rk),
                    dp,
                );

                let text_w = (rect.w - badge_w - 40.0 * dp).max(80.0);
                dl.draw_text(
                    &truncate_to_width(
                        title,
                        FontFace::PlexSansMedium,
                        (14.5 * dp).round(),
                        text_w,
                    ),
                    rect.x + 16.0 * dp,
                    rect.y + 14.0 * dp,
                    FontFace::PlexSansMedium,
                    (14.5 * dp).round(),
                    alpha_scale(pal.text_primary, rk),
                );
                dl.draw_text(
                    &truncate_to_width(
                        desc,
                        FontFace::PlexSansRegular,
                        (12.0 * dp).round(),
                        rect.w - 48.0 * dp,
                    ),
                    rect.x + 16.0 * dp,
                    rect.y + 42.0 * dp,
                    FontFace::PlexSansRegular,
                    (12.0 * dp).round(),
                    alpha_scale(pal.text_secondary, rk),
                );
                let isz = (16.0 * dp).round();
                draw_icon(
                    dl,
                    CarbonIcon::ArrowRight,
                    rect.x + rect.w - isz - 14.0 * dp,
                    rect.y + rect.h - isz - 12.0 * dp,
                    isz,
                    alpha_scale(pal.link_primary, rk),
                );
                hits.push((clip_rect(rect, clip), UiAction::OpenTemplate(*kind)));
            }
        }
        y += templates.len().div_ceil(tpl_cols) as f32 * (tpl_h + gap);
    }

    (y + 24.0 * dp + scroll_y) - vp.y
}

/// IBM Carbon Accordion section header bar (expand/collapse with subtle active bar, count pill, and chevron).
#[allow(clippy::too_many_arguments)]
fn draw_installer_accordion_header(
    dl: &mut DisplayList,
    app: &AuraApp,
    rect: Rect,
    title: &str,
    count: usize,
    expanded: bool,
    section: InstallerSection,
    pal: Palette,
    card_bg: Rgba,
    alpha: f32,
    dp: f32,
    clip: (f32, f32),
    hits: &mut Vec<(Rect, UiAction)>,
) -> f32 {
    if alpha > 0.01 && is_visible(rect, clip) {
        let action = UiAction::ToggleInstallerSection(section);
        let pressed = app.pressed_action.as_ref() == Some(&action);
        let bg = if pressed {
            pal.layer_hover
        } else if expanded {
            pal.layer_02.with_alpha(card_bg.a)
        } else {
            card_bg
        };
        dl.fill_rect(rect, alpha_scale(bg, alpha));
        let rule = (1.0 * dp).max(1.0);
        dl.fill_rect(
            Rect::new(rect.x, rect.y, rect.w, rule),
            alpha_scale(pal.border_subtle, alpha),
        );
        dl.fill_rect(
            Rect::new(rect.x, rect.y + rect.h - rule, rect.w, rule),
            alpha_scale(pal.border_subtle, alpha),
        );
        if expanded {
            dl.fill_rect(
                Rect::new(rect.x, rect.y, (3.0 * dp).round(), rect.h),
                alpha_scale(pal.interactive, alpha),
            );
        }

        let isz = (16.0 * dp).round();
        let chev_x = rect.x + rect.w - isz - (14.0 * dp).round();
        let chev_y = rect.y + ((rect.h - isz) * 0.5).round();
        draw_icon(
            dl,
            if expanded {
                CarbonIcon::ChevronUp
            } else {
                CarbonIcon::ChevronDown
            },
            chev_x,
            chev_y,
            isz,
            alpha_scale(
                if expanded {
                    pal.text_primary
                } else {
                    pal.text_secondary
                },
                alpha,
            ),
        );

        let count_str = count.to_string();
        let count_w = (measure_text(&count_str, FontFace::PlexMonoRegular, (10.5 * dp).round())
            + 12.0 * dp)
            .max(24.0 * dp)
            .round();
        let count_h = (20.0 * dp).round();

        let reserve_right = if section == InstallerSection::OnlineHub {
            (204.0 * dp).round()
        } else {
            (46.0 * dp).round()
        };
        let title_max_w = (rect.w - reserve_right - count_w - 28.0 * dp).max(80.0);
        let title_trunc = truncate_to_width(
            title,
            FontFace::PlexMonoRegular,
            (11.5 * dp).round(),
            title_max_w,
        );
        let title_w = measure_text(&title_trunc, FontFace::PlexMonoRegular, (11.5 * dp).round());
        let title_x = rect.x + (14.0 * dp).round();
        dl.draw_text(
            &title_trunc,
            title_x,
            rect.y + ((rect.h - 13.0 * dp) * 0.5).round(),
            FontFace::PlexMonoRegular,
            (11.5 * dp).round(),
            alpha_scale(
                if expanded {
                    pal.text_primary
                } else {
                    pal.text_secondary
                },
                alpha,
            ),
        );

        draw_carbon_tag(
            dl,
            Rect::new(
                title_x + title_w + (8.0 * dp).round(),
                rect.y + ((rect.h - count_h) * 0.5).round(),
                count_w,
                count_h,
            ),
            &count_str,
            alpha_scale(pal.layer_01, alpha),
            alpha_scale(pal.text_secondary, alpha),
            dp,
        );

        hits.push((clip_rect(rect, clip), action));
    }
    rect.y + rect.h
}

/// 4-Step IBM Carbon Multi-Step Installer Wizard (Pre-Flight -> Options -> Review -> Install).
#[allow(clippy::too_many_arguments)]
fn render_installer_wizard(
    dl: &mut DisplayList,
    app: &AuraApp,
    session: &InstallerSession,
    pal: Palette,
    scroll_y: f32,
    clip: (f32, f32),
    ss: f32,
    hits: &mut Vec<(Rect, UiAction)>,
) -> f32 {
    let m = app.metrics;
    let dp = m.dp;
    let pad = (16.0 * dp).round();
    let vp = m.content_viewport;
    let x0 = vp.x + pad;
    let cw = (vp.w - pad * 2.0).max(160.0);
    let (_, ss_alpha) = part_curve(ss, 0);
    if ss_alpha <= 0.01 {
        return 0.0;
    }
    let mut y = vp.y + pad - scroll_y;
    let card_bg = card_surface(pal, app);

    // 1. IBM Carbon 4-Step Progress Indicator Bar
    let steps = ["1 PREFLIGHT", "2 OPTIONS", "3 REVIEW", "4 INSTALL"];
    let cur_idx = session.step.index();
    let seg_gap = (2.0 * dp).max(1.0);
    let seg_w = (cw - seg_gap * 3.0) / 4.0;
    let seg_h = (36.0 * dp).round();
    for (i, label) in steps.iter().enumerate() {
        let r = Rect::new(x0 + i as f32 * (seg_w + seg_gap), y, seg_w, seg_h);
        if is_visible(r, clip) {
            let done = i < cur_idx || session.step == InstallerStep::Completed;
            let active = i == cur_idx && session.step != InstallerStep::Completed;
            dl.fill_rect(
                r,
                alpha_scale(if active { pal.layer_selected } else { card_bg }, ss_alpha),
            );
            let rail_col = if done {
                pal.support_success
            } else if active {
                pal.interactive
            } else {
                pal.border_subtle
            };
            dl.fill_rect(
                Rect::new(r.x, r.y, r.w, (3.0 * dp).round()),
                alpha_scale(rail_col, ss_alpha),
            );
            let fit = truncate_to_width(
                label,
                FontFace::PlexMonoRegular,
                (10.0 * dp).round(),
                r.w - 10.0 * dp,
            );
            let tw = measure_text(&fit, FontFace::PlexMonoRegular, (10.0 * dp).round());
            dl.draw_text(
                &fit,
                r.x + ((r.w - tw) * 0.5).max(4.0),
                r.y + 13.0 * dp,
                FontFace::PlexMonoRegular,
                (10.0 * dp).round(),
                alpha_scale(
                    if active || done {
                        pal.text_primary
                    } else {
                        pal.text_helper
                    },
                    ss_alpha,
                ),
            );
        }
    }
    y += seg_h + 12.0 * dp;

    // 2. Package Summary Header Card
    let hdr_h = (82.0 * dp).round();
    let hdr_rect = Rect::new(x0, y, cw, hdr_h);
    if is_visible(hdr_rect, clip) {
        dl.fill_rect(hdr_rect, alpha_scale(card_bg, ss_alpha));
        dl.fill_rect(
            Rect::new(hdr_rect.x, hdr_rect.y, (3.0 * dp).round(), hdr_rect.h),
            alpha_scale(pal.interactive, ss_alpha),
        );
        let badge_w = (76.0 * dp).round();
        let badge_h = (22.0 * dp).round();
        draw_carbon_tag(
            dl,
            Rect::new(
                hdr_rect.x + hdr_rect.w - badge_w - 14.0 * dp,
                hdr_rect.y + 14.0 * dp,
                badge_w,
                badge_h,
            ),
            session.manifest.package_kind.badge(),
            alpha_scale(pal.tag_blue_bg, ss_alpha),
            alpha_scale(pal.tag_blue_fg, ss_alpha),
            dp,
        );
        let title_w = (hdr_rect.w - badge_w - 36.0 * dp).max(80.0);
        dl.draw_text(
            &truncate_to_width(
                &session.manifest.name,
                FontFace::PlexSansMedium,
                (17.0 * dp).round(),
                title_w,
            ),
            hdr_rect.x + 16.0 * dp,
            hdr_rect.y + 12.0 * dp,
            FontFace::PlexSansMedium,
            (17.0 * dp).round(),
            alpha_scale(pal.text_primary, ss_alpha),
        );
        let meta = format!(
            "v{} · {} · {}",
            session.manifest.version,
            session.manifest.author,
            session
                .sha256_short
                .as_deref()
                .map_or("TEMPLATE".to_string(), |h| format!("SHA256:{h}"))
        );
        dl.draw_text(
            &truncate_to_width(
                &meta,
                FontFace::PlexMonoRegular,
                (11.0 * dp).round(),
                hdr_rect.w - 32.0 * dp,
            ),
            hdr_rect.x + 16.0 * dp,
            hdr_rect.y + 42.0 * dp,
            FontFace::PlexMonoRegular,
            (11.0 * dp).round(),
            alpha_scale(pal.link_primary, ss_alpha),
        );
        dl.draw_text(
            &truncate_to_width(
                &session.manifest.description,
                FontFace::PlexSansRegular,
                (11.5 * dp).round(),
                hdr_rect.w - 32.0 * dp,
            ),
            hdr_rect.x + 16.0 * dp,
            hdr_rect.y + 60.0 * dp,
            FontFace::PlexSansRegular,
            (11.5 * dp).round(),
            alpha_scale(pal.text_secondary, ss_alpha),
        );
    }
    y += hdr_h + 14.0 * dp;

    let btn_h = (48.0 * dp).round();
    let btn_gap = (8.0 * dp).round();
    let half_w = (cw - btn_gap) * 0.5;

    match session.step {
        InstallerStep::Preflight => {
            dl.draw_text(
                "PRE-FLIGHT COMPATIBILITY GUARD",
                x0,
                y,
                FontFace::PlexMonoRegular,
                (11.5 * dp).round(),
                alpha_scale(pal.text_helper, ss_alpha),
            );
            y += 20.0 * dp;

            let row_h = (56.0 * dp).round();
            for chk in &session.checks {
                let r = Rect::new(x0, y, cw, row_h);
                if is_visible(r, clip) {
                    dl.fill_rect(r, alpha_scale(card_bg, ss_alpha));
                    let (tbg, tfg) = match chk.status {
                        CheckStatus::Pass => (pal.tag_green_bg, pal.tag_green_fg),
                        CheckStatus::Warn => (pal.tag_blue_bg, pal.support_warning),
                        CheckStatus::Fail => (ibm::RED_60, ibm::WHITE),
                    };
                    let tag_w = (54.0 * dp).round();
                    let tag_h = (22.0 * dp).round();
                    draw_carbon_tag(
                        dl,
                        Rect::new(
                            r.x + r.w - tag_w - 14.0 * dp,
                            r.y + ((r.h - tag_h) * 0.5).round(),
                            tag_w,
                            tag_h,
                        ),
                        chk.status.tag(),
                        alpha_scale(tbg, ss_alpha),
                        alpha_scale(tfg, ss_alpha),
                        dp,
                    );
                    let tw = (r.w - tag_w - 36.0 * dp).max(80.0);
                    dl.draw_text(
                        &chk.label,
                        r.x + 14.0 * dp,
                        r.y + 10.0 * dp,
                        FontFace::PlexMonoRegular,
                        (10.5 * dp).round(),
                        alpha_scale(pal.text_helper, ss_alpha),
                    );
                    dl.draw_text(
                        &truncate_to_width(
                            &chk.detail,
                            FontFace::PlexSansRegular,
                            (13.0 * dp).round(),
                            tw,
                        ),
                        r.x + 14.0 * dp,
                        r.y + 28.0 * dp,
                        FontFace::PlexSansRegular,
                        (13.0 * dp).round(),
                        alpha_scale(pal.text_primary, ss_alpha),
                    );
                    dl.fill_rect(
                        Rect::new(
                            r.x,
                            r.y + r.h - (1.0 * dp).max(1.0),
                            r.w,
                            (1.0 * dp).max(1.0),
                        ),
                        alpha_scale(pal.border_subtle, ss_alpha),
                    );
                }
                y += row_h;
            }
            y += 14.0 * dp;

            // Dry-Run vs Live Install Mode Toggle Card
            let mode_h = (58.0 * dp).round();
            let mode_r = Rect::new(x0, y, cw, mode_h);
            if is_visible(mode_r, clip) {
                dl.fill_rect(mode_r, alpha_scale(pal.layer_selected, ss_alpha));
                dl.fill_rect(
                    Rect::new(mode_r.x, mode_r.y, (3.0 * dp).round(), mode_r.h),
                    alpha_scale(
                        if session.dry_run {
                            pal.support_info
                        } else {
                            pal.support_warning
                        },
                        ss_alpha,
                    ),
                );
                let mode_tag = if session.dry_run {
                    "DRY-RUN SAFE"
                } else {
                    "LIVE INSTALL"
                };
                let tag_w = (108.0 * dp).round();
                let tag_h = (24.0 * dp).round();
                draw_carbon_tag(
                    dl,
                    Rect::new(
                        mode_r.x + mode_r.w - tag_w - 14.0 * dp,
                        mode_r.y + ((mode_r.h - tag_h) * 0.5).round(),
                        tag_w,
                        tag_h,
                    ),
                    mode_tag,
                    alpha_scale(
                        if session.dry_run {
                            pal.tag_blue_bg
                        } else {
                            ibm::RED_60
                        },
                        ss_alpha,
                    ),
                    alpha_scale(
                        if session.dry_run {
                            pal.tag_blue_fg
                        } else {
                            ibm::WHITE
                        },
                        ss_alpha,
                    ),
                    dp,
                );
                dl.draw_text(
                    "EXECUTION MODE",
                    mode_r.x + 14.0 * dp,
                    mode_r.y + 10.0 * dp,
                    FontFace::PlexMonoRegular,
                    (10.5 * dp).round(),
                    alpha_scale(pal.text_helper, ss_alpha),
                );
                let hint = if session.source_zip.is_some() {
                    if session.dry_run {
                        "Tap to switch to Live Install (/data/adb/modules_update)"
                    } else {
                        "Live staging active — tap to switch back to Safe Dry-Run"
                    }
                } else {
                    "Template preview locked to Safe Dry-Run (0 bytes modified)"
                };
                dl.draw_text(
                    &truncate_to_width(
                        hint,
                        FontFace::PlexSansRegular,
                        (12.0 * dp).round(),
                        (mode_r.w - tag_w - 36.0 * dp).max(80.0),
                    ),
                    mode_r.x + 14.0 * dp,
                    mode_r.y + 30.0 * dp,
                    FontFace::PlexSansRegular,
                    (12.0 * dp).round(),
                    alpha_scale(pal.text_primary, ss_alpha),
                );
                if session.source_zip.is_some() {
                    hits.push((clip_rect(mode_r, clip), UiAction::InstallerToggleDryRun));
                }
            }
            y += mode_h + 18.0 * dp;

            draw_carbon_button(
                dl,
                app,
                Rect::new(x0, y, half_w, btn_h),
                "Close",
                CarbonIcon::Exit,
                alpha_scale(pal.button_secondary, ss_alpha),
                alpha_scale(pal.layer_hover, ss_alpha),
                alpha_scale(pal.text_on_color, ss_alpha),
                dp,
                clip,
                hits,
                UiAction::InstallerClose,
            );
            let can_continue = !session.has_blocking_failure() || session.dry_run;
            draw_carbon_button(
                dl,
                app,
                Rect::new(x0 + half_w + btn_gap, y, half_w, btn_h),
                if session.options.is_empty() {
                    "Review"
                } else {
                    "Configure"
                },
                CarbonIcon::ArrowRight,
                alpha_scale(
                    if can_continue {
                        pal.interactive
                    } else {
                        pal.layer_02
                    },
                    ss_alpha,
                ),
                alpha_scale(pal.interactive_hover, ss_alpha),
                alpha_scale(
                    if can_continue {
                        pal.text_on_color
                    } else {
                        pal.text_helper
                    },
                    ss_alpha,
                ),
                dp,
                clip,
                hits,
                UiAction::InstallerNext,
            );
            y += btn_h + 24.0 * dp;
        }
        InstallerStep::Configure => {
            dl.draw_text(
                "SELECT FEATURES & CONFIGURATION",
                x0,
                y,
                FontFace::PlexMonoRegular,
                (11.5 * dp).round(),
                alpha_scale(pal.text_helper, ss_alpha),
            );
            y += 20.0 * dp;

            let row_h = (74.0 * dp).round();
            for (idx, opt) in session.options.iter().enumerate() {
                let r = Rect::new(x0, y, cw, row_h);
                let pressed =
                    app.pressed_action.as_ref() == Some(&UiAction::InstallerToggleOption(idx));
                if is_visible(r, clip) {
                    let bg = if pressed {
                        pal.layer_hover
                    } else if opt.selected {
                        pal.layer_selected
                    } else {
                        card_bg
                    };
                    dl.fill_rect(r, alpha_scale(bg, ss_alpha));
                    if opt.selected {
                        dl.fill_rect(
                            Rect::new(r.x, r.y, (3.0 * dp).round(), r.h),
                            alpha_scale(pal.interactive, ss_alpha),
                        );
                    }
                    dl.fill_rect(
                        Rect::new(
                            r.x,
                            r.y + r.h - (1.0 * dp).max(1.0),
                            r.w,
                            (1.0 * dp).max(1.0),
                        ),
                        alpha_scale(pal.border_subtle, ss_alpha),
                    );

                    // Crisp IBM Carbon Checkbox (0px square) or Radio indicator
                    let ctl_sz = (18.0 * dp).round();
                    let cx = r.x + 16.0 * dp;
                    let cy = r.y + ((r.h - ctl_sz) * 0.5).round();
                    if opt.radio_group.is_some() {
                        let rad = ctl_sz * 0.5;
                        dl.stroke_circle(
                            cx + rad,
                            cy + rad,
                            rad,
                            (1.8 * dp).max(1.4),
                            alpha_scale(
                                if opt.selected {
                                    pal.interactive
                                } else {
                                    pal.border_strong
                                },
                                ss_alpha,
                            ),
                        );
                        if opt.selected {
                            dl.fill_circle(
                                cx + rad,
                                cy + rad,
                                rad * 0.52,
                                alpha_scale(pal.interactive, ss_alpha),
                            );
                        }
                    } else {
                        let box_r = Rect::new(cx, cy, ctl_sz, ctl_sz);
                        if opt.selected {
                            dl.fill_rect(box_r, alpha_scale(pal.interactive, ss_alpha));
                            draw_icon(
                                dl,
                                CarbonIcon::Checkmark,
                                box_r.x + 2.0 * dp,
                                box_r.y + 2.0 * dp,
                                ctl_sz - 4.0 * dp,
                                alpha_scale(pal.text_on_color, ss_alpha),
                            );
                        } else {
                            dl.stroke_rect(
                                box_r,
                                (1.6 * dp).max(1.2),
                                alpha_scale(pal.border_strong, ss_alpha),
                            );
                        }
                    }

                    let tx = cx + ctl_sz + 14.0 * dp;
                    let badge_space = if opt.badge.is_some() {
                        76.0 * dp
                    } else {
                        14.0 * dp
                    };
                    let text_w = (r.w - (tx - r.x) - badge_space - 12.0 * dp).max(80.0);
                    if let Some(badge) = &opt.badge {
                        let bw = (68.0 * dp).round();
                        let bh = (20.0 * dp).round();
                        draw_carbon_tag(
                            dl,
                            Rect::new(r.x + r.w - bw - 12.0 * dp, r.y + 12.0 * dp, bw, bh),
                            badge,
                            alpha_scale(pal.tag_gray_bg, ss_alpha),
                            alpha_scale(pal.tag_gray_fg, ss_alpha),
                            dp,
                        );
                    }
                    dl.draw_text(
                        &truncate_to_width(
                            &opt.title,
                            FontFace::PlexSansMedium,
                            (14.0 * dp).round(),
                            text_w,
                        ),
                        tx,
                        r.y + 12.0 * dp,
                        FontFace::PlexSansMedium,
                        (14.0 * dp).round(),
                        alpha_scale(pal.text_primary, ss_alpha),
                    );
                    let sub_line = if let Some(prop) = &opt.prop_override {
                        format!("{} · {prop}", opt.subtitle)
                    } else {
                        opt.subtitle.clone()
                    };
                    dl.draw_text(
                        &truncate_to_width(
                            &sub_line,
                            FontFace::PlexMonoRegular,
                            (11.0 * dp).round(),
                            (r.w - (tx - r.x) - 16.0 * dp).max(80.0),
                        ),
                        tx,
                        r.y + 39.0 * dp,
                        FontFace::PlexMonoRegular,
                        (11.0 * dp).round(),
                        alpha_scale(pal.text_secondary, ss_alpha),
                    );
                    hits.push((clip_rect(r, clip), UiAction::InstallerToggleOption(idx)));
                }
                y += row_h;
            }
            y += 18.0 * dp;

            draw_carbon_button(
                dl,
                app,
                Rect::new(x0, y, half_w, btn_h),
                "Back",
                CarbonIcon::ArrowRight,
                alpha_scale(pal.button_secondary, ss_alpha),
                alpha_scale(pal.layer_hover, ss_alpha),
                alpha_scale(pal.text_on_color, ss_alpha),
                dp,
                clip,
                hits,
                UiAction::InstallerBack,
            );
            draw_carbon_button(
                dl,
                app,
                Rect::new(x0 + half_w + btn_gap, y, half_w, btn_h),
                "Review",
                CarbonIcon::ArrowRight,
                alpha_scale(pal.interactive, ss_alpha),
                alpha_scale(pal.interactive_hover, ss_alpha),
                alpha_scale(pal.text_on_color, ss_alpha),
                dp,
                clip,
                hits,
                UiAction::InstallerNext,
            );
            y += btn_h + 24.0 * dp;
        }
        InstallerStep::Review => {
            dl.draw_text(
                "INSTALLATION SUMMARY",
                x0,
                y,
                FontFace::PlexMonoRegular,
                (11.5 * dp).round(),
                alpha_scale(pal.text_helper, ss_alpha),
            );
            y += 20.0 * dp;

            let selected = session.selected_options();
            let props = session.selected_prop_overrides();
            let target_dest = if session.manifest.package_kind == PackageKind::CustomRom {
                format!("Inactive A/B Slot {}", session.target_slot(&app.telemetry))
            } else {
                format!("/data/adb/modules_update/{}", session.manifest.id)
            };
            let card_h = (128.0 * dp + (props.len().min(4) as f32) * 20.0 * dp).round();
            let sum_r = Rect::new(x0, y, cw, card_h);
            if is_visible(sum_r, clip) {
                dl.fill_rect(sum_r, alpha_scale(card_bg, ss_alpha));
                dl.fill_rect(
                    Rect::new(sum_r.x, sum_r.y, (3.0 * dp).round(), sum_r.h),
                    alpha_scale(pal.interactive, ss_alpha),
                );
                let mut ly = sum_r.y + 14.0 * dp;
                let rows = [
                    (
                        "MODE",
                        if session.dry_run {
                            "Safe Dry-Run (verification only, 0 bytes written)".to_string()
                        } else {
                            "Live Atomic Staging (applies cleanly on reboot)".to_string()
                        },
                    ),
                    ("TARGET", target_dest),
                    (
                        "OPTIONS",
                        format!(
                            "{} of {} items selected",
                            selected.len(),
                            session.options.len()
                        ),
                    ),
                ];
                for (k, v) in rows {
                    dl.draw_text(
                        k,
                        sum_r.x + 14.0 * dp,
                        ly,
                        FontFace::PlexMonoRegular,
                        (10.5 * dp).round(),
                        alpha_scale(pal.text_helper, ss_alpha),
                    );
                    dl.draw_text(
                        &truncate_to_width(
                            &v,
                            FontFace::PlexSansMedium,
                            (12.5 * dp).round(),
                            sum_r.w - 110.0 * dp,
                        ),
                        sum_r.x + 92.0 * dp,
                        ly - 1.0 * dp,
                        FontFace::PlexSansMedium,
                        (12.5 * dp).round(),
                        alpha_scale(pal.text_primary, ss_alpha),
                    );
                    ly += 28.0 * dp;
                }
                if !props.is_empty() {
                    ly += 4.0 * dp;
                    for p in props.iter().take(4) {
                        dl.draw_text(
                            &truncate_to_width(
                                &format!("+ {p}"),
                                FontFace::PlexMonoRegular,
                                (11.0 * dp).round(),
                                sum_r.w - 28.0 * dp,
                            ),
                            sum_r.x + 14.0 * dp,
                            ly,
                            FontFace::PlexMonoRegular,
                            (11.0 * dp).round(),
                            alpha_scale(pal.link_primary, ss_alpha),
                        );
                        ly += 20.0 * dp;
                    }
                }
            }
            y += card_h + 18.0 * dp;

            draw_carbon_button(
                dl,
                app,
                Rect::new(x0, y, half_w, btn_h),
                "Back",
                CarbonIcon::ArrowRight,
                alpha_scale(pal.button_secondary, ss_alpha),
                alpha_scale(pal.layer_hover, ss_alpha),
                alpha_scale(pal.text_on_color, ss_alpha),
                dp,
                clip,
                hits,
                UiAction::InstallerBack,
            );
            draw_carbon_button(
                dl,
                app,
                Rect::new(x0 + half_w + btn_gap, y, half_w, btn_h),
                if session.dry_run {
                    "Run Dry-Run"
                } else {
                    "Install Now"
                },
                CarbonIcon::Install,
                alpha_scale(pal.interactive, ss_alpha),
                alpha_scale(pal.interactive_hover, ss_alpha),
                alpha_scale(pal.text_on_color, ss_alpha),
                dp,
                clip,
                hits,
                UiAction::InstallerStart,
            );
            y += btn_h + 24.0 * dp;
        }
        InstallerStep::Executing | InstallerStep::Completed => {
            let status_col = if session.step == InstallerStep::Completed {
                if session.succeeded {
                    pal.support_success
                } else {
                    ibm::RED_50
                }
            } else {
                pal.interactive
            };
            let prog_h = (64.0 * dp).round();
            let prog_r = Rect::new(x0, y, cw, prog_h);
            if is_visible(prog_r, clip) {
                dl.fill_rect(prog_r, alpha_scale(card_bg, ss_alpha));
                let pct = (session.progress * 100.0).round() as u32;
                let lbl = if session.step == InstallerStep::Completed {
                    if session.succeeded {
                        "INSTALLATION COMPLETE".to_string()
                    } else {
                        "INSTALLATION HALTED BY SAFETY GUARD".to_string()
                    }
                } else {
                    format!("INSTALLING · {pct}%")
                };
                dl.draw_text(
                    &lbl,
                    prog_r.x + 14.0 * dp,
                    prog_r.y + 13.0 * dp,
                    FontFace::PlexMonoRegular,
                    (11.5 * dp).round(),
                    alpha_scale(status_col, ss_alpha),
                );
                let pct_s = format!("{pct}%");
                let pw = measure_text(&pct_s, FontFace::PlexMonoRegular, (11.5 * dp).round());
                dl.draw_text(
                    &pct_s,
                    prog_r.x + prog_r.w - pw - 14.0 * dp,
                    prog_r.y + 13.0 * dp,
                    FontFace::PlexMonoRegular,
                    (11.5 * dp).round(),
                    alpha_scale(pal.text_primary, ss_alpha),
                );
                let track = Rect::new(
                    prog_r.x + 14.0 * dp,
                    prog_r.y + 40.0 * dp,
                    prog_r.w - 28.0 * dp,
                    (8.0 * dp).round(),
                );
                dl.fill_rect(track, alpha_scale(pal.layer_02, ss_alpha));
                dl.fill_rect(
                    Rect::new(
                        track.x,
                        track.y,
                        track.w * session.progress.clamp(0.0, 1.0),
                        track.h,
                    ),
                    alpha_scale(status_col, ss_alpha),
                );
            }
            y += prog_h + 12.0 * dp;

            // IBM Carbon Terminal Log Console (`IBM Plex Mono`)
            let line_h = (20.0 * dp).round();
            let visible_logs = session.logs.len().clamp(6, 14);
            let term_h = (24.0 * dp + visible_logs as f32 * line_h).round();
            let term_r = Rect::new(x0, y, cw, term_h);
            if is_visible(term_r, clip) {
                dl.fill_rect(term_r, alpha_scale(ibm::GRAY_100, ss_alpha));
                dl.stroke_rect(
                    term_r,
                    (1.0 * dp).max(1.0),
                    alpha_scale(pal.border_subtle, ss_alpha),
                );
                let start_idx = session.logs.len().saturating_sub(14);
                let mut ly = term_r.y + 12.0 * dp;
                for line in &session.logs[start_idx..] {
                    let col = if line.starts_with("[OK]") {
                        ibm::GREEN_40
                    } else if line.starts_with("[ERR]") || line.starts_with("[GUARD]") {
                        ibm::RED_50
                    } else if line.starts_with("[SAFE]") {
                        ibm::YELLOW_30
                    } else if line.trim_start().starts_with('+') {
                        ibm::CYAN_40
                    } else {
                        ibm::GRAY_20
                    };
                    dl.draw_text(
                        &truncate_to_width(
                            line,
                            FontFace::PlexMonoRegular,
                            (11.0 * dp).round(),
                            term_r.w - 24.0 * dp,
                        ),
                        term_r.x + 12.0 * dp,
                        ly,
                        FontFace::PlexMonoRegular,
                        (11.0 * dp).round(),
                        alpha_scale(col, ss_alpha),
                    );
                    ly += line_h;
                }
            }
            y += term_h + 18.0 * dp;

            if session.step == InstallerStep::Completed {
                draw_carbon_button(
                    dl,
                    app,
                    Rect::new(x0, y, cw.min(280.0 * dp), btn_h),
                    "Done",
                    CarbonIcon::Checkmark,
                    alpha_scale(pal.interactive, ss_alpha),
                    alpha_scale(pal.interactive_hover, ss_alpha),
                    alpha_scale(pal.text_on_color, ss_alpha),
                    dp,
                    clip,
                    hits,
                    UiAction::InstallerClose,
                );
                y += btn_h + 24.0 * dp;
            }
        }
    }

    (y + scroll_y) - vp.y
}

fn render_system(
    dl: &mut DisplayList,
    app: &AuraApp,
    pal: Palette,
    scroll_y: f32,
    clip: (f32, f32),
    ss: f32,
    hits: &mut Vec<(Rect, UiAction)>,
) -> f32 {
    let m = app.metrics;
    let dp = m.dp;
    let pad = (16.0 * dp).round();
    let vp = m.content_viewport;
    let x0 = vp.x + pad;
    let cw = (vp.w - pad * 2.0).max(160.0);
    let vt = app.view_transition.raw_progress();
    let hdr_k = stagger_progress(vt, 0, 0.0, 0.55, IbmCurve::ExpressiveEntrance);
    let (s_slide, ss_alpha) = part_curve(ss, 1);
    let part_l = -s_slide * (vp.w * 0.78 + 48.0 * dp);
    let part_r = s_slide * (vp.w * 0.78 + 48.0 * dp);
    let mut y = vp.y + pad - scroll_y;
    let s = app.strings();
    let card_bg = card_surface(pal, app);

    y = draw_page_header(
        dl,
        x0 + (1.0 - hdr_k) * app.tab_direction * (14.0 * dp),
        y - ss * (110.0 * dp),
        cw,
        "IBM DESIGN LANGUAGE",
        s.system_title,
        s.system_sub,
        pal,
        dp,
        hdr_k * ss_alpha,
    );

    // 1. Official 4 IBM Carbon Themes (`Gray 100`, `Gray 90`, `Gray 10`, `White`)
    dl.draw_text(
        &s.theme_section.to_uppercase(),
        x0 + part_l,
        y,
        FontFace::PlexMonoRegular,
        (11.5 * dp).round(),
        alpha_scale(pal.text_helper, ss_alpha),
    );
    y += 22.0 * dp;

    let t_cols = if cw >= 520.0 * dp { 4 } else { 2 };
    let gap = (4.0 * dp).round();
    let tw = (cw - gap * (t_cols as f32 - 1.0)) / t_cols as f32;
    let th = (76.0 * dp).round();
    for (idx, theme) in ThemeId::ALL.iter().enumerate() {
        let tk_in = stagger_progress(vt, idx + 1, 0.045, 0.52, IbmCurve::ExpressiveEntrance);
        let tk = tk_in * ss_alpha;
        let col = idx % t_cols;
        let side_dx = if col * 2 < t_cols { part_l } else { part_r };
        let r = Rect::new(
            x0 + col as f32 * (tw + gap) + side_dx,
            y + (idx / t_cols) as f32 * (th + gap) + (1.0 - tk_in) * (12.0 * dp),
            tw,
            th,
        );
        let active = app.theme == *theme;
        let pressed = app.pressed_action.as_ref() == Some(&UiAction::SetTheme(*theme));
        if tk > 0.01 && is_visible(r, clip) {
            let tp = theme.palette();
            let bg = if pressed { pal.layer_hover } else { card_bg };
            dl.fill_rect(r, alpha_scale(bg, tk));
            if active {
                dl.fill_rect(
                    Rect::new(r.x, r.y, r.w, (3.0 * dp).round()),
                    alpha_scale(pal.interactive, tk),
                );
            }
            let sw = (16.0 * dp).round();
            let sy = r.y + 14.0 * dp;
            dl.fill_rect(
                Rect::new(r.x + 14.0 * dp, sy, sw, sw),
                alpha_scale(tp.background, tk),
            );
            dl.fill_rect(
                Rect::new(r.x + 14.0 * dp + sw, sy, sw, sw),
                alpha_scale(tp.layer_01, tk),
            );
            dl.fill_rect(
                Rect::new(r.x + 14.0 * dp + sw * 2.0, sy, sw, sw),
                alpha_scale(tp.interactive, tk),
            );

            dl.draw_text(
                theme.label(),
                r.x + 14.0 * dp,
                r.y + 40.0 * dp,
                if active {
                    FontFace::PlexSansMedium
                } else {
                    FontFace::PlexSansRegular
                },
                (14.0 * dp).round(),
                alpha_scale(pal.text_primary, tk),
            );
            dl.draw_text(
                theme.code(),
                r.x + r.w - 48.0 * dp,
                r.y + 14.0 * dp,
                FontFace::PlexMonoRegular,
                (11.0 * dp).round(),
                alpha_scale(
                    if active {
                        pal.link_primary
                    } else {
                        pal.text_helper
                    },
                    tk,
                ),
            );
            hits.push((clip_rect(r, clip), UiAction::SetTheme(*theme)));
        }
    }
    y += ThemeId::ALL.len().div_ceil(t_cols) as f32 * (th + gap) + 20.0 * dp;

    // 2. IBM Kinetic Canvas Controls (`Dynamic 120Hz` / `Static Carbon` + Fullscreen Showcase)
    dl.draw_text(
        &s.kinetic_section.to_uppercase(),
        x0 + part_l,
        y,
        FontFace::PlexMonoRegular,
        (11.5 * dp).round(),
        alpha_scale(pal.text_helper, ss_alpha),
    );
    y += 22.0 * dp;

    let rh = (48.0 * dp).round();
    let kw = (cw - gap * 2.0) / 3.0;
    for (idx, (en, lbl)) in [(true, s.kinetic_dynamic), (false, s.kinetic_minimal)]
        .iter()
        .enumerate()
    {
        let side_dx = if idx == 0 { part_l } else { part_r };
        let r = Rect::new(x0 + idx as f32 * (kw + gap) + side_dx, y, kw, rh);
        let active = app.kinetic.enabled == *en;
        if ss_alpha > 0.01 && is_visible(r, clip) {
            dl.fill_rect(
                r,
                alpha_scale(if active { pal.interactive } else { card_bg }, ss_alpha),
            );
            let fit = truncate_to_width(
                lbl,
                FontFace::PlexSansMedium,
                (12.5 * dp).round(),
                r.w - 16.0 * dp,
            );
            let lw = measure_text(&fit, FontFace::PlexSansMedium, (12.5 * dp).round());
            dl.draw_text(
                &fit,
                r.x + ((r.w - lw) * 0.5).round(),
                r.y + 15.0 * dp,
                FontFace::PlexSansMedium,
                (12.5 * dp).round(),
                alpha_scale(
                    if active {
                        pal.text_on_color
                    } else {
                        pal.text_primary
                    },
                    ss_alpha,
                ),
            );
            hits.push((clip_rect(r, clip), UiAction::SetKineticBg(*en)));
        }
    }
    let show_rect = Rect::new(x0 + 2.0 * (kw + gap) + part_r, y, kw, rh);
    if ss_alpha > 0.01 {
        draw_carbon_button(
            dl,
            app,
            show_rect,
            s.open_showcase,
            CarbonIcon::Orbit,
            alpha_scale(pal.button_secondary, ss_alpha),
            alpha_scale(pal.layer_hover, ss_alpha),
            alpha_scale(pal.text_on_color, ss_alpha),
            dp,
            clip,
            hits,
            UiAction::ToggleShowcase,
        );
    }
    y += rh + 20.0 * dp;

    // 2b. IBM Kinetic Screensaver (Toggle ON/OFF + Preview + Timeout 15s / 30s / 60s / 2m)
    dl.draw_text(
        &s.screensaver_section.to_uppercase(),
        x0 + part_r,
        y,
        FontFace::PlexMonoRegular,
        (11.5 * dp).round(),
        alpha_scale(pal.text_helper, ss_alpha),
    );
    y += 22.0 * dp;

    for (idx, (en, lbl)) in [(true, s.screensaver_on), (false, s.screensaver_off)]
        .iter()
        .enumerate()
    {
        let r = Rect::new(
            x0 + idx as f32 * (kw + gap) + if idx == 0 { part_l } else { part_r },
            y,
            kw,
            rh,
        );
        let active = app.screensaver_enabled == *en;
        if is_visible(r, clip) {
            dl.fill_rect(
                r,
                alpha_scale(if active { pal.interactive } else { card_bg }, ss_alpha),
            );
            let fit = truncate_to_width(
                lbl,
                FontFace::PlexSansMedium,
                (12.5 * dp).round(),
                r.w - 14.0 * dp,
            );
            let lw = measure_text(&fit, FontFace::PlexSansMedium, (12.5 * dp).round());
            dl.draw_text(
                &fit,
                r.x + ((r.w - lw) * 0.5).round(),
                r.y + 15.0 * dp,
                FontFace::PlexSansMedium,
                (12.5 * dp).round(),
                alpha_scale(
                    if active {
                        pal.text_on_color
                    } else {
                        pal.text_primary
                    },
                    ss_alpha,
                ),
            );
            hits.push((clip_rect(r, clip), UiAction::SetScreensaverEnabled(*en)));
        }
    }
    let prev_rect = Rect::new(x0 + 2.0 * (kw + gap) + part_r, y, kw, rh);
    draw_carbon_button(
        dl,
        app,
        prev_rect,
        s.screensaver_preview,
        CarbonIcon::ArrowRight,
        alpha_scale(pal.button_secondary, ss_alpha),
        pal.layer_hover,
        alpha_scale(pal.text_on_color, ss_alpha),
        dp,
        clip,
        hits,
        UiAction::PreviewScreensaver,
    );
    y += rh + gap;

    let timeouts = [
        (15.0f32, "15s"),
        (30.0, "30s"),
        (60.0, "60s"),
        (120.0, "2m"),
    ];
    let tow = (cw - gap * 3.0) / 4.0;
    for (idx, (sec, lbl)) in timeouts.iter().enumerate() {
        let side_dx = if idx < 2 { part_l } else { part_r };
        let r = Rect::new(
            x0 + idx as f32 * (tow + gap) + side_dx,
            y,
            tow,
            (42.0 * dp).round(),
        );
        let active = (app.screensaver_timeout_sec - *sec).abs() < 1.0;
        if is_visible(r, clip) {
            let bg = if active && app.screensaver_enabled {
                pal.interactive
            } else {
                card_bg
            };
            dl.fill_rect(r, alpha_scale(bg, ss_alpha));
            let lw = measure_text(lbl, FontFace::PlexMonoRegular, (13.0 * dp).round());
            dl.draw_text(
                lbl,
                r.x + ((r.w - lw) * 0.5).round(),
                r.y + 13.0 * dp,
                FontFace::PlexMonoRegular,
                (13.0 * dp).round(),
                alpha_scale(
                    if active && app.screensaver_enabled {
                        pal.text_on_color
                    } else {
                        pal.text_primary
                    },
                    ss_alpha,
                ),
            );
            hits.push((clip_rect(r, clip), UiAction::SetScreensaverTimeout(*sec)));
        }
    }
    y += (42.0 * dp).round() + 20.0 * dp;

    // 2c. IBM Sonic Brand Audio — Master + Per-Category Android-style Toggles
    dl.draw_text(
        &s.audio_section.to_uppercase(),
        x0 + part_l,
        y,
        FontFace::PlexMonoRegular,
        (11.5 * dp).round(),
        alpha_scale(pal.text_helper, ss_alpha),
    );
    y += 22.0 * dp;

    let master_r = Rect::new(x0 + part_l, y, cw, rh);
    let master_on = app.audio.master_enabled;
    if is_visible(master_r, clip) {
        dl.fill_rect(
            master_r,
            alpha_scale(
                if master_on {
                    pal.layer_selected
                } else {
                    card_bg
                },
                ss_alpha,
            ),
        );
        if master_on {
            dl.fill_rect(
                Rect::new(master_r.x, master_r.y, (3.0 * dp).round(), master_r.h),
                alpha_scale(pal.interactive, ss_alpha),
            );
        }
        dl.draw_text(
            s.audio_master,
            master_r.x + 16.0 * dp,
            master_r.y + 15.0 * dp,
            FontFace::PlexSansMedium,
            (14.0 * dp).round(),
            alpha_scale(pal.text_primary, ss_alpha),
        );
        let tag_w = (54.0 * dp).round();
        let tag_h = (22.0 * dp).round();
        draw_carbon_tag(
            dl,
            Rect::new(
                master_r.x + master_r.w - tag_w - 14.0 * dp,
                master_r.y + ((master_r.h - tag_h) * 0.5).round(),
                tag_w,
                tag_h,
            ),
            if master_on { "ON" } else { "OFF" },
            alpha_scale(
                if master_on {
                    pal.tag_green_bg
                } else {
                    pal.tag_gray_bg
                },
                ss_alpha,
            ),
            alpha_scale(
                if master_on {
                    pal.tag_green_fg
                } else {
                    pal.tag_gray_fg
                },
                ss_alpha,
            ),
            dp,
        );
        hits.push((
            clip_rect(master_r, clip),
            UiAction::ToggleSoundCategory(SoundCategory::Master),
        ));
    }
    y += rh + gap;

    let audio_cats = [
        (SoundCategory::Splash, s.audio_splash),
        (SoundCategory::Touch, s.audio_touch),
        (SoundCategory::Transitions, s.audio_transitions),
        (SoundCategory::Screensaver, s.audio_screensaver),
    ];
    let acw = (cw - gap) * 0.5;
    let ach = (48.0 * dp).round();
    for (idx, (cat, lbl)) in audio_cats.iter().enumerate() {
        let col = idx % 2;
        let row = idx / 2;
        let side_dx = if col == 0 { part_l } else { part_r };
        let r = Rect::new(
            x0 + col as f32 * (acw + gap) + side_dx,
            y + row as f32 * (ach + gap),
            acw,
            ach,
        );
        let cat_on = app.audio.is_category_enabled(*cat);
        let eff_on = master_on && cat_on;
        if is_visible(r, clip) {
            dl.fill_rect(
                r,
                alpha_scale(if eff_on { pal.layer_selected } else { card_bg }, ss_alpha),
            );
            if eff_on {
                dl.fill_rect(
                    Rect::new(r.x, r.y, (3.0 * dp).round(), r.h),
                    alpha_scale(pal.interactive, ss_alpha),
                );
            }
            let tag_w = (44.0 * dp).round();
            let tag_h = (20.0 * dp).round();
            let fit = truncate_to_width(
                lbl,
                FontFace::PlexSansRegular,
                (13.0 * dp).round(),
                (r.w - tag_w - 30.0 * dp).max(40.0),
            );
            dl.draw_text(
                &fit,
                r.x + 14.0 * dp,
                r.y + 15.0 * dp,
                if eff_on {
                    FontFace::PlexSansMedium
                } else {
                    FontFace::PlexSansRegular
                },
                (13.0 * dp).round(),
                alpha_scale(
                    if master_on {
                        pal.text_primary
                    } else {
                        pal.text_helper
                    },
                    ss_alpha,
                ),
            );
            draw_carbon_tag(
                dl,
                Rect::new(
                    r.x + r.w - tag_w - 10.0 * dp,
                    r.y + ((r.h - tag_h) * 0.5).round(),
                    tag_w,
                    tag_h,
                ),
                if cat_on { "ON" } else { "OFF" },
                alpha_scale(
                    if eff_on {
                        pal.tag_green_bg
                    } else {
                        pal.tag_gray_bg
                    },
                    ss_alpha,
                ),
                alpha_scale(
                    if eff_on {
                        pal.tag_green_fg
                    } else {
                        pal.tag_gray_fg
                    },
                    ss_alpha,
                ),
                dp,
            );
            hits.push((clip_rect(r, clip), UiAction::ToggleSoundCategory(*cat)));
        }
    }
    y += 2.0 * (ach + gap) + 18.0 * dp;

    // 2f. IBM Tactile Haptics & Vibration (Master + 3-level IBM strength + granular categories)
    dl.draw_text(
        &s.haptics_section.to_uppercase(),
        x0 + part_l,
        y,
        FontFace::PlexMonoRegular,
        (11.5 * dp).round(),
        alpha_scale(pal.text_helper, ss_alpha),
    );
    y += 22.0 * dp;

    let h_master_r = Rect::new(x0 + part_l, y, cw, rh);
    let h_master_on = app.haptics.master_enabled;
    if is_visible(h_master_r, clip) {
        dl.fill_rect(
            h_master_r,
            alpha_scale(
                if h_master_on {
                    pal.layer_selected
                } else {
                    card_bg
                },
                ss_alpha,
            ),
        );
        if h_master_on {
            dl.fill_rect(
                Rect::new(h_master_r.x, h_master_r.y, (3.0 * dp).round(), h_master_r.h),
                alpha_scale(pal.interactive, ss_alpha),
            );
        }
        dl.draw_text(
            s.haptics_master,
            h_master_r.x + 16.0 * dp,
            h_master_r.y + 15.0 * dp,
            FontFace::PlexSansMedium,
            (14.0 * dp).round(),
            alpha_scale(pal.text_primary, ss_alpha),
        );
        let tag_w = (54.0 * dp).round();
        let tag_h = (22.0 * dp).round();
        draw_carbon_tag(
            dl,
            Rect::new(
                h_master_r.x + h_master_r.w - tag_w - 14.0 * dp,
                h_master_r.y + ((h_master_r.h - tag_h) * 0.5).round(),
                tag_w,
                tag_h,
            ),
            if h_master_on { "ON" } else { "OFF" },
            alpha_scale(
                if h_master_on {
                    pal.tag_green_bg
                } else {
                    pal.tag_gray_bg
                },
                ss_alpha,
            ),
            alpha_scale(
                if h_master_on {
                    pal.tag_green_fg
                } else {
                    pal.tag_gray_fg
                },
                ss_alpha,
            ),
            dp,
        );
        hits.push((
            clip_rect(h_master_r, clip),
            UiAction::ToggleHapticCategory(HapticCategory::Master),
        ));
    }
    y += rh + gap;

    let h_strengths = [
        (HapticStrength::Subtle, s.haptics_subtle),
        (HapticStrength::Balanced, s.haptics_balanced),
        (HapticStrength::Strong, s.haptics_strong),
    ];
    let hsw = (cw - gap * 2.0) / 3.0;
    let hsh = (44.0 * dp).round();
    for (idx, (strength, lbl)) in h_strengths.iter().enumerate() {
        let side_dx = if idx == 0 {
            part_l
        } else if idx == 2 {
            part_r
        } else {
            0.0
        };
        let r = Rect::new(x0 + idx as f32 * (hsw + gap) + side_dx, y, hsw, hsh);
        let active = h_master_on && app.haptics.strength == *strength;
        if is_visible(r, clip) {
            dl.fill_rect(
                r,
                alpha_scale(if active { pal.interactive } else { card_bg }, ss_alpha),
            );
            let fit = truncate_to_width(
                lbl,
                FontFace::PlexSansMedium,
                (13.0 * dp).round(),
                (r.w - 16.0 * dp).max(36.0),
            );
            dl.draw_text(
                &fit,
                r.x + 12.0 * dp,
                r.y + 13.0 * dp,
                if active {
                    FontFace::PlexSansMedium
                } else {
                    FontFace::PlexSansRegular
                },
                (13.0 * dp).round(),
                alpha_scale(
                    if active {
                        pal.text_on_color
                    } else if h_master_on {
                        pal.text_primary
                    } else {
                        pal.text_helper
                    },
                    ss_alpha,
                ),
            );
            hits.push((clip_rect(r, clip), UiAction::SetHapticStrength(*strength)));
        }
    }
    y += hsh + gap;

    let haptic_cats = [
        (HapticCategory::Touch, s.haptics_touch),
        (HapticCategory::Confirm, s.haptics_confirm),
        (HapticCategory::Screensaver, s.haptics_screensaver),
    ];
    let hcw = (cw - gap * 2.0) / 3.0;
    for (idx, (cat, lbl)) in haptic_cats.iter().enumerate() {
        let side_dx = if idx == 0 {
            part_l
        } else if idx == 2 {
            part_r
        } else {
            0.0
        };
        let r = Rect::new(x0 + idx as f32 * (hcw + gap) + side_dx, y, hcw, ach);
        let cat_on = app.haptics.is_category_enabled(*cat);
        let eff_on = h_master_on && cat_on;
        if is_visible(r, clip) {
            dl.fill_rect(
                r,
                alpha_scale(if eff_on { pal.layer_selected } else { card_bg }, ss_alpha),
            );
            if eff_on {
                dl.fill_rect(
                    Rect::new(r.x, r.y, (3.0 * dp).round(), r.h),
                    alpha_scale(pal.interactive, ss_alpha),
                );
            }
            let tag_w = (40.0 * dp).round();
            let tag_h = (20.0 * dp).round();
            let fit = truncate_to_width(
                lbl,
                FontFace::PlexSansRegular,
                (12.5 * dp).round(),
                (r.w - tag_w - 24.0 * dp).max(32.0),
            );
            dl.draw_text(
                &fit,
                r.x + 12.0 * dp,
                r.y + 15.0 * dp,
                if eff_on {
                    FontFace::PlexSansMedium
                } else {
                    FontFace::PlexSansRegular
                },
                (12.5 * dp).round(),
                alpha_scale(
                    if h_master_on {
                        pal.text_primary
                    } else {
                        pal.text_helper
                    },
                    ss_alpha,
                ),
            );
            draw_carbon_tag(
                dl,
                Rect::new(
                    r.x + r.w - tag_w - 8.0 * dp,
                    r.y + ((r.h - tag_h) * 0.5).round(),
                    tag_w,
                    tag_h,
                ),
                if cat_on { "ON" } else { "OFF" },
                alpha_scale(
                    if eff_on {
                        pal.tag_green_bg
                    } else {
                        pal.tag_gray_bg
                    },
                    ss_alpha,
                ),
                alpha_scale(
                    if eff_on {
                        pal.tag_green_fg
                    } else {
                        pal.tag_gray_fg
                    },
                    ss_alpha,
                ),
                dp,
            );
            hits.push((clip_rect(r, clip), UiAction::ToggleHapticCategory(*cat)));
        }
    }
    y += ach + 18.0 * dp;

    // 3. Live Orientation Selector (`0°`, `90°`, `180°`, `270°`)
    dl.draw_text(
        &s.rotation_section.to_uppercase(),
        x0 + part_l,
        y,
        FontFace::PlexMonoRegular,
        (11.5 * dp).round(),
        alpha_scale(pal.text_helper, ss_alpha),
    );
    y += 22.0 * dp;

    let rw = (cw - gap * 3.0) / 4.0;
    for (idx, rot) in Rotation::ALL.iter().enumerate() {
        let side_dx = if idx < 2 { part_l } else { part_r };
        let r = Rect::new(x0 + idx as f32 * (rw + gap) + side_dx, y, rw, rh);
        let active = app.rotation == *rot;
        let pressed = app.pressed_action.as_ref() == Some(&UiAction::SetRotation(*rot));
        if ss_alpha > 0.01 && is_visible(r, clip) {
            let bg = if pressed {
                pal.interactive_hover
            } else if active {
                pal.interactive
            } else {
                card_bg
            };
            dl.fill_rect(r, alpha_scale(bg, ss_alpha));
            let lbl = format!("{}°", rot.degrees());
            let lw = measure_text(&lbl, FontFace::PlexMonoRegular, (13.5 * dp).round());
            dl.draw_text(
                &lbl,
                r.x + ((r.w - lw) * 0.5).round(),
                r.y + 15.0 * dp,
                FontFace::PlexMonoRegular,
                (13.5 * dp).round(),
                alpha_scale(
                    if active || pressed {
                        pal.text_on_color
                    } else {
                        pal.text_primary
                    },
                    ss_alpha,
                ),
            );
            hits.push((clip_rect(r, clip), UiAction::SetRotation(*rot)));
        }
    }
    y += rh + 20.0 * dp;

    // 4. UI Scale (`85%`, `100%`, `115%`)
    dl.draw_text(
        &s.scale_section.to_uppercase(),
        x0 + part_r,
        y,
        FontFace::PlexMonoRegular,
        (11.5 * dp).round(),
        alpha_scale(pal.text_helper, ss_alpha),
    );
    y += 22.0 * dp;

    let scales = [(0.85f32, "85%"), (1.0f32, "100%"), (1.15f32, "115%")];
    let sw = (cw - gap * 2.0) / 3.0;
    for (idx, (val, lbl)) in scales.iter().enumerate() {
        let side_dx = if idx == 0 { part_l } else { part_r };
        let r = Rect::new(x0 + idx as f32 * (sw + gap) + side_dx, y, sw, rh);
        let active = (app.ui_scale - *val).abs() < 0.05;
        if ss_alpha > 0.01 && is_visible(r, clip) {
            dl.fill_rect(
                r,
                alpha_scale(if active { pal.interactive } else { card_bg }, ss_alpha),
            );
            let lw = measure_text(lbl, FontFace::PlexMonoRegular, (13.5 * dp).round());
            dl.draw_text(
                lbl,
                r.x + ((r.w - lw) * 0.5).round(),
                r.y + 15.0 * dp,
                FontFace::PlexMonoRegular,
                (13.5 * dp).round(),
                alpha_scale(
                    if active {
                        pal.text_on_color
                    } else {
                        pal.text_primary
                    },
                    ss_alpha,
                ),
            );
            hits.push((clip_rect(r, clip), UiAction::SetScale(*val)));
        }
    }
    y += rh + 20.0 * dp;

    // 5. Language (`EN`, `DE`)
    dl.draw_text(
        &s.language_section.to_uppercase(),
        x0 + part_l,
        y,
        FontFace::PlexMonoRegular,
        (11.5 * dp).round(),
        alpha_scale(pal.text_helper, ss_alpha),
    );
    y += 22.0 * dp;

    let lw_btn = (cw - gap) * 0.5;
    for (idx, lang) in [Language::En, Language::De].iter().enumerate() {
        let side_dx = if idx == 0 { part_l } else { part_r };
        let r = Rect::new(x0 + idx as f32 * (lw_btn + gap) + side_dx, y, lw_btn, rh);
        let active = app.language == *lang;
        if ss_alpha > 0.01 && is_visible(r, clip) {
            dl.fill_rect(
                r,
                alpha_scale(if active { pal.interactive } else { card_bg }, ss_alpha),
            );
            dl.draw_text(
                lang.label(),
                r.x + 16.0 * dp,
                r.y + 15.0 * dp,
                FontFace::PlexSansMedium,
                (14.0 * dp).round(),
                alpha_scale(
                    if active {
                        pal.text_on_color
                    } else {
                        pal.text_primary
                    },
                    ss_alpha,
                ),
            );
            hits.push((clip_rect(r, clip), UiAction::SetLanguage(*lang)));
        }
    }
    y += rh + 24.0 * dp;

    // 6. Universal AURA Runtime Controls (aurad status, Bootloop-Guard/Rollback)
    dl.draw_text(
        &s.runtime_section.to_uppercase(),
        x0 + part_l,
        y,
        FontFace::PlexMonoRegular,
        (11.5 * dp).round(),
        alpha_scale(pal.text_helper, ss_alpha),
    );
    y += 22.0 * dp;

    let rt = &app.runtime_state;
    let rt_pad = 14.0 * dp;

    // 6a. aurad Privileged Daemon status card
    let daemon_h = (74.0 * dp).round();
    let daemon_rect = Rect::new(x0 + part_l, y, cw, daemon_h);
    if ss_alpha > 0.01 && is_visible(daemon_rect, clip) {
        dl.fill_rect(daemon_rect, alpha_scale(card_bg, ss_alpha));
        dl.fill_rect(
            Rect::new(
                daemon_rect.x,
                daemon_rect.y,
                (3.0 * dp).round(),
                daemon_rect.h,
            ),
            alpha_scale(
                if rt.daemon_connected {
                    pal.support_success
                } else {
                    pal.text_helper
                },
                ss_alpha,
            ),
        );
        dl.draw_text(
            s.daemon_label,
            daemon_rect.x + rt_pad,
            daemon_rect.y + 12.0 * dp,
            FontFace::PlexSansMedium,
            (14.0 * dp).round(),
            alpha_scale(pal.text_primary, ss_alpha),
        );
        let daemon_sub = format!(
            "{} · {} · {}s",
            rt.daemon_socket, rt.backend_label, rt.daemon_uptime_secs
        );
        dl.draw_text(
            &truncate_to_width(
                &daemon_sub,
                FontFace::PlexMonoRegular,
                (11.0 * dp).round(),
                daemon_rect.w - 130.0 * dp,
            ),
            daemon_rect.x + rt_pad,
            daemon_rect.y + 38.0 * dp,
            FontFace::PlexMonoRegular,
            (11.0 * dp).round(),
            alpha_scale(pal.text_secondary, ss_alpha),
        );
        let status_lbl = if rt.daemon_connected {
            format!("uid={} ONLINE", rt.daemon_uid.unwrap_or(0))
        } else {
            "OFFLINE".into()
        };
        let (tbg, tfg) = badge_colors(
            if rt.daemon_connected {
                BadgeTone::Success
            } else {
                BadgeTone::Neutral
            },
            pal,
        );
        draw_carbon_tag(
            dl,
            Rect::new(
                daemon_rect.x + daemon_rect.w - 108.0 * dp,
                daemon_rect.y + 12.0 * dp,
                94.0 * dp,
                (22.0 * dp).round(),
            ),
            &status_lbl,
            alpha_scale(tbg, ss_alpha),
            alpha_scale(tfg, ss_alpha),
            dp,
        );
    }
    y += daemon_h + gap;

    // 6b. Bootloop-Guard & Rollback Snapshots card
    let bg_has_snap = rt.latest_snapshot_id.is_some();
    let bg_h = if bg_has_snap {
        (118.0 * dp).round()
    } else {
        (74.0 * dp).round()
    };
    let bg_rect = Rect::new(x0 + part_r, y, cw, bg_h);
    if ss_alpha > 0.01 && is_visible(bg_rect, clip) {
        dl.fill_rect(bg_rect, alpha_scale(card_bg, ss_alpha));
        dl.fill_rect(
            Rect::new(bg_rect.x, bg_rect.y, (3.0 * dp).round(), bg_rect.h),
            alpha_scale(
                if rt.bootguard_safe_mode {
                    pal.support_warning
                } else {
                    pal.support_success
                },
                ss_alpha,
            ),
        );
        dl.draw_text(
            s.bootguard_label,
            bg_rect.x + rt_pad,
            bg_rect.y + 12.0 * dp,
            FontFace::PlexSansMedium,
            (14.0 * dp).round(),
            alpha_scale(pal.text_primary, ss_alpha),
        );
        let snap_txt = match &rt.latest_snapshot_id {
            Some(id) => format!(
                "Fails: {}/3 · {} snapshot(s) · Latest: {}",
                rt.bootguard_fail_count, rt.snapshot_count, id
            ),
            None => format!(
                "Fails: {}/3 · {} snapshot(s)",
                rt.bootguard_fail_count, rt.snapshot_count
            ),
        };
        dl.draw_text(
            &truncate_to_width(
                &snap_txt,
                FontFace::PlexMonoRegular,
                (11.0 * dp).round(),
                bg_rect.w - 130.0 * dp,
            ),
            bg_rect.x + rt_pad,
            bg_rect.y + 38.0 * dp,
            FontFace::PlexMonoRegular,
            (11.0 * dp).round(),
            alpha_scale(pal.text_secondary, ss_alpha),
        );
        let guard_tag = if rt.bootguard_safe_mode {
            "SAFE MODE"
        } else {
            "GUARD ARMED"
        };
        let (tbg, tfg) = badge_colors(
            if rt.bootguard_safe_mode {
                BadgeTone::Warning
            } else {
                BadgeTone::Success
            },
            pal,
        );
        draw_carbon_tag(
            dl,
            Rect::new(
                bg_rect.x + bg_rect.w - 108.0 * dp,
                bg_rect.y + 12.0 * dp,
                94.0 * dp,
                (22.0 * dp).round(),
            ),
            guard_tag,
            alpha_scale(tbg, ss_alpha),
            alpha_scale(tfg, ss_alpha),
            dp,
        );
        if let Some(snap_id) = &rt.latest_snapshot_id {
            let restore_btn = Rect::new(
                bg_rect.x + rt_pad,
                bg_rect.y + 66.0 * dp,
                (cw - rt_pad * 2.0).min(280.0 * dp),
                (40.0 * dp).round(),
            );
            draw_carbon_button(
                dl,
                app,
                restore_btn,
                s.rollback_restore,
                CarbonIcon::Rotate,
                alpha_scale(pal.button_secondary, ss_alpha),
                alpha_scale(pal.layer_hover, ss_alpha),
                alpha_scale(pal.text_on_color, ss_alpha),
                dp,
                clip,
                hits,
                UiAction::RequestConfirmSettingAction {
                    key: "aura.rollback.restore".into(),
                    title: s.bootguard_label.into(),
                    prompt: format!("Restore snapshot {snap_id} into /data/adb/modules/aura?"),
                },
            );
        }
    }
    y += bg_h + 24.0 * dp;

    // 7. Bottom Action Row: Replay Playful IBM Splash + IBM Carbon Danger Exit
    let act_gap = (8.0 * dp).round();
    let act_w = ((cw - act_gap) * 0.5).min(260.0 * dp);
    let replay_rect = Rect::new(x0 + part_l, y, act_w, (48.0 * dp).round());
    let exit_rect = Rect::new(x0 + act_w + act_gap + part_r, y, act_w, (48.0 * dp).round());
    if ss_alpha > 0.01 {
        draw_carbon_button(
            dl,
            app,
            replay_rect,
            s.replay_splash,
            CarbonIcon::ArrowRight,
            alpha_scale(pal.button_secondary, ss_alpha),
            alpha_scale(pal.layer_hover, ss_alpha),
            alpha_scale(pal.text_on_color, ss_alpha),
            dp,
            clip,
            hits,
            UiAction::ReplaySplash,
        );
        draw_carbon_button(
            dl,
            app,
            exit_rect,
            s.exit_aura,
            CarbonIcon::Exit,
            alpha_scale(pal.button_danger, ss_alpha),
            alpha_scale(ibm::RED_50, ss_alpha),
            alpha_scale(pal.text_on_color, ss_alpha),
            dp,
            clip,
            hits,
            UiAction::RequestExit,
        );
    }
    y += exit_rect.h + 24.0 * dp;

    (y + scroll_y) - vp.y
}

#[allow(clippy::too_many_arguments)]
fn draw_page_header(
    dl: &mut DisplayList,
    x: f32,
    mut y: f32,
    w: f32,
    eyebrow: &str,
    title: &str,
    subtitle: &str,
    pal: Palette,
    dp: f32,
    alpha: f32,
) -> f32 {
    dl.draw_text(
        &truncate_to_width(eyebrow, FontFace::PlexMonoRegular, (11.0 * dp).round(), w),
        x,
        y,
        FontFace::PlexMonoRegular,
        (11.0 * dp).round(),
        alpha_scale(pal.link_primary, alpha),
    );
    y += 18.0 * dp;

    dl.draw_text(
        &truncate_to_width(title, FontFace::PlexSansLight, (28.0 * dp).round(), w),
        x,
        y,
        FontFace::PlexSansLight,
        (28.0 * dp).round(),
        alpha_scale(pal.text_primary, alpha),
    );
    y += 38.0 * dp;

    y = draw_text_wrapped_dl(
        dl,
        subtitle,
        x,
        y,
        w,
        FontFace::PlexSansRegular,
        (13.0 * dp).round(),
        alpha_scale(pal.text_secondary, alpha),
        Some(2),
    );
    y += 10.0 * dp;

    dl.fill_rect(
        Rect::new(x, y, w * alpha, (1.0 * dp).max(1.0)),
        alpha_scale(pal.border_subtle, alpha),
    );
    y + 16.0 * dp
}

#[allow(clippy::too_many_arguments)]
fn draw_text_wrapped_dl(
    dl: &mut DisplayList,
    text: &str,
    x: f32,
    mut top_y: f32,
    max_width: f32,
    face: FontFace,
    px_size: f32,
    color: Rgba,
    max_lines: Option<usize>,
) -> f32 {
    let lh = line_height(px_size);
    for line in wrap_lines(text, max_width, face, px_size, max_lines) {
        dl.draw_text(&line, x, top_y, face, px_size, color);
        top_y += lh;
    }
    top_y
}

#[allow(clippy::too_many_arguments)]
fn draw_inline_notice(
    dl: &mut DisplayList,
    x: f32,
    y: f32,
    w: f32,
    message: &str,
    support_color: Rgba,
    pal: Palette,
    card_bg: Rgba,
    dp: f32,
    clip: (f32, f32),
) -> f32 {
    let h = (52.0 * dp).round();
    let r = Rect::new(x, y, w, h);
    if is_visible(r, clip) {
        dl.fill_rect(r, card_bg);
        dl.fill_rect(Rect::new(r.x, r.y, (3.0 * dp).round(), r.h), support_color);
        draw_text_wrapped_dl(
            dl,
            message,
            r.x + 14.0 * dp,
            r.y + 10.0 * dp,
            r.w - 28.0 * dp,
            FontFace::PlexSansRegular,
            (12.5 * dp).round(),
            pal.text_primary,
            Some(2),
        );
    }
    y + h
}

#[allow(clippy::too_many_arguments)]
fn draw_carbon_button(
    dl: &mut DisplayList,
    app: &AuraApp,
    rect: Rect,
    label: &str,
    icon: CarbonIcon,
    bg: Rgba,
    pressed_bg: Rgba,
    fg: Rgba,
    dp: f32,
    clip: (f32, f32),
    hits: &mut Vec<(Rect, UiAction)>,
    action: UiAction,
) {
    if !is_visible(rect, clip) {
        return;
    }
    let is_pressed = app.pressed_action.as_ref() == Some(&action);
    dl.fill_rect(rect, if is_pressed { pressed_bg } else { bg });
    let lsz = (13.5 * dp).round();
    let isz = (18.0 * dp).round();
    let max_lw = (rect.w - 42.0 * dp).max(32.0);
    let fit = truncate_to_width(label, FontFace::PlexSansRegular, lsz, max_lw);
    dl.draw_text(
        &fit,
        rect.x + 14.0 * dp,
        rect.y + ((rect.h - lsz * 1.25) * 0.5).round(),
        FontFace::PlexSansRegular,
        lsz,
        fg,
    );
    draw_icon(
        dl,
        icon,
        rect.x + rect.w - isz - 12.0 * dp,
        rect.y + ((rect.h - isz) * 0.5).round(),
        isz,
        fg,
    );
    hits.push((clip_rect(rect, clip), action));
}

fn draw_carbon_tag(dl: &mut DisplayList, rect: Rect, label: &str, bg: Rgba, fg: Rgba, dp: f32) {
    dl.fill_rect(rect, bg);
    let sz = (10.5 * dp).round();
    let tw = measure_text(label, FontFace::PlexMonoRegular, sz);
    dl.draw_text(
        label,
        rect.x + ((rect.w - tw) * 0.5).max(4.0),
        rect.y + ((rect.h - sz * 1.25) * 0.5).round(),
        FontFace::PlexMonoRegular,
        sz,
        fg,
    );
}

fn is_visible(r: Rect, clip: (f32, f32)) -> bool {
    r.y + r.h > clip.0 && r.y < clip.1
}

fn clip_rect(r: Rect, clip: (f32, f32)) -> Rect {
    let y0 = r.y.max(clip.0);
    let y1 = (r.y + r.h).min(clip.1);
    Rect::new(r.x, y0, r.w, (y1 - y0).max(0.0))
}
