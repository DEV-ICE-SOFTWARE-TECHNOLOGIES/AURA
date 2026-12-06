//! Pure IBM Design Language / Carbon v11 Vector Renderer (`tiny-skia` + IBM Plex `fontdue`).
//!
//! Features:
//! - Playful IBM 8-Bar + monumental `A U R A` Splashscreen with Expressive curtain handoff
//! - Strictly architectural `0px` corners, IBM 2x Grid (`8dp` mini-unit), `3dp` IBM Blue 60 rails
//! - Smooth animated IBM theme cross-morph (`Gray 100` / `Gray 90` / `Gray 10` / `White`)
//! - Staggered Expressive card cascades, gliding selection rails, tactile press highlights,
//!   and playful IBM geometric touch pulses.

use tiny_skia::{Paint, Pixmap, Rect as SkiaRect, Transform};

use crate::app::{AuraApp, NavTab, UiAction};
use crate::i18n::Language;
use crate::icons::{CarbonIcon, draw_icon};
use crate::layout::{NavPlacement, Rect, Rotation};
use crate::motion::{IbmCurve, stagger_progress};
use crate::theme::{Palette, Rgba, ThemeId, ibm};
use crate::typography::{
    FontFace, draw_text, draw_text_clipped, draw_text_wrapped, measure_text, truncate_to_width,
};

/// Complete rendered frame plus exact hit-test regions & scroll ceiling.
pub type RenderOutput = (Pixmap, Vec<(Rect, UiAction)>, f32);

/// Render the entire IBM Carbon UI Shell (plus splash overlay & geometric touch pulses).
pub fn render_shell(app: &AuraApp) -> Option<RenderOutput> {
    let m = app.metrics;
    let pal = app.active_palette();
    let mut pix = Pixmap::new(m.width, m.height)?;
    pix.fill(pal.background.to_skia());

    let mut hits: Vec<(Rect, UiAction)> = Vec::with_capacity(48);
    let dp = m.dp;
    let clip_content = (
        m.content_viewport.y,
        m.content_viewport.y + m.content_viewport.h,
    );

    let splash_opaque = app.splash.active && app.splash.exit_t() <= 0.001;
    let mut max_scroll = 0.0f32;

    if !splash_opaque {
        let scroll_y = app.scroll.offset;

        // 1. Main scrollable content view (with staggered IBM Expressive choreography)
        let content_total_h = match app.active_tab {
            NavTab::Overview => {
                render_overview(&mut pix, app, pal, scroll_y, clip_content, &mut hits)
            }
            NavTab::Modules => {
                render_modules(&mut pix, app, pal, scroll_y, clip_content, &mut hits)
            }
            NavTab::Rescue => render_rescue(&mut pix, app, pal, scroll_y, clip_content, &mut hits),
            NavTab::System => render_system(&mut pix, app, pal, scroll_y, clip_content, &mut hits),
        };
        max_scroll = (content_total_h - m.content_viewport.h).max(0.0);

        // 2. Crisp Carbon scrollbar indicator when scrollable
        if max_scroll > 4.0 {
            let sb_w = (3.0 * dp).max(2.0);
            let track_h = m.content_viewport.h - 16.0 * dp;
            let thumb_h =
                (track_h * (m.content_viewport.h / content_total_h)).clamp(28.0 * dp, track_h);
            let ratio = (app.scroll.offset / max_scroll).clamp(0.0, 1.0);
            let thumb_y = m.content_viewport.y + 8.0 * dp + (track_h - thumb_h) * ratio;
            fill_rect(
                &mut pix,
                Rect::new(
                    m.content_viewport.x + m.content_viewport.w - sb_w - 2.0 * dp,
                    thumb_y,
                    sb_w,
                    thumb_h,
                ),
                pal.border_strong,
            );
        }

        // 3. IBM Carbon UI Shell Navigation (Bottom Bar / Left Rail / Expanded Side Nav)
        render_navigation(&mut pix, app, pal, &mut hits);

        // 4. IBM Carbon UI Shell Top Header (always Gray 100 `#161616` per IBM Carbon spec)
        render_top_shell(&mut pix, app, pal, &mut hits);

        // 5. Playful IBM geometric touch feedback pulses
        draw_touch_pulses(&mut pix, app, dp);
    }

    // 6. Playful IBM Splashscreen overlay (full screen or dissolving Expressive exit curtain)
    if app.splash.active {
        render_splash_overlay(&mut pix, app, pal);
    }

    Some((pix, hits, max_scroll))
}

fn alpha_scale(c: Rgba, k: f32) -> Rgba {
    let a = ((c.a as f32) * k.clamp(0.0, 1.0)).round().clamp(0.0, 255.0) as u8;
    c.with_alpha(a)
}

/// Playful IBM Design Language Splashscreen:
/// - Architectural 2x Grid hairlines + animated IBM color accent blocks
/// - Paul Rand-inspired 8-Bar kinetic IBM emblem sweeping in staggered cascade
/// - Monumental `A U R A` IBM Plex typography rising letter-by-letter
/// - Gliding IBM Blue 60 rule line + Cyan 40 spark square + live device signature
fn render_splash_overlay(pix: &mut Pixmap, app: &AuraApp, pal: Palette) {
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

    // Expressive upward lift on exit curtain
    let lift_y = -exit_t * (38.0 * dp);

    // Base curtain fill (always deep IBM Gray 100 `#161616` on dark themes, or active theme bg)
    let bg = if app.theme.is_dark() {
        ibm::GRAY_100
    } else {
        pal.background
    };
    fill_rect(pix, Rect::new(0.0, 0.0, w, h), alpha_scale(bg, master_a));

    // 1. Subtle architectural IBM 2x Grid background hairlines (fade in softly)
    let grid_k = IbmCurve::ExpressiveEntrance.sample((intro_t / 0.45).clamp(0.0, 1.0)) * master_a;
    let grid_col = if app.theme.is_dark() {
        alpha_scale(ibm::GRAY_80, grid_k * 0.42)
    } else {
        alpha_scale(ibm::GRAY_20, grid_k * 0.7)
    };
    let step = (64.0 * dp).round().max(32.0);
    let mut gx = step;
    while gx < w {
        fill_rect(pix, Rect::new(gx, 0.0, (1.0 * dp).max(1.0), h), grid_col);
        gx += step;
    }
    let mut gy = step;
    while gy < h {
        fill_rect(
            pix,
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
        fill_rect(
            pix,
            Rect::new(bx + slide, by + lift_y, bw, bh),
            alpha_scale(col, master_a * blk_t),
        );
    }
    let br_slide = (1.0 - blk_t) * (u * 3.0);
    fill_rect(
        pix,
        Rect::new(w - u * 3.0 + br_slide, u * 2.0 + lift_y, u * 1.5, u * 1.5),
        alpha_scale(ibm::BLUE_60, master_a * blk_t * 0.9),
    );
    fill_rect(
        pix,
        Rect::new(w - u * 1.5 + br_slide, u * 3.5 + lift_y, u * 1.5, u * 1.5),
        alpha_scale(ibm::PURPLE_50, master_a * blk_t * 0.75),
    );

    // Center hero stage (responsive across Portrait, Landscape, Foldable, Tablet)
    let cx = w * 0.5;
    let cy = h * 0.45 + lift_y;

    // 3. Playful Paul Rand-inspired IBM 8-Bar kinetic emblem (staggered alternating sweep!)
    let emblem_w = (128.0 * dp).round();
    let bar_h = (5.0 * dp).round().max(3.0);
    let bar_gap = (4.0 * dp).round().max(2.0);
    let emblem_h = 8.0 * bar_h + 7.0 * bar_gap;
    let emblem_y = cy - emblem_h - (44.0 * dp);

    // Architectural stepped A-silhouette widths (as fraction of emblem_w) + official IBM colors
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
        fill_rect(
            pix,
            Rect::new(rx, ry, cur_w, bar_h),
            alpha_scale(*col, master_a * bt),
        );

        // Playful inner architectural notch on lower 3 bars to suggest the letter "A"
        if i >= 5 {
            let cut_w = (target_w * 0.28).round();
            fill_rect(
                pix,
                Rect::new(cx - cut_w * 0.5, ry, cut_w, bar_h),
                alpha_scale(bg, master_a),
            );
        }
    }

    // 4. Monumental `A U R A` wordmark — staggered letter-by-letter Expressive rise!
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
            draw_text(
                pix,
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
        fill_rect(
            pix,
            Rect::new(rule_x0, rule_y, rw, (2.5 * dp).max(2.0)),
            alpha_scale(ibm::BLUE_60, master_a),
        );
        let tip = (7.0 * dp).round();
        fill_rect(
            pix,
            Rect::new(rule_x0 + rw - tip * 0.5, rule_y - tip * 0.35, tip, tip),
            alpha_scale(ibm::CYAN_40, master_a),
        );
    }

    // 6. Subtitle & IBM Design Language tagline fade-in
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
        draw_text(
            pix,
            &sub_fit,
            cx - sub_w * 0.5,
            rule_y + (20.0 * dp) + (1.0 - sub_t) * (10.0 * dp),
            FontFace::PlexMonoRegular,
            sub_sz,
            alpha_scale(sub_col, master_a * sub_t),
        );

        let sub2 = format!(
            "{} · ANDROID {} · ARM64",
            app.telemetry.model.to_uppercase(),
            app.telemetry.android_version
        );
        let sub2_sz = (11.0 * dp).round();
        let sub2_w = measure_text(&sub2, FontFace::PlexMonoRegular, sub2_sz);
        draw_text(
            pix,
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
    draw_text(
        pix,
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
        draw_text(
            pix,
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
    fill_rect(
        pix,
        Rect::new(0.0, bar_y, w, bar_h_bot),
        alpha_scale(pal.border_subtle, master_a),
    );
    let prog = IbmCurve::ExpressiveStandard.sample(intro_t);
    fill_rect(
        pix,
        Rect::new(0.0, bar_y, w * prog, bar_h_bot),
        alpha_scale(ibm::BLUE_60, master_a),
    );
}

/// Draw playful IBM geometric touch pulses (expanding sharp square frame + architectural corner ticks).
fn draw_touch_pulses(pix: &mut Pixmap, app: &AuraApp, dp: f32) {
    for p in &app.pulses {
        let t = p.progress();
        let alpha = ((1.0 - t) * 0.85).clamp(0.0, 1.0);
        if alpha <= 0.01 {
            continue;
        }
        let half = (8.0 + t * 24.0) * dp;
        let thick = (1.8 * dp).max(1.2);
        let col = alpha_scale(p.color, alpha);
        let x0 = p.x - half;
        let y0 = p.y - half;
        let size = half * 2.0;

        // Sharp 0px IBM expanding square perimeter
        fill_rect(pix, Rect::new(x0, y0, size, thick), col);
        fill_rect(pix, Rect::new(x0, y0 + size - thick, size, thick), col);
        fill_rect(pix, Rect::new(x0, y0, thick, size), col);
        fill_rect(pix, Rect::new(x0 + size - thick, y0, thick, size), col);

        // Inner fading geometric center dot
        let inner = (3.0 * dp * (1.0 - t * 0.6)).max(1.5);
        fill_rect(
            pix,
            Rect::new(p.x - inner, p.y - inner, inner * 2.0, inner * 2.0),
            alpha_scale(ibm::BLUE_40, alpha * 0.9),
        );
    }
}

fn render_top_shell(
    pix: &mut Pixmap,
    app: &AuraApp,
    pal: Palette,
    hits: &mut Vec<(Rect, UiAction)>,
) {
    let m = app.metrics;
    let dp = m.dp;
    fill_rect(pix, m.top_bar, pal.shell_header);
    fill_rect(
        pix,
        Rect::new(
            0.0,
            m.top_bar.h - (1.0 * dp).max(1.0),
            m.top_bar.w,
            (1.0 * dp).max(1.0),
        ),
        pal.shell_border,
    );

    let pad = (16.0 * dp).round();
    let text_sz = (14.5 * dp).round();
    let ty = ((m.top_bar.h - text_sz * 1.25) * 0.5).round();
    let x1 = draw_text(
        pix,
        "DEV-ICE",
        pad,
        ty,
        FontFace::PlexSansRegular,
        text_sz,
        ibm::GRAY_30,
    );
    let x2 = draw_text(
        pix,
        "AURA",
        x1 + 8.0 * dp,
        ty,
        FontFace::PlexSansMedium,
        text_sz,
        ibm::WHITE,
    );

    let right_limit = m.top_theme_btn.x - 12.0 * dp;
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
    meta.push_str(&format!(" · {}", app.theme.code().to_uppercase()));
    let meta_sz = (11.5 * dp).round();
    let meta_w = measure_text(&meta, FontFace::PlexMonoRegular, meta_sz);
    if x2 + 20.0 * dp + meta_w < right_limit {
        let div_x = x2 + 12.0 * dp;
        fill_rect(
            pix,
            Rect::new(
                div_x,
                (14.0 * dp).round(),
                (1.0 * dp).max(1.0),
                m.top_bar.h - 28.0 * dp,
            ),
            ibm::GRAY_70,
        );
        draw_text(
            pix,
            &meta,
            div_x + 12.0 * dp,
            ((m.top_bar.h - meta_sz * 1.25) * 0.5).round(),
            FontFace::PlexMonoRegular,
            meta_sz,
            ibm::GRAY_30,
        );
    }

    let icon_sz = (20.0 * dp).round();
    for (rect, icon, action, color) in [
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
            CarbonIcon::Power,
            UiAction::ExitRuntime,
            ibm::RED_50,
        ),
    ] {
        let pressed = app.pressed_action.as_ref() == Some(&action);
        if pressed {
            fill_rect(pix, rect, ibm::GRAY_80);
        }
        fill_rect(
            pix,
            Rect::new(rect.x, 0.0, (1.0 * dp).max(1.0), rect.h),
            ibm::GRAY_80,
        );
        draw_icon(
            pix,
            icon,
            rect.x + ((rect.w - icon_sz) * 0.5).round(),
            rect.y + ((rect.h - icon_sz) * 0.5).round(),
            icon_sz,
            color,
        );
        hits.push((rect, action));
    }
}

fn render_navigation(
    pix: &mut Pixmap,
    app: &AuraApp,
    pal: Palette,
    hits: &mut Vec<(Rect, UiAction)>,
) {
    let m = app.metrics;
    let dp = m.dp;
    let s = app.strings();

    fill_rect(pix, m.nav_bar, pal.layer_01);
    match m.nav_placement {
        NavPlacement::BottomBar => {
            fill_rect(
                pix,
                Rect::new(m.nav_bar.x, m.nav_bar.y, m.nav_bar.w, (1.0 * dp).max(1.0)),
                pal.border_subtle,
            );
        }
        NavPlacement::LeftCompactRail | NavPlacement::LeftExpandedSideNav => {
            fill_rect(
                pix,
                Rect::new(
                    m.nav_bar.x + m.nav_bar.w - (1.0 * dp).max(1.0),
                    m.nav_bar.y,
                    (1.0 * dp).max(1.0),
                    m.nav_bar.h,
                ),
                pal.border_subtle,
            );
        }
    }

    let tabs = [
        (NavTab::Overview, s.nav_overview, CarbonIcon::Dashboard),
        (NavTab::Modules, s.nav_modules, CarbonIcon::Modules),
        (NavTab::Rescue, s.nav_rescue, CarbonIcon::Rescue),
        (NavTab::System, s.nav_system, CarbonIcon::Settings),
    ];
    let rects = m.nav_item_rects(tabs.len());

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
            fill_rect(pix, *rect, pal.layer_hover);
        } else if active {
            fill_rect(pix, *rect, pal.layer_selected);
        }
        let fg = if active {
            pal.text_primary
        } else {
            pal.text_secondary
        };
        let icon_color = if active {
            pal.link_primary
        } else {
            pal.text_secondary
        };

        match m.nav_placement {
            NavPlacement::BottomBar => {
                let isz = (20.0 * dp).round();
                draw_icon(
                    pix,
                    *icon,
                    rect.x + ((rect.w - isz) * 0.5).round(),
                    rect.y + 10.0 * dp,
                    isz,
                    icon_color,
                );
                let lsz = (11.5 * dp).round();
                let lw = measure_text(label, FontFace::PlexSansMedium, lsz);
                draw_text(
                    pix,
                    label,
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
                    pix,
                    *icon,
                    rect.x + ((rect.w - isz) * 0.5).round(),
                    rect.y + 10.0 * dp,
                    isz,
                    icon_color,
                );
                let lsz = (10.5 * dp).round();
                let lw = measure_text(label, FontFace::PlexSansRegular, lsz);
                draw_text(
                    pix,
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
                    pix,
                    *icon,
                    rect.x + 16.0 * dp,
                    rect.y + ((rect.h - isz) * 0.5).round(),
                    isz,
                    icon_color,
                );
                let lsz = (14.0 * dp).round();
                draw_text(
                    pix,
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
        hits.push((*rect, UiAction::SelectTab(*tab)));
    }

    // Active 3dp IBM Blue 60 indicator rail gliding along IBM Productive curve
    match m.nav_placement {
        NavPlacement::BottomBar => {
            let ix = ra.x + (rb.x - ra.x) * frac;
            fill_rect(pix, Rect::new(ix, ra.y, ra.w, ind_thick), pal.interactive);
        }
        NavPlacement::LeftCompactRail | NavPlacement::LeftExpandedSideNav => {
            let iy = ra.y + (rb.y - ra.y) * frac;
            fill_rect(pix, Rect::new(ra.x, iy, ind_thick, ra.h), pal.interactive);
        }
    }
}

fn render_overview(
    pix: &mut Pixmap,
    app: &AuraApp,
    pal: Palette,
    scroll_y: f32,
    clip: (f32, f32),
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

    let hx = x0 + (1.0 - hdr_k) * app.tab_direction * (14.0 * dp);
    y = draw_page_header(
        pix,
        hx,
        y + (1.0 - hdr_k) * (10.0 * dp),
        cw,
        s.overview_eyebrow,
        s.overview_title,
        s.overview_sub,
        pal,
        dp,
        clip,
        hdr_k,
    );

    if let Some(msg) = &app.status_banner {
        y = draw_inline_notice(pix, x0, y, cw, msg, pal.support_info, pal, dp, clip);
        y += 12.0 * dp;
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
            "Pure-Rust musl static binary".into(),
            CarbonIcon::Settings,
            pal.text_secondary,
        ),
    ];

    let cols = m.grid_cols;
    let gap = (2.0 * dp).max(1.0);
    let tile_w = (cw - gap * (cols as f32 - 1.0)) / cols as f32;
    let tile_h = (104.0 * dp).round();

    for (idx, (eyebrow, big_val, sub, icon, accent)) in metrics_data.iter().enumerate() {
        let tk = stagger_progress(vt, idx + 1, 0.045, 0.52, IbmCurve::ExpressiveEntrance);
        if tk <= 0.01 {
            continue;
        }
        let col = idx % cols;
        let row = idx / cols;
        let rx = x0 + col as f32 * (tile_w + gap) + (1.0 - tk) * app.tab_direction * (10.0 * dp);
        let ry = y + row as f32 * (tile_h + gap) + (1.0 - tk) * (16.0 * dp);
        let rect = Rect::new(rx, ry, tile_w, tile_h);
        if is_visible(rect, clip) {
            fill_rect_clipped(pix, rect, alpha_scale(pal.layer_01, tk), clip);
            if idx < 2 {
                fill_rect_clipped(
                    pix,
                    Rect::new(rect.x, rect.y, rect.w * tk, (2.0 * dp).max(1.0)),
                    alpha_scale(*accent, tk),
                    clip,
                );
            }
            let ip = 14.0 * dp;
            draw_text_clipped(
                pix,
                eyebrow,
                rect.x + ip,
                rect.y + 12.0 * dp,
                FontFace::PlexMonoRegular,
                (10.5 * dp).round(),
                alpha_scale(pal.text_helper, tk),
                Some(clip),
            );
            let isz = (16.0 * dp).round();
            draw_icon(
                pix,
                *icon,
                rect.x + rect.w - ip - isz,
                rect.y + 12.0 * dp,
                isz,
                alpha_scale(*accent, tk),
            );

            let val_sz = (18.5 * dp).round();
            let val_fit =
                truncate_to_width(big_val, FontFace::PlexSansLight, val_sz, rect.w - ip * 2.0);
            draw_text_clipped(
                pix,
                &val_fit,
                rect.x + ip,
                rect.y + 34.0 * dp,
                FontFace::PlexSansLight,
                val_sz,
                alpha_scale(pal.text_primary, tk),
                Some(clip),
            );
            let sub_sz = (11.5 * dp).round();
            let sub_fit =
                truncate_to_width(sub, FontFace::PlexSansRegular, sub_sz, rect.w - ip * 2.0);
            draw_text_clipped(
                pix,
                &sub_fit,
                rect.x + ip,
                rect.y + 68.0 * dp,
                FontFace::PlexSansRegular,
                sub_sz,
                alpha_scale(pal.text_secondary, tk),
                Some(clip),
            );
        }
    }

    let rows = metrics_data.len().div_ceil(cols);
    y += rows as f32 * (tile_h + gap) + 16.0 * dp;

    // Animated Data Partition Utilization Bar
    let bar_k = stagger_progress(vt, 8, 0.04, 0.50, IbmCurve::ExpressiveEntrance);
    let bar_tile = Rect::new(x0, y + (1.0 - bar_k) * (12.0 * dp), cw, (64.0 * dp).round());
    if bar_k > 0.01 && is_visible(bar_tile, clip) {
        fill_rect_clipped(pix, bar_tile, alpha_scale(pal.layer_01, bar_k), clip);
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
        draw_text_clipped(
            pix,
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
            Some(clip),
        );
        let track = Rect::new(
            bar_tile.x + 14.0 * dp,
            bar_tile.y + 40.0 * dp,
            bar_tile.w - 28.0 * dp,
            (6.0 * dp).round(),
        );
        fill_rect_clipped(pix, track, alpha_scale(pal.layer_02, bar_k), clip);
        fill_rect_clipped(
            pix,
            Rect::new(track.x, track.y, track.w * anim_pct, track.h),
            alpha_scale(pal.interactive, bar_k),
            clip,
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
    let b1 = Rect::new(x0, y, btn_w, btn_h);
    let b2 = Rect::new(x0 + btn_w + btn_gap, y, btn_w, btn_h);
    draw_carbon_button(
        pix,
        app,
        b1,
        s.inspect_modules,
        CarbonIcon::ArrowRight,
        pal.interactive,
        pal.interactive_hover,
        pal.text_on_color,
        dp,
        clip,
        hits,
        UiAction::SelectTab(NavTab::Modules),
    );
    draw_carbon_button(
        pix,
        app,
        b2,
        s.open_system,
        CarbonIcon::Settings,
        pal.button_secondary,
        pal.layer_hover,
        pal.text_on_color,
        dp,
        clip,
        hits,
        UiAction::SelectTab(NavTab::System),
    );
    y += btn_h + 24.0 * dp;

    (y + scroll_y) - vp.y
}

fn render_modules(
    pix: &mut Pixmap,
    app: &AuraApp,
    pal: Palette,
    scroll_y: f32,
    clip: (f32, f32),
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

    y = draw_page_header(
        pix,
        x0 + (1.0 - hdr_k) * app.tab_direction * (14.0 * dp),
        y,
        cw,
        "MAGISK / KSU / APATCH",
        s.modules_title,
        s.modules_sub,
        pal,
        dp,
        clip,
        hdr_k,
    );

    if app.telemetry.modules.is_empty() {
        y = draw_inline_notice(
            pix,
            x0,
            y,
            cw,
            s.no_modules,
            pal.support_info,
            pal,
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
        let rk = stagger_progress(
            vt,
            idx.min(8) + 1,
            0.035,
            0.52,
            IbmCurve::ExpressiveEntrance,
        );
        let row = Rect::new(x0, y + (1.0 - rk) * (12.0 * dp), list_w, row_h);
        let selected = idx == app.selected_module;
        let pressed = app.pressed_action.as_ref() == Some(&UiAction::SelectModule(idx));
        if rk > 0.01 && is_visible(row, clip) {
            let row_bg = if pressed {
                pal.layer_hover
            } else if selected {
                pal.layer_selected
            } else {
                pal.layer_01
            };
            fill_rect_clipped(pix, row, alpha_scale(row_bg, rk), clip);
            fill_rect_clipped(
                pix,
                Rect::new(
                    row.x,
                    row.y + row.h - (1.0 * dp).max(1.0),
                    row.w,
                    (1.0 * dp).max(1.0),
                ),
                alpha_scale(pal.border_subtle, rk),
                clip,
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
                pix,
                tag_rect,
                tag_lbl,
                alpha_scale(tbg, rk),
                alpha_scale(tfg, rk),
                dp,
                clip,
            );

            let text_w = (tag_rect.x - row.x - 26.0 * dp).max(80.0);
            let name_fit = truncate_to_width(
                &module.name,
                FontFace::PlexSansMedium,
                (14.5 * dp).round(),
                text_w,
            );
            draw_text_clipped(
                pix,
                &name_fit,
                row.x + 16.0 * dp,
                row.y + 14.0 * dp,
                FontFace::PlexSansMedium,
                (14.5 * dp).round(),
                alpha_scale(pal.text_primary, rk),
                Some(clip),
            );
            let meta = format!("{} · {}", module.version, module.author);
            let meta_fit = truncate_to_width(
                &meta,
                FontFace::PlexMonoRegular,
                (11.5 * dp).round(),
                text_w,
            );
            draw_text_clipped(
                pix,
                &meta_fit,
                row.x + 16.0 * dp,
                row.y + 40.0 * dp,
                FontFace::PlexMonoRegular,
                (11.5 * dp).round(),
                alpha_scale(pal.text_secondary, rk),
                Some(clip),
            );
            hits.push((clip_rect(row, clip), UiAction::SelectModule(idx)));
        }
        y += row_h;
    }

    // Gliding 3dp IBM Blue 60 vertical indicator bar smoothly tracking selected module!
    let ind_y = start_y + app.module_indicator.value() * row_h;
    let ind_rect = Rect::new(x0, ind_y, (3.0 * dp).round(), row_h);
    if is_visible(ind_rect, clip) {
        fill_rect_clipped(pix, ind_rect, pal.interactive, clip);
    }

    // Master-Detail Inspector with Expressive refresh slide
    let sel_idx = app.selected_module.min(app.telemetry.modules.len() - 1);
    let mod_ref = &app.telemetry.modules[sel_idx];
    let ik = app.inspector_transition.value();
    let (dx, dy, dw) = if m.split_detail {
        (detail_x, start_y + (1.0 - ik) * (10.0 * dp), detail_w)
    } else {
        (x0, y + 16.0 * dp, cw)
    };
    let panel_h = (224.0 * dp).round();
    let panel = Rect::new(dx, dy, dw, panel_h);
    if is_visible(panel, clip) {
        fill_rect_clipped(pix, panel, pal.layer_01, clip);
        fill_rect_clipped(
            pix,
            Rect::new(panel.x, panel.y, panel.w * ik, (2.0 * dp).max(1.0)),
            pal.interactive,
            clip,
        );

        let ip = 16.0 * dp;
        draw_text_clipped(
            pix,
            "MODULE INSPECTOR",
            panel.x + ip,
            panel.y + 14.0 * dp,
            FontFace::PlexMonoRegular,
            (11.0 * dp).round(),
            alpha_scale(pal.text_helper, ik),
            Some(clip),
        );
        draw_text_clipped(
            pix,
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
            Some(clip),
        );
        let id_line = format!("ID: {}  |  VERSION: {}", mod_ref.id, mod_ref.version);
        draw_text_clipped(
            pix,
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
            Some(clip),
        );
        draw_text_wrapped(
            pix,
            &mod_ref.description,
            panel.x + ip,
            panel.y + 92.0 * dp,
            dw - ip * 2.0,
            FontFace::PlexSansRegular,
            (13.5 * dp).round(),
            alpha_scale(pal.text_secondary, ik),
            Some(3),
            Some(clip),
        );

        let btn = Rect::new(
            panel.x + ip,
            panel.y + panel.h - 60.0 * dp,
            dw - ip * 2.0,
            (44.0 * dp).round(),
        );
        let (btn_bg, btn_hover) = if mod_ref.enabled {
            (pal.button_secondary, pal.layer_hover)
        } else {
            (pal.interactive, pal.interactive_hover)
        };
        draw_carbon_button(
            pix,
            app,
            btn,
            s.toggle_module,
            CarbonIcon::Checkmark,
            btn_bg,
            btn_hover,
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
    pix: &mut Pixmap,
    app: &AuraApp,
    pal: Palette,
    scroll_y: f32,
    clip: (f32, f32),
    _hits: &mut Vec<(Rect, UiAction)>,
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

    y = draw_page_header(
        pix,
        x0 + (1.0 - hdr_k) * app.tab_direction * (14.0 * dp),
        y,
        cw,
        "RECOVERY & STORAGE",
        s.rescue_title,
        s.rescue_sub,
        pal,
        dp,
        clip,
        hdr_k,
    );

    let guard_msg = format!(
        "A/B Slot Guard active — booted on slot {} ({}) with Ed25519 + SHA-256 verification ready.",
        app.telemetry.active_slot, app.telemetry.root_provider
    );
    y = draw_inline_notice(
        pix,
        x0,
        y,
        cw,
        &guard_msg,
        pal.support_success,
        pal,
        dp,
        clip,
    );
    y += 16.0 * dp;

    draw_text_clipped(
        pix,
        "PACKAGES IN /SDCARD/DOWNLOAD",
        x0,
        y,
        FontFace::PlexMonoRegular,
        (11.5 * dp).round(),
        pal.text_helper,
        Some(clip),
    );
    y += 22.0 * dp;

    if app.telemetry.downloads.is_empty() {
        y = draw_inline_notice(
            pix,
            x0,
            y,
            cw,
            s.no_downloads,
            pal.support_warning,
            pal,
            dp,
            clip,
        );
    } else {
        let row_h = (64.0 * dp).round();
        for (idx, item) in app.telemetry.downloads.iter().enumerate() {
            let rk = stagger_progress(vt, idx.min(8) + 1, 0.04, 0.52, IbmCurve::ExpressiveEntrance);
            let row = Rect::new(x0, y + (1.0 - rk) * (12.0 * dp), cw, row_h);
            if rk > 0.01 && is_visible(row, clip) {
                fill_rect_clipped(pix, row, alpha_scale(pal.layer_01, rk), clip);
                fill_rect_clipped(
                    pix,
                    Rect::new(
                        row.x,
                        row.y + row.h - (1.0 * dp).max(1.0),
                        row.w,
                        (1.0 * dp).max(1.0),
                    ),
                    alpha_scale(pal.border_subtle, rk),
                    clip,
                );
                let isz = (18.0 * dp).round();
                draw_icon(
                    pix,
                    CarbonIcon::Storage,
                    row.x + 14.0 * dp,
                    row.y + ((row.h - isz) * 0.5).round(),
                    isz,
                    alpha_scale(pal.link_primary, rk),
                );

                let mb = item.size_bytes as f64 / 1_048_576.0;
                let size_str = format!("{mb:.2} MB");
                let sz_w = measure_text(&size_str, FontFace::PlexMonoRegular, (12.0 * dp).round());
                draw_text_clipped(
                    pix,
                    &size_str,
                    row.x + row.w - sz_w - 16.0 * dp,
                    row.y + 24.0 * dp,
                    FontFace::PlexMonoRegular,
                    (12.0 * dp).round(),
                    alpha_scale(pal.text_secondary, rk),
                    Some(clip),
                );
                let name_w = (row.w - sz_w - 76.0 * dp).max(80.0);
                draw_text_clipped(
                    pix,
                    &truncate_to_width(
                        &item.name,
                        FontFace::PlexSansMedium,
                        (14.0 * dp).round(),
                        name_w,
                    ),
                    row.x + 44.0 * dp,
                    row.y + 12.0 * dp,
                    FontFace::PlexSansMedium,
                    (14.0 * dp).round(),
                    alpha_scale(pal.text_primary, rk),
                    Some(clip),
                );
                draw_text_clipped(
                    pix,
                    &truncate_to_width(
                        &item.path,
                        FontFace::PlexMonoRegular,
                        (11.0 * dp).round(),
                        name_w,
                    ),
                    row.x + 44.0 * dp,
                    row.y + 36.0 * dp,
                    FontFace::PlexMonoRegular,
                    (11.0 * dp).round(),
                    alpha_scale(pal.text_helper, rk),
                    Some(clip),
                );
            }
            y += row_h;
        }
    }

    (y + 24.0 * dp + scroll_y) - vp.y
}

fn render_system(
    pix: &mut Pixmap,
    app: &AuraApp,
    pal: Palette,
    scroll_y: f32,
    clip: (f32, f32),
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

    y = draw_page_header(
        pix,
        x0 + (1.0 - hdr_k) * app.tab_direction * (14.0 * dp),
        y,
        cw,
        "IBM DESIGN LANGUAGE",
        s.system_title,
        s.system_sub,
        pal,
        dp,
        clip,
        hdr_k,
    );

    // 1. Official 4 IBM Carbon Themes (`Gray 100`, `Gray 90`, `Gray 10`, `White`)
    draw_text_clipped(
        pix,
        &s.theme_section.to_uppercase(),
        x0,
        y,
        FontFace::PlexMonoRegular,
        (11.5 * dp).round(),
        pal.text_helper,
        Some(clip),
    );
    y += 22.0 * dp;

    let t_cols = if cw >= 520.0 * dp { 4 } else { 2 };
    let gap = (4.0 * dp).round();
    let tw = (cw - gap * (t_cols as f32 - 1.0)) / t_cols as f32;
    let th = (76.0 * dp).round();
    for (idx, theme) in ThemeId::ALL.iter().enumerate() {
        let tk = stagger_progress(vt, idx + 1, 0.045, 0.52, IbmCurve::ExpressiveEntrance);
        let r = Rect::new(
            x0 + (idx % t_cols) as f32 * (tw + gap),
            y + (idx / t_cols) as f32 * (th + gap) + (1.0 - tk) * (12.0 * dp),
            tw,
            th,
        );
        let active = app.theme == *theme;
        let pressed = app.pressed_action.as_ref() == Some(&UiAction::SetTheme(*theme));
        if tk > 0.01 && is_visible(r, clip) {
            let tp = theme.palette();
            let bg = if pressed {
                pal.layer_hover
            } else {
                pal.layer_01
            };
            fill_rect_clipped(pix, r, alpha_scale(bg, tk), clip);
            if active {
                fill_rect_clipped(
                    pix,
                    Rect::new(r.x, r.y, r.w, (3.0 * dp).round()),
                    alpha_scale(pal.interactive, tk),
                    clip,
                );
            }
            let sw = (16.0 * dp).round();
            let sy = r.y + 14.0 * dp;
            fill_rect_clipped(
                pix,
                Rect::new(r.x + 14.0 * dp, sy, sw, sw),
                alpha_scale(tp.background, tk),
                clip,
            );
            fill_rect_clipped(
                pix,
                Rect::new(r.x + 14.0 * dp + sw, sy, sw, sw),
                alpha_scale(tp.layer_01, tk),
                clip,
            );
            fill_rect_clipped(
                pix,
                Rect::new(r.x + 14.0 * dp + sw * 2.0, sy, sw, sw),
                alpha_scale(tp.interactive, tk),
                clip,
            );

            draw_text_clipped(
                pix,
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
                Some(clip),
            );
            draw_text_clipped(
                pix,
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
                Some(clip),
            );
            hits.push((clip_rect(r, clip), UiAction::SetTheme(*theme)));
        }
    }
    y += ThemeId::ALL.len().div_ceil(t_cols) as f32 * (th + gap) + 20.0 * dp;

    // 2. Live Orientation Selector (`0°`, `90°`, `180°`, `270°`)
    draw_text_clipped(
        pix,
        &s.rotation_section.to_uppercase(),
        x0,
        y,
        FontFace::PlexMonoRegular,
        (11.5 * dp).round(),
        pal.text_helper,
        Some(clip),
    );
    y += 22.0 * dp;

    let rw = (cw - gap * 3.0) / 4.0;
    let rh = (48.0 * dp).round();
    for (idx, rot) in Rotation::ALL.iter().enumerate() {
        let r = Rect::new(x0 + idx as f32 * (rw + gap), y, rw, rh);
        let active = app.rotation == *rot;
        let pressed = app.pressed_action.as_ref() == Some(&UiAction::SetRotation(*rot));
        if is_visible(r, clip) {
            let bg = if pressed {
                pal.interactive_hover
            } else if active {
                pal.interactive
            } else {
                pal.layer_01
            };
            fill_rect_clipped(pix, r, bg, clip);
            let lbl = format!("{}°", rot.degrees());
            let lw = measure_text(&lbl, FontFace::PlexMonoRegular, (13.5 * dp).round());
            draw_text_clipped(
                pix,
                &lbl,
                r.x + ((r.w - lw) * 0.5).round(),
                r.y + 15.0 * dp,
                FontFace::PlexMonoRegular,
                (13.5 * dp).round(),
                if active || pressed {
                    pal.text_on_color
                } else {
                    pal.text_primary
                },
                Some(clip),
            );
            hits.push((clip_rect(r, clip), UiAction::SetRotation(*rot)));
        }
    }
    y += rh + 20.0 * dp;

    // 3. UI Scale (`85%`, `100%`, `115%`) + Language (`EN`, `DE`)
    draw_text_clipped(
        pix,
        &s.scale_section.to_uppercase(),
        x0,
        y,
        FontFace::PlexMonoRegular,
        (11.5 * dp).round(),
        pal.text_helper,
        Some(clip),
    );
    y += 22.0 * dp;

    let scales = [(0.85f32, "85%"), (1.0f32, "100%"), (1.15f32, "115%")];
    let sw = (cw - gap * 2.0) / 3.0;
    for (idx, (val, lbl)) in scales.iter().enumerate() {
        let r = Rect::new(x0 + idx as f32 * (sw + gap), y, sw, rh);
        let active = (app.ui_scale - *val).abs() < 0.05;
        if is_visible(r, clip) {
            fill_rect_clipped(
                pix,
                r,
                if active {
                    pal.interactive
                } else {
                    pal.layer_01
                },
                clip,
            );
            let lw = measure_text(lbl, FontFace::PlexMonoRegular, (13.5 * dp).round());
            draw_text_clipped(
                pix,
                lbl,
                r.x + ((r.w - lw) * 0.5).round(),
                r.y + 15.0 * dp,
                FontFace::PlexMonoRegular,
                (13.5 * dp).round(),
                if active {
                    pal.text_on_color
                } else {
                    pal.text_primary
                },
                Some(clip),
            );
            hits.push((clip_rect(r, clip), UiAction::SetScale(*val)));
        }
    }
    y += rh + 20.0 * dp;

    draw_text_clipped(
        pix,
        &s.language_section.to_uppercase(),
        x0,
        y,
        FontFace::PlexMonoRegular,
        (11.5 * dp).round(),
        pal.text_helper,
        Some(clip),
    );
    y += 22.0 * dp;

    let lw_btn = (cw - gap) * 0.5;
    for (idx, lang) in [Language::En, Language::De].iter().enumerate() {
        let r = Rect::new(x0 + idx as f32 * (lw_btn + gap), y, lw_btn, rh);
        let active = app.language == *lang;
        if is_visible(r, clip) {
            fill_rect_clipped(
                pix,
                r,
                if active {
                    pal.interactive
                } else {
                    pal.layer_01
                },
                clip,
            );
            draw_text_clipped(
                pix,
                lang.label(),
                r.x + 16.0 * dp,
                r.y + 15.0 * dp,
                FontFace::PlexSansMedium,
                (14.0 * dp).round(),
                if active {
                    pal.text_on_color
                } else {
                    pal.text_primary
                },
                Some(clip),
            );
            hits.push((clip_rect(r, clip), UiAction::SetLanguage(*lang)));
        }
    }
    y += rh + 24.0 * dp;

    // 4. Bottom Action Row: Replay Playful IBM Splash + IBM Carbon Danger Exit
    let act_gap = (8.0 * dp).round();
    let act_w = ((cw - act_gap) * 0.5).min(260.0 * dp);
    let replay_rect = Rect::new(x0, y, act_w, (48.0 * dp).round());
    let exit_rect = Rect::new(x0 + act_w + act_gap, y, act_w, (48.0 * dp).round());
    draw_carbon_button(
        pix,
        app,
        replay_rect,
        s.replay_splash,
        CarbonIcon::ArrowRight,
        pal.button_secondary,
        pal.layer_hover,
        pal.text_on_color,
        dp,
        clip,
        hits,
        UiAction::ReplaySplash,
    );
    draw_carbon_button(
        pix,
        app,
        exit_rect,
        s.exit_aura,
        CarbonIcon::Power,
        pal.button_danger,
        ibm::RED_50,
        pal.text_on_color,
        dp,
        clip,
        hits,
        UiAction::ExitRuntime,
    );
    y += exit_rect.h + 24.0 * dp;

    (y + scroll_y) - vp.y
}

#[allow(clippy::too_many_arguments)]
fn draw_page_header(
    pix: &mut Pixmap,
    x: f32,
    mut y: f32,
    w: f32,
    eyebrow: &str,
    title: &str,
    subtitle: &str,
    pal: Palette,
    dp: f32,
    clip: (f32, f32),
    alpha: f32,
) -> f32 {
    draw_text_clipped(
        pix,
        &truncate_to_width(eyebrow, FontFace::PlexMonoRegular, (11.0 * dp).round(), w),
        x,
        y,
        FontFace::PlexMonoRegular,
        (11.0 * dp).round(),
        alpha_scale(pal.link_primary, alpha),
        Some(clip),
    );
    y += 18.0 * dp;

    draw_text_clipped(
        pix,
        &truncate_to_width(title, FontFace::PlexSansLight, (28.0 * dp).round(), w),
        x,
        y,
        FontFace::PlexSansLight,
        (28.0 * dp).round(),
        alpha_scale(pal.text_primary, alpha),
        Some(clip),
    );
    y += 38.0 * dp;

    y = draw_text_wrapped(
        pix,
        subtitle,
        x,
        y,
        w,
        FontFace::PlexSansRegular,
        (13.5 * dp).round(),
        alpha_scale(pal.text_secondary, alpha),
        Some(2),
        Some(clip),
    );
    y += 10.0 * dp;

    fill_rect_clipped(
        pix,
        Rect::new(x, y, w * alpha, (1.0 * dp).max(1.0)),
        alpha_scale(pal.border_subtle, alpha),
        clip,
    );
    y + 16.0 * dp
}

#[allow(clippy::too_many_arguments)]
fn draw_inline_notice(
    pix: &mut Pixmap,
    x: f32,
    y: f32,
    w: f32,
    message: &str,
    support_color: Rgba,
    pal: Palette,
    dp: f32,
    clip: (f32, f32),
) -> f32 {
    let h = (52.0 * dp).round();
    let r = Rect::new(x, y, w, h);
    if is_visible(r, clip) {
        fill_rect_clipped(pix, r, pal.layer_01, clip);
        fill_rect_clipped(
            pix,
            Rect::new(r.x, r.y, (3.0 * dp).round(), r.h),
            support_color,
            clip,
        );
        draw_text_wrapped(
            pix,
            message,
            r.x + 14.0 * dp,
            r.y + 10.0 * dp,
            r.w - 28.0 * dp,
            FontFace::PlexSansRegular,
            (12.5 * dp).round(),
            pal.text_primary,
            Some(2),
            Some(clip),
        );
    }
    y + h
}

#[allow(clippy::too_many_arguments)]
fn draw_carbon_button(
    pix: &mut Pixmap,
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
    fill_rect_clipped(pix, rect, if is_pressed { pressed_bg } else { bg }, clip);
    let lsz = (14.0 * dp).round();
    let isz = (18.0 * dp).round();
    let max_lw = (rect.w - 48.0 * dp).max(40.0);
    let fit = truncate_to_width(label, FontFace::PlexSansRegular, lsz, max_lw);
    draw_text_clipped(
        pix,
        &fit,
        rect.x + 16.0 * dp,
        rect.y + ((rect.h - lsz * 1.25) * 0.5).round(),
        FontFace::PlexSansRegular,
        lsz,
        fg,
        Some(clip),
    );
    draw_icon(
        pix,
        icon,
        rect.x + rect.w - isz - 14.0 * dp,
        rect.y + ((rect.h - isz) * 0.5).round(),
        isz,
        fg,
    );
    hits.push((clip_rect(rect, clip), action));
}

fn draw_carbon_tag(
    pix: &mut Pixmap,
    rect: Rect,
    label: &str,
    bg: Rgba,
    fg: Rgba,
    dp: f32,
    clip: (f32, f32),
) {
    fill_rect_clipped(pix, rect, bg, clip);
    let sz = (10.5 * dp).round();
    let tw = measure_text(label, FontFace::PlexMonoRegular, sz);
    draw_text_clipped(
        pix,
        label,
        rect.x + ((rect.w - tw) * 0.5).max(4.0),
        rect.y + ((rect.h - sz * 1.25) * 0.5).round(),
        FontFace::PlexMonoRegular,
        sz,
        fg,
        Some(clip),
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

fn fill_rect(pix: &mut Pixmap, rect: Rect, color: Rgba) {
    let Some(sr) = SkiaRect::from_xywh(rect.x, rect.y, rect.w, rect.h) else {
        return;
    };
    let mut paint = Paint::default();
    paint.set_color(color.to_skia());
    paint.anti_alias = false;
    pix.fill_rect(sr, &paint, Transform::identity(), None);
}

fn fill_rect_clipped(pix: &mut Pixmap, rect: Rect, color: Rgba, clip: (f32, f32)) {
    let clipped = clip_rect(rect, clip);
    if clipped.w <= 0.0 || clipped.h <= 0.0 {
        return;
    }
    fill_rect(pix, clipped, color);
}
