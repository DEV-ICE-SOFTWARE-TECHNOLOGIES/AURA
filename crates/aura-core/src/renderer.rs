//! Pure IBM Design Language / Carbon v11 Vector Renderer (`tiny-skia` + IBM Plex `ab_glyph`).
//!
//! Strictly architectural `0px` corners, IBM 2x Grid (`8dp` mini-unit), `3dp` IBM Blue 60 active
//! indicator rails, official IBM Color Palette layers, and synchronized touch hit-regions.

use tiny_skia::{Paint, Pixmap, Rect as SkiaRect, Transform};

use crate::app::{AuraApp, NavTab, UiAction};
use crate::i18n::Language;
use crate::icons::{CarbonIcon, draw_icon};
use crate::layout::{NavPlacement, Rect, Rotation};
use crate::theme::{Palette, Rgba, ThemeId, ibm};
use crate::typography::{
    FontFace, draw_text, draw_text_clipped, draw_text_wrapped, measure_text, truncate_to_width,
};

/// Complete rendered frame plus exact hit-test regions & scroll ceiling.
pub type RenderOutput = (Pixmap, Vec<(Rect, UiAction)>, f32);

/// Render the entire IBM Carbon UI Shell and return `(Pixmap, hit_regions, max_scroll_px)`.
pub fn render_shell(app: &AuraApp) -> Option<RenderOutput> {
    let m = app.metrics;
    let pal = app.theme.palette();
    let mut pix = Pixmap::new(m.width, m.height)?;
    pix.fill(pal.background.to_skia());

    let mut hits: Vec<(Rect, UiAction)> = Vec::with_capacity(48);
    let dp = m.dp;
    let clip_content = (
        m.content_viewport.y,
        m.content_viewport.y + m.content_viewport.h,
    );

    // Subtle IBM Expressive entrance slide (`14dp -> 0dp`) on view transition
    let slide_y = (1.0 - app.view_transition.value()) * (14.0 * dp);
    let scroll_y = app.scroll.offset;

    // 1. Main scrollable content view (clipped strictly inside `content_viewport`)
    let content_total_h = match app.active_tab {
        NavTab::Overview => render_overview(
            &mut pix,
            app,
            pal,
            scroll_y - slide_y,
            clip_content,
            &mut hits,
        ),
        NavTab::Modules => render_modules(
            &mut pix,
            app,
            pal,
            scroll_y - slide_y,
            clip_content,
            &mut hits,
        ),
        NavTab::Rescue => render_rescue(
            &mut pix,
            app,
            pal,
            scroll_y - slide_y,
            clip_content,
            &mut hits,
        ),
        NavTab::System => render_system(
            &mut pix,
            app,
            pal,
            scroll_y - slide_y,
            clip_content,
            &mut hits,
        ),
    };
    let max_scroll = (content_total_h - m.content_viewport.h).max(0.0);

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

    // 3. IBM Carbon UI Shell Navigation (Bottom Bar on Portrait, Left Rail/SideNav on Landscape/Foldable/Tablet)
    render_navigation(&mut pix, app, pal, &mut hits);

    // 4. IBM Carbon UI Shell Top Header (always Gray 100 `#161616` per IBM Carbon spec!)
    render_top_shell(&mut pix, app, pal, &mut hits);

    Some((pix, hits, max_scroll))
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

    // IBM-style product lockup: "DEV-ICE  AURA" (Regular prefix + Medium product name)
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

    // Show live slot + battery mono telemetry chip if space permits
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

    // 3 IBM Shell right utility actions: Theme Contrast, Rotate Orientation, Power/Exit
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

    // Navigation bar uses layer_01 with crisp 1dp border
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

    // Draw smooth IBM Productive animated active indicator rail (`3dp` IBM Blue 60 `#0f62fe`)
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
        if active {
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

    // Active 3dp IBM Blue 60 rail interpolated along IBM Productive curve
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
    let mut y = vp.y + pad - scroll_y;
    let s = app.strings();
    let t = &app.telemetry;

    // 1. IBM Carbon Hero Header Block
    y = draw_page_header(
        pix,
        x0,
        y,
        cw,
        s.overview_eyebrow,
        s.overview_title,
        s.overview_sub,
        pal,
        dp,
        clip,
    );

    // Optional live feedback inline notification
    if let Some(msg) = &app.status_banner {
        y = draw_inline_notice(pix, x0, y, cw, msg, pal.support_info, pal, dp, clip);
        y += 12.0 * dp;
    }

    // 2. IBM 2x Grid Metric Tiles (1dp structural hairline grid, sharp 0px corners!)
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
    let gap = (2.0 * dp).max(1.0); // Authentic IBM Carbon 1px/2px structured tile grid
    let tile_w = (cw - gap * (cols as f32 - 1.0)) / cols as f32;
    let tile_h = (104.0 * dp).round();

    for (idx, (eyebrow, big_val, sub, icon, accent)) in metrics_data.iter().enumerate() {
        let col = idx % cols;
        let row = idx / cols;
        let rx = x0 + col as f32 * (tile_w + gap);
        let ry = y + row as f32 * (tile_h + gap);
        let rect = Rect::new(rx, ry, tile_w, tile_h);
        if is_visible(rect, clip) {
            fill_rect_clipped(pix, rect, pal.layer_01, clip);
            // Crisp 2dp top accent bar on first highlight tiles
            if idx < 2 {
                fill_rect_clipped(
                    pix,
                    Rect::new(rect.x, rect.y, rect.w, (2.0 * dp).max(1.0)),
                    *accent,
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
                pal.text_helper,
                Some(clip),
            );
            let isz = (16.0 * dp).round();
            draw_icon(
                pix,
                *icon,
                rect.x + rect.w - ip - isz,
                rect.y + 12.0 * dp,
                isz,
                *accent,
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
                pal.text_primary,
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
                pal.text_secondary,
                Some(clip),
            );
        }
    }

    let rows = metrics_data.len().div_ceil(cols);
    y += rows as f32 * (tile_h + gap) + 16.0 * dp;

    // 3. Storage bar tile (full width)
    let bar_tile = Rect::new(x0, y, cw, (64.0 * dp).round());
    if is_visible(bar_tile, clip) {
        fill_rect_clipped(pix, bar_tile, pal.layer_01, clip);
        let pct = if t.storage_total_gb > 0 {
            (t.storage_used_gb as f32 / t.storage_total_gb as f32).clamp(0.0, 1.0)
        } else {
            0.0
        };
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
            pal.text_secondary,
            Some(clip),
        );
        let track = Rect::new(
            bar_tile.x + 14.0 * dp,
            bar_tile.y + 40.0 * dp,
            bar_tile.w - 28.0 * dp,
            (6.0 * dp).round(),
        );
        fill_rect_clipped(pix, track, pal.layer_02, clip);
        fill_rect_clipped(
            pix,
            Rect::new(track.x, track.y, track.w * pct, track.h),
            pal.interactive,
            clip,
        );
    }
    y += bar_tile.h + 20.0 * dp;

    // 4. IBM Carbon Primary + Secondary Action Buttons (left-aligned text, right-aligned arrow icon!)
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
        b1,
        s.inspect_modules,
        CarbonIcon::ArrowRight,
        pal.interactive,
        pal.text_on_color,
        dp,
        clip,
        hits,
        UiAction::SelectTab(NavTab::Modules),
    );
    draw_carbon_button(
        pix,
        b2,
        s.open_system,
        CarbonIcon::Settings,
        pal.button_secondary,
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
    let mut y = vp.y + pad - scroll_y;
    let s = app.strings();

    y = draw_page_header(
        pix,
        x0,
        y,
        cw,
        "MAGISK / KSU / APATCH",
        s.modules_title,
        s.modules_sub,
        pal,
        dp,
        clip,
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

    // Structured IBM Carbon Data List
    let row_h = (74.0 * dp).round();
    for (idx, module) in app.telemetry.modules.iter().enumerate() {
        let row = Rect::new(x0, y, list_w, row_h);
        let selected = idx == app.selected_module;
        if is_visible(row, clip) {
            fill_rect_clipped(
                pix,
                row,
                if selected {
                    pal.layer_selected
                } else {
                    pal.layer_01
                },
                clip,
            );
            // 1dp Carbon bottom hairline
            fill_rect_clipped(
                pix,
                Rect::new(
                    row.x,
                    row.y + row.h - (1.0 * dp).max(1.0),
                    row.w,
                    (1.0 * dp).max(1.0),
                ),
                pal.border_subtle,
                clip,
            );
            if selected {
                fill_rect_clipped(
                    pix,
                    Rect::new(row.x, row.y, (3.0 * dp).round(), row.h),
                    pal.interactive,
                    clip,
                );
            }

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
            draw_carbon_tag(pix, tag_rect, tag_lbl, tbg, tfg, dp, clip);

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
                pal.text_primary,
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
                pal.text_secondary,
                Some(clip),
            );
            hits.push((clip_rect(row, clip), UiAction::SelectModule(idx)));
        }
        y += row_h;
    }

    // Master-Detail Inspector (side-by-side on Landscape/Foldable/Tablet, stacked below on Portrait)
    let sel_idx = app.selected_module.min(app.telemetry.modules.len() - 1);
    let mod_ref = &app.telemetry.modules[sel_idx];
    let (dx, dy, dw) = if m.split_detail {
        (detail_x, start_y, detail_w)
    } else {
        (x0, y + 16.0 * dp, cw)
    };
    let panel_h = (224.0 * dp).round();
    let panel = Rect::new(dx, dy, dw, panel_h);
    if is_visible(panel, clip) {
        fill_rect_clipped(pix, panel, pal.layer_01, clip);
        fill_rect_clipped(
            pix,
            Rect::new(panel.x, panel.y, panel.w, (2.0 * dp).max(1.0)),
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
            pal.text_helper,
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
            pal.text_primary,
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
            pal.link_primary,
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
            pal.text_secondary,
            Some(3),
            Some(clip),
        );

        let btn = Rect::new(
            panel.x + ip,
            panel.y + panel.h - 60.0 * dp,
            dw - ip * 2.0,
            (44.0 * dp).round(),
        );
        let btn_bg = if mod_ref.enabled {
            pal.button_secondary
        } else {
            pal.interactive
        };
        draw_carbon_button(
            pix,
            btn,
            s.toggle_module,
            CarbonIcon::Checkmark,
            btn_bg,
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
    let mut y = vp.y + pad - scroll_y;
    let s = app.strings();

    y = draw_page_header(
        pix,
        x0,
        y,
        cw,
        "RECOVERY & STORAGE",
        s.rescue_title,
        s.rescue_sub,
        pal,
        dp,
        clip,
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
        for item in &app.telemetry.downloads {
            let row = Rect::new(x0, y, cw, row_h);
            if is_visible(row, clip) {
                fill_rect_clipped(pix, row, pal.layer_01, clip);
                fill_rect_clipped(
                    pix,
                    Rect::new(
                        row.x,
                        row.y + row.h - (1.0 * dp).max(1.0),
                        row.w,
                        (1.0 * dp).max(1.0),
                    ),
                    pal.border_subtle,
                    clip,
                );
                let isz = (18.0 * dp).round();
                draw_icon(
                    pix,
                    CarbonIcon::Storage,
                    row.x + 14.0 * dp,
                    row.y + ((row.h - isz) * 0.5).round(),
                    isz,
                    pal.link_primary,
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
                    pal.text_secondary,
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
                    pal.text_primary,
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
                    pal.text_helper,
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
    let mut y = vp.y + pad - scroll_y;
    let s = app.strings();

    y = draw_page_header(
        pix,
        x0,
        y,
        cw,
        "IBM DESIGN LANGUAGE",
        s.system_title,
        s.system_sub,
        pal,
        dp,
        clip,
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
        let r = Rect::new(
            x0 + (idx % t_cols) as f32 * (tw + gap),
            y + (idx / t_cols) as f32 * (th + gap),
            tw,
            th,
        );
        let active = app.theme == *theme;
        if is_visible(r, clip) {
            let tp = theme.palette();
            fill_rect_clipped(pix, r, pal.layer_01, clip);
            if active {
                fill_rect_clipped(
                    pix,
                    Rect::new(r.x, r.y, r.w, (3.0 * dp).round()),
                    pal.interactive,
                    clip,
                );
            }
            // Live 3-swatch IBM Color Palette strip (bg / layer-01 / Blue 60)
            let sw = (16.0 * dp).round();
            let sy = r.y + 14.0 * dp;
            fill_rect_clipped(
                pix,
                Rect::new(r.x + 14.0 * dp, sy, sw, sw),
                tp.background,
                clip,
            );
            fill_rect_clipped(
                pix,
                Rect::new(r.x + 14.0 * dp + sw, sy, sw, sw),
                tp.layer_01,
                clip,
            );
            fill_rect_clipped(
                pix,
                Rect::new(r.x + 14.0 * dp + sw * 2.0, sy, sw, sw),
                tp.interactive,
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
                pal.text_primary,
                Some(clip),
            );
            draw_text_clipped(
                pix,
                theme.code(),
                r.x + r.w - 48.0 * dp,
                r.y + 14.0 * dp,
                FontFace::PlexMonoRegular,
                (11.0 * dp).round(),
                if active {
                    pal.link_primary
                } else {
                    pal.text_helper
                },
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
            let lbl = format!("{}°", rot.degrees());
            let lw = measure_text(&lbl, FontFace::PlexMonoRegular, (13.5 * dp).round());
            draw_text_clipped(
                pix,
                &lbl,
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

    // 4. IBM Carbon Danger Exit Button (`Red 60 #da1e28`)
    let exit_rect = Rect::new(x0, y, cw.min(280.0 * dp), (48.0 * dp).round());
    draw_carbon_button(
        pix,
        exit_rect,
        s.exit_aura,
        CarbonIcon::Power,
        pal.button_danger,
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
) -> f32 {
    draw_text_clipped(
        pix,
        &truncate_to_width(eyebrow, FontFace::PlexMonoRegular, (11.0 * dp).round(), w),
        x,
        y,
        FontFace::PlexMonoRegular,
        (11.0 * dp).round(),
        pal.link_primary,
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
        pal.text_primary,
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
        pal.text_secondary,
        Some(2),
        Some(clip),
    );
    y += 10.0 * dp;

    fill_rect_clipped(
        pix,
        Rect::new(x, y, w, (1.0 * dp).max(1.0)),
        pal.border_subtle,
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
    rect: Rect,
    label: &str,
    icon: CarbonIcon,
    bg: Rgba,
    fg: Rgba,
    dp: f32,
    clip: (f32, f32),
    hits: &mut Vec<(Rect, UiAction)>,
    action: UiAction,
) {
    if !is_visible(rect, clip) {
        return;
    }
    fill_rect_clipped(pix, rect, bg, clip);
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
