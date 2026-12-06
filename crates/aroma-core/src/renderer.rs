use tiny_skia::{FillRule, Paint, PathBuilder, Pixmap, Rect as SkiaRect, Stroke, Transform};

use crate::app::AromaApp;
use crate::layout::Rect;
use crate::schema::PageKind;
use crate::theme::Rgba;

/// Render the entire AROMA 2.0 screen using anti-aliased `tiny-skia` vector primitives.
pub fn render_app(app: &AromaApp) -> Option<Pixmap> {
    let m = app.metrics;
    let pal = app.theme.palette();
    let mut pix = Pixmap::new(m.width, m.height)?;
    pix.fill(pal.bg.to_skia());

    let dp = m.dp;
    let pad = (20.0 * dp).round();

    // 1. Status bar
    fill_rect(&mut pix, m.status_bar, pal.header_bg);
    draw_text(
        &mut pix,
        &app.status_hint,
        pad,
        m.status_bar.y + 10.0 * dp,
        (1.6 * dp).max(1.0),
        pal.text_secondary,
    );
    let slot_w = measure_text(&app.slot_label, (1.6 * dp).max(1.0));
    draw_text(
        &mut pix,
        &app.slot_label,
        m.width as f32 - pad - slot_w,
        m.status_bar.y + 10.0 * dp,
        (1.6 * dp).max(1.0),
        pal.text_secondary,
    );

    // 2. Header bar + 2dp accent bottom divider
    fill_rect(&mut pix, m.header_bar, pal.header_bg);
    fill_rect(
        &mut pix,
        Rect::new(
            0.0,
            m.header_bar.y + m.header_bar.h - 2.0 * dp,
            m.width as f32,
            2.0 * dp,
        ),
        pal.accent,
    );

    // Brand square badge + title
    let brand_sz = (32.0 * dp).round();
    let brand_rect = Rect::new(
        pad,
        m.header_bar.y + ((m.header_bar.h - brand_sz) * 0.5).round(),
        brand_sz,
        brand_sz,
    );
    fill_rounded_rect(&mut pix, brand_rect, 4.0 * dp, pal.accent);
    draw_aroma_spark(&mut pix, brand_rect, pal.accent_text, dp);

    let page = app.current_page();
    let hdr_x = brand_rect.x + brand_rect.w + 12.0 * dp;
    let hdr_max_w = (m.lang_btn.x - hdr_x - 10.0 * dp).max(40.0);
    let hdr_scale = (1.9 * dp).max(1.2);
    let hdr_title = truncate_text(&page.title, hdr_max_w, hdr_scale);
    draw_text(
        &mut pix,
        &hdr_title,
        hdr_x,
        m.header_bar.y + ((m.header_bar.h - 7.0 * hdr_scale) * 0.5).round(),
        hdr_scale,
        pal.text_primary,
    );

    // Header Lang & Theme pill buttons
    draw_pill_button(
        &mut pix,
        m.lang_btn,
        app.language.code(),
        pal.surface,
        pal.border,
        pal.text_primary,
        dp,
    );
    draw_pill_button(
        &mut pix,
        m.theme_btn,
        app.strings().theme,
        pal.surface,
        pal.border,
        pal.text_primary,
        dp,
    );

    // 3. Page body content
    match page.kind {
        PageKind::Welcome => render_welcome(&mut pix, app, dp),
        PageKind::Menu | PageKind::Checklist => render_list_page(&mut pix, app, dp),
        PageKind::Install => render_install_page(&mut pix, app, dp),
    }

    // 4. Footer bar + primary / secondary buttons
    fill_rect(&mut pix, m.footer_bar, pal.header_bg);
    fill_rect(
        &mut pix,
        Rect::new(0.0, m.footer_bar.y, m.width as f32, (1.0 * dp).max(1.0)),
        pal.border,
    );

    let strings = app.strings();
    let primary_label =
        page.primary_action
            .as_deref()
            .unwrap_or(if page.kind == PageKind::Install {
                strings.finish
            } else {
                strings.next
            });
    draw_action_button(
        &mut pix,
        m.primary_btn,
        primary_label,
        pal.accent,
        pal.accent,
        pal.accent_text,
        dp,
    );

    if app.page_index > 0 && page.kind != PageKind::Install {
        let sec_label = page.secondary_action.as_deref().unwrap_or(strings.back);
        draw_action_button(
            &mut pix,
            m.secondary_btn,
            sec_label,
            pal.surface,
            pal.border,
            pal.text_primary,
            dp,
        );
    }

    Some(pix)
}

fn render_welcome(pix: &mut Pixmap, app: &AromaApp, dp: f32) {
    let pal = app.theme.palette();
    let page = app.current_page();
    let area = app.metrics.content_area;

    let hero = Rect::new(area.x, area.y, area.w, (area.h * 0.72).min(460.0 * dp));
    fill_rounded_rect(pix, hero, 8.0 * dp, pal.surface);
    stroke_rounded_rect(pix, hero, 8.0 * dp, (1.5 * dp).max(1.0), pal.border);
    // Top Carbon accent stripe
    fill_rect(pix, Rect::new(hero.x, hero.y, hero.w, 4.0 * dp), pal.accent);

    let inner = hero.inset(24.0 * dp);
    let badge_sz = (64.0 * dp).round();
    let badge = Rect::new(
        inner.x + ((inner.w - badge_sz) * 0.5).round(),
        inner.y + 8.0 * dp,
        badge_sz,
        badge_sz,
    );
    fill_rounded_rect(pix, badge, 10.0 * dp, pal.bg);
    stroke_rounded_rect(pix, badge, 10.0 * dp, (1.5 * dp).max(1.0), pal.accent);
    draw_aroma_spark(pix, badge, pal.accent, dp * 1.4);

    let title_scale = (2.1 * dp).max(1.3);
    let title_text = format!("{} v{}", app.manifest.name, app.manifest.version);
    let mut cursor_y = draw_text_wrapped(
        pix,
        &title_text,
        inner.x,
        badge.y + badge.h + 20.0 * dp,
        inner.w,
        title_scale,
        pal.text_primary,
    );
    cursor_y += 10.0 * dp;

    let sub_scale = (1.6 * dp).max(1.1);
    if !page.subtitle.is_empty() {
        cursor_y = draw_text_wrapped(
            pix,
            &page.subtitle,
            inner.x,
            cursor_y,
            inner.w,
            sub_scale,
            pal.accent,
        );
        cursor_y += 16.0 * dp;
    }

    let body_scale = (1.5 * dp).max(1.0);
    for line in &page.body {
        let bullet = format!("* {line}");
        cursor_y = draw_text_wrapped(
            pix,
            &bullet,
            inner.x,
            cursor_y,
            inner.w,
            body_scale,
            pal.text_secondary,
        );
        cursor_y += 12.0 * dp;
    }

    // Active theme status chip below hero card
    let chip = Rect::new(
        area.x,
        hero.y + hero.h + 16.0 * dp,
        area.w,
        (48.0 * dp).round(),
    );
    fill_rounded_rect(pix, chip, 6.0 * dp, pal.surface);
    stroke_rounded_rect(pix, chip, 6.0 * dp, (1.0 * dp).max(1.0), pal.border);
    let chip_scale = (1.35 * dp).max(1.0);
    let info = truncate_text(
        &format!("THEME: {} | PURE RUST", app.theme.label().to_uppercase()),
        chip.w - 32.0 * dp,
        chip_scale,
    );
    draw_text(
        pix,
        &info,
        chip.x + 16.0 * dp,
        chip.y + ((chip.h - 7.0 * chip_scale) * 0.5).round(),
        chip_scale,
        pal.text_secondary,
    );
}

fn render_list_page(pix: &mut Pixmap, app: &AromaApp, dp: f32) {
    let pal = app.theme.palette();
    let page = app.current_page();
    let area = app.metrics.content_area;

    if !page.subtitle.is_empty() {
        draw_text_wrapped(
            pix,
            &page.subtitle,
            area.x,
            area.y + 6.0 * dp,
            area.w,
            (2.0 * dp).max(1.2),
            pal.text_secondary,
        );
    }

    let top_offset = (76.0 * dp).round();
    let rects = app.metrics.list_item_rects(page.items.len(), top_offset);

    for (item, rect) in page.items.iter().zip(rects.iter()) {
        if rect.y + rect.h > area.y + area.h + 4.0 * dp {
            break;
        }
        let bg = if item.selected {
            pal.surface_active
        } else {
            pal.surface
        };
        fill_rounded_rect(pix, *rect, 6.0 * dp, bg);
        stroke_rounded_rect(
            pix,
            *rect,
            6.0 * dp,
            (1.2 * dp).max(1.0),
            if item.selected {
                pal.accent
            } else {
                pal.border
            },
        );
        if item.selected {
            fill_rect(pix, Rect::new(rect.x, rect.y, 4.0 * dp, rect.h), pal.accent);
        }

        // Indicator box (radio / checkbox)
        let box_sz = (24.0 * dp).round();
        let ind = Rect::new(
            rect.x + 18.0 * dp,
            rect.y + ((rect.h - box_sz) * 0.5).round(),
            box_sz,
            box_sz,
        );
        let r = if page.kind == PageKind::Menu {
            box_sz * 0.5
        } else {
            4.0 * dp
        };
        if item.selected {
            fill_rounded_rect(pix, ind, r, pal.accent);
            fill_rounded_rect(pix, ind.inset(6.0 * dp), r * 0.5, pal.accent_text);
        } else {
            stroke_rounded_rect(pix, ind, r, (1.8 * dp).max(1.2), pal.border);
        }

        let tx = ind.x + ind.w + 14.0 * dp;
        let max_tw = (rect.w - (tx - rect.x) - 86.0 * dp).max(80.0);
        let t_scale = (1.55 * dp).max(1.1);
        let next_y = draw_text_wrapped(
            pix,
            &item.title,
            tx,
            rect.y + 14.0 * dp,
            max_tw,
            t_scale,
            pal.text_primary,
        );
        if !item.subtitle.is_empty() {
            let s_scale = (1.18 * dp).max(1.0);
            draw_text_wrapped(
                pix,
                &item.subtitle,
                tx,
                next_y + 4.0 * dp,
                max_tw,
                s_scale,
                pal.text_secondary,
            );
        }

        if let Some(badge) = &item.badge {
            let bw = (62.0 * dp).round();
            let bh = (24.0 * dp).round();
            let brect = Rect::new(rect.x + rect.w - bw - 14.0 * dp, rect.y + 16.0 * dp, bw, bh);
            fill_rounded_rect(pix, brect, 3.0 * dp, pal.bg);
            stroke_rounded_rect(pix, brect, 3.0 * dp, (1.0 * dp).max(1.0), pal.border);
            let ts = (1.3 * dp).max(1.0);
            let tw = measure_text(badge, ts);
            draw_text(
                pix,
                badge,
                brect.x + ((brect.w - tw) * 0.5).max(4.0),
                brect.y + 7.0 * dp,
                ts,
                pal.accent,
            );
        }
    }
}

fn render_install_page(pix: &mut Pixmap, app: &AromaApp, dp: f32) {
    let pal = app.theme.palette();
    let page = app.current_page();
    let area = app.metrics.content_area;

    let pct = (app.install_progress * 100.0).round() as u32;
    let hdr = format!("{}  ({pct}%)", page.subtitle);
    draw_text_wrapped(
        pix,
        &hdr,
        area.x,
        area.y + 6.0 * dp,
        area.w,
        (2.0 * dp).max(1.2),
        pal.text_primary,
    );

    // Progress bar
    let track = Rect::new(area.x, area.y + 48.0 * dp, area.w, (14.0 * dp).round());
    fill_rounded_rect(pix, track, 4.0 * dp, pal.surface);
    stroke_rounded_rect(pix, track, 4.0 * dp, (1.0 * dp).max(1.0), pal.border);
    let fill_w = (track.w * app.install_progress.clamp(0.0, 1.0)).max(0.0);
    if fill_w > 1.0 {
        fill_rounded_rect(
            pix,
            Rect::new(track.x, track.y, fill_w, track.h),
            4.0 * dp,
            pal.accent,
        );
    }

    // 5-phase card list
    let card_h = (56.0 * dp).round();
    let gap = (10.0 * dp).round();
    let base_y = track.y + track.h + 24.0 * dp;
    for (idx, phase) in page.phases.iter().enumerate() {
        let r = Rect::new(
            area.x,
            base_y + (idx as f32) * (card_h + gap),
            area.w,
            card_h,
        );
        let done = idx < app.install_phase || app.install_progress >= 1.0;
        let active = idx == app.install_phase && app.install_progress < 1.0;
        let border = if done {
            pal.success
        } else if active {
            pal.accent
        } else {
            pal.border
        };
        fill_rounded_rect(pix, r, 6.0 * dp, pal.surface);
        stroke_rounded_rect(pix, r, 6.0 * dp, (1.2 * dp).max(1.0), border);
        fill_rect(pix, Rect::new(r.x, r.y, 4.0 * dp, r.h), border);

        let tag = if done {
            "[OK]"
        } else if active {
            "[..]"
        } else {
            "[  ]"
        };
        let label = format!("{tag}  {}", phase);
        draw_text(
            pix,
            &label,
            r.x + 18.0 * dp,
            r.y + 20.0 * dp,
            (1.85 * dp).max(1.1),
            if done || active {
                pal.text_primary
            } else {
                pal.text_secondary
            },
        );
    }
}

fn draw_pill_button(
    pix: &mut Pixmap,
    rect: Rect,
    label: &str,
    bg: Rgba,
    border: Rgba,
    fg: Rgba,
    dp: f32,
) {
    fill_rounded_rect(pix, rect, 4.0 * dp, bg);
    stroke_rounded_rect(pix, rect, 4.0 * dp, (1.2 * dp).max(1.0), border);
    let scale = (1.6 * dp).max(1.0);
    let tw = measure_text(label, scale);
    let tx = rect.x + ((rect.w - tw) * 0.5).max(4.0);
    let ty = rect.y + ((rect.h - 7.0 * scale) * 0.5).max(2.0);
    draw_text(pix, label, tx, ty, scale, fg);
}

fn draw_action_button(
    pix: &mut Pixmap,
    rect: Rect,
    label: &str,
    bg: Rgba,
    border: Rgba,
    fg: Rgba,
    dp: f32,
) {
    fill_rounded_rect(pix, rect, 4.0 * dp, bg);
    stroke_rounded_rect(pix, rect, 4.0 * dp, (1.4 * dp).max(1.0), border);
    let scale = (2.1 * dp).max(1.2);
    let tw = measure_text(label, scale);
    let tx = rect.x + ((rect.w - tw) * 0.5).max(8.0);
    let ty = rect.y + ((rect.h - 7.0 * scale) * 0.5).max(4.0);
    draw_text(pix, label, tx, ty, scale, fg);
}

fn draw_aroma_spark(pix: &mut Pixmap, rect: Rect, color: Rgba, dp: f32) {
    let cx = rect.x + rect.w * 0.5;
    let cy = rect.y + rect.h * 0.5;
    let arm = rect.w * 0.28;
    let mut pb = PathBuilder::new();
    // Vertical, horizontal, and diagonal star strokes
    pb.move_to(cx, cy - arm);
    pb.line_to(cx, cy + arm);
    pb.move_to(cx - arm, cy);
    pb.line_to(cx + arm, cy);
    let d = arm * 0.7;
    pb.move_to(cx - d, cy - d);
    pb.line_to(cx + d, cy + d);
    pb.move_to(cx + d, cy - d);
    pb.line_to(cx - d, cy + d);

    if let Some(path) = pb.finish() {
        let mut paint = Paint::default();
        paint.set_color(color.to_skia());
        paint.anti_alias = true;
        let stroke = Stroke {
            width: (2.2 * dp).max(1.5),
            ..Stroke::default()
        };
        pix.stroke_path(&path, &paint, &stroke, Transform::identity(), None);
    }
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

fn rounded_rect_path(rect: Rect, radius: f32) -> Option<tiny_skia::Path> {
    let r = radius.min(rect.w * 0.5).min(rect.h * 0.5).max(0.0);
    let x0 = rect.x;
    let y0 = rect.y;
    let x1 = rect.x + rect.w;
    let y1 = rect.y + rect.h;
    let mut pb = PathBuilder::new();
    pb.move_to(x0 + r, y0);
    pb.line_to(x1 - r, y0);
    pb.quad_to(x1, y0, x1, y0 + r);
    pb.line_to(x1, y1 - r);
    pb.quad_to(x1, y1, x1 - r, y1);
    pb.line_to(x0 + r, y1);
    pb.quad_to(x0, y1, x0, y1 - r);
    pb.line_to(x0, y0 + r);
    pb.quad_to(x0, y0, x0 + r, y0);
    pb.close();
    pb.finish()
}

fn fill_rounded_rect(pix: &mut Pixmap, rect: Rect, radius: f32, color: Rgba) {
    let Some(path) = rounded_rect_path(rect, radius) else {
        return;
    };
    let mut paint = Paint::default();
    paint.set_color(color.to_skia());
    paint.anti_alias = true;
    pix.fill_path(
        &path,
        &paint,
        FillRule::Winding,
        Transform::identity(),
        None,
    );
}

fn stroke_rounded_rect(pix: &mut Pixmap, rect: Rect, radius: f32, width: f32, color: Rgba) {
    let Some(path) = rounded_rect_path(rect, radius) else {
        return;
    };
    let mut paint = Paint::default();
    paint.set_color(color.to_skia());
    paint.anti_alias = true;
    let stroke = Stroke {
        width,
        ..Stroke::default()
    };
    pix.stroke_path(&path, &paint, &stroke, Transform::identity(), None);
}

/* ---- Zero-dependency crisp 5x7 pixel-grid font renderer (placeholder until cosmic-text TTF) ---- */

fn measure_text(text: &str, scale: f32) -> f32 {
    text.chars().count() as f32 * (6.0 * scale)
}

fn truncate_text(text: &str, max_w: f32, scale: f32) -> String {
    let char_w = 6.0 * scale;
    let max_chars = ((max_w / char_w).floor() as usize).max(3);
    let count = text.chars().count();
    if count <= max_chars {
        return text.to_string();
    }
    let keep = max_chars.saturating_sub(2);
    let mut out: String = text.chars().take(keep).collect();
    out.push_str("..");
    out
}

fn draw_text_wrapped(
    pix: &mut Pixmap,
    text: &str,
    x: f32,
    mut y: f32,
    max_w: f32,
    scale: f32,
    color: Rgba,
) -> f32 {
    let char_w = 6.0 * scale;
    let max_chars = ((max_w / char_w).floor() as usize).max(8);
    let line_h = 10.0 * scale;

    let mut line = String::new();
    for word in text.split_whitespace() {
        let candidate_len = if line.is_empty() {
            word.chars().count()
        } else {
            line.chars().count() + 1 + word.chars().count()
        };
        if !line.is_empty() && candidate_len > max_chars {
            draw_text(pix, &line, x, y, scale, color);
            y += line_h;
            line.clear();
        }
        if !line.is_empty() {
            line.push(' ');
        }
        line.push_str(word);
    }
    if !line.is_empty() {
        draw_text(pix, &line, x, y, scale, color);
        y += line_h;
    }
    y
}

fn draw_text(pix: &mut Pixmap, text: &str, mut x: f32, y: f32, scale: f32, color: Rgba) {
    let mut paint = Paint::default();
    paint.set_color(color.to_skia());
    paint.anti_alias = false;
    let cell = scale.max(1.0);

    for ch in text.chars() {
        let rows = glyph_5x7(ch);
        for (ry, &bits) in rows.iter().enumerate() {
            for rx in 0..5 {
                if (bits >> (4 - rx)) & 1 != 0
                    && let Some(sr) =
                        SkiaRect::from_xywh(x + rx as f32 * cell, y + ry as f32 * cell, cell, cell)
                {
                    pix.fill_rect(sr, &paint, Transform::identity(), None);
                }
            }
        }
        x += 6.0 * cell;
    }
}

/// Compact 5x7 uppercase/ASCII bitmap glyph table so headless & bare-recovery rendering
/// always produces readable text even when no external `.ttf` font asset is mounted.
fn glyph_5x7(c: char) -> [u8; 7] {
    match c.to_ascii_uppercase() {
        'A' => [0x0E, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11],
        'B' => [0x1E, 0x11, 0x11, 0x1E, 0x11, 0x11, 0x1E],
        'C' => [0x0E, 0x11, 0x10, 0x10, 0x10, 0x11, 0x0E],
        'D' => [0x1C, 0x12, 0x11, 0x11, 0x11, 0x12, 0x1C],
        'E' => [0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x1F],
        'F' => [0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x10],
        'G' => [0x0E, 0x11, 0x10, 0x17, 0x11, 0x11, 0x0F],
        'H' => [0x11, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11],
        'I' => [0x0E, 0x04, 0x04, 0x04, 0x04, 0x04, 0x0E],
        'J' => [0x07, 0x02, 0x02, 0x02, 0x12, 0x12, 0x0C],
        'K' => [0x11, 0x12, 0x14, 0x18, 0x14, 0x12, 0x11],
        'L' => [0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x1F],
        'M' => [0x11, 0x1B, 0x15, 0x15, 0x11, 0x11, 0x11],
        'N' => [0x11, 0x19, 0x15, 0x13, 0x11, 0x11, 0x11],
        'O' => [0x0E, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E],
        'P' => [0x1E, 0x11, 0x11, 0x1E, 0x10, 0x10, 0x10],
        'Q' => [0x0E, 0x11, 0x11, 0x11, 0x15, 0x12, 0x0D],
        'R' => [0x1E, 0x11, 0x11, 0x1E, 0x14, 0x12, 0x11],
        'S' => [0x0F, 0x10, 0x10, 0x0E, 0x01, 0x01, 0x1E],
        'T' => [0x1F, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04],
        'U' => [0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E],
        'V' => [0x11, 0x11, 0x11, 0x11, 0x11, 0x0A, 0x04],
        'W' => [0x11, 0x11, 0x11, 0x15, 0x15, 0x1B, 0x11],
        'X' => [0x11, 0x11, 0x0A, 0x04, 0x0A, 0x11, 0x11],
        'Y' => [0x11, 0x11, 0x0A, 0x04, 0x04, 0x04, 0x04],
        'Z' => [0x1F, 0x01, 0x02, 0x04, 0x08, 0x10, 0x1F],
        '0' => [0x0E, 0x11, 0x13, 0x15, 0x19, 0x11, 0x0E],
        '1' => [0x04, 0x0C, 0x04, 0x04, 0x04, 0x04, 0x0E],
        '2' => [0x0E, 0x11, 0x01, 0x06, 0x08, 0x10, 0x1F],
        '3' => [0x1E, 0x01, 0x01, 0x0E, 0x01, 0x01, 0x1E],
        '4' => [0x02, 0x06, 0x0A, 0x12, 0x1F, 0x02, 0x02],
        '5' => [0x1F, 0x10, 0x1E, 0x01, 0x01, 0x11, 0x0E],
        '6' => [0x0E, 0x10, 0x1E, 0x11, 0x11, 0x11, 0x0E],
        '7' => [0x1F, 0x01, 0x02, 0x04, 0x08, 0x08, 0x08],
        '8' => [0x0E, 0x11, 0x11, 0x0E, 0x11, 0x11, 0x0E],
        '9' => [0x0E, 0x11, 0x11, 0x0F, 0x01, 0x02, 0x0C],
        '.' => [0x00, 0x00, 0x00, 0x00, 0x00, 0x0C, 0x0C],
        ',' => [0x00, 0x00, 0x00, 0x00, 0x04, 0x04, 0x08],
        ':' => [0x00, 0x0C, 0x0C, 0x00, 0x0C, 0x0C, 0x00],
        '-' => [0x00, 0x00, 0x00, 0x1F, 0x00, 0x00, 0x00],
        '+' => [0x00, 0x04, 0x04, 0x1F, 0x04, 0x04, 0x00],
        '/' => [0x01, 0x02, 0x02, 0x04, 0x08, 0x08, 0x10],
        '&' => [0x0C, 0x12, 0x14, 0x08, 0x15, 0x12, 0x0D],
        '%' => [0x19, 0x19, 0x02, 0x04, 0x08, 0x13, 0x13],
        '(' => [0x02, 0x04, 0x08, 0x08, 0x08, 0x04, 0x02],
        ')' => [0x08, 0x04, 0x02, 0x02, 0x02, 0x04, 0x08],
        '[' => [0x0E, 0x08, 0x08, 0x08, 0x08, 0x08, 0x0E],
        ']' => [0x0E, 0x02, 0x02, 0x02, 0x02, 0x02, 0x0E],
        '|' => [0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04],
        '*' | '·' => [0x00, 0x00, 0x0E, 0x0E, 0x0E, 0x00, 0x00],
        '—' | '–' => [0x00, 0x00, 0x00, 0x1F, 0x00, 0x00, 0x00],
        '!' => [0x04, 0x04, 0x04, 0x04, 0x04, 0x00, 0x04],
        '?' => [0x0E, 0x11, 0x02, 0x04, 0x04, 0x00, 0x04],
        '_' => [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x1F],
        _ => [0x00; 7],
    }
}
