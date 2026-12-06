//! Embedded IBM Plex Sans & IBM Plex Mono TrueType typography engine (`fontdue`).
//!
//! Fonts: IBM Plex (SIL Open Font License 1.1, embedded directly in the binary).

use std::sync::OnceLock;

use fontdue::{Font, FontSettings};
use tiny_skia::Pixmap;

use crate::theme::Rgba;

static PLEX_LIGHT_BYTES: &[u8] = include_bytes!("../../../assets/fonts/IBMPlexSans-Light.ttf");
static PLEX_REGULAR_BYTES: &[u8] = include_bytes!("../../../assets/fonts/IBMPlexSans-Regular.ttf");
static PLEX_MEDIUM_BYTES: &[u8] = include_bytes!("../../../assets/fonts/IBMPlexSans-Medium.ttf");
static PLEX_MONO_BYTES: &[u8] = include_bytes!("../../../assets/fonts/IBMPlexMono-Regular.ttf");

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FontFace {
    PlexSansLight,
    PlexSansRegular,
    PlexSansMedium,
    PlexMonoRegular,
}

struct FontBank {
    light: Font,
    regular: Font,
    medium: Font,
    mono: Font,
}

fn bank() -> &'static FontBank {
    static BANK: OnceLock<FontBank> = OnceLock::new();
    BANK.get_or_init(|| {
        let cfg = FontSettings {
            scale: 48.0,
            ..FontSettings::default()
        };
        FontBank {
            light: Font::from_bytes(PLEX_LIGHT_BYTES, cfg).expect("valid IBMPlexSans-Light.ttf"),
            regular: Font::from_bytes(PLEX_REGULAR_BYTES, cfg)
                .expect("valid IBMPlexSans-Regular.ttf"),
            medium: Font::from_bytes(PLEX_MEDIUM_BYTES, cfg).expect("valid IBMPlexSans-Medium.ttf"),
            mono: Font::from_bytes(PLEX_MONO_BYTES, cfg).expect("valid IBMPlexMono-Regular.ttf"),
        }
    })
}

fn get_font(face: FontFace) -> &'static Font {
    let b = bank();
    match face {
        FontFace::PlexSansLight => &b.light,
        FontFace::PlexSansRegular => &b.regular,
        FontFace::PlexSansMedium => &b.medium,
        FontFace::PlexMonoRegular => &b.mono,
    }
}

/// Measure the advance width of a single-line UTF-8 string in pixels.
pub fn measure_text(text: &str, face: FontFace, px_size: f32) -> f32 {
    let font = get_font(face);
    let px = px_size.max(6.0);
    let mut width = 0.0f32;
    let mut prev: Option<char> = None;
    for ch in text.chars() {
        if let Some(p) = prev
            && let Some(kern) = font.horizontal_kern(p, ch, px)
        {
            width += kern;
        }
        width += font.metrics(ch, px).advance_width;
        prev = Some(ch);
    }
    width
}

/// Line height recommendation (IBM Carbon ~1.36x leading).
pub fn line_height(px_size: f32) -> f32 {
    (px_size * 1.36).round()
}

/// Truncate text with an ellipsis (`...`) so it fits strictly within `max_width` pixels.
pub fn truncate_to_width(text: &str, face: FontFace, px_size: f32, max_width: f32) -> String {
    if measure_text(text, face, px_size) <= max_width {
        return text.to_string();
    }
    let dots = "...";
    let dots_w = measure_text(dots, face, px_size);
    let budget = (max_width - dots_w).max(0.0);
    let font = get_font(face);
    let px = px_size.max(6.0);
    let mut out = String::new();
    let mut cur = 0.0f32;
    let mut prev: Option<char> = None;
    for ch in text.chars() {
        let kern = prev
            .and_then(|p| font.horizontal_kern(p, ch, px))
            .unwrap_or(0.0);
        let adv = font.metrics(ch, px).advance_width;
        if cur + kern + adv > budget {
            break;
        }
        cur += kern + adv;
        out.push(ch);
        prev = Some(ch);
    }
    out.push_str(dots);
    out
}

/// Draw crisp anti-aliased IBM Plex text with top-left origin `(x, top_y)`.
pub fn draw_text(
    pix: &mut Pixmap,
    text: &str,
    x: f32,
    top_y: f32,
    face: FontFace,
    px_size: f32,
    color: Rgba,
) -> f32 {
    draw_text_clipped(pix, text, x, top_y, face, px_size, color, None)
}

/// Draw IBM Plex text clipped to an optional `[clip_top, clip_bottom]` vertical band.
#[allow(clippy::too_many_arguments)]
pub fn draw_text_clipped(
    pix: &mut Pixmap,
    text: &str,
    x: f32,
    top_y: f32,
    face: FontFace,
    px_size: f32,
    color: Rgba,
    clip_y: Option<(f32, f32)>,
) -> f32 {
    let font = get_font(face);
    let px = px_size.max(6.0);
    let ascent = font
        .horizontal_line_metrics(px)
        .map_or(px * 0.8, |m| m.ascent);
    let baseline_y = top_y + ascent;

    let pw = pix.width() as i32;
    let ph = pix.height() as i32;
    let (cy_min, cy_max) = match clip_y {
        Some((a, b)) => (a.floor() as i32, b.ceil() as i32),
        None => (0, ph),
    };
    let cy_min = cy_min.max(0);
    let cy_max = cy_max.min(ph);
    if cy_min >= cy_max {
        return x;
    }

    let data = pix.data_mut();
    let sr = color.r as f32;
    let sg = color.g as f32;
    let sb = color.b as f32;
    let sa = color.a as f32 / 255.0;

    let mut caret_x = x;
    let mut prev: Option<char> = None;

    for ch in text.chars() {
        if let Some(p) = prev
            && let Some(kern) = font.horizontal_kern(p, ch, px)
        {
            caret_x += kern;
        }
        let (metrics, bitmap) = font.rasterize(ch, px);
        if metrics.width > 0 && metrics.height > 0 {
            let gx0 = (caret_x + metrics.xmin as f32).round() as i32;
            let gy0 = (baseline_y - metrics.ymin as f32 - metrics.height as f32).round() as i32;
            let gw = metrics.width as i32;
            let gh = metrics.height as i32;

            for ly in 0..gh {
                let py = gy0 + ly;
                if py < cy_min || py >= cy_max {
                    continue;
                }
                let row_src = (ly * gw) as usize;
                let row_dst = (py * pw) as usize;
                for lx in 0..gw {
                    let cov = bitmap[row_src + lx as usize];
                    if cov == 0 {
                        continue;
                    }
                    let px_x = gx0 + lx;
                    if px_x < 0 || px_x >= pw {
                        continue;
                    }
                    let alpha = (cov as f32 / 255.0) * sa;
                    let inv = 1.0 - alpha;
                    let idx = (row_dst + px_x as usize) * 4;
                    data[idx] = (sr * alpha + data[idx] as f32 * inv)
                        .round()
                        .clamp(0.0, 255.0) as u8;
                    data[idx + 1] = (sg * alpha + data[idx + 1] as f32 * inv)
                        .round()
                        .clamp(0.0, 255.0) as u8;
                    data[idx + 2] = (sb * alpha + data[idx + 2] as f32 * inv)
                        .round()
                        .clamp(0.0, 255.0) as u8;
                    data[idx + 3] = (alpha * 255.0 + data[idx + 3] as f32 * inv)
                        .round()
                        .clamp(0.0, 255.0) as u8;
                }
            }
        }
        caret_x += metrics.advance_width;
        prev = Some(ch);
    }
    caret_x
}

/// Word-wrap and draw multi-line IBM Plex text; returns the Y coordinate below the final line.
#[allow(clippy::too_many_arguments)]
pub fn draw_text_wrapped(
    pix: &mut Pixmap,
    text: &str,
    x: f32,
    mut top_y: f32,
    max_width: f32,
    face: FontFace,
    px_size: f32,
    color: Rgba,
    max_lines: Option<usize>,
    clip_y: Option<(f32, f32)>,
) -> f32 {
    let lh = line_height(px_size);
    let mut line = String::new();
    let mut drawn = 0usize;

    for word in text.split_whitespace() {
        let candidate = if line.is_empty() {
            word.to_string()
        } else {
            format!("{line} {word}")
        };
        if !line.is_empty() && measure_text(&candidate, face, px_size) > max_width {
            if let Some(limit) = max_lines
                && drawn + 1 >= limit
            {
                let clipped = truncate_to_width(&candidate, face, px_size, max_width);
                draw_text_clipped(pix, &clipped, x, top_y, face, px_size, color, clip_y);
                return top_y + lh;
            }
            draw_text_clipped(pix, &line, x, top_y, face, px_size, color, clip_y);
            top_y += lh;
            drawn += 1;
            line = word.to_string();
        } else {
            line = candidate;
        }
    }
    if !line.is_empty() {
        let final_line = truncate_to_width(&line, face, px_size, max_width);
        draw_text_clipped(pix, &final_line, x, top_y, face, px_size, color, clip_y);
        top_y += lh;
    }
    top_y
}
