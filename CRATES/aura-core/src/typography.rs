//! Embedded IBM Plex Sans & IBM Plex Mono TrueType typography engine (`fontdue`)
//! with cached glyph rasterization and integer fixed-point alpha blending.
//!
//! Fonts: IBM Plex (SIL Open Font License 1.1, embedded directly in the binary).

use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};

use fontdue::{Font, FontSettings, Metrics};
use tiny_skia::Pixmap;

use crate::theme::Rgba;

static PLEX_LIGHT_BYTES: &[u8] = include_bytes!("../../../ASSETS/fonts/IBMPlexSans-Light.ttf");
static PLEX_REGULAR_BYTES: &[u8] = include_bytes!("../../../ASSETS/fonts/IBMPlexSans-Regular.ttf");
static PLEX_MEDIUM_BYTES: &[u8] = include_bytes!("../../../ASSETS/fonts/IBMPlexSans-Medium.ttf");
static PLEX_MONO_BYTES: &[u8] = include_bytes!("../../../ASSETS/fonts/IBMPlexMono-Regular.ttf");

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FontFace {
    PlexSansLight,
    PlexSansRegular,
    PlexSansMedium,
    PlexMonoRegular,
}

impl FontFace {
    pub const ALL: [FontFace; 4] = [
        FontFace::PlexSansLight,
        FontFace::PlexSansRegular,
        FontFace::PlexSansMedium,
        FontFace::PlexMonoRegular,
    ];

    pub const fn id(self) -> u8 {
        match self {
            FontFace::PlexSansLight => 0,
            FontFace::PlexSansRegular => 1,
            FontFace::PlexSansMedium => 2,
            FontFace::PlexMonoRegular => 3,
        }
    }

    pub const fn from_id(id: u8) -> Self {
        match id {
            0 => FontFace::PlexSansLight,
            2 => FontFace::PlexSansMedium,
            3 => FontFace::PlexMonoRegular,
            _ => FontFace::PlexSansRegular,
        }
    }

    pub const fn file_name(self) -> &'static str {
        match self {
            FontFace::PlexSansLight => "IBMPlexSans-Light.ttf",
            FontFace::PlexSansRegular => "IBMPlexSans-Regular.ttf",
            FontFace::PlexSansMedium => "IBMPlexSans-Medium.ttf",
            FontFace::PlexMonoRegular => "IBMPlexMono-Regular.ttf",
        }
    }
}

/// Raw embedded IBM Plex TrueType bytes (for sharing with GPU bridges such as `AuraBridge.dex`).
pub const fn embedded_font_bytes(face: FontFace) -> &'static [u8] {
    match face {
        FontFace::PlexSansLight => PLEX_LIGHT_BYTES,
        FontFace::PlexSansRegular => PLEX_REGULAR_BYTES,
        FontFace::PlexSansMedium => PLEX_MEDIUM_BYTES,
        FontFace::PlexMonoRegular => PLEX_MONO_BYTES,
    }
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

struct CachedGlyph {
    metrics: Metrics,
    bitmap: Vec<u8>,
}

const MAX_GLYPH_CACHE_ENTRIES: usize = 4096;

type GlyphCacheMap = HashMap<(u8, u16, char), Arc<CachedGlyph>>;

fn glyph_cache() -> &'static Mutex<GlyphCacheMap> {
    static CACHE: OnceLock<Mutex<GlyphCacheMap>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::with_capacity(512)))
}

fn rasterize_cached(face: FontFace, px: f32, ch: char) -> Arc<CachedGlyph> {
    let key = (face.id(), (px * 2.0).round().clamp(12.0, 4096.0) as u16, ch);
    if let Ok(guard) = glyph_cache().lock()
        && let Some(hit) = guard.get(&key)
    {
        return Arc::clone(hit);
    }
    let font = get_font(face);
    let (metrics, bitmap) = font.rasterize(ch, px);
    let entry = Arc::new(CachedGlyph { metrics, bitmap });
    if let Ok(mut guard) = glyph_cache().lock() {
        if guard.len() >= MAX_GLYPH_CACHE_ENTRIES {
            guard.clear();
        }
        guard.insert(key, Arc::clone(&entry));
    }
    entry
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

/// Word-wrap `text` into single-line strings respecting `max_width` and optional `max_lines`.
pub fn wrap_lines(
    text: &str,
    max_width: f32,
    face: FontFace,
    px_size: f32,
    max_lines: Option<usize>,
) -> Vec<String> {
    let mut lines = Vec::new();
    let mut line = String::new();

    for word in text.split_whitespace() {
        let candidate = if line.is_empty() {
            word.to_string()
        } else {
            format!("{line} {word}")
        };
        if !line.is_empty() && measure_text(&candidate, face, px_size) > max_width {
            if let Some(limit) = max_lines
                && lines.len() + 1 >= limit
            {
                lines.push(truncate_to_width(&candidate, face, px_size, max_width));
                return lines;
            }
            lines.push(std::mem::take(&mut line));
            line = word.to_string();
        } else {
            line = candidate;
        }
    }
    if !line.is_empty() {
        lines.push(truncate_to_width(&line, face, px_size, max_width));
    }
    lines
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
    draw_text_clipped_rect(
        pix,
        text,
        x,
        top_y,
        face,
        px_size,
        color,
        clip_y.map(|(a, b)| (0.0, a, pix.width() as f32, b)),
    )
}

/// Draw IBM Plex text clipped to an optional `(min_x, min_y, max_x, max_y)` rectangle.
#[allow(clippy::too_many_arguments)]
pub fn draw_text_clipped_rect(
    pix: &mut Pixmap,
    text: &str,
    x: f32,
    top_y: f32,
    face: FontFace,
    px_size: f32,
    color: Rgba,
    clip_rect: Option<(f32, f32, f32, f32)>,
) -> f32 {
    if color.a == 0 || text.is_empty() {
        return x;
    }
    let font = get_font(face);
    let px = px_size.max(6.0);
    let ascent = font
        .horizontal_line_metrics(px)
        .map_or(px * 0.8, |m| m.ascent);
    let baseline_y = top_y + ascent;

    let pw = pix.width() as i32;
    let ph = pix.height() as i32;
    let (cx_min, cy_min, cx_max, cy_max) = match clip_rect {
        Some((x0, y0, x1, y1)) => (
            (x0.floor() as i32).max(0),
            (y0.floor() as i32).max(0),
            (x1.ceil() as i32).min(pw),
            (y1.ceil() as i32).min(ph),
        ),
        None => (0, 0, pw, ph),
    };
    if cx_min >= cx_max || cy_min >= cy_max {
        return x;
    }

    let data = pix.data_mut();
    let sr = color.r as u32;
    let sg = color.g as u32;
    let sb = color.b as u32;
    let sa = color.a as u32;

    let mut caret_x = x;
    let mut prev: Option<char> = None;

    for ch in text.chars() {
        if let Some(p) = prev
            && let Some(kern) = font.horizontal_kern(p, ch, px)
        {
            caret_x += kern;
        }
        let glyph = rasterize_cached(face, px, ch);
        let metrics = glyph.metrics;
        if metrics.width > 0 && metrics.height > 0 {
            let gx0 = (caret_x + metrics.xmin as f32).round() as i32;
            let gy0 = (baseline_y - metrics.ymin as f32 - metrics.height as f32).round() as i32;
            let gw = metrics.width as i32;
            let gh = metrics.height as i32;

            let ly_start = (cy_min - gy0).max(0);
            let ly_end = (cy_max - gy0).min(gh);
            let lx_start = (cx_min - gx0).max(0);
            let lx_end = (cx_max - gx0).min(gw);

            if ly_start < ly_end && lx_start < lx_end {
                let bitmap = &glyph.bitmap;
                for ly in ly_start..ly_end {
                    let py = (gy0 + ly) as usize;
                    let row_src = (ly * gw) as usize;
                    let row_dst = py * (pw as usize);
                    for lx in lx_start..lx_end {
                        let cov = bitmap[row_src + lx as usize] as u32;
                        if cov == 0 {
                            continue;
                        }
                        let a = (cov * sa + 127) / 255;
                        if a == 0 {
                            continue;
                        }
                        let idx = (row_dst + (gx0 + lx) as usize) * 4;
                        if a >= 255 {
                            data[idx] = sr as u8;
                            data[idx + 1] = sg as u8;
                            data[idx + 2] = sb as u8;
                            data[idx + 3] = 255;
                        } else {
                            let inv = 255 - a;
                            data[idx] = ((sr * a + data[idx] as u32 * inv + 127) / 255) as u8;
                            data[idx + 1] =
                                ((sg * a + data[idx + 1] as u32 * inv + 127) / 255) as u8;
                            data[idx + 2] =
                                ((sb * a + data[idx + 2] as u32 * inv + 127) / 255) as u8;
                            data[idx + 3] =
                                ((a * 255 + data[idx + 3] as u32 * inv + 127) / 255) as u8;
                        }
                    }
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
    for line in wrap_lines(text, max_width, face, px_size, max_lines) {
        draw_text_clipped(pix, &line, x, top_y, face, px_size, color, clip_y);
        top_y += lh;
    }
    top_y
}
