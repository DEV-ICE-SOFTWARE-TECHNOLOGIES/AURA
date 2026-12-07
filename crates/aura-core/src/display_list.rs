//! Compact zero-copy binary GPU DisplayList + Turbo-CPU Software Rasterizer.
//!
//! All AURA rendering (IBM 2x-Grid UI, Carbon vector icons, Splashscreen, and the
//! Generative IBM Kinetic Background) emits into a single `DisplayList`.
//!
//! - On **Android OS**, the compact binary command stream (~3-10 KB/frame) is streamed
//!   directly to `AuraBridge` and executed on the GPU via Android HWUI (`Skia Vulkan / GLES`)
//!   at full native 120 Hz without copying 18 MB framebuffers.
//! - On **Recovery / Headless PNG / WASM**, `rasterize_into` replays the exact same stream
//!   on a reused `Pixmap` with cached glyphs and direct SIMD-friendly scanline fills.

use std::f32::consts::PI;

use tiny_skia::{LineCap, LineJoin, Paint, PathBuilder, Pixmap, Stroke, Transform};

use crate::layout::Rect;
use crate::theme::Rgba;
use crate::typography::{FontFace, draw_text_clipped_rect};

pub const OP_CLEAR: u8 = 0x01;
pub const OP_PUSH_CLIP: u8 = 0x02;
pub const OP_POP_CLIP: u8 = 0x03;
pub const OP_FILL_RECT: u8 = 0x04;
pub const OP_STROKE_RECT: u8 = 0x05;
pub const OP_STROKE_LINE: u8 = 0x06;
pub const OP_FILL_CIRCLE: u8 = 0x07;
pub const OP_STROKE_CIRCLE: u8 = 0x08;
pub const OP_STROKE_ARC: u8 = 0x09;
pub const OP_DRAW_TEXT: u8 = 0x0A;
pub const OP_STROKE_POLYLINE: u8 = 0x0B;

/// Reusable binary vector command buffer for one frame.
#[derive(Debug, Clone, Default)]
pub struct DisplayList {
    width: u32,
    height: u32,
    bytes: Vec<u8>,
}

impl DisplayList {
    pub fn new(width: u32, height: u32) -> Self {
        Self {
            width,
            height,
            bytes: Vec::with_capacity(16 * 1024),
        }
    }

    pub fn reset(&mut self, width: u32, height: u32) {
        self.width = width;
        self.height = height;
        self.bytes.clear();
    }

    pub fn width(&self) -> u32 {
        self.width
    }

    pub fn height(&self) -> u32 {
        self.height
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    #[inline]
    fn push_f32(&mut self, v: f32) {
        self.bytes.extend_from_slice(&v.to_le_bytes());
    }

    #[inline]
    fn push_rgba(&mut self, c: Rgba) {
        self.bytes.extend_from_slice(&[c.r, c.g, c.b, c.a]);
    }

    pub fn clear(&mut self, color: Rgba) {
        self.bytes.push(OP_CLEAR);
        self.push_rgba(color);
    }

    pub fn push_clip(&mut self, rect: Rect) {
        self.bytes.push(OP_PUSH_CLIP);
        self.push_f32(rect.x);
        self.push_f32(rect.y);
        self.push_f32(rect.w);
        self.push_f32(rect.h);
    }

    pub fn pop_clip(&mut self) {
        self.bytes.push(OP_POP_CLIP);
    }

    pub fn fill_rect(&mut self, rect: Rect, color: Rgba) {
        if color.a == 0 || rect.w <= 0.0 || rect.h <= 0.0 {
            return;
        }
        self.bytes.push(OP_FILL_RECT);
        self.push_f32(rect.x);
        self.push_f32(rect.y);
        self.push_f32(rect.w);
        self.push_f32(rect.h);
        self.push_rgba(color);
    }

    pub fn stroke_rect(&mut self, rect: Rect, stroke_w: f32, color: Rgba) {
        if color.a == 0 || rect.w <= 0.0 || rect.h <= 0.0 || stroke_w <= 0.0 {
            return;
        }
        self.bytes.push(OP_STROKE_RECT);
        self.push_f32(rect.x);
        self.push_f32(rect.y);
        self.push_f32(rect.w);
        self.push_f32(rect.h);
        self.push_f32(stroke_w);
        self.push_rgba(color);
    }

    pub fn stroke_line(&mut self, x0: f32, y0: f32, x1: f32, y1: f32, stroke_w: f32, color: Rgba) {
        if color.a == 0 || stroke_w <= 0.0 {
            return;
        }
        self.bytes.push(OP_STROKE_LINE);
        self.push_f32(x0);
        self.push_f32(y0);
        self.push_f32(x1);
        self.push_f32(y1);
        self.push_f32(stroke_w);
        self.push_rgba(color);
    }

    pub fn fill_circle(&mut self, cx: f32, cy: f32, radius: f32, color: Rgba) {
        if color.a == 0 || radius <= 0.0 {
            return;
        }
        self.bytes.push(OP_FILL_CIRCLE);
        self.push_f32(cx);
        self.push_f32(cy);
        self.push_f32(radius);
        self.push_rgba(color);
    }

    pub fn stroke_circle(&mut self, cx: f32, cy: f32, radius: f32, stroke_w: f32, color: Rgba) {
        if color.a == 0 || radius <= 0.0 || stroke_w <= 0.0 {
            return;
        }
        self.bytes.push(OP_STROKE_CIRCLE);
        self.push_f32(cx);
        self.push_f32(cy);
        self.push_f32(radius);
        self.push_f32(stroke_w);
        self.push_rgba(color);
    }

    #[allow(clippy::too_many_arguments)]
    pub fn stroke_arc(
        &mut self,
        cx: f32,
        cy: f32,
        radius: f32,
        start_deg: f32,
        sweep_deg: f32,
        stroke_w: f32,
        color: Rgba,
    ) {
        if color.a == 0 || radius <= 0.0 || sweep_deg.abs() < 0.1 || stroke_w <= 0.0 {
            return;
        }
        self.bytes.push(OP_STROKE_ARC);
        self.push_f32(cx);
        self.push_f32(cy);
        self.push_f32(radius);
        self.push_f32(start_deg);
        self.push_f32(sweep_deg);
        self.push_f32(stroke_w);
        self.push_rgba(color);
    }

    pub fn draw_text(
        &mut self,
        text: &str,
        x: f32,
        top_y: f32,
        face: FontFace,
        px_size: f32,
        color: Rgba,
    ) {
        if color.a == 0 || text.is_empty() {
            return;
        }
        let raw = text.as_bytes();
        let len = raw.len().min(u16::MAX as usize) as u16;
        self.bytes.push(OP_DRAW_TEXT);
        self.push_f32(x);
        self.push_f32(top_y);
        self.push_f32(px_size);
        self.bytes.push(face.id());
        self.push_rgba(color);
        self.bytes.extend_from_slice(&len.to_le_bytes());
        self.bytes.extend_from_slice(&raw[..len as usize]);
    }

    pub fn stroke_polyline(
        &mut self,
        pts: &[(f32, f32)],
        closed: bool,
        stroke_w: f32,
        color: Rgba,
    ) {
        if color.a == 0 || pts.len() < 2 || stroke_w <= 0.0 {
            return;
        }
        let count = pts.len().min(u16::MAX as usize) as u16;
        self.bytes.push(OP_STROKE_POLYLINE);
        self.bytes.push(u8::from(closed));
        self.push_f32(stroke_w);
        self.push_rgba(color);
        self.bytes.extend_from_slice(&count.to_le_bytes());
        for &(x, y) in &pts[..count as usize] {
            self.push_f32(x);
            self.push_f32(y);
        }
    }

    /// Execute the DisplayList onto a reusable CPU `Pixmap` (Recovery / Headless / WASM).
    pub fn rasterize_into(&self, pix: &mut Pixmap) {
        let mut cursor = Cursor::new(&self.bytes);
        let full = (0.0f32, 0.0f32, pix.width() as f32, pix.height() as f32);
        let mut clip_stack: Vec<(f32, f32, f32, f32)> = Vec::with_capacity(8);

        while let Some(op) = cursor.read_u8() {
            let cur_clip = clip_stack.last().copied().unwrap_or(full);
            match op {
                OP_CLEAR => {
                    let Some(c) = cursor.read_rgba() else {
                        break;
                    };
                    fast_clear(pix, c);
                }
                OP_PUSH_CLIP => {
                    let (Some(x), Some(y), Some(w), Some(h)) = (
                        cursor.read_f32(),
                        cursor.read_f32(),
                        cursor.read_f32(),
                        cursor.read_f32(),
                    ) else {
                        break;
                    };
                    let next = intersect_clip(cur_clip, (x, y, x + w, y + h));
                    clip_stack.push(next);
                }
                OP_POP_CLIP => {
                    clip_stack.pop();
                }
                OP_FILL_RECT => {
                    let (Some(x), Some(y), Some(w), Some(h), Some(c)) = (
                        cursor.read_f32(),
                        cursor.read_f32(),
                        cursor.read_f32(),
                        cursor.read_f32(),
                        cursor.read_rgba(),
                    ) else {
                        break;
                    };
                    fast_fill_rect(pix, x, y, w, h, c, cur_clip);
                }
                OP_STROKE_RECT => {
                    let (Some(x), Some(y), Some(w), Some(h), Some(sw), Some(c)) = (
                        cursor.read_f32(),
                        cursor.read_f32(),
                        cursor.read_f32(),
                        cursor.read_f32(),
                        cursor.read_f32(),
                        cursor.read_rgba(),
                    ) else {
                        break;
                    };
                    let half = sw * 0.5;
                    fast_fill_rect(pix, x - half, y - half, w + sw, sw, c, cur_clip);
                    fast_fill_rect(pix, x - half, y + h - half, w + sw, sw, c, cur_clip);
                    fast_fill_rect(pix, x - half, y + half, sw, (h - sw).max(0.0), c, cur_clip);
                    fast_fill_rect(
                        pix,
                        x + w - half,
                        y + half,
                        sw,
                        (h - sw).max(0.0),
                        c,
                        cur_clip,
                    );
                }
                OP_STROKE_LINE => {
                    let (Some(x0), Some(y0), Some(x1), Some(y1), Some(sw), Some(c)) = (
                        cursor.read_f32(),
                        cursor.read_f32(),
                        cursor.read_f32(),
                        cursor.read_f32(),
                        cursor.read_f32(),
                        cursor.read_rgba(),
                    ) else {
                        break;
                    };
                    if (y0 - y1).abs() < 0.05 {
                        let lx = x0.min(x1);
                        let lw = (x1 - x0).abs();
                        fast_fill_rect(pix, lx, y0 - sw * 0.5, lw, sw, c, cur_clip);
                    } else if (x0 - x1).abs() < 0.05 {
                        let ly = y0.min(y1);
                        let lh = (y1 - y0).abs();
                        fast_fill_rect(pix, x0 - sw * 0.5, ly, sw, lh, c, cur_clip);
                    } else {
                        let mut pb = PathBuilder::new();
                        pb.move_to(x0, y0);
                        pb.line_to(x1, y1);
                        if let Some(path) = pb.finish() {
                            stroke_skia_path(pix, &path, sw, c);
                        }
                    }
                }
                OP_FILL_CIRCLE => {
                    let (Some(cx), Some(cy), Some(r), Some(c)) = (
                        cursor.read_f32(),
                        cursor.read_f32(),
                        cursor.read_f32(),
                        cursor.read_rgba(),
                    ) else {
                        break;
                    };
                    if let Some(path) = PathBuilder::from_circle(cx, cy, r) {
                        let mut paint = Paint::default();
                        paint.set_color(c.to_skia());
                        paint.anti_alias = true;
                        pix.fill_path(
                            &path,
                            &paint,
                            tiny_skia::FillRule::Winding,
                            Transform::identity(),
                            None,
                        );
                    }
                }
                OP_STROKE_CIRCLE => {
                    let (Some(cx), Some(cy), Some(r), Some(sw), Some(c)) = (
                        cursor.read_f32(),
                        cursor.read_f32(),
                        cursor.read_f32(),
                        cursor.read_f32(),
                        cursor.read_rgba(),
                    ) else {
                        break;
                    };
                    if let Some(path) = PathBuilder::from_circle(cx, cy, r) {
                        stroke_skia_path(pix, &path, sw, c);
                    }
                }
                OP_STROKE_ARC => {
                    let (
                        Some(cx),
                        Some(cy),
                        Some(r),
                        Some(start_deg),
                        Some(sweep_deg),
                        Some(sw),
                        Some(c),
                    ) = (
                        cursor.read_f32(),
                        cursor.read_f32(),
                        cursor.read_f32(),
                        cursor.read_f32(),
                        cursor.read_f32(),
                        cursor.read_f32(),
                        cursor.read_rgba(),
                    )
                    else {
                        break;
                    };
                    let steps = ((sweep_deg.abs() / 6.0).ceil() as usize).clamp(6, 72);
                    let mut pb = PathBuilder::new();
                    for i in 0..=steps {
                        let ang =
                            (start_deg + sweep_deg * (i as f32 / steps as f32)) * (PI / 180.0);
                        let px = cx + r * ang.cos();
                        let py = cy + r * ang.sin();
                        if i == 0 {
                            pb.move_to(px, py);
                        } else {
                            pb.line_to(px, py);
                        }
                    }
                    if let Some(path) = pb.finish() {
                        stroke_skia_path(pix, &path, sw, c);
                    }
                }
                OP_DRAW_TEXT => {
                    let (Some(x), Some(y), Some(px), Some(face_id), Some(c), Some(len)) = (
                        cursor.read_f32(),
                        cursor.read_f32(),
                        cursor.read_f32(),
                        cursor.read_u8(),
                        cursor.read_rgba(),
                        cursor.read_u16(),
                    ) else {
                        break;
                    };
                    let Some(raw) = cursor.read_slice(len as usize) else {
                        break;
                    };
                    if let Ok(text) = std::str::from_utf8(raw) {
                        draw_text_clipped_rect(
                            pix,
                            text,
                            x,
                            y,
                            FontFace::from_id(face_id),
                            px,
                            c,
                            Some(cur_clip),
                        );
                    }
                }
                OP_STROKE_POLYLINE => {
                    let (Some(closed), Some(sw), Some(c), Some(count)) = (
                        cursor.read_u8(),
                        cursor.read_f32(),
                        cursor.read_rgba(),
                        cursor.read_u16(),
                    ) else {
                        break;
                    };
                    let mut pb = PathBuilder::new();
                    let mut valid = true;
                    for i in 0..count {
                        let (Some(x), Some(y)) = (cursor.read_f32(), cursor.read_f32()) else {
                            valid = false;
                            break;
                        };
                        if i == 0 {
                            pb.move_to(x, y);
                        } else {
                            pb.line_to(x, y);
                        }
                    }
                    if !valid {
                        break;
                    }
                    if closed != 0 {
                        pb.close();
                    }
                    if let Some(path) = pb.finish() {
                        stroke_skia_path(pix, &path, sw, c);
                    }
                }
                _ => break,
            }
        }
    }
}

fn stroke_skia_path(pix: &mut Pixmap, path: &tiny_skia::Path, sw: f32, color: Rgba) {
    let mut paint = Paint::default();
    paint.set_color(color.to_skia());
    paint.anti_alias = true;
    let stroke = Stroke {
        width: sw,
        line_cap: LineCap::Square,
        line_join: LineJoin::Miter,
        ..Stroke::default()
    };
    pix.stroke_path(path, &paint, &stroke, Transform::identity(), None);
}

#[inline]
fn intersect_clip(a: (f32, f32, f32, f32), b: (f32, f32, f32, f32)) -> (f32, f32, f32, f32) {
    let x0 = a.0.max(b.0);
    let y0 = a.1.max(b.1);
    let x1 = a.2.min(b.2).max(x0);
    let y1 = a.3.min(b.3).max(y0);
    (x0, y0, x1, y1)
}

#[inline]
fn fast_clear(pix: &mut Pixmap, c: Rgba) {
    let pixel = [c.r, c.g, c.b, c.a];
    pix.data_mut().as_chunks_mut::<4>().0.fill(pixel);
}

/// SIMD-friendly scanline fill for crisp 0px IBM rectangles (opaque fast-path + integer blend).
#[inline]
fn fast_fill_rect(
    pix: &mut Pixmap,
    x: f32,
    y: f32,
    w: f32,
    h: f32,
    c: Rgba,
    clip: (f32, f32, f32, f32),
) {
    if c.a == 0 || w <= 0.0 || h <= 0.0 {
        return;
    }
    let pw = pix.width() as i32;
    let ph = pix.height() as i32;
    let x0 = (x.max(clip.0).floor() as i32).clamp(0, pw);
    let y0 = (y.max(clip.1).floor() as i32).clamp(0, ph);
    let x1 = ((x + w).min(clip.2).ceil() as i32).clamp(0, pw);
    let y1 = ((y + h).min(clip.3).ceil() as i32).clamp(0, ph);
    if x0 >= x1 || y0 >= y1 {
        return;
    }

    let stride = (pw as usize) * 4;
    let data = pix.data_mut();
    let row_start = (x0 as usize) * 4;
    let row_end = (x1 as usize) * 4;

    if c.a == 255 {
        let px = [c.r, c.g, c.b, 255];
        for py in y0..y1 {
            let off = (py as usize) * stride;
            data[off + row_start..off + row_end]
                .as_chunks_mut::<4>()
                .0
                .fill(px);
        }
    } else {
        let a = c.a as u32;
        let inv = 255 - a;
        let sr = (c.r as u32) * a;
        let sg = (c.g as u32) * a;
        let sb = (c.b as u32) * a;
        for py in y0..y1 {
            let off = (py as usize) * stride;
            for chunk in data[off + row_start..off + row_end].as_chunks_mut::<4>().0 {
                chunk[0] = ((sr + chunk[0] as u32 * inv + 127) / 255) as u8;
                chunk[1] = ((sg + chunk[1] as u32 * inv + 127) / 255) as u8;
                chunk[2] = ((sb + chunk[2] as u32 * inv + 127) / 255) as u8;
                chunk[3] = ((a * 255 + chunk[3] as u32 * inv + 127) / 255) as u8;
            }
        }
    }
}

struct Cursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn read_u8(&mut self) -> Option<u8> {
        let b = *self.buf.get(self.pos)?;
        self.pos += 1;
        Some(b)
    }

    fn read_u16(&mut self) -> Option<u16> {
        let s = self.buf.get(self.pos..self.pos + 2)?;
        self.pos += 2;
        Some(u16::from_le_bytes([s[0], s[1]]))
    }

    fn read_f32(&mut self) -> Option<f32> {
        let s = self.buf.get(self.pos..self.pos + 4)?;
        self.pos += 4;
        Some(f32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    }

    fn read_rgba(&mut self) -> Option<Rgba> {
        let s = self.buf.get(self.pos..self.pos + 4)?;
        self.pos += 4;
        Some(Rgba::from_rgba(s[0], s[1], s[2], s[3]))
    }

    fn read_slice(&mut self, len: usize) -> Option<&'a [u8]> {
        let s = self.buf.get(self.pos..self.pos + len)?;
        self.pos += len;
        Some(s)
    }
}
