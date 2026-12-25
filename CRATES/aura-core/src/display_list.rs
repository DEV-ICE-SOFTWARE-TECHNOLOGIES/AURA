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
pub const OP_DRAW_TERMINAL_GRID: u8 = 0x0C;

/// Emit-time 2D transform + alpha multiplier applied in Rust coordinate space
/// so standard DisplayList wire opcodes (`0x01..0x0C`) remain 100% compatible with `AuraBridge.dex`.
#[derive(Debug, Clone, Copy)]
struct EmitTransform {
    active: bool,
    tx: f32,
    ty: f32,
    scale: f32,
    pivot_x: f32,
    pivot_y: f32,
    alpha_mul: f32,
}

impl EmitTransform {
    const IDENTITY: Self = Self {
        active: false,
        tx: 0.0,
        ty: 0.0,
        scale: 1.0,
        pivot_x: 0.0,
        pivot_y: 0.0,
        alpha_mul: 1.0,
    };
}

impl Default for EmitTransform {
    fn default() -> Self {
        Self::IDENTITY
    }
}

/// Reusable binary vector command buffer for one frame.
#[derive(Debug, Clone, Default)]
pub struct DisplayList {
    width: u32,
    height: u32,
    bytes: Vec<u8>,
    emit_transform: EmitTransform,
}

impl DisplayList {
    pub fn new(width: u32, height: u32) -> Self {
        Self {
            width,
            height,
            bytes: Vec::with_capacity(16 * 1024),
            emit_transform: EmitTransform::IDENTITY,
        }
    }

    pub fn reset(&mut self, width: u32, height: u32) {
        self.width = width;
        self.height = height;
        self.bytes.clear();
        self.emit_transform = EmitTransform::IDENTITY;
    }

    /// Activate an emit-time 2D transform + alpha multiplier around `(pivot_x, pivot_y)`.
    /// Wire opcodes stay unchanged; when values are effectively identity, emission is bit-identical.
    pub fn set_transform(
        &mut self,
        tx: f32,
        ty: f32,
        scale: f32,
        pivot_x: f32,
        pivot_y: f32,
        alpha_mul: f32,
    ) {
        let scale = scale.clamp(0.25, 2.5);
        let alpha_mul = alpha_mul.clamp(0.0, 1.0);
        let active =
            tx.abs() > 0.01 || ty.abs() > 0.01 || (scale - 1.0).abs() > 0.0005 || alpha_mul < 0.999;
        self.emit_transform = if active {
            EmitTransform {
                active: true,
                tx,
                ty,
                scale,
                pivot_x,
                pivot_y,
                alpha_mul,
            }
        } else {
            EmitTransform::IDENTITY
        };
    }

    /// Reset the emit-time transform back to exact identity.
    pub fn reset_transform(&mut self) {
        self.emit_transform = EmitTransform::IDENTITY;
    }

    /// Returns `true` while a non-identity emit-time transform is active.
    pub fn has_active_transform(&self) -> bool {
        self.emit_transform.active
    }

    #[inline]
    fn xf_pt(&self, x: f32, y: f32) -> (f32, f32) {
        let t = self.emit_transform;
        if !t.active {
            return (x, y);
        }
        (
            (x - t.pivot_x) * t.scale + t.pivot_x + t.tx,
            (y - t.pivot_y) * t.scale + t.pivot_y + t.ty,
        )
    }

    #[inline]
    fn xf_rect(&self, r: Rect) -> Rect {
        let t = self.emit_transform;
        if !t.active {
            return r;
        }
        let (x, y) = self.xf_pt(r.x, r.y);
        Rect::new(x, y, r.w * t.scale, r.h * t.scale)
    }

    #[inline]
    fn xf_len(&self, v: f32) -> f32 {
        if !self.emit_transform.active {
            v
        } else {
            v * self.emit_transform.scale
        }
    }

    #[inline]
    fn xf_color(&self, c: Rgba) -> Rgba {
        let t = self.emit_transform;
        if !t.active || t.alpha_mul >= 0.999 {
            return c;
        }
        let a = ((c.a as f32) * t.alpha_mul).round().clamp(0.0, 255.0) as u8;
        c.with_alpha(a)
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
        let r = self.xf_rect(rect);
        self.bytes.push(OP_PUSH_CLIP);
        self.push_f32(r.x);
        self.push_f32(r.y);
        self.push_f32(r.w);
        self.push_f32(r.h);
    }

    pub fn pop_clip(&mut self) {
        self.bytes.push(OP_POP_CLIP);
    }

    pub fn fill_rect(&mut self, rect: Rect, color: Rgba) {
        let c = self.xf_color(color);
        let r = self.xf_rect(rect);
        if c.a == 0 || r.w <= 0.0 || r.h <= 0.0 {
            return;
        }
        self.bytes.push(OP_FILL_RECT);
        self.push_f32(r.x);
        self.push_f32(r.y);
        self.push_f32(r.w);
        self.push_f32(r.h);
        self.push_rgba(c);
    }

    pub fn stroke_rect(&mut self, rect: Rect, stroke_w: f32, color: Rgba) {
        let c = self.xf_color(color);
        let r = self.xf_rect(rect);
        let sw = self.xf_len(stroke_w);
        if c.a == 0 || r.w <= 0.0 || r.h <= 0.0 || sw <= 0.0 {
            return;
        }
        self.bytes.push(OP_STROKE_RECT);
        self.push_f32(r.x);
        self.push_f32(r.y);
        self.push_f32(r.w);
        self.push_f32(r.h);
        self.push_f32(sw);
        self.push_rgba(c);
    }

    pub fn stroke_line(&mut self, x0: f32, y0: f32, x1: f32, y1: f32, stroke_w: f32, color: Rgba) {
        let c = self.xf_color(color);
        let sw = self.xf_len(stroke_w);
        if c.a == 0 || sw <= 0.0 {
            return;
        }
        let (x0, y0) = self.xf_pt(x0, y0);
        let (x1, y1) = self.xf_pt(x1, y1);
        self.bytes.push(OP_STROKE_LINE);
        self.push_f32(x0);
        self.push_f32(y0);
        self.push_f32(x1);
        self.push_f32(y1);
        self.push_f32(sw);
        self.push_rgba(c);
    }

    pub fn fill_circle(&mut self, cx: f32, cy: f32, radius: f32, color: Rgba) {
        let c = self.xf_color(color);
        let r = self.xf_len(radius);
        if c.a == 0 || r <= 0.0 {
            return;
        }
        let (cx, cy) = self.xf_pt(cx, cy);
        self.bytes.push(OP_FILL_CIRCLE);
        self.push_f32(cx);
        self.push_f32(cy);
        self.push_f32(r);
        self.push_rgba(c);
    }

    pub fn stroke_circle(&mut self, cx: f32, cy: f32, radius: f32, stroke_w: f32, color: Rgba) {
        let c = self.xf_color(color);
        let r = self.xf_len(radius);
        let sw = self.xf_len(stroke_w);
        if c.a == 0 || r <= 0.0 || sw <= 0.0 {
            return;
        }
        let (cx, cy) = self.xf_pt(cx, cy);
        self.bytes.push(OP_STROKE_CIRCLE);
        self.push_f32(cx);
        self.push_f32(cy);
        self.push_f32(r);
        self.push_f32(sw);
        self.push_rgba(c);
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
        let c = self.xf_color(color);
        let r = self.xf_len(radius);
        let sw = self.xf_len(stroke_w);
        if c.a == 0 || r <= 0.0 || sweep_deg.abs() < 0.1 || sw <= 0.0 {
            return;
        }
        let (cx, cy) = self.xf_pt(cx, cy);
        self.bytes.push(OP_STROKE_ARC);
        self.push_f32(cx);
        self.push_f32(cy);
        self.push_f32(r);
        self.push_f32(start_deg);
        self.push_f32(sweep_deg);
        self.push_f32(sw);
        self.push_rgba(c);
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
        let c = self.xf_color(color);
        if c.a == 0 || text.is_empty() {
            return;
        }
        let (x, top_y) = self.xf_pt(x, top_y);
        let sz = if self.emit_transform.active {
            self.xf_len(px_size).max(4.0)
        } else {
            px_size
        };
        let raw = text.as_bytes();
        let len = raw.len().min(u16::MAX as usize) as u16;
        self.bytes.push(OP_DRAW_TEXT);
        self.push_f32(x);
        self.push_f32(top_y);
        self.push_f32(sz);
        self.bytes.push(face.id());
        self.push_rgba(c);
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
        let c = self.xf_color(color);
        let sw = self.xf_len(stroke_w);
        if c.a == 0 || pts.len() < 2 || sw <= 0.0 {
            return;
        }
        let count = pts.len().min(u16::MAX as usize) as u16;
        self.bytes.push(OP_STROKE_POLYLINE);
        self.bytes.push(u8::from(closed));
        self.push_f32(sw);
        self.push_rgba(c);
        self.bytes.extend_from_slice(&count.to_le_bytes());
        for &(x, y) in &pts[..count as usize] {
            let (tx, ty) = self.xf_pt(x, y);
            self.push_f32(tx);
            self.push_f32(ty);
        }
    }

    /// Emits a compact dirty-row terminal grid payload (`OP_DRAW_TERMINAL_GRID`).
    pub fn draw_terminal_grid(
        &mut self,
        x: f32,
        y: f32,
        cell_w: f32,
        cell_h: f32,
        rows_payload: &[u8],
    ) {
        let (x, y) = self.xf_pt(x, y);
        let cell_w = self.xf_len(cell_w);
        let cell_h = self.xf_len(cell_h);
        let len = rows_payload.len().min(u16::MAX as usize) as u16;
        self.bytes.push(OP_DRAW_TERMINAL_GRID);
        self.push_f32(x);
        self.push_f32(y);
        self.push_f32(cell_w);
        self.push_f32(cell_h);
        self.bytes.extend_from_slice(&len.to_le_bytes());
        self.bytes.extend_from_slice(&rows_payload[..len as usize]);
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
                OP_DRAW_TERMINAL_GRID => {
                    let (Some(gx), Some(gy), Some(cw), Some(ch), Some(len)) = (
                        cursor.read_f32(),
                        cursor.read_f32(),
                        cursor.read_f32(),
                        cursor.read_f32(),
                        cursor.read_u16(),
                    ) else {
                        break;
                    };
                    let Some(payload) = cursor.read_slice(len as usize) else {
                        break;
                    };
                    rasterize_terminal_grid(pix, gx, gy, cw, ch, payload, cur_clip);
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

/// Compact dirty-row RLE span encoded inside `OP_DRAW_TERMINAL_GRID` (`0x0C`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TerminalGridSpan<'a> {
    pub col_start: u16,
    pub fg: Rgba,
    pub bg: Rgba,
    /// Bit 0 = bold, bit 1 = underline.
    pub flags: u8,
    pub text: &'a str,
}

/// Encode dirty terminal rows into the canonical `0x0C` wire format shared with `AuraBridge.java`.
///
/// Format:
/// `rowCount: u16 LE`, then for each row:
///   `rowIdx: u16 LE`, `spanCount: u16 LE`, then for each span:
///     `colStart: u16 LE`, `fg: [u8; 4]`, `bg: [u8; 4]`, `flags: u8`, `textLen: u16 LE`, `utf8`
pub fn encode_terminal_grid_rows(rows: &[(u16, Vec<TerminalGridSpan<'_>>)]) -> Vec<u8> {
    let mut out = Vec::new();
    let row_count = rows.len().min(u16::MAX as usize) as u16;
    out.extend_from_slice(&row_count.to_le_bytes());
    for (row_idx, spans) in &rows[..row_count as usize] {
        out.extend_from_slice(&row_idx.to_le_bytes());
        let span_count = spans.len().min(u16::MAX as usize) as u16;
        out.extend_from_slice(&span_count.to_le_bytes());
        for sp in &spans[..span_count as usize] {
            let raw = sp.text.as_bytes();
            let tlen = raw.len().min(u16::MAX as usize) as u16;
            out.extend_from_slice(&sp.col_start.to_le_bytes());
            out.extend_from_slice(&[sp.fg.r, sp.fg.g, sp.fg.b, sp.fg.a]);
            out.extend_from_slice(&[sp.bg.r, sp.bg.g, sp.bg.b, sp.bg.a]);
            out.push(sp.flags);
            out.extend_from_slice(&tlen.to_le_bytes());
            out.extend_from_slice(&raw[..tlen as usize]);
        }
    }
    out
}

fn rasterize_terminal_grid(
    pix: &mut Pixmap,
    gx: f32,
    gy: f32,
    cw: f32,
    ch: f32,
    payload: &[u8],
    cur_clip: (f32, f32, f32, f32),
) {
    if cw <= 0.0 || ch <= 0.0 {
        return;
    }
    let mut c = Cursor::new(payload);
    let Some(row_count) = c.read_u16() else {
        return;
    };
    let font_px = (ch * 0.76).max(6.0);
    for _ in 0..row_count {
        let (Some(row_idx), Some(span_count)) = (c.read_u16(), c.read_u16()) else {
            break;
        };
        let ry = gy + row_idx as f32 * ch;
        for _ in 0..span_count {
            let (Some(col_start), Some(fg), Some(bg), Some(flags), Some(tlen)) = (
                c.read_u16(),
                c.read_rgba(),
                c.read_rgba(),
                c.read_u8(),
                c.read_u16(),
            ) else {
                return;
            };
            let Some(raw) = c.read_slice(tlen as usize) else {
                return;
            };
            let Ok(text) = std::str::from_utf8(raw) else {
                continue;
            };
            let rx = gx + col_start as f32 * cw;
            let span_w = (text.chars().count().max(1) as f32) * cw;
            if bg.a > 0 {
                fast_fill_rect(pix, rx, ry, span_w, ch, bg, cur_clip);
            }
            if fg.a > 0 && !text.is_empty() {
                draw_text_clipped_rect(
                    pix,
                    text,
                    rx,
                    ry + (ch - font_px) * 0.25,
                    FontFace::PlexMonoRegular,
                    font_px,
                    fg,
                    Some(cur_clip),
                );
            }
            if (flags & 0x02) != 0 && fg.a > 0 {
                fast_fill_rect(pix, rx, ry + ch - 2.0, span_w, 1.0, fg, cur_clip);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn terminal_grid_opcode_0x0c_renders_and_handles_truncated_payload() {
        let mut dl = DisplayList::new(240, 80);
        dl.clear(Rgba::rgb(0x16, 0x16, 0x16));
        let payload = encode_terminal_grid_rows(&[(
            0,
            vec![TerminalGridSpan {
                col_start: 0,
                fg: Rgba::rgb(0x45, 0x89, 0xff),
                bg: Rgba::rgb(0x26, 0x26, 0x26),
                flags: 0x03, // bold + underline
                text: "AURA>",
            }],
        )]);
        dl.draw_terminal_grid(8.0, 8.0, 12.0, 22.0, &payload);
        let mut pix = Pixmap::new(240, 80).unwrap();
        dl.rasterize_into(&mut pix);
        let non_bg = pix
            .data()
            .as_chunks::<4>()
            .0
            .iter()
            .any(|p| p[0] != 0x16 || p[1] != 0x16 || p[2] != 0x16);
        assert!(non_bg, "expected terminal grid pixels to be rendered");

        // Truncated payload must exit cleanly without panicking.
        let mut bad_dl = DisplayList::new(64, 32);
        bad_dl.draw_terminal_grid(0.0, 0.0, 8.0, 16.0, &payload[..5]);
        let mut bad_pix = Pixmap::new(64, 32).unwrap();
        bad_dl.rasterize_into(&mut bad_pix);
    }

    #[test]
    fn identity_transform_emits_bit_identical_bytes() {
        let mut plain = DisplayList::new(200, 100);
        plain.fill_rect(
            Rect::new(10.0, 20.0, 40.0, 30.0),
            Rgba::rgb(0x0f, 0x62, 0xfe),
        );
        plain.draw_text(
            "AURA",
            12.0,
            22.0,
            FontFace::PlexSansMedium,
            16.0,
            Rgba::rgb(0xff, 0xff, 0xff),
        );

        let mut xf = DisplayList::new(200, 100);
        xf.set_transform(0.0, 0.0, 1.0, 100.0, 50.0, 1.0);
        assert!(!xf.has_active_transform());
        xf.fill_rect(
            Rect::new(10.0, 20.0, 40.0, 30.0),
            Rgba::rgb(0x0f, 0x62, 0xfe),
        );
        xf.draw_text(
            "AURA",
            12.0,
            22.0,
            FontFace::PlexSansMedium,
            16.0,
            Rgba::rgb(0xff, 0xff, 0xff),
        );

        assert_eq!(plain.as_bytes(), xf.as_bytes());
    }

    #[test]
    fn active_transform_scales_translates_and_fades_primitives() {
        let mut dl = DisplayList::new(200, 200);
        dl.set_transform(20.0, -10.0, 0.5, 100.0, 100.0, 0.5);
        assert!(dl.has_active_transform());
        dl.fill_rect(
            Rect::new(60.0, 80.0, 80.0, 40.0),
            Rgba::from_rgba(0xff, 0xff, 0xff, 200),
        );
        dl.reset_transform();
        assert!(!dl.has_active_transform());

        let mut c = Cursor::new(dl.as_bytes());
        assert_eq!(c.read_u8(), Some(OP_FILL_RECT));
        let x = c.read_f32().unwrap();
        let y = c.read_f32().unwrap();
        let w = c.read_f32().unwrap();
        let h = c.read_f32().unwrap();
        let rgba = c.read_rgba().unwrap();
        assert!((x - 100.0).abs() < 0.01, "x={x}");
        assert!((y - 80.0).abs() < 0.01, "y={y}");
        assert!((w - 40.0).abs() < 0.01, "w={w}");
        assert!((h - 20.0).abs() < 0.01, "h={h}");
        assert_eq!(rgba.a, 100);
    }
}
