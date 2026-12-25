//! Endless procedural IBM Design Language kinetic background engine (9 evolving chapters).
//!
//! Inspired by the official IBM Design Philosophy motion film:
//! 0. ORBITAL BONDS        — interlocking Venn circles & harmonic ring ribbon
//! 1. INFINITE LEMNISCATE  — Bernoulli figure-8 ("Progress <-> Partners") with counter-orbiting nodes
//! 2. MATRIX STREAMLINES   — full edge-to-edge velocity comets & cubic Bézier branching trajectories
//! 3. ARCHITECTURAL AXIS   — morphing IBM frame, inscribed precision circle & diagonal vectors
//! 4. PLANETARY EPICYCLES  — nested rolling orbital circles around tangency points
//! 5. CONCENTRIC PULSE     — hypnotic expanding/contracting IBM radar rings & sweep arc
//! 6. HARMONIC LISSAJOUS   — smoothly morphing dual-strand Lissajous phase ribbon
//! 7. QUANTUM LATTICE      — breathing IBM 2x-Grid architectural cells & diagonal energy waves
//! 8. GOLDEN ARC DIAL      — counter-rotating Swiss/IBM nested precision arcs & focal satellites
//!
//! Uses irrational phase ratios (`PHI`, `SQRT_2`, `E`) and smooth 3.2s Expressive crossfades
//! so the artwork evolves calmly and endlessly without visible loops or edge pops.

use std::f32::consts::{E, PI, SQRT_2, TAU};

use crate::display_list::DisplayList;
use crate::layout::Rect;
use crate::motion::IbmCurve;
use crate::seamless::{KineticCheckpoint, SeamlessTier};
use crate::theme::{Palette, Rgba, ibm};

#[allow(clippy::approx_constant)]
const PHI: f32 = 1.618_034;
const CHAPTER_DURATION: f32 = 15.0;
const CHAPTER_COUNT: usize = 9;
const CROSSFADE_SEC: f32 = 3.2;

/// Interactive ripple spawned when the user taps the kinetic canvas.
#[derive(Debug, Clone, Copy)]
pub struct KineticImpulse {
    pub x: f32,
    pub y: f32,
    pub elapsed: f32,
    pub duration: f32,
    pub seed: f32,
}

impl KineticImpulse {
    pub fn new(x: f32, y: f32, seed: f32) -> Self {
        Self {
            x,
            y,
            elapsed: 0.0,
            duration: 1.65,
            seed,
        }
    }

    pub fn is_alive(&self) -> bool {
        self.elapsed < self.duration
    }
}

/// Persistent state of the endless generative IBM kinetic background.
#[derive(Debug, Clone)]
pub struct KineticCanvas {
    pub enabled: bool,
    pub showcase_fullscreen: bool,
    /// Monotonic clock in seconds (never resets to avoid loop seams).
    pub time: f64,
    /// Optional manual chapter offset (user can tap chapter pill in showcase mode).
    pub chapter_offset: usize,
    /// Smooth foreground blend (`0.0` = ambient UI backdrop, `1.0` = full-vibrancy screensaver/showcase).
    pub showcase_blend: f32,
    pub impulses: Vec<KineticImpulse>,
}

impl Default for KineticCanvas {
    fn default() -> Self {
        Self {
            enabled: true,
            showcase_fullscreen: false,
            time: 1.5,
            chapter_offset: 0,
            showcase_blend: 0.0,
            impulses: Vec::new(),
        }
    }
}

impl KineticCanvas {
    pub fn tick(&mut self, dt: f32, foreground_blend: f32) -> bool {
        let fg = foreground_blend.clamp(0.0, 1.0);
        if !self.enabled && !self.showcase_fullscreen && fg <= 0.002 && self.impulses.is_empty() {
            return false;
        }
        self.time += dt as f64;
        self.showcase_blend = fg;
        for imp in &mut self.impulses {
            imp.elapsed += dt;
        }
        self.impulses.retain(KineticImpulse::is_alive);
        true
    }

    pub fn spawn_impulse(&mut self, x: f32, y: f32) {
        if self.impulses.len() >= 10 {
            self.impulses.remove(0);
        }
        let seed = ((self.time * 3.17).fract() as f32) * TAU;
        self.impulses.push(KineticImpulse::new(x, y, seed));
    }

    pub fn next_chapter(&mut self) {
        self.chapter_offset = (self.chapter_offset + 1) % CHAPTER_COUNT;
    }

    pub fn current_chapter_name(&self) -> &'static str {
        let idx =
            ((self.time / CHAPTER_DURATION as f64) as usize + self.chapter_offset) % CHAPTER_COUNT;
        match idx {
            0 => "ORBITAL BONDS",
            1 => "INFINITE LEMNISCATE",
            2 => "MATRIX STREAMLINES",
            3 => "ARCHITECTURAL AXIS",
            4 => "PLANETARY EPICYCLES",
            5 => "CONCENTRIC PULSE",
            6 => "HARMONIC LISSAJOUS",
            7 => "QUANTUM LATTICE",
            _ => "GOLDEN ARC DIAL",
        }
    }

    /// Captures the exact `(chapter_id, t_phase_ms)` checkpoint for a Seamless Kinetic Curtain handover.
    pub fn capture_checkpoint(&self, target_tier: SeamlessTier, nonce: u64) -> KineticCheckpoint {
        let cycle_pos = (self.time.max(0.0)) / CHAPTER_DURATION as f64;
        let chapter_id = (cycle_pos.floor() as usize + self.chapter_offset) % CHAPTER_COUNT;
        let t_phase_ms = (cycle_pos.fract() * (CHAPTER_DURATION as f64) * 1000.0).round() as u64;
        KineticCheckpoint {
            chapter_id,
            t_phase_ms,
            chapter_offset: self.chapter_offset,
            target_tier,
            nonce,
        }
    }

    /// Restores the 9-Chapter Kinetic Canvas to the exact saved `(chapter_id, t_phase_ms)` phase.
    pub fn restore_checkpoint(&mut self, cp: &KineticCheckpoint) {
        let ch = cp.chapter_id % CHAPTER_COUNT;
        let off = cp.chapter_offset % CHAPTER_COUNT;
        let base_ch = (ch + CHAPTER_COUNT - off) % CHAPTER_COUNT;
        let phase_sec =
            ((cp.t_phase_ms as f64) / 1000.0).clamp(0.0, CHAPTER_DURATION as f64 - 0.001);
        self.chapter_offset = off;
        self.time = (base_ch as f64) * (CHAPTER_DURATION as f64) + phase_sec;
    }

    /// Emit the generative IBM kinetic artwork into `dl`.
    pub fn render(
        &self,
        dl: &mut DisplayList,
        w: f32,
        h: f32,
        dp: f32,
        pal: Palette,
        is_dark: bool,
    ) {
        if !self.enabled && self.showcase_blend <= 0.005 {
            return;
        }
        let base_amb = if self.enabled { 0.34 } else { 0.0 };
        let intensity = base_amb + (1.0 - base_amb) * self.showcase_blend;
        let t = self.time as f32;

        // Authentic IBM Design palette: IBM Blue 60/50 + crisp monochrome ink + Cyan 40/Teal 40 highlights
        let blue = if is_dark { ibm::BLUE_50 } else { ibm::BLUE_60 };
        let blue_bright = if is_dark { ibm::BLUE_40 } else { ibm::BLUE_60 };
        let ink = if is_dark { ibm::GRAY_10 } else { ibm::GRAY_100 };
        let dot_col = if is_dark { ibm::GRAY_70 } else { ibm::GRAY_30 };
        let cyan = if is_dark { ibm::CYAN_40 } else { ibm::BLUE_50 };

        // 1. Subtle architectural IBM dot-matrix canvas (always present, breathes gently)
        draw_dot_matrix(dl, w, h, dp, t, dot_col, blue, intensity, &self.impulses);

        // 2. Smooth 9-chapter continuous crossfade
        let cycle_pos = self.time / CHAPTER_DURATION as f64;
        let ch_idx = (cycle_pos.floor() as usize + self.chapter_offset) % CHAPTER_COUNT;
        let local_sec = (cycle_pos.fract() as f32) * CHAPTER_DURATION;
        let next_idx = (ch_idx + 1) % CHAPTER_COUNT;

        let mut weights = [0.0f32; CHAPTER_COUNT];
        if local_sec > CHAPTER_DURATION - CROSSFADE_SEC {
            let u =
                ((local_sec - (CHAPTER_DURATION - CROSSFADE_SEC)) / CROSSFADE_SEC).clamp(0.0, 1.0);
            let k = IbmCurve::ExpressiveStandard.sample(u);
            weights[ch_idx] = 1.0 - k;
            weights[next_idx] = k;
        } else {
            weights[ch_idx] = 1.0;
        }

        let cx = w * 0.5;
        let cy = h * 0.48;
        let min_dim = w.min(h);
        let stroke_w = (1.35 * dp).max(1.1);

        if weights[0] > 0.01 {
            draw_chapter_orbital_bonds(
                dl,
                cx,
                cy,
                min_dim,
                dp,
                stroke_w,
                t,
                blue,
                ink,
                intensity * weights[0],
            );
        }
        if weights[1] > 0.01 {
            draw_chapter_lemniscate(
                dl,
                cx,
                cy,
                w,
                h,
                dp,
                stroke_w,
                t,
                blue,
                ink,
                pal.border_subtle,
                intensity * weights[1],
            );
        }
        if weights[2] > 0.01 {
            draw_chapter_streamlines(
                dl,
                w,
                h,
                dp,
                stroke_w,
                t,
                blue,
                blue_bright,
                ink,
                intensity * weights[2],
            );
        }
        if weights[3] > 0.01 {
            draw_chapter_architectural_axis(
                dl,
                cx,
                cy,
                min_dim,
                dp,
                stroke_w,
                t,
                blue,
                ink,
                cyan,
                intensity * weights[3],
            );
        }
        if weights[4] > 0.01 {
            draw_chapter_epicycles(
                dl,
                cx,
                cy,
                min_dim,
                dp,
                stroke_w,
                t,
                blue,
                ink,
                cyan,
                intensity * weights[4],
            );
        }
        if weights[5] > 0.01 {
            draw_chapter_concentric_pulse(
                dl,
                cx,
                cy,
                min_dim,
                dp,
                stroke_w,
                t,
                blue,
                ink,
                cyan,
                intensity * weights[5],
            );
        }
        if weights[6] > 0.01 {
            draw_chapter_lissajous(
                dl,
                cx,
                cy,
                w,
                h,
                dp,
                stroke_w,
                t,
                blue,
                ink,
                cyan,
                intensity * weights[6],
            );
        }
        if weights[7] > 0.01 {
            draw_chapter_quantum_lattice(
                dl,
                w,
                h,
                dp,
                stroke_w,
                t,
                blue,
                ink,
                cyan,
                intensity * weights[7],
            );
        }
        if weights[8] > 0.01 {
            draw_chapter_golden_arcs(
                dl,
                cx,
                cy,
                min_dim,
                dp,
                stroke_w,
                t,
                blue,
                ink,
                cyan,
                intensity * weights[8],
            );
        }

        // 3. Interactive touch impulses (expanding precision IBM orbital rings + orbiting dots)
        for imp in &self.impulses {
            let raw = (imp.elapsed / imp.duration).clamp(0.0, 1.0);
            let ease = IbmCurve::ExpressiveEntrance.sample(raw);
            let fade = (1.0 - raw).powf(1.35) * intensity;
            if fade <= 0.01 {
                continue;
            }
            let r1 = (16.0 + ease * 155.0) * dp;
            let r2 = (8.0 + ease * 96.0) * dp;
            dl.stroke_circle(
                imp.x,
                imp.y,
                r1,
                stroke_w * 1.1,
                alpha(blue_bright, fade * 0.92),
            );
            dl.stroke_circle(imp.x, imp.y, r2, stroke_w * 0.85, alpha(ink, fade * 0.55));
            let ang = imp.seed + ease * TAU * 0.65;
            let nx = imp.x + r1 * ang.cos();
            let ny = imp.y + r1 * ang.sin();
            dl.fill_circle(nx, ny, (3.2 * dp).max(2.0), alpha(ink, fade));
            let nx2 = imp.x + r2 * (-ang * 1.3).cos();
            let ny2 = imp.y + r2 * (-ang * 1.3).sin();
            dl.fill_circle(nx2, ny2, (2.6 * dp).max(1.8), alpha(cyan, fade * 0.9));
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn draw_dot_matrix(
    dl: &mut DisplayList,
    w: f32,
    h: f32,
    dp: f32,
    t: f32,
    dot_col: Rgba,
    blue: Rgba,
    intensity: f32,
    impulses: &[KineticImpulse],
) {
    let step = (44.0 * dp).round().max(36.0);
    let cols = (w / step).ceil() as i32;
    let rows = (h / step).ceil() as i32;
    let ox = (w - (cols - 1) as f32 * step) * 0.5;
    let oy = (h - (rows - 1) as f32 * step) * 0.5;
    let base_r = (1.3 * dp).max(1.0);

    for r in 0..rows {
        let py = oy + r as f32 * step;
        for c in 0..cols {
            let px = ox + c as f32 * step;
            let wave =
                ((px * 0.0042 + t * 0.55).sin() * (py * 0.0038 - t * 0.37 * PHI).cos() + 1.0) * 0.5;
            let mut boost = 0.0f32;
            for imp in impulses {
                let d = ((px - imp.x).powi(2) + (py - imp.y).powi(2)).sqrt();
                let ring = (16.0 + (imp.elapsed / imp.duration) * 155.0) * dp;
                let band = (1.0 - ((d - ring).abs() / (46.0 * dp))).clamp(0.0, 1.0);
                boost = boost.max(band * (1.0 - imp.elapsed / imp.duration));
            }
            let a = ((0.18 + wave * 0.24) * intensity + boost * 0.65).clamp(0.0, 0.95);
            let col = if boost > 0.22 {
                alpha(blue, a)
            } else {
                alpha(dot_col, a)
            };
            let sz = (base_r * (1.0 + boost * 1.1)).round().max(1.5);
            dl.fill_rect(Rect::new(px - sz * 0.5, py - sz * 0.5, sz, sz), col);
        }
    }
}

/// Chapter 0: Overlapping IBM Venn circles + harmonic cascading ring wave + orbiting nodes.
#[allow(clippy::too_many_arguments)]
fn draw_chapter_orbital_bonds(
    dl: &mut DisplayList,
    cx: f32,
    cy: f32,
    min_dim: f32,
    dp: f32,
    sw: f32,
    t: f32,
    blue: Rgba,
    ink: Rgba,
    a: f32,
) {
    let base_r = min_dim * 0.28;
    let spread =
        (0.5 + 0.5 * (t * 0.29).sin() * (t * 0.13 * PHI).cos().abs().sqrt()).clamp(0.0, 1.0);
    let tilt = (t * 0.11 * SQRT_2).sin() * 0.26;
    let dx = tilt.cos();
    let dy = tilt.sin();

    let count = 7i32;
    let spacing = base_r * (0.14 + spread * 0.58);
    for i in -3..=3 {
        let fi = i as f32;
        let rx = cx + fi * spacing * dx;
        let ry = cy + fi * spacing * dy + (t * 0.65 + fi * 0.7).sin() * (14.0 * dp) * spread;
        let ring_r = base_r * (1.0 - fi.abs() * (0.06 * (1.0 - spread)));
        let dist_fade = 1.0 - (fi.abs() / (count as f32 * 0.65)).clamp(0.0, 0.72);
        let is_hero = i == 1;
        let col = if is_hero {
            alpha(ink, a * 0.88)
        } else {
            alpha(blue, a * dist_fade * 0.85)
        };
        dl.stroke_circle(rx, ry, ring_r, sw, col);

        if i == -1 || i == 1 {
            let phase = t * (0.72 + if i > 0 { 0.19 * PHI } else { -0.14 });
            let nx = rx + ring_r * phase.cos();
            let ny = ry + ring_r * phase.sin();
            dl.fill_circle(
                nx,
                ny,
                (3.4 * dp).max(2.2),
                alpha(if is_hero { blue } else { ink }, a),
            );
            dl.stroke_arc(
                rx,
                ry,
                ring_r,
                phase.to_degrees() - 55.0,
                55.0,
                sw * 1.5,
                alpha(if is_hero { blue } else { ink }, a * 0.95),
            );
        }
    }

    let core_r = base_r * (0.16 + 0.08 * (t * 0.9 * E * 0.4).sin());
    dl.stroke_circle(cx, cy, core_r, sw * 0.9, alpha(ink, a * 0.75));
    dl.stroke_circle(cx, cy, core_r * 1.9, sw * 0.8, alpha(blue, a * 0.5));
}

/// Chapter 1: Infinite Bernoulli Lemniscate ("Progress <-> Partners") + counter-orbiting nodes.
#[allow(clippy::too_many_arguments)]
fn draw_chapter_lemniscate(
    dl: &mut DisplayList,
    cx: f32,
    cy: f32,
    w: f32,
    h: f32,
    dp: f32,
    sw: f32,
    t: f32,
    blue: Rgba,
    ink: Rgba,
    grid_col: Rgba,
    a: f32,
) {
    let cross_r = w.min(h) * 0.36;
    dl.stroke_line(
        cx - cross_r,
        cy,
        cx + cross_r,
        cy,
        sw * 0.65,
        alpha(grid_col, a * 0.55),
    );
    dl.stroke_line(
        cx,
        cy - cross_r * 0.7,
        cx,
        cy + cross_r * 0.7,
        sw * 0.65,
        alpha(grid_col, a * 0.55),
    );

    let horizontal = w >= h * 0.85;
    let scale = if horizontal { w * 0.36 } else { h * 0.29 };
    let rot = (t * 0.09 * PHI).sin() * 0.14 + if horizontal { 0.0 } else { PI * 0.5 };
    let cr = rot.cos();
    let sr = rot.sin();

    let eval = |u: f32| -> (f32, f32) {
        let su = u.sin();
        let cu = u.cos();
        let denom = 1.0 + su * su;
        let lx = scale * cu / denom;
        let ly = scale * 1.08 * su * cu / denom;
        (cx + lx * cr - ly * sr, cy + lx * sr + ly * cr)
    };

    let segs = 64usize;
    let mut left_pts = Vec::with_capacity(segs + 1);
    let mut right_pts = Vec::with_capacity(segs + 1);
    for i in 0..=segs {
        let f = i as f32 / segs as f32;
        left_pts.push(eval(-PI * 0.5 + f * PI));
        right_pts.push(eval(PI * 0.5 + f * PI));
    }
    dl.stroke_polyline(&left_pts, false, sw * 1.15, alpha(blue, a * 0.92));
    dl.stroke_polyline(&right_pts, false, sw * 1.15, alpha(ink, a * 0.82));

    let u1 = t * 0.82;
    let u2 = u1 + PI;
    let p1 = eval(u1);
    let p2 = eval(u2);
    dl.fill_circle(p1.0, p1.1, (4.0 * dp).max(2.6), alpha(ink, a));
    dl.stroke_circle(
        p1.0,
        p1.1,
        (10.0 * dp).max(6.0),
        sw * 0.8,
        alpha(blue, a * 0.6),
    );
    dl.fill_circle(p2.0, p2.1, (4.0 * dp).max(2.6), alpha(blue, a));
    dl.stroke_circle(
        p2.0,
        p2.1,
        (10.0 * dp).max(6.0),
        sw * 0.8,
        alpha(ink, a * 0.55),
    );
}

/// Chapter 2: Seamless full edge-to-edge Velocity Streamlines & Cubic Bézier Branching Splines.
/// Every comet travels strictly from off-screen until its entire tail exits past the opposite edge!
#[allow(clippy::too_many_arguments)]
fn draw_chapter_streamlines(
    dl: &mut DisplayList,
    w: f32,
    h: f32,
    dp: f32,
    sw: f32,
    t: f32,
    blue: Rgba,
    blue_bright: Rgba,
    ink: Rgba,
    a: f32,
) {
    let lane_count = 8usize;
    let margin_y = h * 0.14;
    let usable_h = h - margin_y * 2.0;
    let pad = 28.0 * dp;

    for i in 0..lane_count {
        let fi = i as f32;
        let ly = margin_y + (fi / (lane_count - 1) as f32) * usable_h;
        // Fixed per-lane tail length & smooth travel span guarantee ZERO mid-screen pops!
        let tail_len = w * (0.26 + ((i * 5 + 1) % 4) as f32 * 0.07);
        let speed_px_per_sec = w * (0.20 + ((i * 7 + 3) % 5) as f32 * 0.048);
        let dir = if i % 3 == 0 { -1.0 } else { 1.0 };
        let span = w + tail_len + pad * 2.0;
        let offset = (fi * 0.37 * SQRT_2).fract() * span;
        let travel = (t * speed_px_per_sec + offset).rem_euclid(span);

        let (head_x, tail_x) = if dir > 0.0 {
            let hx = -pad + travel;
            (hx, hx - tail_len)
        } else {
            let hx = w + pad - travel;
            (hx, hx + tail_len)
        };

        let is_ink = i % 3 == 1;
        let col = if is_ink { ink } else { blue };

        // Faint full-width precision rail guide
        dl.stroke_line(0.0, ly, w, ly, sw * 0.5, alpha(blue, a * 0.15));

        // Clamp rendered segment cleanly to [0, w] so it enters & exits seamlessly past screen borders
        let seg_l = head_x.min(tail_x).clamp(0.0, w);
        let seg_r = head_x.max(tail_x).clamp(0.0, w);
        if seg_r > seg_l + 0.5 {
            dl.stroke_line(seg_l, ly, seg_r, ly, sw * 1.25, alpha(col, a * 0.85));
        }
        if head_x >= -6.0 * dp && head_x <= w + 6.0 * dp {
            dl.fill_circle(
                head_x,
                ly,
                (3.0 * dp).max(2.0),
                alpha(if is_ink { blue_bright } else { ink }, a * 0.95),
            );
        }
    }

    // 2. Organic branching Bézier fan ("To lead, to provoke, to provide")
    let origin_x = w * (0.14 + 0.05 * (t * 0.22).sin());
    let origin_y = h * (0.50 + 0.06 * (t * 0.17 * PHI).cos());
    for b in -3..=3 {
        let fb = b as f32;
        let sway = (t * 0.42 + fb * 0.65).sin() * (18.0 * dp);
        let end_x = origin_x + w * (0.52 + 0.15 * (fb.abs() / 3.0).cos());
        let end_y = origin_y + fb * (h * 0.072) + sway;
        let c1x = origin_x + (end_x - origin_x) * 0.38;
        let c1y = origin_y;
        let c2x = origin_x + (end_x - origin_x) * 0.66;
        let c2y = end_y;

        let mut pts = Vec::with_capacity(25);
        for s in 0..=24 {
            let u = s as f32 / 24.0;
            let iu = 1.0 - u;
            let x = iu * iu * iu * origin_x
                + 3.0 * iu * iu * u * c1x
                + 3.0 * iu * u * u * c2x
                + u * u * u * end_x;
            let y = iu * iu * iu * origin_y
                + 3.0 * iu * iu * u * c1y
                + 3.0 * iu * u * u * c2y
                + u * u * u * end_y;
            pts.push((x, y));
        }
        dl.stroke_polyline(&pts, false, sw * 0.95, alpha(blue_bright, a * 0.56));
        dl.stroke_circle(
            end_x,
            end_y,
            (6.5 * dp).max(4.0),
            sw * 0.85,
            alpha(ink, a * 0.65),
        );
        dl.fill_circle(
            end_x,
            end_y,
            (2.2 * dp).max(1.5),
            alpha(blue_bright, a * 0.9),
        );
    }
}

/// Chapter 3: Morphing IBM Architectural Rectangle + Inscribed Circle + Diagonal Split.
#[allow(clippy::too_many_arguments)]
fn draw_chapter_architectural_axis(
    dl: &mut DisplayList,
    cx: f32,
    cy: f32,
    min_dim: f32,
    dp: f32,
    sw: f32,
    t: f32,
    blue: Rgba,
    ink: Rgba,
    cyan: Rgba,
    a: f32,
) {
    let base = min_dim * 0.56;
    let morph_w = base * (0.62 + 0.38 * (t * 0.41).sin().abs());
    let morph_h = base * (0.68 + 0.32 * (t * 0.29 * PHI).cos().abs());
    let rx = cx - morph_w * 0.5;
    let ry = cy - morph_h * 0.5;
    let circle_r = morph_w.min(morph_h) * 0.48;

    dl.stroke_rect(
        Rect::new(rx, ry, morph_w, morph_h),
        sw * 1.1,
        alpha(ink, a * 0.78),
    );
    dl.stroke_circle(cx, cy, circle_r, sw * 1.15, alpha(blue, a * 0.92));

    let shift = (t * 0.33 * SQRT_2).sin() * circle_r * 0.55;
    dl.stroke_circle(
        cx + shift,
        cy,
        circle_r * 0.88,
        sw * 0.95,
        alpha(cyan, a * 0.55),
    );

    dl.stroke_line(
        rx,
        ry,
        rx + morph_w,
        ry + morph_h,
        sw * 0.95,
        alpha(blue, a * 0.72),
    );
    dl.stroke_line(
        rx + morph_w,
        ry,
        rx,
        ry + morph_h,
        sw * 0.95,
        alpha(ink, a * 0.52),
    );

    let d1 = 0.5 + 0.42 * (t * 0.77).sin();
    let d2 = 0.5 + 0.42 * (t * 0.63 * PHI).cos();
    dl.fill_circle(
        rx + morph_w * d1,
        ry + morph_h * d1,
        (3.8 * dp).max(2.4),
        alpha(ink, a),
    );
    dl.fill_circle(
        rx + morph_w * (1.0 - d2),
        ry + morph_h * d2,
        (3.8 * dp).max(2.4),
        alpha(blue, a),
    );
}

/// Chapter 4: Planetary Epicycles — nested rolling orbital circles around tangency points.
#[allow(clippy::too_many_arguments)]
fn draw_chapter_epicycles(
    dl: &mut DisplayList,
    cx: f32,
    cy: f32,
    min_dim: f32,
    dp: f32,
    sw: f32,
    t: f32,
    blue: Rgba,
    ink: Rgba,
    cyan: Rgba,
    a: f32,
) {
    let r_outer = min_dim * 0.31;
    let r_mid = r_outer * 0.48;
    let r_sat = r_outer * 0.22;

    dl.stroke_circle(cx, cy, r_outer, sw * 1.15, alpha(blue, a * 0.88));
    dl.stroke_arc(
        cx,
        cy,
        r_outer * 1.12,
        (t * 28.0) % 360.0,
        135.0,
        sw * 0.85,
        alpha(ink, a * 0.52),
    );
    dl.fill_circle(cx, cy, (3.2 * dp).max(2.0), alpha(blue, a * 0.9));

    let theta = t * 0.55;
    for sign in [-1.0f32, 1.0] {
        let ang = theta + if sign < 0.0 { PI } else { 0.0 };
        let sx = cx + r_outer * ang.cos();
        let sy = cy + r_outer * ang.sin();
        dl.stroke_circle(sx, sy, r_sat, sw * 1.1, alpha(blue, a * 0.86));
        dl.fill_circle(sx, sy, (3.4 * dp).max(2.2), alpha(ink, a * 0.95));

        let sub_ang = -t * 1.15 * PHI + if sign < 0.0 { 1.2 } else { 0.0 };
        let px = sx + r_sat * sub_ang.cos();
        let py = sy + r_sat * sub_ang.sin();
        dl.fill_circle(px, py, (2.6 * dp).max(1.8), alpha(cyan, a * 0.9));
    }

    for k in 0..3 {
        let phi_k = -t * 0.42 + (k as f32) * (TAU / 3.0);
        let mx = cx + r_mid * 0.45 * phi_k.cos();
        let my = cy + r_mid * 0.45 * phi_k.sin();
        dl.stroke_circle(
            mx,
            my,
            r_mid * 0.72,
            sw * 0.9,
            alpha(if k == 0 { ink } else { blue }, a * 0.62),
        );
    }
}

/// Chapter 5: Concentric Pulse — hypnotic IBM radar rings breathing outward with orbital sweep arc.
#[allow(clippy::too_many_arguments)]
fn draw_chapter_concentric_pulse(
    dl: &mut DisplayList,
    cx: f32,
    cy: f32,
    min_dim: f32,
    dp: f32,
    sw: f32,
    t: f32,
    blue: Rgba,
    ink: Rgba,
    cyan: Rgba,
    a: f32,
) {
    let max_r = min_dim * 0.44;
    let rings = 6usize;
    for i in 0..rings {
        let phase = (t * 0.14 + i as f32 / rings as f32).fract();
        let r = max_r * (0.08 + 0.92 * IbmCurve::ExpressiveEntrance.sample(phase));
        // Smooth bell envelope: fades softly in from center and softly out near max_r
        let env = (phase * PI).sin().powf(0.8);
        let is_ink = i % 3 == 0;
        let col = if is_ink { ink } else { blue };
        dl.stroke_circle(
            cx,
            cy,
            r,
            sw * (0.85 + 0.4 * env),
            alpha(col, a * env * 0.85),
        );

        // Orbiting micro-node riding alternate rings
        if i % 2 == 0 {
            let ang = t * (0.45 + 0.11 * i as f32) * if i % 4 == 0 { 1.0 } else { -1.0 };
            dl.fill_circle(
                cx + r * ang.cos(),
                cy + r * ang.sin(),
                (2.8 * dp).max(1.8),
                alpha(if is_ink { blue } else { cyan }, a * env),
            );
        }
    }

    // Crisp central nucleus & counter-rotating precision sweep arcs
    let core_r = min_dim * 0.055;
    dl.stroke_circle(cx, cy, core_r, sw * 1.1, alpha(ink, a * 0.9));
    dl.fill_circle(cx, cy, (2.6 * dp).max(1.8), alpha(blue, a));
    dl.stroke_arc(
        cx,
        cy,
        max_r * 0.62,
        (t * 32.0) % 360.0,
        78.0,
        sw * 1.35,
        alpha(cyan, a * 0.72),
    );
    dl.stroke_arc(
        cx,
        cy,
        max_r * 0.62,
        (t * 32.0 + 180.0) % 360.0,
        78.0,
        sw * 1.35,
        alpha(ink, a * 0.55),
    );
}

/// Chapter 6: Harmonic Lissajous — continuously morphing dual-strand precision phase ribbon.
#[allow(clippy::too_many_arguments)]
fn draw_chapter_lissajous(
    dl: &mut DisplayList,
    cx: f32,
    cy: f32,
    w: f32,
    h: f32,
    dp: f32,
    sw: f32,
    t: f32,
    blue: Rgba,
    ink: Rgba,
    cyan: Rgba,
    a: f32,
) {
    let rx = w.min(h) * 0.36;
    let ry = h.min(w * 1.45) * 0.30;
    let delta = t * 0.34;
    let steps = 96usize;

    let mut strand_a = Vec::with_capacity(steps + 1);
    let mut strand_b = Vec::with_capacity(steps + 1);
    for i in 0..=steps {
        let u = (i as f32 / steps as f32) * TAU;
        let x1 = cx + rx * (3.0 * u + delta).sin();
        let y1 = cy + ry * (2.0 * u).sin();
        strand_a.push((x1, y1));

        let x2 = cx + rx * 0.86 * (3.0 * u + delta + 0.42).sin();
        let y2 = cy + ry * 0.86 * (2.0 * u + 0.22).sin();
        strand_b.push((x2, y2));
    }

    dl.stroke_polyline(&strand_a, true, sw * 1.1, alpha(blue, a * 0.88));
    dl.stroke_polyline(&strand_b, true, sw * 0.85, alpha(ink, a * 0.52));

    // Twin phase-locked orbital markers tracing the Lissajous curve
    let u_dot = (t * 0.72) % TAU;
    let p1x = cx + rx * (3.0 * u_dot + delta).sin();
    let p1y = cy + ry * (2.0 * u_dot).sin();
    dl.fill_circle(p1x, p1y, (4.0 * dp).max(2.5), alpha(ink, a));
    dl.stroke_circle(
        p1x,
        p1y,
        (10.0 * dp).max(6.0),
        sw * 0.8,
        alpha(cyan, a * 0.7),
    );

    let u_dot2 = (u_dot + PI) % TAU;
    let p2x = cx + rx * (3.0 * u_dot2 + delta).sin();
    let p2y = cy + ry * (2.0 * u_dot2).sin();
    dl.fill_circle(p2x, p2y, (3.6 * dp).max(2.2), alpha(blue, a));
}

/// Chapter 7: Quantum Lattice — IBM 2x-Grid architectural cells pulsing in smooth diagonal waves.
#[allow(clippy::too_many_arguments)]
fn draw_chapter_quantum_lattice(
    dl: &mut DisplayList,
    w: f32,
    h: f32,
    dp: f32,
    sw: f32,
    t: f32,
    blue: Rgba,
    ink: Rgba,
    cyan: Rgba,
    a: f32,
) {
    let cell = (68.0 * dp).round().max(54.0);
    let cols = ((w / cell).floor() as i32).clamp(3, 12);
    let rows = ((h / cell).floor() as i32).clamp(4, 16);
    let ox = (w - cols as f32 * cell) * 0.5;
    let oy = (h - rows as f32 * cell) * 0.5;
    let pad = (6.0 * dp).round();

    for r in 0..rows {
        for c in 0..cols {
            let x = ox + c as f32 * cell;
            let y = oy + r as f32 * cell;
            let diag = (c as f32 * 0.45 + r as f32 * 0.38 - t * 1.15).sin();
            let cross = (c as f32 * 0.31 - r as f32 * 0.42 + t * 0.72 * PHI).cos();
            let energy = ((diag * cross + 1.0) * 0.5).powf(2.0);
            if energy < 0.14 {
                continue;
            }
            let inset = pad + (1.0 - energy) * (8.0 * dp);
            let side = (cell - inset * 2.0).max(8.0 * dp);
            let rect = Rect::new(x + (cell - side) * 0.5, y + (cell - side) * 0.5, side, side);
            let is_cyan = energy > 0.78;
            let col = if is_cyan {
                cyan
            } else if (r + c) % 3 == 0 {
                ink
            } else {
                blue
            };
            dl.stroke_rect(
                rect,
                sw * (0.7 + 0.5 * energy),
                alpha(col, a * energy * 0.78),
            );
            if energy > 0.68 {
                let cx = x + cell * 0.5;
                let cy = y + cell * 0.5;
                dl.fill_circle(cx, cy, (2.4 * dp).max(1.6), alpha(col, a * energy));
            }
        }
    }
}

/// Chapter 8: Golden Arc Dial — counter-rotating Swiss/IBM nested precision arcs & focal satellites.
#[allow(clippy::too_many_arguments)]
fn draw_chapter_golden_arcs(
    dl: &mut DisplayList,
    cx: f32,
    cy: f32,
    min_dim: f32,
    dp: f32,
    sw: f32,
    t: f32,
    blue: Rgba,
    ink: Rgba,
    cyan: Rgba,
    a: f32,
) {
    let radii = [0.11f32, 0.17, 0.24, 0.32, 0.41];
    for (idx, &rf) in radii.iter().enumerate() {
        let r = min_dim * rf;
        let dir = if idx % 2 == 0 { 1.0 } else { -1.0 };
        let speed = (18.0 + idx as f32 * 9.5) * dir;
        let start = (t * speed + idx as f32 * 67.0).rem_euclid(360.0);
        let sweep = 110.0 + 95.0 * (t * 0.38 + idx as f32 * PHI).sin().abs();

        // Subtle full guide ring + luminous active precision arc
        dl.stroke_circle(cx, cy, r, sw * 0.5, alpha(ink, a * 0.16));
        let col = match idx % 3 {
            0 => blue,
            1 => ink,
            _ => cyan,
        };
        dl.stroke_arc(cx, cy, r, start, sweep, sw * 1.35, alpha(col, a * 0.88));

        // Crisp leading & trailing endpoint dots
        let a_lead = (start + sweep).to_radians();
        dl.fill_circle(
            cx + r * a_lead.cos(),
            cy + r * a_lead.sin(),
            (3.0 * dp).max(2.0),
            alpha(if idx % 2 == 0 { ink } else { blue }, a * 0.95),
        );
    }

    // Precision crosshair ticks at the cardinal compass points
    let tick_in = min_dim * 0.43;
    let tick_out = min_dim * 0.46;
    for k in 0..4 {
        let ang = (k as f32) * (PI * 0.5) + (t * 0.08).sin() * 0.12;
        dl.stroke_line(
            cx + tick_in * ang.cos(),
            cy + tick_in * ang.sin(),
            cx + tick_out * ang.cos(),
            cy + tick_out * ang.sin(),
            sw,
            alpha(blue, a * 0.72),
        );
    }
}

#[inline]
fn alpha(c: Rgba, factor: f32) -> Rgba {
    Rgba::from_rgba(
        c.r,
        c.g,
        c.b,
        ((c.a as f32) * factor.clamp(0.0, 1.0)).round() as u8,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kinetic_checkpoint_roundtrip_preserves_chapter_and_phase() {
        let canvas = KineticCanvas {
            time: 52.345,
            chapter_offset: 2,
            ..KineticCanvas::default()
        };
        let expected_name = canvas.current_chapter_name();
        let cp = canvas.capture_checkpoint(SeamlessTier::RamSoftRecovery, 11);

        let mut restored = KineticCanvas::default();
        restored.restore_checkpoint(&cp);
        let cp2 = restored.capture_checkpoint(SeamlessTier::RamSoftRecovery, 11);

        assert_eq!(restored.current_chapter_name(), expected_name);
        assert_eq!(cp2.chapter_id, cp.chapter_id);
        assert!(cp2.t_phase_ms.abs_diff(cp.t_phase_ms) <= 1);
    }
}
