//! Endless procedural IBM Design Language kinetic background engine.
//!
//! Inspired by the official IBM Design Philosophy motion film:
//! precision `IBM Blue 60` & crisp monochrome hairlines, orbiting node dots,
//! interlocking Venn rings, Bernoulli figure-8 infinity loops, branching Bézier
//! streamlines over a dot-matrix field, and planetary epicycles.
//!
//! Uses irrational phase ratios (`PHI`, `SQRT_2`, `E`) and smooth 5-chapter
//! crossfades so the motion evolves endlessly without visible video loops.

use std::f32::consts::{E, PI, SQRT_2, TAU};

use crate::display_list::DisplayList;
use crate::layout::Rect;
use crate::motion::IbmCurve;
use crate::theme::{Palette, Rgba, ibm};

#[allow(clippy::approx_constant)]
const PHI: f32 = 1.618_034;
const CHAPTER_DURATION: f32 = 14.0;
const CHAPTER_COUNT: usize = 5;
const CROSSFADE_SEC: f32 = 2.6;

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
    /// Optional manual chapter offset (user can tap chapter skip in showcase mode).
    pub chapter_offset: usize,
    /// Smooth fade (`0.0` = ambient UI backdrop, `1.0` = full-vibrancy showcase).
    pub showcase_blend: f32,
    pub impulses: Vec<KineticImpulse>,
}

impl Default for KineticCanvas {
    fn default() -> Self {
        Self {
            enabled: true,
            showcase_fullscreen: false,
            time: 1.5, // Start in a visually compelling orbital state right away
            chapter_offset: 0,
            showcase_blend: 0.0,
            impulses: Vec::new(),
        }
    }
}

impl KineticCanvas {
    pub fn tick(&mut self, dt: f32) -> bool {
        if !self.enabled && !self.showcase_fullscreen && self.impulses.is_empty() {
            return false;
        }
        self.time += dt as f64;
        let target = if self.showcase_fullscreen { 1.0 } else { 0.0 };
        let diff = target - self.showcase_blend;
        if diff.abs() > 0.002 {
            self.showcase_blend += diff * (dt * 7.5).min(1.0);
        } else {
            self.showcase_blend = target;
        }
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
            _ => "PLANETARY EPICYCLES",
        }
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
        if !self.enabled && !self.showcase_fullscreen {
            return;
        }
        // Subtle ambient intensity behind UI chrome; full IBM film intensity in Showcase mode.
        let intensity = 0.34 + 0.66 * self.showcase_blend;
        let t = self.time as f32;

        // Authentic IBM Design video palette: IBM Blue 60 + crisp monochrome ink + subtle Cyan 40 accents
        let blue = if is_dark { ibm::BLUE_50 } else { ibm::BLUE_60 };
        let blue_bright = if is_dark { ibm::BLUE_40 } else { ibm::BLUE_60 };
        let ink = if is_dark { ibm::GRAY_10 } else { ibm::GRAY_100 };
        let dot_col = if is_dark { ibm::GRAY_70 } else { ibm::GRAY_30 };
        let cyan = if is_dark { ibm::CYAN_40 } else { ibm::BLUE_50 };

        // 1. Subtle architectural IBM dot-matrix canvas (always present, breathes gently)
        draw_dot_matrix(dl, w, h, dp, t, dot_col, blue, intensity, &self.impulses);

        // 2. Smooth 5-chapter continuous crossfade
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

        // 3. Interactive touch impulses (expanding precision IBM orbital rings + orbiting dot)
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

/// Chapter 0 (`00:02-00:21`): Overlapping IBM Venn circles + harmonic cascading ring wave + orbiting nodes.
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
    // Continuous non-repeating breath between concentric (0.0) and wide harmonic wave (1.0)
    let spread =
        (0.5 + 0.5 * (t * 0.29).sin() * (t * 0.13 * PHI).cos().abs().sqrt()).clamp(0.0, 1.0);
    let tilt = (t * 0.11 * SQRT_2).sin() * 0.26;
    let dx = tilt.cos();
    let dy = tilt.sin();

    // Cascading harmonic ribbon of interlocking Blue 60 rings (video 00:10-00:16)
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

        // Orbiting crisp node dots on the two hero Venn circles (video 00:03-00:08)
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

    // Subtle concentric core pulse (video 00:18-00:21)
    let core_r = base_r * (0.16 + 0.08 * (t * 0.9 * E * 0.4).sin());
    dl.stroke_circle(cx, cy, core_r, sw * 0.9, alpha(ink, a * 0.75));
    dl.stroke_circle(cx, cy, core_r * 1.9, sw * 0.8, alpha(blue, a * 0.5));
}

/// Chapter 1 (`00:46-00:52`): Infinite Bernoulli Lemniscate ("Progress <-> Partners") + counter-orbiting nodes.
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
    // Subtle architectural coordinate crosshairs (video 00:52)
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

    // Figure-8 scale adapts gracefully to both Portrait and Landscape!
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

    // Draw Left/Top half in IBM Blue 60 and Right/Bottom half in crisp White/Ink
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

    // Twin chasing orbital nodes (video 00:47-00:50)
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

/// Chapter 2 (`00:58-01:28`): Velocity Streamlines & Organic Cubic Bézier Branching Splines.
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
    // 1. Horizontal IBM velocity rails & comets (video 01:17-01:28)
    let lane_count = 8usize;
    let margin_y = h * 0.14;
    let usable_h = h - margin_y * 2.0;
    for i in 0..lane_count {
        let fi = i as f32;
        let ly = margin_y + (fi / (lane_count - 1) as f32) * usable_h;
        let speed = 0.16 + ((i * 7 + 3) % 5) as f32 * 0.055 * (1.0 + 0.1 * PHI);
        let dir = if i % 3 == 0 { -1.0 } else { 1.0 };
        let phase = (t * speed + fi * 0.37 * SQRT_2).fract();
        let head_x = if dir > 0.0 {
            -w * 0.15 + phase * (w * 1.35)
        } else {
            w * 1.15 - phase * (w * 1.35)
        };
        let tail_len = w * (0.28 + 0.18 * (t * 0.4 + fi).sin().abs());
        let tail_x = head_x - dir * tail_len;
        let is_ink = i % 3 == 1;
        let col = if is_ink { ink } else { blue };

        // Faint full-width rail guide + bright active comet segment
        dl.stroke_line(0.0, ly, w, ly, sw * 0.55, alpha(blue, a * 0.16));
        dl.stroke_line(tail_x, ly, head_x, ly, sw * 1.25, alpha(col, a * 0.85));
        dl.fill_circle(
            head_x,
            ly,
            (3.0 * dp).max(2.0),
            alpha(if is_ink { blue_bright } else { ink }, a * 0.95),
        );
    }

    // 2. Organic branching Bézier fan ("To lead, to provoke, to provide", video 01:05-01:08)
    let origin_x = w * (0.14 + 0.06 * (t * 0.25).sin());
    let origin_y = h * (0.50 + 0.08 * (t * 0.19 * PHI).cos());
    for b in -3..=3 {
        let fb = b as f32;
        let sway = (t * 0.48 + fb * 0.65).sin() * (22.0 * dp);
        let end_x = origin_x + w * (0.52 + 0.16 * (fb.abs() / 3.0).cos());
        let end_y = origin_y + fb * (h * 0.075) + sway;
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
        dl.stroke_polyline(&pts, false, sw * 0.95, alpha(blue_bright, a * 0.58));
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

/// Chapter 3 (`00:27-00:39`): Morphing IBM Architectural Rectangle + Inscribed Circle + Diagonal Split.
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

    // Outer architectural frame + inscribed circle + companion offset circle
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

    // Precision diagonal vectors & traveling node dots (video 00:33-00:38)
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

/// Chapter 4 (`01:38-01:46`): Planetary Epicycles — nested rolling orbital circles around tangency points.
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

    // Main precision dial ring + sweeping arc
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

    // Twin rolling satellite rings at opposite poles (video 01:44-01:46)
    let theta = t * 0.55;
    for sign in [-1.0f32, 1.0] {
        let ang = theta + if sign < 0.0 { PI } else { 0.0 };
        let sx = cx + r_outer * ang.cos();
        let sy = cy + r_outer * ang.sin();
        dl.stroke_circle(sx, sy, r_sat, sw * 1.1, alpha(blue, a * 0.86));
        dl.fill_circle(sx, sy, (3.4 * dp).max(2.2), alpha(ink, a * 0.95));

        // Secondary nested rolling dot
        let sub_ang = -t * 1.15 * PHI + if sign < 0.0 { 1.2 } else { 0.0 };
        let px = sx + r_sat * sub_ang.cos();
        let py = sy + r_sat * sub_ang.sin();
        dl.fill_circle(px, py, (2.6 * dp).max(1.8), alpha(cyan, a * 0.9));
    }

    // Inner counter-rotating harmonic triad (video 01:40-01:43)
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

#[inline]
fn alpha(c: Rgba, factor: f32) -> Rgba {
    Rgba::from_rgba(
        c.r,
        c.g,
        c.b,
        ((c.a as f32) * factor.clamp(0.0, 1.0)).round() as u8,
    )
}
