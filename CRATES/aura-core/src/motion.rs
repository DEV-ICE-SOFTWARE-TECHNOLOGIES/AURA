//! IBM Motion Language — Productive & Expressive cubic-bézier curves, staggered cascades,
//! playful geometric touch pulses, splash choreography, and 60–120 Hz kinetic scroll physics.
//!
//! Reference: <https://www.ibm.com/design/language/elements/motion/>

use crate::theme::Rgba;

/// Official IBM Motion easing curves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IbmCurve {
    /// IBM Productive standard: `cubic-bezier(0.2, 0.0, 0.38, 0.9)` (micro-interactions, 110–150ms)
    ProductiveStandard,
    /// IBM Expressive standard: `cubic-bezier(0.4, 0.14, 0.3, 1.0)` (view transitions, 240–320ms)
    ExpressiveStandard,
    /// IBM Expressive entrance: `cubic-bezier(0.0, 0.0, 0.3, 1.0)` (cascading arrivals)
    ExpressiveEntrance,
    /// Playful damped architectural spring with crisp ~6-7% overshoot and silky settle.
    ExpressiveSpring,
}

impl IbmCurve {
    pub fn sample(self, t: f32) -> f32 {
        let t = t.clamp(0.0, 1.0);
        match self {
            IbmCurve::ProductiveStandard => cubic_bezier(t, 0.2, 0.0, 0.38, 0.9),
            IbmCurve::ExpressiveStandard => cubic_bezier(t, 0.4, 0.14, 0.3, 1.0),
            IbmCurve::ExpressiveEntrance => cubic_bezier(t, 0.0, 0.0, 0.3, 1.0),
            IbmCurve::ExpressiveSpring => {
                if t <= 0.0 {
                    return 0.0;
                }
                if t >= 1.0 {
                    return 1.0;
                }
                let env = (-6.8 * t).exp();
                let raw = 1.0 - env * (9.2 * t).cos();
                let end_val = 1.0 - (-6.8_f32).exp() * (9.2_f32).cos();
                raw / end_val
            }
        }
    }
}

/// Evaluate unit cubic-bézier `y(x)` via Newton-Raphson inversion.
pub fn cubic_bezier(x: f32, x1: f32, y1: f32, x2: f32, y2: f32) -> f32 {
    if x <= 0.0 {
        return 0.0;
    }
    if x >= 1.0 {
        return 1.0;
    }
    let mut u = x;
    for _ in 0..6 {
        let inv = 1.0 - u;
        let bx = 3.0 * inv * inv * u * x1 + 3.0 * inv * u * u * x2 + u * u * u;
        let dx = 3.0 * inv * inv * x1 + 6.0 * inv * u * (x2 - x1) + 3.0 * u * u * (1.0 - x2);
        let err = bx - x;
        if err.abs() < 1e-4 || dx.abs() < 1e-5 {
            break;
        }
        u = (u - err / dx).clamp(0.0, 1.0);
    }
    let inv = 1.0 - u;
    (3.0 * inv * inv * u * y1 + 3.0 * inv * u * u * y2 + u * u * u).clamp(0.0, 1.0)
}

/// Compute a staggered cascade progress (`0.0..1.0`) for item `index` inside a `0.0..1.0` master timeline.
pub fn stagger_progress(
    master_t: f32,
    index: usize,
    stagger_step: f32,
    span: f32,
    curve: IbmCurve,
) -> f32 {
    let delay = (index as f32 * stagger_step).min(0.65);
    let local = ((master_t - delay) / span.max(0.05)).clamp(0.0, 1.0);
    curve.sample(local)
}

/// Smooth animated scalar driven by an IBM easing curve.
#[derive(Debug, Clone, Copy)]
pub struct Tween {
    from: f32,
    to: f32,
    elapsed: f32,
    duration: f32,
    curve: IbmCurve,
}

impl Tween {
    pub const fn settled(value: f32) -> Self {
        Self {
            from: value,
            to: value,
            elapsed: 1.0,
            duration: 1.0,
            curve: IbmCurve::ProductiveStandard,
        }
    }

    pub fn start(&mut self, to: f32, duration_sec: f32, curve: IbmCurve) {
        let cur = self.value();
        self.from = cur;
        self.to = to;
        self.elapsed = 0.0;
        self.duration = duration_sec.max(0.001);
        self.curve = curve;
    }

    pub fn restart(&mut self, from: f32, to: f32, duration_sec: f32, curve: IbmCurve) {
        self.from = from;
        self.to = to;
        self.elapsed = 0.0;
        self.duration = duration_sec.max(0.001);
        self.curve = curve;
    }

    pub fn advance(&mut self, dt_sec: f32) -> bool {
        if self.elapsed >= self.duration {
            return false;
        }
        self.elapsed = (self.elapsed + dt_sec.max(0.0)).min(self.duration);
        true
    }

    pub fn is_active(&self) -> bool {
        self.elapsed < self.duration
    }

    pub fn value(&self) -> f32 {
        if self.elapsed >= self.duration {
            return self.to;
        }
        let k = self.curve.sample(self.elapsed / self.duration);
        self.from + (self.to - self.from) * k
    }

    pub fn raw_progress(&self) -> f32 {
        if self.elapsed >= self.duration {
            1.0
        } else {
            (self.elapsed / self.duration).clamp(0.0, 1.0)
        }
    }
}

/// Playful IBM architectural geometric touch feedback pulse (expanding square frame + corner accents).
#[derive(Debug, Clone, Copy)]
pub struct TouchPulse {
    pub x: f32,
    pub y: f32,
    pub elapsed: f32,
    pub duration: f32,
    pub color: Rgba,
}

impl TouchPulse {
    pub fn new(x: f32, y: f32, color: Rgba) -> Self {
        Self {
            x,
            y,
            elapsed: 0.0,
            duration: 0.28,
            color,
        }
    }

    pub fn progress(&self) -> f32 {
        IbmCurve::ProductiveStandard.sample((self.elapsed / self.duration).clamp(0.0, 1.0))
    }

    pub fn is_alive(&self) -> bool {
        self.elapsed < self.duration
    }
}

/// Choreographed IBM Expressive Splashscreen timeline (`0.0s .. 1.90s`).
#[derive(Debug, Clone, Copy)]
pub struct SplashState {
    pub active: bool,
    pub elapsed: f32,
    pub hold_end: f32,
    pub total_duration: f32,
}

impl SplashState {
    pub const fn playing() -> Self {
        Self {
            active: true,
            elapsed: 0.0,
            hold_end: 1.52,
            total_duration: 1.90,
        }
    }

    pub const fn finished() -> Self {
        Self {
            active: false,
            elapsed: 1.90,
            hold_end: 1.52,
            total_duration: 1.90,
        }
    }

    pub fn set_fraction(&mut self, frac: f32) {
        let f = frac.clamp(0.0, 1.0);
        self.active = f < 1.0;
        self.elapsed = f * self.total_duration;
    }

    /// Skip directly into the Expressive exit curtain so tapping during splash feels instant.
    pub fn skip_to_exit(&mut self) {
        if self.active && self.elapsed < self.hold_end {
            self.elapsed = self.hold_end;
        }
    }

    /// Advance splash timeline; returns `(changed, just_entered_exit_curtain)`.
    pub fn advance(&mut self, dt_sec: f32) -> (bool, bool) {
        if !self.active {
            return (false, false);
        }
        let prev = self.elapsed;
        self.elapsed = (self.elapsed + dt_sec.max(0.0)).min(self.total_duration);
        let entered_exit = prev < self.hold_end && self.elapsed >= self.hold_end;
        if self.elapsed >= self.total_duration {
            self.active = false;
        }
        (true, entered_exit)
    }

    /// Normalized progress of the main splash choreography (`0.0 .. 1.0`).
    pub fn intro_t(&self) -> f32 {
        (self.elapsed / self.hold_end).clamp(0.0, 1.0)
    }

    /// Normalized progress of the exit dissolve/curtain (`0.0` before exit, `0.0..1.0` during exit).
    pub fn exit_t(&self) -> f32 {
        if self.elapsed <= self.hold_end {
            0.0
        } else {
            let span = (self.total_duration - self.hold_end).max(0.05);
            IbmCurve::ExpressiveStandard
                .sample(((self.elapsed - self.hold_end) / span).clamp(0.0, 1.0))
        }
    }
}

/// Smooth 60–120 Hz kinetic vertical scroll controller with exponential decay.
#[derive(Debug, Clone, Copy, Default)]
pub struct KineticScroll {
    pub offset: f32,
    pub velocity: f32,
    pub max_offset: f32,
}

impl KineticScroll {
    pub fn reset(&mut self) {
        self.offset = 0.0;
        self.velocity = 0.0;
    }

    pub fn set_bounds(&mut self, max_offset: f32) {
        self.max_offset = max_offset.max(0.0);
        self.offset = self.offset.clamp(0.0, self.max_offset);
    }

    pub fn drag_by(&mut self, delta_y: f32) {
        self.offset = (self.offset - delta_y).clamp(0.0, self.max_offset);
    }

    pub fn fling(&mut self, velocity_px_per_sec: f32) {
        self.velocity = velocity_px_per_sec.clamp(-8000.0, 8000.0);
    }

    pub fn tick(&mut self, dt_sec: f32) -> bool {
        if self.velocity.abs() < 12.0 {
            self.velocity = 0.0;
            return false;
        }
        let prev = self.offset;
        self.offset = (self.offset - self.velocity * dt_sec).clamp(0.0, self.max_offset);
        let decay = (-6.5 * dt_sec).exp();
        self.velocity *= decay;
        if (self.offset - prev).abs() < 0.25
            && (self.offset <= 0.0 || self.offset >= self.max_offset)
        {
            self.velocity = 0.0;
        }
        (self.offset - prev).abs() >= 0.25 || self.velocity.abs() >= 12.0
    }

    pub fn is_moving(&self) -> bool {
        self.velocity.abs() >= 12.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ibm_curves_hit_endpoints_and_monotonic() {
        for curve in [
            IbmCurve::ProductiveStandard,
            IbmCurve::ExpressiveStandard,
            IbmCurve::ExpressiveEntrance,
        ] {
            assert_eq!(curve.sample(0.0), 0.0);
            assert_eq!(curve.sample(1.0), 1.0);
            let a = curve.sample(0.25);
            let b = curve.sample(0.5);
            let c = curve.sample(0.75);
            assert!(a > 0.0 && a < b && b < c && c < 1.0);
        }

        // ExpressiveSpring hits exact endpoints and delivers a playful overshoot.
        assert_eq!(IbmCurve::ExpressiveSpring.sample(0.0), 0.0);
        assert_eq!(IbmCurve::ExpressiveSpring.sample(1.0), 1.0);
        let peak = (1..=40)
            .map(|i| IbmCurve::ExpressiveSpring.sample(i as f32 / 40.0))
            .fold(0.0f32, f32::max);
        assert!(peak > 1.02 && peak < 1.15, "unexpected spring peak: {peak}");
    }

    #[test]
    fn splash_completes_cleanly() {
        let mut s = SplashState::playing();
        assert!(s.active);
        let (_, entered) = s.advance(1.60);
        assert!(entered);
        assert!(s.exit_t() > 0.0);
        s.advance(0.5);
        assert!(!s.active);
    }
}
