//! IBM Motion Language — Productive & Expressive cubic-bézier curves + kinetic scroll physics.
//!
//! Reference: <https://www.ibm.com/design/language/elements/motion/>

/// Official IBM Motion easing curves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IbmCurve {
    /// IBM Productive standard: `cubic-bezier(0.2, 0.0, 0.38, 0.9)` (micro-interactions, 110–150ms)
    ProductiveStandard,
    /// IBM Expressive standard: `cubic-bezier(0.4, 0.14, 0.3, 1.0)` (view transitions, 240–320ms)
    ExpressiveStandard,
    /// IBM Expressive entrance: `cubic-bezier(0.0, 0.0, 0.3, 1.0)`
    ExpressiveEntrance,
}

impl IbmCurve {
    pub fn sample(self, t: f32) -> f32 {
        let t = t.clamp(0.0, 1.0);
        let (x1, y1, x2, y2) = match self {
            IbmCurve::ProductiveStandard => (0.2, 0.0, 0.38, 0.9),
            IbmCurve::ExpressiveStandard => (0.4, 0.14, 0.3, 1.0),
            IbmCurve::ExpressiveEntrance => (0.0, 0.0, 0.3, 1.0),
        };
        cubic_bezier(t, x1, y1, x2, y2)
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
        // Smooth exponential deceleration tuned for high-DPI touch displays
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
    }
}
