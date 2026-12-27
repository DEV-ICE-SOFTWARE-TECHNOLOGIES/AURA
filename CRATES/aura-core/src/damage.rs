//! OS-free Dirty-Rect Damage Tracking & Frame-Budget Telemetry (`#![forbid(unsafe_code)]`).
//!
//! Designed for 120-FPS Recovery triple-buffering (`buffer_age` 0..=3) and `64×64` px
//! dirty-tile scheduling without heap allocation per frame.

#![forbid(unsafe_code)]

use std::collections::VecDeque;

/// Default tile edge length (in logical pixels) for multi-core recovery blitting.
pub const DEFAULT_TILE_SIZE: u32 = 64;

/// Maximum ring-buffer depth for triple-buffered damage history.
pub const TRIPLE_BUFFER_HISTORY: usize = 3;

/// Axis-aligned pixel rectangle `[x, x + w) × [y, y + h)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DamageRect {
    pub x: u32,
    pub y: u32,
    pub w: u32,
    pub h: u32,
}

impl DamageRect {
    pub const EMPTY: Self = Self {
        x: 0,
        y: 0,
        w: 0,
        h: 0,
    };

    pub const fn new(x: u32, y: u32, w: u32, h: u32) -> Self {
        Self { x, y, w, h }
    }

    pub const fn full(width: u32, height: u32) -> Self {
        Self {
            x: 0,
            y: 0,
            w: width,
            h: height,
        }
    }

    pub const fn is_empty(self) -> bool {
        self.w == 0 || self.h == 0
    }

    pub const fn right(self) -> u32 {
        self.x.saturating_add(self.w)
    }

    pub const fn bottom(self) -> u32 {
        self.y.saturating_add(self.h)
    }

    pub const fn area(self) -> u64 {
        (self.w as u64).saturating_mul(self.h as u64)
    }

    pub fn clamp_to(self, width: u32, height: u32) -> Self {
        if self.is_empty() || self.x >= width || self.y >= height {
            return Self::EMPTY;
        }
        let x2 = self.right().min(width);
        let y2 = self.bottom().min(height);
        Self::new(
            self.x,
            self.y,
            x2.saturating_sub(self.x),
            y2.saturating_sub(self.y),
        )
    }

    pub fn union(self, other: Self) -> Self {
        if self.is_empty() {
            return other;
        }
        if other.is_empty() {
            return self;
        }
        let x1 = self.x.min(other.x);
        let y1 = self.y.min(other.y);
        let x2 = self.right().max(other.right());
        let y2 = self.bottom().max(other.bottom());
        Self::new(x1, y1, x2 - x1, y2 - y1)
    }

    pub fn intersect(self, other: Self) -> Self {
        let x1 = self.x.max(other.x);
        let y1 = self.y.max(other.y);
        let x2 = self.right().min(other.right());
        let y2 = self.bottom().min(other.bottom());
        if x2 <= x1 || y2 <= y1 {
            return Self::EMPTY;
        }
        Self::new(x1, y1, x2 - x1, y2 - y1)
    }

    /// Computes inclusive tile coordinate range `(tx0, ty0, tx1, ty1)` for `tile_size` px tiles.
    pub fn tile_bounds(self, tile_size: u32) -> Option<(u32, u32, u32, u32)> {
        if self.is_empty() || tile_size == 0 {
            return None;
        }
        let tx0 = self.x / tile_size;
        let ty0 = self.y / tile_size;
        let tx1 = (self.right() - 1) / tile_size;
        let ty1 = (self.bottom() - 1) / tile_size;
        Some((tx0, ty0, tx1, ty1))
    }
}

/// Triple-buffered damage tracker using EGL/DRM `buffer_age` semantics (`age = 0..=3`).
#[derive(Debug, Clone)]
pub struct DamageTracker {
    width: u32,
    height: u32,
    /// Most-recent frame damage at the front (`[0]` = latest frame).
    history: [DamageRect; TRIPLE_BUFFER_HISTORY],
    frames_pushed: u64,
}

impl DamageTracker {
    pub fn new(width: u32, height: u32) -> Self {
        Self {
            width,
            height,
            history: [DamageRect::EMPTY; TRIPLE_BUFFER_HISTORY],
            frames_pushed: 0,
        }
    }

    pub fn resize(&mut self, width: u32, height: u32) {
        if self.width != width || self.height != height {
            self.width = width;
            self.height = height;
            let full = DamageRect::full(width, height);
            self.history = [full; TRIPLE_BUFFER_HISTORY];
            self.frames_pushed = 0;
        }
    }

    pub fn dimensions(&self) -> (u32, u32) {
        (self.width, self.height)
    }

    /// Records the bounding damage rectangle produced by the current frame.
    pub fn push_frame_damage(&mut self, rect: DamageRect) {
        let clamped = rect.clamp_to(self.width, self.height);
        self.history.rotate_right(1);
        self.history[0] = clamped;
        self.frames_pushed = self.frames_pushed.saturating_add(1);
    }

    /// Marks the entire surface dirty (e.g. theme switch, rotation, or modeset).
    pub fn invalidate_all(&mut self) {
        self.push_frame_damage(DamageRect::full(self.width, self.height));
    }

    /// Returns the union rectangle that must be redrawn for a back-buffer of `age` frames.
    ///
    /// Follows standard `buffer_age` semantics:
    /// - `age == 0` or `age > TRIPLE_BUFFER_HISTORY`: uninitialized/stale buffer -> full screen.
    /// - `age` in `1..=3`: union of the `age` most recently pushed frame damage rectangles.
    pub fn damage_for_buffer_age(&self, age: u8) -> DamageRect {
        if age == 0
            || usize::from(age) > TRIPLE_BUFFER_HISTORY
            || self.frames_pushed < u64::from(age)
        {
            return DamageRect::full(self.width, self.height);
        }
        let mut out = DamageRect::EMPTY;
        for rect in self.history.iter().take(usize::from(age)) {
            out = out.union(*rect);
        }
        out.clamp_to(self.width, self.height)
    }

    /// Emits all `tile_size × tile_size` pixel tiles intersecting `damage` into `out` without extra heap churn.
    pub fn dirty_tiles(&self, damage: DamageRect, tile_size: u32, out: &mut Vec<DamageRect>) {
        out.clear();
        let clamped = damage.clamp_to(self.width, self.height);
        let Some((tx0, ty0, tx1, ty1)) = clamped.tile_bounds(tile_size) else {
            return;
        };
        for ty in ty0..=ty1 {
            let y = ty * tile_size;
            let h = tile_size.min(self.height.saturating_sub(y));
            for tx in tx0..=tx1 {
                let x = tx * tile_size;
                let w = tile_size.min(self.width.saturating_sub(x));
                let tile = DamageRect::new(x, y, w, h);
                if !tile.is_empty() {
                    out.push(tile);
                }
            }
        }
    }

    /// Convenience helper computing the dirty-tile list directly from a back-buffer age.
    pub fn dirty_tiles_for_age(
        &self,
        age: u8,
        tile_size: u32,
        out: &mut Vec<DamageRect>,
    ) -> DamageRect {
        let dmg = self.damage_for_buffer_age(age);
        self.dirty_tiles(dmg, tile_size, out);
        dmg
    }
}

/// Rolling frame-budget telemetry for 60/90/120/144-Hz Recovery and Desktop scanout.
#[derive(Debug, Clone)]
pub struct FrameBudgetTelemetry {
    target_hz: u32,
    budget_us: u64,
    capacity: usize,
    samples_us: VecDeque<u64>,
    total_frames: u64,
    dropped_frames: u64,
    last_dirty_ratio: f32,
}

impl FrameBudgetTelemetry {
    pub fn new(target_hz: u32, window_frames: usize) -> Self {
        let hz = target_hz.clamp(30, 240);
        let budget_us = 1_000_000u64 / u64::from(hz);
        let capacity = window_frames.max(8);
        Self {
            target_hz: hz,
            budget_us,
            capacity,
            samples_us: VecDeque::with_capacity(capacity),
            total_frames: 0,
            dropped_frames: 0,
            last_dirty_ratio: 1.0,
        }
    }

    pub fn target_hz(&self) -> u32 {
        self.target_hz
    }

    pub fn budget_us(&self) -> u64 {
        self.budget_us
    }

    pub fn total_frames(&self) -> u64 {
        self.total_frames
    }

    pub fn dropped_frames(&self) -> u64 {
        self.dropped_frames
    }

    pub fn last_dirty_ratio(&self) -> f32 {
        self.last_dirty_ratio
    }

    /// Records one completed frame duration and the fraction of pixels touched (`0.0..=1.0`).
    pub fn record_frame(&mut self, frame_time_us: u64, dirty_ratio: f32) {
        if self.samples_us.len() >= self.capacity {
            self.samples_us.pop_front();
        }
        self.samples_us.push_back(frame_time_us);
        self.total_frames = self.total_frames.saturating_add(1);
        if frame_time_us > self.budget_us {
            self.dropped_frames = self.dropped_frames.saturating_add(1);
        }
        self.last_dirty_ratio = dirty_ratio.clamp(0.0, 1.0);
    }

    pub fn avg_frame_us(&self) -> u64 {
        if self.samples_us.is_empty() {
            return 0;
        }
        let sum: u64 = self.samples_us.iter().copied().sum();
        sum / self.samples_us.len() as u64
    }

    pub fn max_frame_us(&self) -> u64 {
        self.samples_us.iter().copied().max().unwrap_or(0)
    }

    pub fn p95_frame_us(&self) -> u64 {
        if self.samples_us.is_empty() {
            return 0;
        }
        let mut sorted: Vec<u64> = self.samples_us.iter().copied().collect();
        sorted.sort_unstable();
        let idx = ((sorted.len() * 95).div_ceil(100)).saturating_sub(1);
        sorted[idx.min(sorted.len() - 1)]
    }

    pub fn effective_fps(&self) -> f32 {
        let avg = self.avg_frame_us();
        if avg == 0 {
            return 0.0;
        }
        (1_000_000.0 / avg as f32).min(self.target_hz as f32)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn damage_rect_ops_clamp_union_intersect_and_tiles() {
        let a = DamageRect::new(10, 20, 100, 80);
        let b = DamageRect::new(50, 60, 100, 100);
        assert_eq!(a.union(b), DamageRect::new(10, 20, 140, 140));
        assert_eq!(a.intersect(b), DamageRect::new(50, 60, 60, 40));
        assert_eq!(
            DamageRect::new(100, 100, 80, 80).clamp_to(120, 150),
            DamageRect::new(100, 100, 20, 50)
        );
        assert_eq!(a.tile_bounds(64), Some((0, 0, 1, 1)));
        assert!(DamageRect::EMPTY.tile_bounds(64).is_none());
    }

    #[test]
    fn triple_buffer_age_union_tracks_last_three_frames() {
        let mut tracker = DamageTracker::new(256, 256);
        assert_eq!(tracker.damage_for_buffer_age(0), DamageRect::full(256, 256));
        assert_eq!(tracker.damage_for_buffer_age(1), DamageRect::full(256, 256));

        tracker.push_frame_damage(DamageRect::new(0, 0, 32, 32));
        assert_eq!(
            tracker.damage_for_buffer_age(1),
            DamageRect::new(0, 0, 32, 32)
        );
        assert_eq!(tracker.damage_for_buffer_age(2), DamageRect::full(256, 256));

        tracker.push_frame_damage(DamageRect::new(64, 0, 32, 32));
        assert_eq!(
            tracker.damage_for_buffer_age(2),
            DamageRect::new(0, 0, 96, 32)
        );

        tracker.push_frame_damage(DamageRect::new(0, 64, 32, 32));
        assert_eq!(
            tracker.damage_for_buffer_age(3),
            DamageRect::new(0, 0, 96, 96)
        );
        // Age > 3 must invalidate the entire surface.
        assert_eq!(tracker.damage_for_buffer_age(4), DamageRect::full(256, 256));

        let mut tiles = Vec::new();
        let dmg = tracker.dirty_tiles_for_age(3, 64, &mut tiles);
        assert_eq!(dmg, DamageRect::new(0, 0, 96, 96));
        assert_eq!(tiles.len(), 4);
    }

    #[test]
    fn frame_budget_telemetry_tracks_p95_and_drops() {
        let mut tel = FrameBudgetTelemetry::new(120, 16);
        assert_eq!(tel.budget_us(), 8_333);
        for i in 0..10 {
            let us = if i == 9 { 12_000 } else { 5_000 };
            tel.record_frame(us, 0.25);
        }
        assert_eq!(tel.total_frames(), 10);
        assert_eq!(tel.dropped_frames(), 1);
        assert_eq!(tel.max_frame_us(), 12_000);
        assert_eq!(tel.p95_frame_us(), 12_000);
        assert!(tel.effective_fps() > 110.0);
        assert!((tel.last_dirty_ratio() - 0.25).abs() < 1e-6);
    }
}
