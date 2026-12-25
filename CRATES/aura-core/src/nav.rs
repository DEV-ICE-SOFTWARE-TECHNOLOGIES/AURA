//! Grouped IBM Carbon SideNav state, Left-Edge-Swipe gesture tracking,
//! and deterministic 4-mode `NavTransitionEngine` (`KineticFlight`, `CarbonPulse`,
//! `DeckSwing`, `Instant`) — 100% OS-free and `wasm32`-compatible.

use serde::{Deserialize, Serialize};

use crate::i18n::Language;
use crate::motion::IbmCurve;

/// Visual section grouping inside AURA's IBM Carbon SideNav drawer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NavGroup {
    Core,
    AndroidRoot,
    RuntimeWorkspace,
    SystemLowLevel,
}

impl NavGroup {
    pub const ORDERED: [NavGroup; 4] = [
        NavGroup::Core,
        NavGroup::AndroidRoot,
        NavGroup::RuntimeWorkspace,
        NavGroup::SystemLowLevel,
    ];

    pub fn label(self, lang: Language) -> &'static str {
        match (self, lang) {
            (NavGroup::Core, _) => "CORE",
            (NavGroup::AndroidRoot, _) => "ANDROID & ROOT",
            (NavGroup::RuntimeWorkspace, Language::En) => "RUNTIME & WORKSPACE",
            (NavGroup::RuntimeWorkspace, Language::De) => "LAUFZEIT & WORKSPACE",
            (NavGroup::SystemLowLevel, _) => "SYSTEM & LOW-LEVEL",
        }
    }
}

/// Selectable navigation transition style persisted in the `System` tab (`aura.nav.animation`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NavAnimationMode {
    /// Default: arcing IBM accent chip lifts from the chosen item and springs the target view in.
    #[default]
    KineticFlight,
    /// Geometric IBM Carbon expansion pulse radiating from the chosen menu item.
    CarbonPulse,
    /// Dynamic 2D DisplayList deck swing between drawer and content viewport.
    DeckSwing,
    /// Immediate switch without motion (accessibility / reduced motion).
    Instant,
}

impl NavAnimationMode {
    pub const ALL: [NavAnimationMode; 4] = [
        NavAnimationMode::KineticFlight,
        NavAnimationMode::CarbonPulse,
        NavAnimationMode::DeckSwing,
        NavAnimationMode::Instant,
    ];

    pub fn slug(self) -> &'static str {
        match self {
            Self::KineticFlight => "kinetic_flight",
            Self::CarbonPulse => "carbon_pulse",
            Self::DeckSwing => "deck_swing",
            Self::Instant => "instant",
        }
    }

    pub fn from_slug(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "kinetic_flight" | "kinetic" | "flight" | "0" => Some(Self::KineticFlight),
            "carbon_pulse" | "pulse" | "1" => Some(Self::CarbonPulse),
            "deck_swing" | "swing" | "3d_deck_swing" | "2" => Some(Self::DeckSwing),
            "instant" | "reduced" | "none" | "3" => Some(Self::Instant),
            _ => None,
        }
    }

    pub fn label(self, lang: Language) -> &'static str {
        match (self, lang) {
            (Self::KineticFlight, _) => "Kinetic Flight",
            (Self::CarbonPulse, _) => "Carbon Pulse",
            (Self::DeckSwing, _) => "3D Deck Swing",
            (Self::Instant, Language::En) => "Instant",
            (Self::Instant, Language::De) => "Sofort",
        }
    }
}

/// Interactive state for the overlay Hamburger SideNav drawer (Portrait) and
/// keyboard/hardware-key focus cursor (Recovery KeyNav fallback).
#[derive(Debug, Clone)]
pub struct SideNavState {
    pub open: bool,
    /// Smoothly animated open progress `0.0` (closed) .. `1.0` (open).
    pub progress: f32,
    pub target: f32,
    /// True while tracking an active horizontal swipe opening/closing the drawer.
    pub edge_swiping: bool,
    pub swipe_start_x: f32,
    pub swipe_start_progress: f32,
    pub swipe_last_x: f32,
    pub swipe_velocity_x: f32,
    /// Vertical scroll offset inside the SideNav drawer (for short landscape viewports).
    pub scroll_offset: f32,
    /// Active hardware-key navigation mode (only enabled when touch is absent or explicitly toggled).
    pub key_nav_active: bool,
    /// Focused route index when `key_nav_active` is enabled.
    pub focused_index: usize,
}

impl Default for SideNavState {
    fn default() -> Self {
        Self {
            open: false,
            progress: 0.0,
            target: 0.0,
            edge_swiping: false,
            swipe_start_x: 0.0,
            swipe_start_progress: 0.0,
            swipe_last_x: 0.0,
            swipe_velocity_x: 0.0,
            scroll_offset: 0.0,
            key_nav_active: false,
            focused_index: 0,
        }
    }
}

impl SideNavState {
    pub fn open_drawer(&mut self, instant: bool) {
        self.open = true;
        self.target = 1.0;
        self.edge_swiping = false;
        if instant {
            self.progress = 1.0;
        }
    }

    pub fn close_drawer(&mut self, instant: bool) {
        self.open = false;
        self.target = 0.0;
        self.edge_swiping = false;
        if instant {
            self.progress = 0.0;
        }
    }

    pub fn toggle_drawer(&mut self, instant: bool) {
        if self.open {
            self.close_drawer(instant);
        } else {
            self.open_drawer(instant);
        }
    }

    /// Starts tracking a left-edge open swipe or an open-drawer close swipe.
    /// Returns `true` if the gesture was claimed by the SideNav.
    pub fn begin_edge_swipe(&mut self, x: f32, edge_zone_px: f32, drawer_w: f32) -> bool {
        if !self.open && x <= edge_zone_px {
            self.edge_swiping = true;
            self.swipe_start_x = x;
            self.swipe_last_x = x;
            self.swipe_start_progress = self.progress;
            self.swipe_velocity_x = 0.0;
            return true;
        }
        if self.open && x <= drawer_w + edge_zone_px {
            self.edge_swiping = true;
            self.swipe_start_x = x;
            self.swipe_last_x = x;
            self.swipe_start_progress = self.progress;
            self.swipe_velocity_x = 0.0;
            return true;
        }
        false
    }

    /// Updates live drawer progress `0.0..=1.0` during a horizontal edge swipe.
    pub fn update_edge_swipe(&mut self, x: f32, drawer_w: f32) -> bool {
        if !self.edge_swiping {
            return false;
        }
        let w = drawer_w.max(120.0);
        let dx = x - self.swipe_start_x;
        self.swipe_velocity_x = (x - self.swipe_last_x) * 60.0;
        self.swipe_last_x = x;
        let next = (self.swipe_start_progress + dx / w).clamp(0.0, 1.0);
        let changed = (next - self.progress).abs() > 0.0005;
        self.progress = next;
        self.target = next;
        changed
    }

    /// Finishes an edge swipe, snapping cleanly open or closed based on position & velocity.
    pub fn end_edge_swipe(&mut self) -> bool {
        if !self.edge_swiping {
            return false;
        }
        self.edge_swiping = false;
        let should_open = if self.swipe_velocity_x > 220.0 {
            true
        } else if self.swipe_velocity_x < -220.0 {
            false
        } else {
            self.progress >= 0.35
        };
        self.open = should_open;
        self.target = if should_open { 1.0 } else { 0.0 };
        true
    }

    /// Advances smooth drawer open/close interpolation by `dt_sec`.
    pub fn tick(&mut self, dt_sec: f32) -> bool {
        if self.edge_swiping {
            return false;
        }
        let diff = self.target - self.progress;
        if diff.abs() < 0.002 {
            if (self.progress - self.target).abs() > 0.0 {
                self.progress = self.target;
                return true;
            }
            return false;
        }
        // Fast IBM Expressive exponential approach (~220ms settle at 60/120Hz)
        let rate = 1.0 - (-18.0 * dt_sec.clamp(0.001, 0.08)).exp();
        self.progress = (self.progress + diff * rate).clamp(0.0, 1.0);
        true
    }

    pub fn is_animating(&self) -> bool {
        !self.edge_swiping && (self.target - self.progress).abs() >= 0.002
    }

    pub fn is_visible(&self) -> bool {
        self.progress > 0.005 || self.open
    }

    /// Moves keyboard/hardware-key focus cursor circularly across `route_count` routes.
    pub fn move_focus(&mut self, delta: i32, route_count: usize) {
        if route_count == 0 {
            return;
        }
        let n = route_count as i32;
        self.focused_index = ((self.focused_index as i32 + delta).rem_euclid(n)) as usize;
    }
}

/// Per-frame deterministic visual sample produced by [`NavTransitionEngine`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct TransitionFrame {
    pub active: bool,
    pub mode: NavAnimationMode,
    /// Raw normalized timeline `0.0..=1.0`.
    pub raw_t: f32,
    /// Eased progress `0.0..=1.0`.
    pub eased_t: f32,
    /// Horizontal content offset (multiplied by `dp` by renderer).
    pub content_dx_dp: f32,
    /// Vertical content offset (multiplied by `dp` by renderer).
    pub content_dy_dp: f32,
    /// Content opacity `0.0..=1.0`.
    pub content_alpha: f32,
    /// Content elastic zoom scale (`1.0` when settled).
    pub content_scale: f32,
    /// Subtle counter-recoil horizontal offset for top header & navigation shell (`dp`).
    pub shell_dx_dp: f32,
    /// Subtle vertical recoil offset for top header & navigation shell (`dp`).
    pub shell_dy_dp: f32,
    /// Whole-shell elastic scale pulse (`1.0` when settled).
    pub shell_scale: f32,
    /// Horizontal deck-swing offset for docked/overlay drawer (`dp`).
    pub drawer_swing_dp: f32,
    /// Arcing IBM accent chip overlay `(progress 0..1, origin_y_ratio 0..1)` for `KineticFlight`.
    pub kinetic_chip: Option<(f32, f32)>,
    /// Multi-bar sweeping kinetic ribbon `(progress 0..1, direction)` for `KineticFlight`.
    pub ribbon_sweep: Option<(f32, f32)>,
    /// Geometric expansion pulse `(progress 0..1, origin_y_ratio 0..1)` for `CarbonPulse`.
    pub carbon_pulse: Option<(f32, f32)>,
    /// Architectural shutter edge sweep `(progress 0..1, direction)` for `DeckSwing`.
    pub deck_shutter: Option<(f32, f32)>,
}

/// Deterministic, frame-time-based navigation transition engine (120 Hz / 70 FPS / WASM).
///
/// Handles rapid multi-taps cleanly by retargeting from the current elapsed phase without
/// visual glitches or unbounded allocations.
#[derive(Debug, Clone)]
pub struct NavTransitionEngine {
    pub mode: NavAnimationMode,
    elapsed: f32,
    duration: f32,
    direction: f32,
    origin_y_ratio: f32,
    amplitude: f32,
    active: bool,
}

impl Default for NavTransitionEngine {
    fn default() -> Self {
        Self {
            mode: NavAnimationMode::KineticFlight,
            elapsed: 1.0,
            duration: 0.40,
            direction: 1.0,
            origin_y_ratio: 0.25,
            amplitude: 1.0,
            active: false,
        }
    }
}

impl NavTransitionEngine {
    /// Triggers a full route transition using `mode` from menu item vertical position `origin_y_ratio` (`0..1`).
    pub fn trigger(&mut self, mode: NavAnimationMode, direction: f32, origin_y_ratio: f32) {
        self.trigger_scaled(mode, direction, origin_y_ratio, 1.0);
    }

    /// Triggers a snappier feature/sub-tab/wizard transition scaled to `0.72` amplitude.
    pub fn trigger_feature(&mut self, mode: NavAnimationMode, direction: f32, origin_y_ratio: f32) {
        self.trigger_scaled(mode, direction, origin_y_ratio, 0.72);
    }

    fn trigger_scaled(
        &mut self,
        mode: NavAnimationMode,
        direction: f32,
        origin_y_ratio: f32,
        amplitude: f32,
    ) {
        self.mode = mode;
        self.direction = if direction >= 0.0 { 1.0 } else { -1.0 };
        self.origin_y_ratio = origin_y_ratio.clamp(0.05, 0.95);
        self.amplitude = amplitude.clamp(0.25, 1.25);

        let is_feature = amplitude < 0.9;
        match mode {
            NavAnimationMode::Instant => {
                self.duration = 0.0;
                self.elapsed = 0.0;
                self.active = false;
            }
            NavAnimationMode::KineticFlight => {
                self.duration = if is_feature { 0.30 } else { 0.40 };
                self.elapsed = 0.0;
                self.active = true;
            }
            NavAnimationMode::CarbonPulse => {
                self.duration = if is_feature { 0.28 } else { 0.38 };
                self.elapsed = 0.0;
                self.active = true;
            }
            NavAnimationMode::DeckSwing => {
                self.duration = if is_feature { 0.32 } else { 0.42 };
                self.elapsed = 0.0;
                self.active = true;
            }
        }
    }

    pub fn tick(&mut self, dt_sec: f32) -> bool {
        if !self.active {
            return false;
        }
        self.elapsed += dt_sec.clamp(0.001, 0.08);
        if self.elapsed >= self.duration {
            self.elapsed = self.duration;
            self.active = false;
        }
        true
    }

    pub fn is_active(&self) -> bool {
        self.active
    }

    pub fn sample(&self) -> TransitionFrame {
        if !self.active || self.mode == NavAnimationMode::Instant || self.duration <= 0.0 {
            return TransitionFrame {
                active: false,
                mode: self.mode,
                raw_t: 1.0,
                eased_t: 1.0,
                content_dx_dp: 0.0,
                content_dy_dp: 0.0,
                content_alpha: 1.0,
                content_scale: 1.0,
                shell_dx_dp: 0.0,
                shell_dy_dp: 0.0,
                shell_scale: 1.0,
                drawer_swing_dp: 0.0,
                kinetic_chip: None,
                ribbon_sweep: None,
                carbon_pulse: None,
                deck_shutter: None,
            };
        }

        let raw_t = (self.elapsed / self.duration).clamp(0.0, 1.0);
        let eased = IbmCurve::ExpressiveEntrance.sample(raw_t);
        let spring = IbmCurve::ExpressiveSpring.sample(raw_t);
        let rem_spring = 1.0 - spring;
        let rem = 1.0 - eased;
        let arc = (std::f32::consts::PI * raw_t).sin();
        let amp = self.amplitude;

        match self.mode {
            NavAnimationMode::KineticFlight => TransitionFrame {
                active: true,
                mode: self.mode,
                raw_t,
                eased_t: eased,
                content_dx_dp: rem_spring * self.direction * 78.0 * amp,
                content_dy_dp: rem_spring * 28.0 * amp - arc * 14.0 * amp,
                content_alpha: (0.15 + eased * 0.85).clamp(0.0, 1.0),
                content_scale: (1.0 - rem_spring * 0.065 * amp).clamp(0.85, 1.08),
                shell_dx_dp: -arc * self.direction * 6.0 * amp,
                shell_dy_dp: 0.0,
                shell_scale: 1.0 + arc * 0.008 * amp,
                drawer_swing_dp: 0.0,
                kinetic_chip: Some((raw_t, self.origin_y_ratio)),
                ribbon_sweep: Some((raw_t, self.direction)),
                carbon_pulse: None,
                deck_shutter: None,
            },
            NavAnimationMode::CarbonPulse => TransitionFrame {
                active: true,
                mode: self.mode,
                raw_t,
                eased_t: eased,
                content_dx_dp: rem_spring * self.direction * 24.0 * amp,
                content_dy_dp: rem_spring * 34.0 * amp,
                content_alpha: (0.12 + eased * 0.88).clamp(0.0, 1.0),
                content_scale: (1.0 - rem_spring * 0.085 * amp).clamp(0.85, 1.08),
                shell_dx_dp: 0.0,
                shell_dy_dp: -arc * 3.0 * amp,
                shell_scale: 1.0 + arc * 0.012 * amp,
                drawer_swing_dp: 0.0,
                kinetic_chip: None,
                ribbon_sweep: None,
                carbon_pulse: Some((raw_t, self.origin_y_ratio)),
                deck_shutter: None,
            },
            NavAnimationMode::DeckSwing => {
                // Expressive 2D deck swing: bold slide + depth pull-back + counter-moving drawer parallax
                TransitionFrame {
                    active: true,
                    mode: self.mode,
                    raw_t,
                    eased_t: eased,
                    content_dx_dp: rem_spring * self.direction * 108.0 * amp,
                    content_dy_dp: arc * 16.0 * amp,
                    content_alpha: (0.20 + eased * 0.80).clamp(0.0, 1.0),
                    content_scale: (1.0 - arc * 0.055 * amp - rem * 0.04 * amp).clamp(0.84, 1.06),
                    shell_dx_dp: -arc * self.direction * 12.0 * amp,
                    shell_dy_dp: 0.0,
                    shell_scale: 1.0 - arc * 0.015 * amp,
                    drawer_swing_dp: -arc * self.direction * 28.0 * amp,
                    kinetic_chip: None,
                    ribbon_sweep: None,
                    carbon_pulse: None,
                    deck_shutter: Some((raw_t, self.direction)),
                }
            }
            NavAnimationMode::Instant => TransitionFrame {
                active: false,
                mode: self.mode,
                raw_t: 1.0,
                eased_t: 1.0,
                content_dx_dp: 0.0,
                content_dy_dp: 0.0,
                content_alpha: 1.0,
                content_scale: 1.0,
                shell_dx_dp: 0.0,
                shell_dy_dp: 0.0,
                shell_scale: 1.0,
                drawer_swing_dp: 0.0,
                kinetic_chip: None,
                ribbon_sweep: None,
                carbon_pulse: None,
                deck_shutter: None,
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sidenav_edge_swipe_opens_closes_and_snaps_cleanly() {
        let mut nav = SideNavState::default();
        assert!(!nav.open);
        assert_eq!(nav.progress, 0.0);

        // Touch outside left-edge zone does not claim swipe
        assert!(!nav.begin_edge_swipe(120.0, 28.0, 280.0));
        // Touch inside left-edge zone claims swipe and updates live progress
        assert!(nav.begin_edge_swipe(10.0, 28.0, 280.0));
        assert!(nav.update_edge_swipe(150.0, 280.0));
        assert!(nav.progress > 0.45 && nav.progress < 0.55);
        assert!(nav.end_edge_swipe());
        assert!(nav.open);
        assert_eq!(nav.target, 1.0);

        for _ in 0..30 {
            nav.tick(0.016);
        }
        assert!((nav.progress - 1.0).abs() < 0.01);

        // Swipe left closes drawer
        assert!(nav.begin_edge_swipe(220.0, 28.0, 280.0));
        assert!(nav.update_edge_swipe(40.0, 280.0));
        assert!(nav.end_edge_swipe());
        assert!(!nav.open);
        assert_eq!(nav.target, 0.0);
    }

    #[test]
    fn nav_transition_engine_supports_all_four_modes_and_rapid_retarget() {
        let mut eng = NavTransitionEngine::default();

        for mode in NavAnimationMode::ALL {
            assert_eq!(NavAnimationMode::from_slug(mode.slug()), Some(mode));
            eng.trigger(mode, 1.0, 0.35);
            let s0 = eng.sample();
            if mode == NavAnimationMode::Instant {
                assert!(!s0.active);
                assert_eq!(s0.eased_t, 1.0);
            } else {
                assert!(s0.active);
                assert!(s0.content_alpha < 1.0);
                // Rapid mid-flight retarget must reset cleanly without NaN/panic
                eng.tick(0.08);
                eng.trigger(mode, -1.0, 0.65);
                for _ in 0..30 {
                    eng.tick(0.016);
                }
                let s_end = eng.sample();
                assert!(!s_end.active);
                assert_eq!(s_end.eased_t, 1.0);
                assert_eq!(s_end.content_alpha, 1.0);
                assert_eq!(s_end.content_scale, 1.0);
                assert_eq!(s_end.content_dx_dp, 0.0);
                assert_eq!(s_end.shell_scale, 1.0);
            }
        }
    }

    #[test]
    fn all_animated_modes_emit_distinct_nonzero_transforms_and_settle_to_identity() {
        let mut eng = NavTransitionEngine::default();
        let mut dx_samples = Vec::new();
        for mode in [
            NavAnimationMode::KineticFlight,
            NavAnimationMode::CarbonPulse,
            NavAnimationMode::DeckSwing,
        ] {
            eng.trigger(mode, 1.0, 0.4);
            eng.tick(0.05);
            let f = eng.sample();
            assert!(f.active);
            assert!(
                f.content_dx_dp.abs() > 1.0,
                "{mode:?} dx={}",
                f.content_dx_dp
            );
            assert!(
                (f.content_scale - 1.0).abs() > 0.01,
                "{mode:?} scale={}",
                f.content_scale
            );
            dx_samples.push(f.content_dx_dp);
            for _ in 0..20 {
                eng.tick(0.04);
            }
            let settled = eng.sample();
            assert!(!settled.active);
            assert_eq!(settled.content_dx_dp, 0.0);
            assert_eq!(settled.content_dy_dp, 0.0);
            assert_eq!(settled.content_scale, 1.0);
            assert_eq!(settled.shell_dx_dp, 0.0);
            assert_eq!(settled.shell_scale, 1.0);
        }
        assert!(dx_samples[0] != dx_samples[1] && dx_samples[1] != dx_samples[2]);
    }

    #[test]
    fn feature_transition_uses_snappier_duration_and_settles() {
        let mut eng = NavTransitionEngine::default();
        eng.trigger_feature(NavAnimationMode::KineticFlight, -1.0, 0.25);
        assert!(eng.sample().active);
        assert!(eng.sample().content_dx_dp < -10.0);
        for _ in 0..10 {
            eng.tick(0.04);
        }
        let s = eng.sample();
        assert!(!s.active);
        assert_eq!(s.content_dx_dp, 0.0);
        assert_eq!(s.content_scale, 1.0);
    }

    #[test]
    fn key_nav_focus_wraps_cleanly() {
        let mut nav = SideNavState::default();
        nav.move_focus(-1, 10);
        assert_eq!(nav.focused_index, 9);
        nav.move_focus(1, 10);
        assert_eq!(nav.focused_index, 0);
        nav.move_focus(3, 10);
        assert_eq!(nav.focused_index, 3);
    }
}
