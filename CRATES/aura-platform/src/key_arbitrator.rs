//! Conflict-free deterministic Hardware Key Arbitrator for AURA (Android 120 Hz & Recovery DRM/KMS).
//!
//! Cleanly separates all physical button gestures without mutual interference:
//! - Normal mode:
//!   - `Vol+` / `Vol-` (single) -> `VolumeStep(+1 / -1)` (preserves 15/25/100-step media volume + hold repeat)
//!   - `Power` (single short press, no chord) -> `ToggleScreensaver`
//!   - `Power + Vol-` (short chord `< 600 ms`) -> `CaptureScreenshot`
//!   - `Power + Vol-` (long hold `>= 5000 ms`) -> `HardwareKillSwitch`
//! - `KeyNavMode` (auto-enabled only on touchless Recovery OR explicit `Vol+ + Vol-` hold `>= 1500 ms`):
//!   - `Vol+` / `Vol-` -> `KeyNavMove(-1 / +1)`
//!   - `Power` (short press) -> `KeyNavConfirm`
//!   - `Power + Vol-` (`< 600 ms` / `>= 5000 ms`) -> Screenshot & Kill-Switch remain fully active!

use aura_core::{InputEvent, KeyCode};

/// Chord disambiguation window before committing a standalone hold action (ms).
pub const CHORD_WINDOW_MS: u64 = 80;
/// Maximum duration of a `Power + Vol-` chord to fire a native screenshot (ms).
pub const SCREENSHOT_CHORD_MAX_MS: u64 = 600;
/// Minimum hold duration of `Vol+ + Vol-` to toggle `KeyNavMode` (ms).
pub const KEY_NAV_TOGGLE_HOLD_MS: u64 = 1_500;
/// Minimum hold duration of `Power + Vol-` to trigger the hardware kill-switch (ms).
pub const KILL_SWITCH_HOLD_MS: u64 = 5_000;
/// Initial hold delay before smooth software auto-repeat on standalone `Vol+`/`Vol-` (ms).
pub const VOL_REPEAT_INITIAL_MS: u64 = 340;
/// Repeat cadence while holding standalone `Vol+`/`Vol-` (ms, ideal for 100-step volume).
pub const VOL_REPEAT_INTERVAL_MS: u64 = 38;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PhysicalKey {
    VolumeUp,
    VolumeDown,
    Power,
    Back,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyEdge {
    Down,
    Up,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArbitratedAction {
    VolumeStep(i32),
    ToggleScreensaver,
    CaptureScreenshot,
    HardwareKillSwitch,
    ToggleKeyNavMode(bool),
    KeyNavMove(i32),
    KeyNavConfirm,
    Back,
}

impl ArbitratedAction {
    pub fn to_input_event(self) -> InputEvent {
        match self {
            Self::VolumeStep(d) if d >= 0 => InputEvent::KeyPress(KeyCode::VolumeUp),
            Self::VolumeStep(_) => InputEvent::KeyPress(KeyCode::VolumeDown),
            Self::ToggleScreensaver => InputEvent::KeyPress(KeyCode::Power),
            Self::CaptureScreenshot => InputEvent::CaptureScreenshot,
            Self::HardwareKillSwitch => InputEvent::HardwareKillSwitch,
            Self::ToggleKeyNavMode(active) => InputEvent::SetKeyNavMode(active),
            Self::KeyNavMove(delta) => InputEvent::KeyNavMove(delta),
            Self::KeyNavConfirm => InputEvent::KeyNavConfirm,
            Self::Back => InputEvent::KeyPress(KeyCode::Back),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PowerVolDownChord {
    started_ms: u64,
    kill_fired: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct VolBothChord {
    started_ms: u64,
    toggled: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PendingSingleVol {
    key: PhysicalKey,
    down_ms: u64,
    initial_emitted: bool,
    next_repeat_ms: u64,
}

/// Deterministic, OS-free hardware key state machine (testable with synthetic timestamps).
#[derive(Debug, Clone)]
pub struct HardwareKeyArbitrator {
    key_nav_mode: bool,
    power_down: bool,
    vol_up_down: bool,
    vol_down_down: bool,
    pending_power_down_ms: Option<u64>,
    pending_vol: Option<PendingSingleVol>,
    power_vol_chord: Option<PowerVolDownChord>,
    vol_both_chord: Option<VolBothChord>,
}

impl HardwareKeyArbitrator {
    /// Creates a new arbitrator. `key_nav_mode` auto-activates ONLY when `in_recovery && !has_touch_panel`.
    pub fn new(in_recovery: bool, has_touch_panel: bool) -> Self {
        Self {
            key_nav_mode: in_recovery && !has_touch_panel,
            power_down: false,
            vol_up_down: false,
            vol_down_down: false,
            pending_power_down_ms: None,
            pending_vol: None,
            power_vol_chord: None,
            vol_both_chord: None,
        }
    }

    pub fn key_nav_mode(&self) -> bool {
        self.key_nav_mode
    }

    /// Disables auto-enabled `KeyNavMode` when a touch panel appears asynchronously after boot.
    pub fn on_touch_panel_detected(&mut self) {
        self.key_nav_mode = false;
    }

    pub fn has_pending_timers(&self) -> bool {
        self.pending_vol.is_some()
            || self.power_vol_chord.is_some()
            || self.vol_both_chord.is_some()
    }

    /// Processes a physical key press/release edge at monotonic timestamp `now_ms`.
    pub fn on_key(
        &mut self,
        key: PhysicalKey,
        edge: KeyEdge,
        now_ms: u64,
    ) -> Vec<ArbitratedAction> {
        let mut out = Vec::new();
        match (key, edge) {
            (PhysicalKey::Back, KeyEdge::Down) => {
                out.push(ArbitratedAction::Back);
            }
            (PhysicalKey::Back, KeyEdge::Up) => {}
            (PhysicalKey::Power, KeyEdge::Down) => {
                if self.power_down {
                    return out;
                }
                self.power_down = true;
                if self.vol_down_down {
                    // Promote to `Power + Vol-` chord (suppresses standalone Vol- & Power!)
                    self.pending_vol = None;
                    self.pending_power_down_ms = None;
                    self.power_vol_chord = Some(PowerVolDownChord {
                        started_ms: now_ms,
                        kill_fired: false,
                    });
                } else {
                    self.pending_power_down_ms = Some(now_ms);
                }
            }
            (PhysicalKey::Power, KeyEdge::Up) => {
                self.power_down = false;
                if let Some(chord) = self.power_vol_chord.take() {
                    let elapsed = now_ms.saturating_sub(chord.started_ms);
                    if !chord.kill_fired && elapsed < SCREENSHOT_CHORD_MAX_MS {
                        out.push(ArbitratedAction::CaptureScreenshot);
                    }
                    // Consume any residual Vol- release so it does not also tick volume.
                    self.pending_vol = None;
                    return out;
                }
                if self.pending_power_down_ms.take().is_some() {
                    if self.key_nav_mode {
                        out.push(ArbitratedAction::KeyNavConfirm);
                    } else {
                        out.push(ArbitratedAction::ToggleScreensaver);
                    }
                }
            }
            (PhysicalKey::VolumeDown, KeyEdge::Down) => {
                if self.vol_down_down {
                    return out;
                }
                self.vol_down_down = true;
                if self.power_down {
                    // Promote to `Power + Vol-` chord!
                    self.pending_power_down_ms = None;
                    self.pending_vol = None;
                    self.power_vol_chord = Some(PowerVolDownChord {
                        started_ms: now_ms,
                        kill_fired: false,
                    });
                } else if self.vol_up_down {
                    // Promote to `Vol+ + Vol-` KeyNav toggle chord!
                    self.pending_vol = None;
                    self.vol_both_chord = Some(VolBothChord {
                        started_ms: now_ms,
                        toggled: false,
                    });
                } else {
                    self.pending_vol = Some(PendingSingleVol {
                        key: PhysicalKey::VolumeDown,
                        down_ms: now_ms,
                        initial_emitted: false,
                        next_repeat_ms: now_ms + VOL_REPEAT_INITIAL_MS,
                    });
                }
            }
            (PhysicalKey::VolumeDown, KeyEdge::Up) => {
                self.vol_down_down = false;
                if let Some(chord) = self.power_vol_chord.take() {
                    let elapsed = now_ms.saturating_sub(chord.started_ms);
                    if !chord.kill_fired && elapsed < SCREENSHOT_CHORD_MAX_MS {
                        out.push(ArbitratedAction::CaptureScreenshot);
                    }
                    self.pending_power_down_ms = None;
                    self.pending_vol = None;
                    return out;
                }
                if self.vol_both_chord.take().is_some() {
                    self.pending_vol = None;
                    return out;
                }
                if let Some(pv) = self.pending_vol.take()
                    && pv.key == PhysicalKey::VolumeDown
                    && !pv.initial_emitted
                {
                    out.push(self.vol_action(PhysicalKey::VolumeDown));
                }
            }
            (PhysicalKey::VolumeUp, KeyEdge::Down) => {
                if self.vol_up_down {
                    return out;
                }
                self.vol_up_down = true;
                if self.vol_down_down {
                    self.pending_vol = None;
                    self.vol_both_chord = Some(VolBothChord {
                        started_ms: now_ms,
                        toggled: false,
                    });
                } else {
                    self.pending_vol = Some(PendingSingleVol {
                        key: PhysicalKey::VolumeUp,
                        down_ms: now_ms,
                        initial_emitted: false,
                        next_repeat_ms: now_ms + VOL_REPEAT_INITIAL_MS,
                    });
                }
            }
            (PhysicalKey::VolumeUp, KeyEdge::Up) => {
                self.vol_up_down = false;
                if self.vol_both_chord.take().is_some() {
                    self.pending_vol = None;
                    return out;
                }
                if let Some(pv) = self.pending_vol.take()
                    && pv.key == PhysicalKey::VolumeUp
                    && !pv.initial_emitted
                {
                    out.push(self.vol_action(PhysicalKey::VolumeUp));
                }
            }
        }
        out
    }

    /// Evaluates active hold timers (Kill-Switch `>= 5000 ms`, KeyNav toggle `>= 1500 ms`,
    /// chord window commit `>= 80 ms`, and smooth volume auto-repeat).
    pub fn poll_timers(&mut self, now_ms: u64) -> Vec<ArbitratedAction> {
        let mut out = Vec::new();

        // 1. Hardware Kill-Switch (`Power + Vol-` held >= 5000 ms)
        if let Some(chord) = &mut self.power_vol_chord
            && !chord.kill_fired
            && now_ms.saturating_sub(chord.started_ms) >= KILL_SWITCH_HOLD_MS
        {
            chord.kill_fired = true;
            out.push(ArbitratedAction::HardwareKillSwitch);
        }

        // 2. Conscious `KeyNavMode` toggle (`Vol+ + Vol-` held >= 1500 ms)
        if let Some(chord) = &mut self.vol_both_chord
            && !chord.toggled
            && now_ms.saturating_sub(chord.started_ms) >= KEY_NAV_TOGGLE_HOLD_MS
        {
            chord.toggled = true;
            self.key_nav_mode = !self.key_nav_mode;
            out.push(ArbitratedAction::ToggleKeyNavMode(self.key_nav_mode));
        }

        // 3. Standalone Volume commit (after 80ms chord window) & smooth auto-repeat
        if let Some(mut pv) = self.pending_vol {
            if !pv.initial_emitted && now_ms.saturating_sub(pv.down_ms) >= CHORD_WINDOW_MS {
                pv.initial_emitted = true;
                out.push(self.vol_action(pv.key));
            } else if pv.initial_emitted && now_ms >= pv.next_repeat_ms {
                pv.next_repeat_ms = now_ms + VOL_REPEAT_INTERVAL_MS;
                out.push(self.vol_action(pv.key));
            }
            self.pending_vol = Some(pv);
        }

        out
    }

    fn vol_action(&self, key: PhysicalKey) -> ArbitratedAction {
        match (self.key_nav_mode, key) {
            (false, PhysicalKey::VolumeUp) => ArbitratedAction::VolumeStep(1),
            (false, PhysicalKey::VolumeDown) => ArbitratedAction::VolumeStep(-1),
            (true, PhysicalKey::VolumeUp) => ArbitratedAction::KeyNavMove(-1),
            (true, PhysicalKey::VolumeDown) => ArbitratedAction::KeyNavMove(1),
            _ => ArbitratedAction::VolumeStep(0),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normal_mode_handles_volume_screensaver_screenshot_and_kill_switch_without_conflicts() {
        let mut arb = HardwareKeyArbitrator::new(false, true);
        assert!(!arb.key_nav_mode());

        // 1. Standalone Vol+ tap adjusts volume (+1)
        assert!(
            arb.on_key(PhysicalKey::VolumeUp, KeyEdge::Down, 100)
                .is_empty()
        );
        assert_eq!(
            arb.on_key(PhysicalKey::VolumeUp, KeyEdge::Up, 140),
            vec![ArbitratedAction::VolumeStep(1)]
        );

        // 2. Standalone Power short press toggles Screensaver
        assert!(
            arb.on_key(PhysicalKey::Power, KeyEdge::Down, 200)
                .is_empty()
        );
        assert_eq!(
            arb.on_key(PhysicalKey::Power, KeyEdge::Up, 260),
            vec![ArbitratedAction::ToggleScreensaver]
        );

        // 3. `Power + Vol-` short chord (< 600ms) captures Screenshot WITHOUT volume tick or screensaver toggle!
        assert!(
            arb.on_key(PhysicalKey::Power, KeyEdge::Down, 1000)
                .is_empty()
        );
        assert!(
            arb.on_key(PhysicalKey::VolumeDown, KeyEdge::Down, 1030)
                .is_empty()
        );
        assert_eq!(
            arb.on_key(PhysicalKey::VolumeDown, KeyEdge::Up, 1250),
            vec![ArbitratedAction::CaptureScreenshot]
        );
        assert!(arb.on_key(PhysicalKey::Power, KeyEdge::Up, 1280).is_empty());

        // 4. `Power + Vol-` medium hold (600ms..5000ms) safely aborts (no screenshot, no kill-switch)
        assert!(
            arb.on_key(PhysicalKey::Power, KeyEdge::Down, 2000)
                .is_empty()
        );
        assert!(
            arb.on_key(PhysicalKey::VolumeDown, KeyEdge::Down, 2020)
                .is_empty()
        );
        assert!(arb.poll_timers(3500).is_empty());
        assert!(arb.on_key(PhysicalKey::Power, KeyEdge::Up, 3600).is_empty());
        assert!(
            arb.on_key(PhysicalKey::VolumeDown, KeyEdge::Up, 3620)
                .is_empty()
        );

        // 5. `Power + Vol-` long hold (>= 5000ms) triggers HardwareKillSwitch cleanly
        assert!(
            arb.on_key(PhysicalKey::Power, KeyEdge::Down, 5000)
                .is_empty()
        );
        assert!(
            arb.on_key(PhysicalKey::VolumeDown, KeyEdge::Down, 5020)
                .is_empty()
        );
        assert!(arb.poll_timers(9900).is_empty());
        assert_eq!(
            arb.poll_timers(10_020),
            vec![ArbitratedAction::HardwareKillSwitch]
        );
        // Releasing after kill-switch must NOT also fire screenshot
        assert!(
            arb.on_key(PhysicalKey::Power, KeyEdge::Up, 10_100)
                .is_empty()
        );
        assert!(
            arb.on_key(PhysicalKey::VolumeDown, KeyEdge::Up, 10_120)
                .is_empty()
        );
    }

    #[test]
    fn key_nav_mode_auto_enables_only_on_touchless_recovery_and_toggles_via_vol_chord() {
        // Touch-capable Recovery stays in normal mode!
        let rec_touch = HardwareKeyArbitrator::new(true, true);
        assert!(!rec_touch.key_nav_mode());

        // Touchless Recovery auto-enables KeyNavMode!
        let rec_no_touch = HardwareKeyArbitrator::new(true, false);
        assert!(rec_no_touch.key_nav_mode());

        // Manual toggle via `Vol+ + Vol-` held >= 1500ms
        let mut arb = HardwareKeyArbitrator::new(false, true);
        assert!(
            arb.on_key(PhysicalKey::VolumeUp, KeyEdge::Down, 1000)
                .is_empty()
        );
        assert!(
            arb.on_key(PhysicalKey::VolumeDown, KeyEdge::Down, 1020)
                .is_empty()
        );
        assert!(arb.poll_timers(2400).is_empty());
        assert_eq!(
            arb.poll_timers(2520),
            vec![ArbitratedAction::ToggleKeyNavMode(true)]
        );
        assert!(arb.key_nav_mode());
        assert!(
            arb.on_key(PhysicalKey::VolumeUp, KeyEdge::Up, 2550)
                .is_empty()
        );
        assert!(
            arb.on_key(PhysicalKey::VolumeDown, KeyEdge::Up, 2560)
                .is_empty()
        );

        // In KeyNavMode: Vol+/Vol- move focus, Power confirms, AND Screenshot chord STILL works!
        assert!(
            arb.on_key(PhysicalKey::VolumeDown, KeyEdge::Down, 3000)
                .is_empty()
        );
        assert_eq!(
            arb.on_key(PhysicalKey::VolumeDown, KeyEdge::Up, 3040),
            vec![ArbitratedAction::KeyNavMove(1)]
        );
        assert!(
            arb.on_key(PhysicalKey::Power, KeyEdge::Down, 3100)
                .is_empty()
        );
        assert_eq!(
            arb.on_key(PhysicalKey::Power, KeyEdge::Up, 3140),
            vec![ArbitratedAction::KeyNavConfirm]
        );
        assert!(
            arb.on_key(PhysicalKey::Power, KeyEdge::Down, 3200)
                .is_empty()
        );
        assert!(
            arb.on_key(PhysicalKey::VolumeDown, KeyEdge::Down, 3220)
                .is_empty()
        );
        assert_eq!(
            arb.on_key(PhysicalKey::Power, KeyEdge::Up, 3400),
            vec![ArbitratedAction::CaptureScreenshot]
        );
        assert!(
            arb.on_key(PhysicalKey::VolumeDown, KeyEdge::Up, 3420)
                .is_empty()
        );
    }
}
