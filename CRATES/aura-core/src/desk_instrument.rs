//! AURA Desk Instrument — OEM-/HyperOS-independent Always-On & Dock telemetry engine.
//!
//! 100% OS-free (`wasm32-unknown-unknown`-compatible): ringbuffers, true Watt meter,
//! 3 IBM Carbon layouts unified with the IBM Kinetic Screensaver, deterministic
//! 60-second OLED burn-in pixel-shift, scale helpers, and night dimming.

use std::collections::VecDeque;

use serde::{Deserialize, Serialize};

pub const DEFAULT_RING_CAPACITY: usize = 64;
pub const DEFAULT_IDLE_TIMEOUT_SECS: u32 = 30;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeskLayout {
    #[default]
    TelemetryDeck,
    MinimalistClockWatt,
    KineticArtStrip,
}

impl DeskLayout {
    pub const ALL: [DeskLayout; 3] = [
        Self::TelemetryDeck,
        Self::MinimalistClockWatt,
        Self::KineticArtStrip,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::TelemetryDeck => "Telemetry Deck",
            Self::MinimalistClockWatt => "Minimal Clock + Watt",
            Self::KineticArtStrip => "Kinetic Art + Strip",
        }
    }
}

/// Unified presentation style used by both Desk Instrument fullscreen and the automatic Screensaver.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScreensaverStyle {
    #[default]
    DeskTelemetryHud,
    MinimalClockWatt,
    KineticArtOnly,
}

impl ScreensaverStyle {
    pub const ALL: [ScreensaverStyle; 3] = [
        Self::DeskTelemetryHud,
        Self::MinimalClockWatt,
        Self::KineticArtOnly,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::DeskTelemetryHud => "Desk HUD",
            Self::MinimalClockWatt => "Clock + Watt",
            Self::KineticArtOnly => "Kinetic Art",
        }
    }

    pub fn from_desk_layout(layout: DeskLayout) -> Self {
        match layout {
            DeskLayout::TelemetryDeck => Self::DeskTelemetryHud,
            DeskLayout::MinimalistClockWatt => Self::MinimalClockWatt,
            DeskLayout::KineticArtStrip => Self::KineticArtOnly,
        }
    }

    pub fn to_desk_layout(self) -> DeskLayout {
        match self {
            Self::DeskTelemetryHud => DeskLayout::TelemetryDeck,
            Self::MinimalClockWatt => DeskLayout::MinimalistClockWatt,
            Self::KineticArtOnly => DeskLayout::KineticArtStrip,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeskTriggerMode {
    #[default]
    AutoOnChargeIdle,
    LandscapeDockOnly,
    ManualOnly,
}

impl DeskTriggerMode {
    pub fn label(self) -> &'static str {
        match self {
            Self::AutoOnChargeIdle => "Charge + Idle Auto",
            Self::LandscapeDockOnly => "Landscape Dock Only",
            Self::ManualOnly => "Manual 1-Tap Only",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct DeskSample {
    pub cpu_pct: f32,
    pub watts: f32,
    pub batt_temp_c: f32,
    pub soc_temp_c: f32,
    pub net_down_kbps: f32,
    pub net_up_kbps: f32,
    #[serde(default)]
    pub battery_pct: u8,
    #[serde(default)]
    pub charging: bool,
    #[serde(default)]
    pub full: bool,
    #[serde(default)]
    pub voltage_v: f32,
    #[serde(default)]
    pub current_ma: i32,
}

impl Default for DeskSample {
    fn default() -> Self {
        Self {
            cpu_pct: 18.0,
            watts: 14.2,
            batt_temp_c: 31.4,
            soc_temp_c: 38.6,
            net_down_kbps: 42.0,
            net_up_kbps: 8.4,
            battery_pct: 82,
            charging: true,
            full: false,
            voltage_v: 4.18,
            current_ma: 3400,
        }
    }
}

/// Formats signed power draw / charge state cleanly for the hero card and oscilloscope header.
pub fn format_watt_status(s: &DeskSample) -> String {
    if s.full {
        format!("{:.1} W · FULL", s.watts.abs())
    } else if s.charging {
        format!("+{:.1} W · CHG", s.watts.abs())
    } else if s.watts.abs() < 0.05 {
        "0.0 W · IDLE".to_string()
    } else {
        format!("-{:.1} W · DRAW", s.watts.abs())
    }
}

/// Formats live network rate (input in KB/s) into readable human units.
pub fn format_net_rate(kbps: f32) -> String {
    let k = if kbps.is_finite() && kbps > 0.0 {
        kbps
    } else {
        0.0
    };
    if k < 0.001 {
        "0 B/s".to_string()
    } else if k < 1.0 {
        format!("{:.0} B/s", (k * 1024.0).round())
    } else if k < 1024.0 {
        format!("{k:.1} KB/s")
    } else {
        format!("{:.2} MB/s", k / 1024.0)
    }
}

/// Picks a clean Y-axis upper bound (5 / 10 / 20 / 30 / 60 / 120 W) so low-power traces remain legible.
pub fn compute_watt_scale_max(series: &[f32]) -> f32 {
    let peak = series
        .iter()
        .copied()
        .filter(|v| v.is_finite() && *v > 0.0)
        .fold(0.0f32, f32::max);
    for step in [5.0f32, 10.0, 20.0, 30.0, 60.0, 120.0] {
        if peak <= step * 0.9 {
            return step;
        }
    }
    120.0
}

/// Fixed-capacity ringbuffer powering the live IBM Carbon oscilloscope traces.
#[derive(Debug, Clone)]
pub struct TelemetryRingBuffer {
    cap: usize,
    samples: VecDeque<DeskSample>,
}

impl Default for TelemetryRingBuffer {
    fn default() -> Self {
        #[cfg(any(test, target_arch = "wasm32"))]
        {
            Self::with_demo_data(DEFAULT_RING_CAPACITY)
        }
        #[cfg(not(any(test, target_arch = "wasm32")))]
        {
            Self::new(DEFAULT_RING_CAPACITY)
        }
    }
}

impl TelemetryRingBuffer {
    pub fn new(cap: usize) -> Self {
        Self {
            cap: cap.max(4),
            samples: VecDeque::with_capacity(cap.max(4)),
        }
    }

    #[cfg(any(test, target_arch = "wasm32"))]
    pub fn with_demo_data(cap: usize) -> Self {
        let mut rb = Self::new(cap);
        for i in 0..cap.clamp(16, 48) {
            let t = i as f32 * 0.28;
            let watts = (16.5 + (t * 0.7).sin() * 4.2).max(0.0);
            rb.push(DeskSample {
                cpu_pct: (24.0 + (t.sin() * 14.0) + ((t * 2.1).cos() * 6.0)).clamp(2.0, 98.0),
                watts,
                batt_temp_c: 31.2 + (t * 0.2).sin() * 0.8,
                soc_temp_c: 39.4 + (t * 0.5).sin() * 2.5,
                net_down_kbps: (180.0 + (t * 1.4).sin() * 120.0).max(0.0),
                net_up_kbps: (32.0 + (t * 0.9).cos() * 18.0).max(0.0),
                battery_pct: 84,
                charging: true,
                full: false,
                voltage_v: 4.21,
                current_ma: (watts / 4.21 * 1000.0).round() as i32,
            });
        }
        rb
    }

    pub fn push(&mut self, sample: DeskSample) {
        if self.samples.len() >= self.cap {
            self.samples.pop_front();
        }
        self.samples.push_back(sample);
    }

    pub fn len(&self) -> usize {
        self.samples.len()
    }

    pub fn is_empty(&self) -> bool {
        self.samples.is_empty()
    }

    pub fn latest(&self) -> DeskSample {
        self.samples.back().copied().unwrap_or_default()
    }

    pub fn latest_opt(&self) -> Option<DeskSample> {
        self.samples.back().copied()
    }

    pub fn cpu_series(&self) -> Vec<f32> {
        self.samples.iter().map(|s| s.cpu_pct).collect()
    }

    pub fn watt_series(&self) -> Vec<f32> {
        self.samples.iter().map(|s| s.watts).collect()
    }
}

/// Deterministic OLED burn-in pixel shift cycling every 60 seconds (max ±6 px).
pub fn compute_pixel_shift(elapsed_secs: u64) -> (i32, i32) {
    const PATTERN: [(i32, i32); 8] = [
        (0, 0),
        (3, 2),
        (5, -2),
        (2, -5),
        (-3, -4),
        (-5, 1),
        (-2, 5),
        (4, 3),
    ];
    let slot = ((elapsed_secs / 60) as usize) % PATTERN.len();
    PATTERN[slot]
}

/// Computes backlight dim scale (0.15..=1.0) from night mode & ambient lux.
pub fn compute_night_dim_factor(night_mode: bool, ambient_lux: f32) -> f32 {
    if night_mode {
        return 0.25;
    }
    if ambient_lux < 5.0 {
        0.30
    } else if ambient_lux < 25.0 {
        0.55
    } else {
        1.0
    }
}

/// Persistent Desk Instrument runtime configuration & telemetry state.
#[derive(Debug, Clone)]
pub struct DeskInstrumentState {
    pub active: bool,
    pub layout: DeskLayout,
    pub trigger_mode: DeskTriggerMode,
    pub idle_timeout_secs: u32,
    pub dream_service_bypass: bool,
    pub dream_status_note: String,
    pub oled_pixel_shift: bool,
    pub night_dimming: bool,
    pub elapsed_secs: u64,
    pub active_linux_containers: u32,
    pub active_pty_sessions: u32,
    pub clock_hhmm: String,
    pub clock_date: String,
    pub buffer: TelemetryRingBuffer,
}

impl Default for DeskInstrumentState {
    fn default() -> Self {
        #[cfg(any(test, target_arch = "wasm32"))]
        {
            Self {
                active: false,
                layout: DeskLayout::TelemetryDeck,
                trigger_mode: DeskTriggerMode::AutoOnChargeIdle,
                idle_timeout_secs: DEFAULT_IDLE_TIMEOUT_SECS,
                dream_service_bypass: true,
                dream_status_note: "BYPASS ON (simulated)".into(),
                oled_pixel_shift: true,
                night_dimming: true,
                elapsed_secs: 0,
                active_linux_containers: 1,
                active_pty_sessions: 2,
                clock_hhmm: "12:00".into(),
                clock_date: "Sun, 27 Dec".into(),
                buffer: TelemetryRingBuffer::default(),
            }
        }
        #[cfg(not(any(test, target_arch = "wasm32")))]
        {
            Self {
                active: false,
                layout: DeskLayout::TelemetryDeck,
                trigger_mode: DeskTriggerMode::AutoOnChargeIdle,
                idle_timeout_secs: DEFAULT_IDLE_TIMEOUT_SECS,
                dream_service_bypass: true,
                dream_status_note: "Standby".into(),
                oled_pixel_shift: true,
                night_dimming: true,
                elapsed_secs: 0,
                active_linux_containers: 0,
                active_pty_sessions: 0,
                clock_hhmm: "--:--".into(),
                clock_date: String::new(),
                buffer: TelemetryRingBuffer::default(),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ringbuffer_caps_and_computes_latest_sample() {
        let mut rb = TelemetryRingBuffer::new(4);
        for i in 0..6 {
            rb.push(DeskSample {
                cpu_pct: i as f32 * 10.0,
                watts: i as f32,
                ..Default::default()
            });
        }
        assert_eq!(rb.len(), 4);
        assert_eq!(rb.latest().cpu_pct, 50.0);
        assert_eq!(rb.cpu_series(), vec![20.0, 30.0, 40.0, 50.0]);
    }

    #[test]
    fn oled_pixel_shift_cycles_every_minute_within_safe_bounds() {
        let p0 = compute_pixel_shift(0);
        let p1 = compute_pixel_shift(60);
        let p_wrap = compute_pixel_shift(60 * 8);
        assert_ne!(p0, p1);
        assert_eq!(p0, p_wrap);
        for i in 0..16 {
            let (dx, dy) = compute_pixel_shift(i * 60);
            assert!(dx.abs() <= 6 && dy.abs() <= 6);
        }
        assert!(compute_night_dim_factor(true, 100.0) <= 0.30);
        assert_eq!(compute_night_dim_factor(false, 200.0), 1.0);
    }

    #[test]
    fn formatters_and_watt_auto_scale_are_readable() {
        let chg = DeskSample {
            watts: 18.4,
            charging: true,
            full: false,
            ..Default::default()
        };
        assert_eq!(format_watt_status(&chg), "+18.4 W · CHG");
        let draw = DeskSample {
            watts: 2.3,
            charging: false,
            full: false,
            ..Default::default()
        };
        assert_eq!(format_watt_status(&draw), "-2.3 W · DRAW");
        let full = DeskSample {
            watts: 0.1,
            charging: false,
            full: true,
            ..Default::default()
        };
        assert_eq!(format_watt_status(&full), "0.1 W · FULL");

        assert_eq!(format_net_rate(0.0), "0 B/s");
        assert_eq!(format_net_rate(0.5), "512 B/s");
        assert_eq!(format_net_rate(12.4), "12.4 KB/s");
        assert_eq!(format_net_rate(2048.0), "2.00 MB/s");

        assert_eq!(compute_watt_scale_max(&[0.1, 1.2]), 5.0);
        assert_eq!(compute_watt_scale_max(&[4.8, 7.2]), 10.0);
        assert_eq!(compute_watt_scale_max(&[14.0, 22.0]), 30.0);
        assert_eq!(compute_watt_scale_max(&[45.0]), 60.0);
        assert_eq!(
            ScreensaverStyle::MinimalClockWatt.to_desk_layout(),
            DeskLayout::MinimalistClockWatt
        );
    }
}
