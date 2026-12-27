//! AURA Desk Instrument — OEM-/HyperOS-independent Always-On & Dock telemetry engine.
//!
//! 100% OS-free (`wasm32-unknown-unknown`-compatible): ringbuffers, true Watt meter,
//! 3 IBM Carbon layouts, deterministic 60-second OLED burn-in pixel-shift, and night dimming.

use std::collections::VecDeque;

use serde::{Deserialize, Serialize};

pub const DEFAULT_RING_CAPACITY: usize = 64;
pub const DEFAULT_IDLE_TIMEOUT_SECS: u32 = 45;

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
}

impl Default for DeskSample {
    fn default() -> Self {
        Self {
            cpu_pct: 18.0,
            watts: 14.2,
            batt_temp_c: 31.4,
            soc_temp_c: 38.6,
            net_down_kbps: 420.0,
            net_up_kbps: 64.0,
        }
    }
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
            rb.push(DeskSample {
                cpu_pct: (24.0 + (t.sin() * 14.0) + ((t * 2.1).cos() * 6.0)).clamp(2.0, 98.0),
                watts: (16.5 + (t * 0.7).sin() * 4.2).max(0.0),
                batt_temp_c: 31.2 + (t * 0.2).sin() * 0.8,
                soc_temp_c: 39.4 + (t * 0.5).sin() * 2.5,
                net_down_kbps: (380.0 + (t * 1.4).sin() * 210.0).max(0.0),
                net_up_kbps: (80.0 + (t * 0.9).cos() * 45.0).max(0.0),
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
    pub oled_pixel_shift: bool,
    pub night_dimming: bool,
    pub elapsed_secs: u64,
    pub active_linux_containers: u32,
    pub active_pty_sessions: u32,
    pub clock_hhmm: String,
    pub buffer: TelemetryRingBuffer,
}

impl Default for DeskInstrumentState {
    fn default() -> Self {
        Self {
            active: false,
            layout: DeskLayout::TelemetryDeck,
            trigger_mode: DeskTriggerMode::AutoOnChargeIdle,
            idle_timeout_secs: DEFAULT_IDLE_TIMEOUT_SECS,
            dream_service_bypass: true,
            oled_pixel_shift: true,
            night_dimming: true,
            elapsed_secs: 0,
            active_linux_containers: 1,
            active_pty_sessions: 2,
            clock_hhmm: "01:16".into(),
            buffer: TelemetryRingBuffer::default(),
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
}
