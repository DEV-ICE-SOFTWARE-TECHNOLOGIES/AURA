//! Pure-Rust procedural IBM Sonic Brand audio synthesizer (48 kHz 16-bit PCM).
//!
//! Inspired by the acoustic philosophy of IBM's sonic identity (warm wood-marimba
//! resonance, crystalline glass-bell transients, soft felt-mallet envelopes, and
//! open, optimistic D-major / Lydian fifth & ninth intervals).
//!
//! 100% clean-room mathematical synthesis (MIT OR Apache-2.0) — zero copyrighted audio samples.

use std::f32::consts::TAU;

use serde::{Deserialize, Serialize};

pub const SAMPLE_RATE: u32 = 48_000;

/// Individually toggleable sound categories (Android-style granular audio controls).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AudioSettings {
    pub master_enabled: bool,
    pub splash_sounds: bool,
    pub touch_sounds: bool,
    pub transition_sounds: bool,
    pub screensaver_sounds: bool,
}

impl Default for AudioSettings {
    fn default() -> Self {
        Self {
            master_enabled: true,
            splash_sounds: true,
            touch_sounds: true,
            transition_sounds: true,
            screensaver_sounds: true,
        }
    }
}

/// High-level sound categories shown in System Settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SoundCategory {
    Master,
    Splash,
    Touch,
    Transitions,
    Screensaver,
}

/// Discrete synthesized IBM sonic cues pre-loaded into the platform audio mixer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum SoundCue {
    /// Warm crystalline 5-note IBM mnemonic arpeggio synced to the AURA Splashscreen.
    SplashMnemonic = 0,
    /// Subtle organic wood-marimba tactile pluck on UI touch.
    TouchPluck = 1,
    /// Crisp glass-bell accent on primary IBM Blue 60 actions & toggles.
    ActionConfirm = 2,
    /// Smooth ascending fifth glass interval on forward tab / view navigation.
    NavForward = 3,
    /// Smooth descending fourth interval on backward navigation.
    NavBack = 4,
    /// Luminous harmonic shimmer when morphing between official IBM Carbon themes.
    ThemeMorph = 5,
    /// Calm ethereal glass resolve when UI parts gracefully into the Screensaver.
    ScreensaverEnter = 6,
    /// Bright uplifting glass chime when waking AURA back from the Screensaver.
    ScreensaverWake = 7,
    /// Delicate resonant water-glass droplet when spawning interactive kinetic ripples.
    RipplePing = 8,
    /// Soft crystalline marimba tick when adjusting volume steps.
    VolumeTick = 9,
}

impl SoundCue {
    pub const ALL: [SoundCue; 10] = [
        SoundCue::SplashMnemonic,
        SoundCue::TouchPluck,
        SoundCue::ActionConfirm,
        SoundCue::NavForward,
        SoundCue::NavBack,
        SoundCue::ThemeMorph,
        SoundCue::ScreensaverEnter,
        SoundCue::ScreensaverWake,
        SoundCue::RipplePing,
        SoundCue::VolumeTick,
    ];

    pub const fn id(self) -> u8 {
        self as u8
    }

    pub const fn category(self) -> SoundCategory {
        match self {
            SoundCue::SplashMnemonic => SoundCategory::Splash,
            SoundCue::TouchPluck | SoundCue::ActionConfirm | SoundCue::VolumeTick => {
                SoundCategory::Touch
            }
            SoundCue::NavForward | SoundCue::NavBack | SoundCue::ThemeMorph => {
                SoundCategory::Transitions
            }
            SoundCue::ScreensaverEnter | SoundCue::ScreensaverWake | SoundCue::RipplePing => {
                SoundCategory::Screensaver
            }
        }
    }
}

impl AudioSettings {
    pub fn is_allowed(&self, cue: SoundCue) -> bool {
        if !self.master_enabled {
            return false;
        }
        match cue.category() {
            SoundCategory::Master => self.master_enabled,
            SoundCategory::Splash => self.splash_sounds,
            SoundCategory::Touch => self.touch_sounds,
            SoundCategory::Transitions => self.transition_sounds,
            SoundCategory::Screensaver => self.screensaver_sounds,
        }
    }

    pub fn is_category_enabled(&self, cat: SoundCategory) -> bool {
        match cat {
            SoundCategory::Master => self.master_enabled,
            SoundCategory::Splash => self.splash_sounds,
            SoundCategory::Touch => self.touch_sounds,
            SoundCategory::Transitions => self.transition_sounds,
            SoundCategory::Screensaver => self.screensaver_sounds,
        }
    }

    pub fn toggle_category(&mut self, cat: SoundCategory) -> bool {
        match cat {
            SoundCategory::Master => {
                self.master_enabled = !self.master_enabled;
                self.master_enabled
            }
            SoundCategory::Splash => {
                self.splash_sounds = !self.splash_sounds;
                self.splash_sounds
            }
            SoundCategory::Touch => {
                self.touch_sounds = !self.touch_sounds;
                self.touch_sounds
            }
            SoundCategory::Transitions => {
                self.transition_sounds = !self.transition_sounds;
                self.transition_sounds
            }
            SoundCategory::Screensaver => {
                self.screensaver_sounds = !self.screensaver_sounds;
                self.screensaver_sounds
            }
        }
    }
}

/// Synthesize a cue into little-endian signed 16-bit mono PCM at 48 kHz.
pub fn synthesize_cue_pcm16_le(cue: SoundCue) -> Vec<u8> {
    let samples = match cue {
        SoundCue::SplashMnemonic => synth_splash_mnemonic(),
        SoundCue::TouchPluck => synth_touch_pluck(),
        SoundCue::ActionConfirm => synth_action_confirm(),
        SoundCue::NavForward => synth_nav_interval(587.33, 880.00), // D5 -> A5 (open fifth)
        SoundCue::NavBack => synth_nav_interval(739.99, 587.33),    // F#5 -> D5
        SoundCue::ThemeMorph => synth_theme_morph(),
        SoundCue::ScreensaverEnter => synth_screensaver_enter(),
        SoundCue::ScreensaverWake => synth_screensaver_wake(),
        SoundCue::RipplePing => synth_ripple_ping(),
        SoundCue::VolumeTick => synth_volume_tick(),
    };

    // Clean linear headroom per cue class — zero tanh() saturation on glass/marimba bells.
    let target_peak = match cue {
        SoundCue::TouchPluck | SoundCue::VolumeTick | SoundCue::RipplePing => 0.24,
        SoundCue::ActionConfirm
        | SoundCue::NavForward
        | SoundCue::NavBack
        | SoundCue::ThemeMorph => 0.30,
        SoundCue::SplashMnemonic | SoundCue::ScreensaverEnter | SoundCue::ScreensaverWake => 0.36,
    };
    let peak = samples.iter().fold(0.0f32, |m, &s| m.max(s.abs()));
    let norm = if peak > 0.001 {
        target_peak / peak
    } else {
        1.0
    };

    let mut out = Vec::with_capacity(samples.len() * 2);
    for s in samples {
        let pcm = (s * norm * 32_767.0).round().clamp(-32_767.0, 32_767.0) as i16;
        out.extend_from_slice(&pcm.to_le_bytes());
    }
    out
}

/// Add a single warm marimba + crystalline glass mallet note into `buf` at `start_sec`.
#[allow(clippy::too_many_arguments)]
fn mix_mallet_note(
    buf: &mut [f32],
    start_sec: f32,
    freq: f32,
    dur_sec: f32,
    gain: f32,
    glassiness: f32,
) {
    let sr = SAMPLE_RATE as f32;
    let start_idx = (start_sec * sr) as usize;
    let count = (dur_sec * sr) as usize;
    let end_idx = (start_idx + count).min(buf.len());
    if start_idx >= end_idx {
        return;
    }

    let attack = 0.0035f32; // Soft felt-mallet attack (3.5 ms)
    for (i, sample) in buf[start_idx..end_idx].iter_mut().enumerate() {
        let t = i as f32 / sr;
        let atk = (t / attack).min(1.0);
        let env_fund = atk * (-t / (dur_sec * 0.34)).exp();
        let env_wood = atk * (-t / (dur_sec * 0.11)).exp();
        let env_glass = atk * (-t / (dur_sec * 0.22)).exp();
        let env_click = atk * (-t / 0.006).exp();

        // Warm fundamental + acoustic marimba 4th harmonic (3.98x) + crystalline glass partials
        let fund = (TAU * freq * t).sin() * env_fund;
        let oct = (TAU * freq * 2.0 * t).sin() * env_glass * (0.16 + 0.18 * glassiness);
        let wood_4th = (TAU * freq * 3.98 * t).sin() * env_wood * 0.14;
        let crystal = (TAU * freq * 3.005 * t).sin() * env_glass * (0.06 + 0.14 * glassiness);
        let transient = (TAU * freq * 5.42 * t).sin() * env_click * 0.05;

        // Smooth fade-out tail on the final 10 ms to guarantee zero clicks
        let rem = (dur_sec - t).max(0.0);
        let tail = (rem / 0.010).min(1.0);

        *sample += (fund + oct + wood_4th + crystal + transient) * gain * tail;
    }
}

/// IBM-inspired 5-note crystalline marimba/glass mnemonic (D4 -> A4 -> E5 -> F#5 -> A5 + warm pad).
fn synth_splash_mnemonic() -> Vec<f32> {
    let total_sec = 1.45;
    let mut buf = vec![0.0f32; (total_sec * SAMPLE_RATE as f32) as usize];

    // Staggered ascending open D-major9 / Lydian motif synced to the 8-bar AURA cascade
    let notes = [
        (0.02, 293.66, 0.72, 0.34, 0.35),  // D4 warm marimba foundation
        (0.14, 440.00, 0.68, 0.32, 0.45),  // A4 open fifth
        (0.26, 659.25, 0.72, 0.30, 0.65),  // E5 bright ninth
        (0.39, 739.99, 0.82, 0.30, 0.75),  // F#5 optimistic major third
        (0.54, 880.00, 0.90, 0.34, 0.85),  // A5 crystalline resolve
        (0.55, 1174.66, 0.88, 0.16, 0.95), // D6 airy glass shimmer octave
    ];
    for (st, f, dur, g, gl) in notes {
        mix_mallet_note(&mut buf, st, f, dur, g, gl);
    }
    buf
}

/// Crisp, organic felt-mallet marimba micro-pluck for UI touch feedback (never harsh).
fn synth_touch_pluck() -> Vec<f32> {
    let mut buf = vec![0.0f32; (0.075 * SAMPLE_RATE as f32) as usize];
    mix_mallet_note(&mut buf, 0.0, 783.99, 0.068, 0.32, 0.25); // G5 soft wood tap
    mix_mallet_note(&mut buf, 0.0, 1567.98, 0.036, 0.10, 0.65); // subtle crystal tip
    buf
}

/// Optimistic dual-harmonic confirm chime for primary IBM Blue 60 buttons & toggles.
fn synth_action_confirm() -> Vec<f32> {
    let mut buf = vec![0.0f32; (0.24 * SAMPLE_RATE as f32) as usize];
    mix_mallet_note(&mut buf, 0.0, 587.33, 0.16, 0.28, 0.45); // D5
    mix_mallet_note(&mut buf, 0.048, 880.00, 0.18, 0.30, 0.75); // A5
    buf
}

/// Two-note glass harmonic glide for tab switches.
fn synth_nav_interval(f1: f32, f2: f32) -> Vec<f32> {
    let mut buf = vec![0.0f32; (0.21 * SAMPLE_RATE as f32) as usize];
    mix_mallet_note(&mut buf, 0.0, f1, 0.12, 0.22, 0.40);
    mix_mallet_note(&mut buf, 0.042, f2, 0.16, 0.24, 0.70);
    buf
}

/// Shimmering triad harmonic bloom for smooth 240ms IBM Carbon Theme cross-morph.
fn synth_theme_morph() -> Vec<f32> {
    let mut buf = vec![0.0f32; (0.42 * SAMPLE_RATE as f32) as usize];
    mix_mallet_note(&mut buf, 0.0, 440.00, 0.34, 0.22, 0.55); // A4
    mix_mallet_note(&mut buf, 0.055, 659.25, 0.34, 0.22, 0.72); // E5
    mix_mallet_note(&mut buf, 0.11, 1108.73, 0.30, 0.16, 0.90); // C#6
    buf
}

/// Calm, spacious descending glass resolve as the UI parts gracefully into the Screensaver.
fn synth_screensaver_enter() -> Vec<f32> {
    let mut buf = vec![0.0f32; (0.78 * SAMPLE_RATE as f32) as usize];
    mix_mallet_note(&mut buf, 0.0, 880.00, 0.45, 0.24, 0.82); // A5
    mix_mallet_note(&mut buf, 0.11, 659.25, 0.50, 0.24, 0.72); // E5
    mix_mallet_note(&mut buf, 0.23, 587.33, 0.54, 0.26, 0.65); // D5
    mix_mallet_note(&mut buf, 0.24, 293.66, 0.52, 0.18, 0.30); // D4 warm sub
    buf
}

/// Bright uplifting crystalline chime as the UI playfully reassembles on wake.
fn synth_screensaver_wake() -> Vec<f32> {
    let mut buf = vec![0.0f32; (0.62 * SAMPLE_RATE as f32) as usize];
    mix_mallet_note(&mut buf, 0.0, 587.33, 0.36, 0.24, 0.60); // D5
    mix_mallet_note(&mut buf, 0.075, 739.99, 0.40, 0.24, 0.78); // F#5
    mix_mallet_note(&mut buf, 0.15, 1174.66, 0.44, 0.22, 0.92); // D6
    buf
}

/// Delicate glass harmonic ping when tapping the kinetic canvas to spawn orbital ripples.
fn synth_ripple_ping() -> Vec<f32> {
    let mut buf = vec![0.0f32; (0.34 * SAMPLE_RATE as f32) as usize];
    mix_mallet_note(&mut buf, 0.0, 987.77, 0.28, 0.20, 0.88); // B5
    mix_mallet_note(&mut buf, 0.02, 1479.98, 0.24, 0.12, 0.95); // F#6 shimmer
    buf
}

/// Crisp, minimal wooden marimba pulse for 1-step volume adjustments (pleasant even on 100-step hold).
fn synth_volume_tick() -> Vec<f32> {
    let mut buf = vec![0.0f32; (0.055 * SAMPLE_RATE as f32) as usize];
    mix_mallet_note(&mut buf, 0.0, 659.25, 0.050, 0.28, 0.35); // E5 soft tactile marimba
    buf
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn synthesizes_all_ibm_sonic_cues_without_silence_or_clipping() {
        for cue in SoundCue::ALL {
            let pcm = synthesize_cue_pcm16_le(cue);
            assert!(pcm.len() >= 1000, "cue {cue:?} too short");
            assert_eq!(pcm.len() % 2, 0);
            let peak = pcm
                .as_chunks::<2>()
                .0
                .iter()
                .map(|b| i16::from_le_bytes(*b).unsigned_abs())
                .max()
                .unwrap_or(0);
            assert!(peak > 1500, "cue {cue:?} nearly silent (peak={peak})");
            assert!(
                peak <= 13_500,
                "cue {cue:?} exceeds clean headroom (peak={peak})"
            );
        }
    }

    #[test]
    fn audio_settings_toggle_categories_independently() {
        let mut cfg = AudioSettings::default();
        assert!(cfg.is_allowed(SoundCue::TouchPluck));
        assert!(cfg.is_allowed(SoundCue::SplashMnemonic));

        cfg.toggle_category(SoundCategory::Touch);
        assert!(!cfg.is_allowed(SoundCue::TouchPluck));
        assert!(cfg.is_allowed(SoundCue::SplashMnemonic));
        assert!(cfg.is_allowed(SoundCue::NavForward));

        cfg.toggle_category(SoundCategory::Master);
        assert!(!cfg.is_allowed(SoundCue::SplashMnemonic));
        assert!(!cfg.is_allowed(SoundCue::ScreensaverEnter));
    }
}
