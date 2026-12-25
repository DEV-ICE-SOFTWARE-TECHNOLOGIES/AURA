//! IBM Carbon Tactile Haptics model — granular vibration categories & strength profiles.
//!
//! Designed to pair seamlessly with IBM Sonic Brand audio cues and also provide crisp,
//! responsive tactile feedback in silent or audio-less Custom Recovery environments
//! (OrangeFox, TWRP, Lineage Recovery, AERA).

use serde::{Deserialize, Serialize};

use crate::audio::SoundCue;

/// 3-step IBM Carbon tactile intensity profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HapticStrength {
    /// Delicate micro-taps (~65% duration/amplitude).
    Subtle,
    /// Default IBM Carbon tactile balance (100%).
    #[default]
    Balanced,
    /// Pronounced recovery/glove-friendly feedback (~145% duration, high amplitude).
    Strong,
}

impl HapticStrength {
    pub const ALL: [HapticStrength; 3] = [
        HapticStrength::Subtle,
        HapticStrength::Balanced,
        HapticStrength::Strong,
    ];

    pub const fn duration_scale(self) -> f32 {
        match self {
            HapticStrength::Subtle => 0.65,
            HapticStrength::Balanced => 1.0,
            HapticStrength::Strong => 1.45,
        }
    }

    pub const fn amplitude_scale(self) -> f32 {
        match self {
            HapticStrength::Subtle => 0.65,
            HapticStrength::Balanced => 1.0,
            HapticStrength::Strong => 1.35,
        }
    }
}

/// High-level vibration categories shown in System Settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HapticCategory {
    Master,
    Touch,
    Confirm,
    Screensaver,
}

/// Individually toggleable IBM tactile haptics settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct HapticSettings {
    pub master_enabled: bool,
    pub strength: HapticStrength,
    pub touch_haptics: bool,
    pub confirm_haptics: bool,
    pub screensaver_haptics: bool,
}

impl Default for HapticSettings {
    fn default() -> Self {
        Self {
            master_enabled: true,
            strength: HapticStrength::Balanced,
            touch_haptics: true,
            confirm_haptics: true,
            screensaver_haptics: true,
        }
    }
}

/// Discrete IBM tactile cues paired with UI interactions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HapticCue {
    /// Ultra-crisp tick for volume steps and kinetic ripples.
    MicroTick,
    /// Soft tactile tap for buttons, toggles, and list selections.
    TouchTap,
    /// Defined step pulse for tab navigation and theme morphing.
    NavStep,
    /// Firm confirmation pulse for primary IBM Blue 60 actions and installs.
    ActionConfirm,
    /// Warm arrival pulse for splashscreen and screensaver transitions.
    SplashPulse,
    /// Pronounced warning pulse for exit confirmation / destructive prompts.
    AlertHeavy,
}

/// Resolved hardware vibration pulse ready for the platform driver.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HapticPulse {
    pub duration_ms: u32,
    pub amplitude: u8,
}

impl HapticCue {
    pub const fn category(self) -> HapticCategory {
        match self {
            HapticCue::MicroTick | HapticCue::TouchTap | HapticCue::NavStep => {
                HapticCategory::Touch
            }
            HapticCue::ActionConfirm | HapticCue::AlertHeavy => HapticCategory::Confirm,
            HapticCue::SplashPulse => HapticCategory::Screensaver,
        }
    }

    pub const fn from_sound(cue: SoundCue) -> Self {
        match cue {
            SoundCue::SplashMnemonic | SoundCue::ScreensaverEnter | SoundCue::ScreensaverWake => {
                HapticCue::SplashPulse
            }
            SoundCue::TouchPluck => HapticCue::TouchTap,
            SoundCue::ActionConfirm => HapticCue::ActionConfirm,
            SoundCue::NavForward | SoundCue::NavBack | SoundCue::ThemeMorph => HapticCue::NavStep,
            SoundCue::RipplePing | SoundCue::VolumeTick => HapticCue::MicroTick,
        }
    }

    /// Resolves this cue into a concrete `(duration_ms, amplitude)` pulse for `strength`.
    pub fn resolve(self, strength: HapticStrength) -> HapticPulse {
        let (base_ms, base_amp): (f32, f32) = match self {
            HapticCue::MicroTick => (10.0, 115.0),
            HapticCue::TouchTap => (14.0, 150.0),
            HapticCue::NavStep => (18.0, 175.0),
            HapticCue::ActionConfirm => (26.0, 220.0),
            HapticCue::SplashPulse => (22.0, 185.0),
            HapticCue::AlertHeavy => (38.0, 255.0),
        };
        let duration_ms = (base_ms * strength.duration_scale())
            .round()
            .clamp(5.0, 80.0) as u32;
        let amplitude = (base_amp * strength.amplitude_scale())
            .round()
            .clamp(32.0, 255.0) as u8;
        HapticPulse {
            duration_ms,
            amplitude,
        }
    }
}

impl HapticSettings {
    pub fn is_allowed(&self, cue: HapticCue) -> bool {
        if !self.master_enabled {
            return false;
        }
        match cue.category() {
            HapticCategory::Master => self.master_enabled,
            HapticCategory::Touch => self.touch_haptics,
            HapticCategory::Confirm => self.confirm_haptics,
            HapticCategory::Screensaver => self.screensaver_haptics,
        }
    }

    pub fn is_category_enabled(&self, cat: HapticCategory) -> bool {
        match cat {
            HapticCategory::Master => self.master_enabled,
            HapticCategory::Touch => self.touch_haptics,
            HapticCategory::Confirm => self.confirm_haptics,
            HapticCategory::Screensaver => self.screensaver_haptics,
        }
    }

    pub fn toggle_category(&mut self, cat: HapticCategory) -> bool {
        match cat {
            HapticCategory::Master => {
                self.master_enabled = !self.master_enabled;
                self.master_enabled
            }
            HapticCategory::Touch => {
                self.touch_haptics = !self.touch_haptics;
                self.touch_haptics
            }
            HapticCategory::Confirm => {
                self.confirm_haptics = !self.confirm_haptics;
                self.confirm_haptics
            }
            HapticCategory::Screensaver => {
                self.screensaver_haptics = !self.screensaver_haptics;
                self.screensaver_haptics
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn haptic_strength_scales_duration_monotonically() {
        let subtle = HapticCue::ActionConfirm.resolve(HapticStrength::Subtle);
        let balanced = HapticCue::ActionConfirm.resolve(HapticStrength::Balanced);
        let strong = HapticCue::ActionConfirm.resolve(HapticStrength::Strong);
        assert!(subtle.duration_ms < balanced.duration_ms);
        assert!(balanced.duration_ms < strong.duration_ms);
        assert!(subtle.amplitude <= balanced.amplitude);
        assert!(balanced.amplitude <= strong.amplitude);
    }

    #[test]
    fn haptic_settings_toggle_categories_independently() {
        let mut cfg = HapticSettings::default();
        assert!(cfg.is_allowed(HapticCue::TouchTap));
        assert!(cfg.is_allowed(HapticCue::ActionConfirm));

        cfg.toggle_category(HapticCategory::Touch);
        assert!(!cfg.is_allowed(HapticCue::TouchTap));
        assert!(cfg.is_allowed(HapticCue::ActionConfirm));

        cfg.toggle_category(HapticCategory::Master);
        assert!(!cfg.is_allowed(HapticCue::ActionConfirm));
        assert!(!cfg.is_allowed(HapticCue::SplashPulse));
    }
}
