//! Three native Linux runtime modes (`SideBySide`, `SeamlessSoftBoot`, `AbSlotColdBoot`)
//! and AURA-in-Linux guest bridge policy enforcement.

use serde::{Deserialize, Serialize};

use crate::profiles::LinuxBootMode;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GuestBridgePolicy {
    #[default]
    Disabled,
    ReadOnly,
    RecoveryControl,
}

impl GuestBridgePolicy {
    pub fn allows_read(self) -> bool {
        matches!(self, Self::ReadOnly | Self::RecoveryControl)
    }

    pub fn allows_recovery_control(self) -> bool {
        matches!(self, Self::RecoveryControl)
    }
}

/// Builds namespace launcher arguments for `SideBySide` mode (zero PRoot).
pub fn build_side_by_side_unshare_cmd(rootfs_dir: &str, init_bin: &str) -> Vec<String> {
    vec![
        "unshare".into(),
        "--pid".into(),
        "--mount".into(),
        "--uts".into(),
        "--ipc".into(),
        "--fork".into(),
        "chroot".into(),
        rootfs_dir.into(),
        init_bin.into(),
    ]
}

/// Describes the active Linux instance runtime configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinuxInstanceSpec {
    pub id: String,
    pub profile_id: String,
    pub mode: LinuxBootMode,
    pub bridge_policy: GuestBridgePolicy,
    pub shared_dir_enabled: bool,
}

/// `aurad-linux` sysfs translation mapping for brightness, charge limit, thermals, and haptics.
pub fn translate_sysfs_capability(name: &str) -> Option<&'static str> {
    match name {
        "brightness" => Some("/sys/class/backlight/panel0-backlight/brightness"),
        "charge_limit" => Some("/sys/class/power_supply/battery/charge_control_limit"),
        "thermal_soc" => Some("/sys/class/thermal/thermal_zone0/temp"),
        "vibrator" => Some("/sys/class/leds/vibrator/activate"),
        _ => None,
    }
}
