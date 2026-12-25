//! Zero-Trust Terminal Privilege Profiles (`ContainerUser`, `HostRoot`, `RecoveryEmergency`),
//! `setns` mount-namespace-hopping command builders, and USB-OTG host tooling helpers.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrivilegeProfile {
    /// Default: isolated PID/Mount namespace over sparse EXT4/F2FS loop image.
    #[default]
    ContainerUser,
    /// Privileged `uid=0`, global mount namespace, block devices, eBPF/ftrace.
    HostRoot,
    /// Minimal shell operational even while `/data` is FBE-locked in Recovery.
    RecoveryEmergency,
}

impl PrivilegeProfile {
    pub fn label(self) -> &'static str {
        match self {
            Self::ContainerUser => "CONTAINER USER",
            Self::HostRoot => "HOST ROOT · UID 0",
            Self::RecoveryEmergency => "RECOVERY SHELL",
        }
    }

    /// Accent color RGB matching IBM Carbon semantics (info / danger / warning).
    pub fn header_rgb(self) -> [u8; 3] {
        match self {
            Self::ContainerUser => [69, 137, 255],
            Self::HostRoot => [250, 77, 86],
            Self::RecoveryEmergency => [241, 194, 27],
        }
    }
}

/// Builds a `nsenter` command for mount-namespace hopping into a running Android app/daemon.
pub fn build_setns_command(pid: u32, program: &str, args: &[&str]) -> Vec<String> {
    let mut cmd = vec![
        "nsenter".to_string(),
        "-t".to_string(),
        pid.to_string(),
        "-m".to_string(),
        "--".to_string(),
        program.to_string(),
    ];
    cmd.extend(args.iter().map(|s| (*s).to_string()));
    cmd
}

/// Allowed USB-OTG host tools callable against a second Android device.
pub const USB_OTG_TOOLS: &[&str] = &["adb", "fastboot", "aura"];
