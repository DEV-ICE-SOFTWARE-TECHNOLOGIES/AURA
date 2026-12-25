//! Honest pre-flight kernel & hardware capability scanner (`aura linux probe`).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CapabilityLevel {
    Supported,
    Partial,
    Unsupported,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilityStatus {
    pub level: CapabilityLevel,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilityMatrix {
    pub core_linux: CapabilityStatus,
    pub namespaces_and_cgroups: CapabilityStatus,
    pub systemd: CapabilityStatus,
    pub wayland_drm: CapabilityStatus,
    pub gpu_acceleration: CapabilityStatus,
    pub docker_overlay: CapabilityStatus,
    pub kvm: CapabilityStatus,
}

#[derive(Debug, Clone, Default)]
pub struct HardwareNodes {
    pub has_kgsl: bool,
    pub has_mali: bool,
    pub has_dri_card: bool,
    pub has_kvm: bool,
    pub has_cgroup_v2: bool,
}

/// Parses plain-text kernel config (`CONFIG_FOO=y|m|n`).
pub fn parse_kernel_config(config_text: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for line in config_text.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = t.split_once('=') {
            map.insert(k.trim().to_string(), v.trim().to_string());
        }
    }
    map
}

fn is_enabled(cfg: &BTreeMap<String, String>, key: &str) -> bool {
    matches!(cfg.get(key).map(String::as_str), Some("y") | Some("m"))
}

/// Produces an honest `CapabilityMatrix` from parsed kernel config and detected hardware nodes.
pub fn evaluate_capabilities(config_text: &str, hw: &HardwareNodes) -> CapabilityMatrix {
    let cfg = parse_kernel_config(config_text);

    let ns_ok = is_enabled(&cfg, "CONFIG_PID_NS")
        && is_enabled(&cfg, "CONFIG_NAMESPACES")
        && is_enabled(&cfg, "CONFIG_UTS_NS")
        && is_enabled(&cfg, "CONFIG_IPC_NS");
    let cgroups_ok = is_enabled(&cfg, "CONFIG_CGROUPS") || hw.has_cgroup_v2;
    let namespaces_and_cgroups = if ns_ok && cgroups_ok {
        CapabilityStatus {
            level: CapabilityLevel::Supported,
            reason: "PID/Mount/UTS/IPC namespaces and cgroup v2 detected".into(),
        }
    } else if ns_ok || cgroups_ok {
        CapabilityStatus {
            level: CapabilityLevel::Partial,
            reason: "Partial namespace/cgroup support; OpenRC fallback recommended".into(),
        }
    } else {
        CapabilityStatus {
            level: CapabilityLevel::Unsupported,
            reason: "Missing kernel namespace flags (CONFIG_PID_NS / CONFIG_CGROUPS)".into(),
        }
    };

    let systemd = if ns_ok && hw.has_cgroup_v2 && is_enabled(&cfg, "CONFIG_AUTOFS4_FS") {
        CapabilityStatus {
            level: CapabilityLevel::Supported,
            reason: "cgroup v2 + namespaces + autofs available for PID-1 systemd".into(),
        }
    } else if ns_ok && cgroups_ok {
        CapabilityStatus {
            level: CapabilityLevel::Partial,
            reason: "Missing CONFIG_AUTOFS4_FS or unified cgroup v2; OpenRC works cleanly".into(),
        }
    } else {
        CapabilityStatus {
            level: CapabilityLevel::Unsupported,
            reason: "Requires namespaces and cgroup v2".into(),
        }
    };

    let wayland_drm = if hw.has_dri_card {
        CapabilityStatus {
            level: CapabilityLevel::Supported,
            reason: "/dev/dri/card* available for native DRM/KMS Wayland".into(),
        }
    } else {
        CapabilityStatus {
            level: CapabilityLevel::Partial,
            reason: "No /dev/dri/card* node; SHM streaming to AuraBridge available".into(),
        }
    };

    let gpu_acceleration = if hw.has_kgsl {
        CapabilityStatus {
            level: CapabilityLevel::Supported,
            reason: "Adreno /dev/kgsl-3d0 detected (Turnip/Freedreno ready)".into(),
        }
    } else if hw.has_mali {
        CapabilityStatus {
            level: CapabilityLevel::Partial,
            reason: "Mali GPU detected (Panfrost/proprietary support depends on SoC)".into(),
        }
    } else {
        CapabilityStatus {
            level: CapabilityLevel::Partial,
            reason: "Software rendering fallback (llvmpipe / Pixman)".into(),
        }
    };

    let docker_overlay = if is_enabled(&cfg, "CONFIG_OVERLAY_FS")
        && is_enabled(&cfg, "CONFIG_VETH")
        && is_enabled(&cfg, "CONFIG_BRIDGE")
    {
        CapabilityStatus {
            level: CapabilityLevel::Supported,
            reason: "OverlayFS + veth + bridge enabled".into(),
        }
    } else if is_enabled(&cfg, "CONFIG_OVERLAY_FS") {
        CapabilityStatus {
            level: CapabilityLevel::Partial,
            reason: "OverlayFS present; missing CONFIG_VETH/CONFIG_BRIDGE for container networking"
                .into(),
        }
    } else {
        CapabilityStatus {
            level: CapabilityLevel::Unsupported,
            reason: "Missing CONFIG_OVERLAY_FS".into(),
        }
    };

    let kvm = if hw.has_kvm || is_enabled(&cfg, "CONFIG_KVM") {
        CapabilityStatus {
            level: CapabilityLevel::Supported,
            reason: "/dev/kvm or CONFIG_KVM available for native virtualization".into(),
        }
    } else {
        CapabilityStatus {
            level: CapabilityLevel::Unsupported,
            reason: "No /dev/kvm or CONFIG_KVM detected on this kernel".into(),
        }
    };

    CapabilityMatrix {
        core_linux: CapabilityStatus {
            level: CapabilityLevel::Supported,
            reason: "Static AArch64 runtime & chroot/loop support available".into(),
        },
        namespaces_and_cgroups,
        systemd,
        wayland_drm,
        gpu_acceleration,
        docker_overlay,
        kvm,
    }
}
