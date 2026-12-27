//! AURA Linux — Pre-flight capability scanner, signed profiles manifest,
//! loop/LUKS2 snapshots, 3 native modes, and AURA-in-Linux host bridge.

pub mod executor;
pub mod probe;
pub mod profiles;
pub mod rootfs;
pub mod runtime;

pub use executor::{
    DEFAULT_LINUX_ROOTFS_DIR, LinuxHostOps, LinuxStagePlan, RealLinuxHost, RootfsInstallReport,
    plan_linux_stage, probe_live_host, read_host_kernel_config, verify_and_extract_rootfs_targz,
};
pub use probe::{
    CapabilityLevel, CapabilityMatrix, CapabilityStatus, HardwareNodes, evaluate_capabilities,
    parse_kernel_config,
};
pub use profiles::{
    EMBEDDED_LINUX_PROFILES_JSON, LinuxBootMode, LinuxProfileEntry, LinuxProfilesManifest,
};
pub use rootfs::{LinuxSnapshot, RootfsStorage, SnapshotStore};
pub use runtime::{
    GuestBridgePolicy, LinuxInstanceSpec, build_side_by_side_unshare_cmd,
    translate_sysfs_capability,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capability_probe_reports_honest_matrix() {
        let cfg = "\
            CONFIG_PID_NS=y\n\
            CONFIG_NAMESPACES=y\n\
            CONFIG_UTS_NS=y\n\
            CONFIG_IPC_NS=y\n\
            CONFIG_CGROUPS=y\n\
            CONFIG_AUTOFS4_FS=y\n\
            CONFIG_OVERLAY_FS=y\n\
            CONFIG_VETH=y\n\
            CONFIG_BRIDGE=y\n";
        let hw = HardwareNodes {
            has_kgsl: true,
            has_mali: false,
            has_dri_card: true,
            has_kvm: false,
            has_cgroup_v2: true,
        };
        let m = evaluate_capabilities(cfg, &hw);
        assert_eq!(m.namespaces_and_cgroups.level, CapabilityLevel::Supported);
        assert_eq!(m.systemd.level, CapabilityLevel::Supported);
        assert_eq!(m.wayland_drm.level, CapabilityLevel::Supported);
        assert_eq!(m.gpu_acceleration.level, CapabilityLevel::Supported);
        assert_eq!(m.docker_overlay.level, CapabilityLevel::Supported);
        assert_eq!(m.kvm.level, CapabilityLevel::Unsupported);
    }

    #[test]
    fn embedded_profiles_manifest_validates_cleanly() {
        let m = LinuxProfilesManifest::load_embedded().expect("profiles");
        assert_eq!(m.profiles.len(), 6);
        assert!(m.profiles.iter().any(|p| p.id == "debian-arm64-dev"));
        assert!(m.profiles.iter().any(|p| p.id == "arch-arm-sway"));
        assert!(m.profiles.iter().any(|p| p.id == "ubuntu-2404-server"));
        assert!(m.profiles.iter().any(|p| p.id == "void-arm64-musl"));
    }

    #[test]
    fn snapshot_lifecycle_bridge_policy_and_unshare_cmd() {
        let mut store = SnapshotStore::default();
        store.create("deb1", "s1", 100, "clean");
        store.create("deb1", "s2", 200, "after dev tools");
        assert_eq!(store.list("deb1").len(), 2);
        assert!(store.remove("s1"));
        assert_eq!(store.list("deb1").len(), 1);

        assert!(!GuestBridgePolicy::Disabled.allows_read());
        assert!(GuestBridgePolicy::ReadOnly.allows_read());
        assert!(!GuestBridgePolicy::ReadOnly.allows_recovery_control());
        assert!(GuestBridgePolicy::RecoveryControl.allows_recovery_control());

        let cmd = build_side_by_side_unshare_cmd("/data/adb/aura/linux/deb1", "/sbin/init");
        assert_eq!(cmd[0], "unshare");
        assert!(cmd.contains(&"--pid".to_string()));
        assert!(translate_sysfs_capability("brightness").is_some());
    }
}
