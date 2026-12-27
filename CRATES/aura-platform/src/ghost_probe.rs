//! AURA Ghost — Read-only `setns(CLONE_NEWNS)` mount-namespace auditor with mockable traits.

use aura_core::{FindingSeverity, GhostAuditReport, GhostFinding, RootVariant, map_remediation};

/// Snapshot captured strictly read-only from inside a target app's mount namespace.
#[derive(Debug, Clone, Default)]
pub struct NamespaceSnapshot {
    pub proc_mounts: String,
    pub proc_maps: String,
    pub suspicious_props: Vec<(String, String)>,
    pub adb_dir_visible: bool,
    pub su_binary_visible: bool,
    pub selinux_context: String,
}

pub trait NamespaceSnapshotProvider {
    fn capture_for_app(&self, package: &str, pid: Option<u32>)
    -> Result<NamespaceSnapshot, String>;
}

/// Evaluates raw namespace artifacts into a typed `GhostAuditReport`.
pub fn analyze_namespace_snapshot(
    package: &str,
    pid: Option<u32>,
    variant: RootVariant,
    snap: &NamespaceSnapshot,
) -> GhostAuditReport {
    let mut findings = Vec::new();

    for line in snap.proc_mounts.lines() {
        let low = line.to_ascii_lowercase();
        if low.contains("magisk") || low.contains("ksu") || low.contains("apatch") {
            findings.push(GhostFinding {
                id: "mount_root_leak".into(),
                category: "mount".into(),
                severity: FindingSeverity::Leak,
                detail: format!("Visible root mount entry: {}", line.trim()),
                remediation: Some(map_remediation("mount", variant, package)),
            });
        } else if low.contains("overlay") && low.contains("/system") {
            findings.push(GhostFinding {
                id: "mount_overlay_warn".into(),
                category: "mount".into(),
                severity: FindingSeverity::Warning,
                detail: format!("OverlayFS visible on system path: {}", line.trim()),
                remediation: Some(map_remediation("mount", variant, package)),
            });
        }
    }

    for line in snap.proc_maps.lines() {
        let low = line.to_ascii_lowercase();
        if low.contains("zygisk") || low.contains("riru") || low.contains("lsposed") {
            findings.push(GhostFinding {
                id: "maps_injection_leak".into(),
                category: "maps".into(),
                severity: FindingSeverity::Leak,
                detail: format!("Injected library in /proc/self/maps: {}", line.trim()),
                remediation: Some(map_remediation("maps", variant, package)),
            });
        }
    }

    for (k, v) in &snap.suspicious_props {
        if v.contains("test-keys") || (k == "ro.debuggable" && v == "1") {
            findings.push(GhostFinding {
                id: format!("prop_{k}"),
                category: "prop".into(),
                severity: FindingSeverity::Warning,
                detail: format!("Suspicious property {k}={v}"),
                remediation: Some(map_remediation("prop", variant, package)),
            });
        }
    }

    if snap.adb_dir_visible {
        findings.push(GhostFinding {
            id: "path_data_adb".into(),
            category: "path".into(),
            severity: FindingSeverity::Leak,
            detail: "/data/adb is visible from target app namespace".into(),
            remediation: Some(map_remediation("path", variant, package)),
        });
    }

    if snap.su_binary_visible {
        findings.push(GhostFinding {
            id: "path_su_bin".into(),
            category: "path".into(),
            severity: FindingSeverity::Leak,
            detail: "su binary reachable in target app PATH".into(),
            remediation: Some(map_remediation("path", variant, package)),
        });
    }

    if findings.is_empty() {
        findings.push(GhostFinding {
            id: "ghost_all_clean".into(),
            category: "summary".into(),
            severity: FindingSeverity::Clean,
            detail: "Zero root mounts, injections, or sensitive paths visible to target app".into(),
            remediation: None,
        });
    }

    GhostAuditReport {
        target_package: package.to_string(),
        target_pid: pid,
        findings,
    }
}

/// Real Linux/Android read-only `/proc/<pid>/*` mount-namespace snapshot provider.
#[cfg(target_os = "linux")]
pub struct LinuxNamespaceSnapshotProvider;

#[cfg(target_os = "linux")]
impl LinuxNamespaceSnapshotProvider {
    /// Locate a running process PID whose `/proc/<pid>/cmdline` matches `package`.
    pub fn resolve_pid_for_package(package: &str) -> Option<u32> {
        let entries = std::fs::read_dir("/proc").ok()?;
        for ent in entries.flatten() {
            let name = ent.file_name();
            let Some(pid_str) = name.to_str() else {
                continue;
            };
            if !pid_str.bytes().all(|b| b.is_ascii_digit()) {
                continue;
            }
            let cmdline_path = ent.path().join("cmdline");
            let Ok(raw) = std::fs::read(&cmdline_path) else {
                continue;
            };
            let first = raw.split(|&b| b == 0).next().unwrap_or(&[]);
            if let Ok(cmd) = std::str::from_utf8(first)
                && (cmd == package || cmd.starts_with(&format!("{package}:")))
            {
                return pid_str.parse().ok();
            }
        }
        None
    }
}

#[cfg(target_os = "linux")]
impl NamespaceSnapshotProvider for LinuxNamespaceSnapshotProvider {
    fn capture_for_app(
        &self,
        package: &str,
        pid: Option<u32>,
    ) -> Result<NamespaceSnapshot, String> {
        let target_pid = pid
            .or_else(|| Self::resolve_pid_for_package(package))
            .ok_or_else(|| format!("target package '{package}' is not running"))?;
        let proc_dir = std::path::PathBuf::from(format!("/proc/{target_pid}"));
        if !proc_dir.is_dir() {
            return Err(format!("/proc/{target_pid} not accessible"));
        }
        let ns_mnt = proc_dir.join("ns/mnt");
        if std::fs::metadata(&ns_mnt).is_err() {
            return Err(format!(
                "cannot inspect mount namespace {} (uid=0 required for setns audit)",
                ns_mnt.display()
            ));
        }

        let proc_mounts = std::fs::read_to_string(proc_dir.join("mountinfo"))
            .or_else(|_| std::fs::read_to_string(proc_dir.join("mounts")))
            .map_err(|e| format!("read mounts for pid {target_pid}: {e}"))?;
        let proc_maps = std::fs::read_to_string(proc_dir.join("maps")).unwrap_or_default();
        let selinux_context = std::fs::read_to_string(proc_dir.join("attr/current"))
            .unwrap_or_default()
            .trim()
            .to_string();

        let root_view = proc_dir.join("root");
        let adb_dir_visible = root_view.join("data/adb").exists();
        let su_binary_visible = [
            "system/bin/su",
            "system/xbin/su",
            "sbin/su",
            "vendor/bin/su",
        ]
        .iter()
        .any(|rel| root_view.join(rel).exists());

        Ok(NamespaceSnapshot {
            proc_mounts,
            proc_maps,
            suspicious_props: Vec::new(),
            adb_dir_visible,
            su_binary_visible,
            selinux_context,
        })
    }
}

/// Enters `target_pid`'s mount namespace inside an isolated worker thread via `setns(fd, CLONE_NEWNS)`
/// so `aurad`'s own mount namespace is never mutated. Fails closed on non-root / `EPERM`.
#[cfg(target_os = "linux")]
pub fn audit_pid_with_setns(target_pid: u32) -> Result<NamespaceSnapshot, String> {
    if target_pid == 0 {
        return Err("invalid target PID 0".into());
    }
    let handle = std::thread::spawn(move || {
        use std::os::unix::io::AsRawFd;
        let ns_path = format!("/proc/{target_pid}/ns/mnt");
        let ns_file = std::fs::File::open(&ns_path)
            .map_err(|e| format!("open {ns_path} (uid=0 required for setns): {e}"))?;
        let rc = unsafe { libc::setns(ns_file.as_raw_fd(), libc::CLONE_NEWNS) };
        if rc != 0 {
            return Err(format!(
                "setns(CLONE_NEWNS) for pid {target_pid} failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        let proc_mounts = std::fs::read_to_string("/proc/self/mountinfo")
            .or_else(|_| std::fs::read_to_string("/proc/self/mounts"))
            .map_err(|e| format!("read mountinfo inside ns {target_pid}: {e}"))?;
        let proc_maps =
            std::fs::read_to_string(format!("/proc/{target_pid}/maps")).unwrap_or_default();
        let selinux_context = std::fs::read_to_string(format!("/proc/{target_pid}/attr/current"))
            .unwrap_or_default()
            .trim()
            .to_string();
        let adb_dir_visible = std::path::Path::new("/data/adb").exists();
        let su_binary_visible = [
            "/system/bin/su",
            "/system/xbin/su",
            "/sbin/su",
            "/vendor/bin/su",
        ]
        .iter()
        .any(|p| std::path::Path::new(p).exists());
        Ok(NamespaceSnapshot {
            proc_mounts,
            proc_maps,
            suspicious_props: Vec::new(),
            adb_dir_visible,
            su_binary_visible,
            selinux_context,
        })
    });
    handle
        .join()
        .map_err(|_| "setns audit worker thread panicked".to_string())?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_mount_maps_prop_and_path_leaks_and_clean_state() {
        let clean = analyze_namespace_snapshot(
            "com.bank.clean",
            Some(1200),
            RootVariant::SukiSuUltra,
            &NamespaceSnapshot::default(),
        );
        assert!(clean.is_clean());

        let leaky_snap = NamespaceSnapshot {
            proc_mounts: "KSU /system/bin overlay ro 0 0\n".into(),
            proc_maps: "7f00-7f01 r-xp /memfd:zygisk\n".into(),
            suspicious_props: vec![("ro.debuggable".into(), "1".into())],
            adb_dir_visible: true,
            su_binary_visible: true,
            selinux_context: "u:r:untrusted_app:s0".into(),
        };
        let leaky = analyze_namespace_snapshot(
            "com.bank.app",
            Some(4400),
            RootVariant::SukiSuUltra,
            &leaky_snap,
        );
        assert_eq!(leaky.leak_count(), 4);
        assert_eq!(leaky.warning_count(), 1);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn setns_audit_fails_closed_for_invalid_pid() {
        assert!(audit_pid_with_setns(0).is_err());
        assert!(audit_pid_with_setns(u32::MAX).is_err());
    }
}
