//! Pre-flight inspection and honest hardware guards for `aura-super`
//! (modeled cleanly after `1ndev-ui/ANI-DFE-RO2RW`, MIT-licensed).

use aura_su::{CommandRunner, FsOps, SysEnv};
use serde::{Deserialize, Serialize};

use crate::error::SuperResult;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LogicalFsKind {
    Erofs,
    Ext4,
    F2fs,
    SquashFs,
    Unknown,
}

impl LogicalFsKind {
    pub fn from_name(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "erofs" => Self::Erofs,
            "ext4" => Self::Ext4,
            "f2fs" => Self::F2fs,
            "squashfs" => Self::SquashFs,
            _ => Self::Unknown,
        }
    }

    pub fn is_inherently_readonly(self) -> bool {
        matches!(self, Self::Erofs | Self::SquashFs)
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Erofs => "EROFS (RO)",
            Self::Ext4 => "EXT4",
            Self::F2fs => "F2FS",
            Self::SquashFs => "SquashFS (RO)",
            Self::Unknown => "Unknown",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogicalPartitionReport {
    pub name: String,
    pub fs_kind: LogicalFsKind,
    pub size_bytes: u64,
    pub shared_blocks: bool,
    pub mounted_rw: bool,
    pub mount_point: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceSpace {
    pub path: String,
    pub free_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SuperPreflightReport {
    pub super_block_path: Option<String>,
    pub active_slot: String,
    pub logical_partitions: Vec<LogicalPartitionReport>,
    pub vab_merge_pending: bool,
    pub vab_status_raw: String,
    pub workspaces: Vec<WorkspaceSpace>,
    pub has_erofs: bool,
    pub has_shared_blocks: bool,
    pub warnings: Vec<String>,
}

impl SuperPreflightReport {
    pub fn best_workspace(&self) -> Option<&WorkspaceSpace> {
        self.workspaces.iter().max_by_key(|w| w.free_bytes)
    }

    pub fn mounted_logical_names(&self) -> Vec<String> {
        self.logical_partitions
            .iter()
            .filter(|p| p.mount_point.is_some())
            .map(|p| p.name.clone())
            .collect()
    }
}

const SUPER_CANDIDATES: &[&str] = &[
    "/dev/block/by-name/super",
    "/dev/block/bootdevice/by-name/super",
    "/dev/block/mapper/super",
];

const WORKSPACE_PATHS: &[&str] = &["/data", "/sdcard", "/storage/sdcard1", "/mnt/media_rw"];

/// Runs an honest read-only pre-flight scan of `super`, logical filesystems,
/// pending Virtual-A/B merges, and free staging space.
pub fn run_super_preflight<S: SysEnv + FsOps + CommandRunner>(
    sys: &S,
) -> SuperResult<SuperPreflightReport> {
    let super_block_path = SUPER_CANDIDATES
        .iter()
        .find(|p| sys.exists(std::path::Path::new(p)))
        .map(|s| (*s).to_string());

    let active_slot = sys
        .run("getprop", &["ro.boot.slot_suffix"])
        .ok()
        .map(|o| o.stdout.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "_a".into());

    let mounts_raw = sys
        .read_to_string(std::path::Path::new("/proc/mounts"))
        .unwrap_or_default();

    let logical_partitions = parse_logical_mounts(&mounts_raw, &active_slot);

    let vab_status_raw = sys
        .run("snapshotctl", &["dump"])
        .ok()
        .map(|o| o.stdout.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "none".into());
    let vab_merge_pending = detect_vab_pending(&vab_status_raw);

    let mut workspaces = Vec::new();
    for path in WORKSPACE_PATHS {
        if let Ok(out) = sys.run("df", &["-k", path])
            && out.success()
            && let Some(free_bytes) = parse_df_free_bytes(&out.stdout)
        {
            workspaces.push(WorkspaceSpace {
                path: (*path).to_string(),
                free_bytes,
            });
        }
    }

    let has_erofs = logical_partitions
        .iter()
        .any(|p| p.fs_kind == LogicalFsKind::Erofs);
    let has_shared_blocks = logical_partitions.iter().any(|p| p.shared_blocks);

    let mut warnings = Vec::new();
    if super_block_path.is_none() {
        warnings.push("No physical /dev/block/.../super node detected".into());
    }
    if vab_merge_pending {
        warnings.push(
            "Virtual A/B snapshot merge is pending; destructive super writes are blocked".into(),
        );
    }
    if has_erofs {
        warnings.push(
            "One or more logical partitions use EROFS (read-only by kernel design; requires rebuild/RO2RW)"
                .into(),
        );
    }
    if has_shared_blocks {
        warnings.push(
            "EXT4 shared_blocks dedup detected; must unshare before true RW conversion".into(),
        );
    }

    Ok(SuperPreflightReport {
        super_block_path,
        active_slot,
        logical_partitions,
        vab_merge_pending,
        vab_status_raw,
        workspaces,
        has_erofs,
        has_shared_blocks,
        warnings,
    })
}

pub fn parse_logical_mounts(proc_mounts: &str, active_slot: &str) -> Vec<LogicalPartitionReport> {
    let targets = ["system", "system_ext", "product", "vendor", "odm"];
    let mut reports = Vec::new();
    for line in proc_mounts.lines() {
        let mut parts = line.split_whitespace();
        let (Some(src), Some(dst), Some(fstype), Some(opts)) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        let matched = targets.iter().find(|t| {
            let suffixed = format!("{t}{active_slot}");
            dst == format!("/{t}")
                || (dst == "/" && **t == "system")
                || src.ends_with(&format!("/{t}"))
                || src.ends_with(&format!("/{suffixed}"))
                || src.ends_with(&format!("dm-{t}"))
        });
        let Some(base) = matched else {
            continue;
        };
        let name = format!("{base}{active_slot}");
        if reports
            .iter()
            .any(|r: &LogicalPartitionReport| r.name == name)
        {
            continue;
        }
        let fs_kind = LogicalFsKind::from_name(fstype);
        let shared_blocks = opts.contains("shared_blocks") || src.contains("shared_blocks");
        let mounted_rw = opts.split(',').any(|o| o == "rw") && !fs_kind.is_inherently_readonly();
        reports.push(LogicalPartitionReport {
            name,
            fs_kind,
            size_bytes: 0,
            shared_blocks,
            mounted_rw,
            mount_point: Some(dst.to_string()),
        });
    }
    reports
}

pub fn detect_vab_pending(snapshotctl_dump: &str) -> bool {
    let low = snapshotctl_dump.to_ascii_lowercase();
    low.contains("merge-state: merging")
        || low.contains("state: merging")
        || low.contains("state: snapshotted")
        || low.contains("merge_in_progress")
        || low.contains("wait-for-merge")
}

pub fn parse_df_free_bytes(df_output: &str) -> Option<u64> {
    let data_line = df_output.lines().skip(1).find(|l| !l.trim().is_empty())?;
    let cols: Vec<&str> = data_line.split_whitespace().collect();
    // Standard POSIX `df -k`: Filesystem 1K-blocks Used Available Use% Mounted
    let avail_kb = cols.get(3)?.parse::<u64>().ok()?;
    Some(avail_kb.saturating_mul(1024))
}
