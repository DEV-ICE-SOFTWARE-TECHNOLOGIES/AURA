use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::error::{RootError, RootResult};
use crate::sys::{FsOps, copy_dir_recursive};

pub const BOOT_GUARD_PATH: &str = "/data/adb/aura/boot_guard.json";
pub const SNAPSHOTS_DIR: &str = "/data/adb/aura/snapshots";
pub const DEFAULT_MAX_BOOT_FAILURES: u32 = 3;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BootGuardStatus {
    pub fail_count: u32,
    pub max_failures: u32,
    pub safe_mode: bool,
    pub last_boot_completed: bool,
}

impl Default for BootGuardStatus {
    fn default() -> Self {
        Self {
            fail_count: 0,
            max_failures: DEFAULT_MAX_BOOT_FAILURES,
            safe_mode: false,
            last_boot_completed: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotMeta {
    pub id: String,
    pub created_at_epoch_s: u64,
    pub backend_label: String,
    pub includes_aura_module: bool,
    pub includes_legacy_aura_module: bool,
    pub backed_up_dbs: Vec<String>,
}

const SNAPSHOT_DBS: &[(&str, &str)] = &[
    ("magisk.db", "/data/adb/magisk.db"),
    ("ksu_allowlist", "/data/adb/ksu/.allowlist"),
    ("ap_package_config", "/data/adb/ap/package_config"),
];

pub fn read_boot_guard_status(sys: &dyn FsOps) -> RootResult<BootGuardStatus> {
    let path = Path::new(BOOT_GUARD_PATH);
    if !sys.is_file(path) {
        return Ok(BootGuardStatus::default());
    }
    let raw = sys.read_to_string(path)?;
    Ok(serde_json::from_str(&raw)?)
}

fn write_boot_guard_status(sys: &dyn FsOps, status: &BootGuardStatus) -> RootResult<()> {
    let path = Path::new(BOOT_GUARD_PATH);
    let json = serde_json::to_string_pretty(status)?;
    sys.write_string(path, &json)?;
    sys.set_permissions_mode(path, 0o600)?;
    Ok(())
}

/// Called early during `post-fs-data.sh`. Increments failure counter and activates
/// `safe_mode` once `fail_count >= max_failures` (default 3).
pub fn record_boot_attempt(sys: &dyn FsOps) -> RootResult<BootGuardStatus> {
    let mut status = read_boot_guard_status(sys)?;
    status.fail_count = status.fail_count.saturating_add(1);
    status.last_boot_completed = false;
    if status.fail_count >= status.max_failures.max(1) {
        status.safe_mode = true;
    }
    write_boot_guard_status(sys, &status)?;
    Ok(status)
}

/// Called by `service.sh` once `sys.boot_completed=1`. Resets failure counter & safe mode.
pub fn mark_boot_completed(sys: &dyn FsOps) -> RootResult<BootGuardStatus> {
    let mut status = read_boot_guard_status(sys)?;
    status.fail_count = 0;
    status.safe_mode = false;
    status.last_boot_completed = true;
    write_boot_guard_status(sys, &status)?;
    Ok(status)
}

fn validate_snapshot_id(id: &str) -> RootResult<()> {
    if id.is_empty()
        || id.contains('/')
        || id.contains('\\')
        || id.contains("..")
        || id.contains('\0')
    {
        return Err(RootError::BootGuard(format!("invalid snapshot id: {id}")));
    }
    Ok(())
}

/// Creates a rollback snapshot under `/data/adb/aura/snapshots/<id>/`.
/// Never duplicates `/data/adb/aura/apatch.key`.
pub fn create_snapshot(
    sys: &dyn FsOps,
    id: &str,
    created_at_epoch_s: u64,
    backend_label: &str,
) -> RootResult<SnapshotMeta> {
    validate_snapshot_id(id)?;
    let snap_dir = Path::new(SNAPSHOTS_DIR).join(id);
    sys.create_dir_all(&snap_dir)?;

    let aura_mod = Path::new("/data/adb/modules/aura");
    let includes_aura_module = if sys.is_dir(aura_mod) {
        copy_dir_recursive(sys, aura_mod, &snap_dir.join("modules_aura"))?;
        true
    } else {
        false
    };

    let legacy_aura_mod = Path::new("/data/adb/modules/dev.ice.aura");
    let includes_legacy_aura_module = if sys.is_dir(legacy_aura_mod) {
        copy_dir_recursive(sys, legacy_aura_mod, &snap_dir.join("modules_dev_ice_aura"))?;
        true
    } else {
        false
    };

    let mut backed_up_dbs = Vec::new();
    for (snap_name, live_path_str) in SNAPSHOT_DBS {
        let live_path = Path::new(live_path_str);
        if sys.is_file(live_path) {
            let bytes = sys.read_bytes(live_path)?;
            sys.write_bytes(&snap_dir.join(snap_name), &bytes)?;
            backed_up_dbs.push((*snap_name).to_string());
        }
    }

    let ksu_profiles = Path::new("/data/adb/ksu/profile");
    if sys.is_dir(ksu_profiles) {
        copy_dir_recursive(sys, ksu_profiles, &snap_dir.join("ksu_profile"))?;
        backed_up_dbs.push("ksu_profile".to_string());
    }

    let meta = SnapshotMeta {
        id: id.to_string(),
        created_at_epoch_s,
        backend_label: backend_label.to_string(),
        includes_aura_module,
        includes_legacy_aura_module,
        backed_up_dbs,
    };
    let meta_json = serde_json::to_string_pretty(&meta)?;
    sys.write_string(&snap_dir.join("meta.json"), &meta_json)?;
    Ok(meta)
}

pub fn list_snapshots(sys: &dyn FsOps) -> RootResult<Vec<SnapshotMeta>> {
    let root = Path::new(SNAPSHOTS_DIR);
    if !sys.is_dir(root) {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for entry in sys.read_dir_names(root)? {
        let meta_path = root.join(&entry).join("meta.json");
        if sys.is_file(&meta_path) {
            let raw = sys.read_to_string(&meta_path)?;
            if let Ok(meta) = serde_json::from_str::<SnapshotMeta>(&raw) {
                out.push(meta);
            }
        }
    }
    out.sort_by(|a, b| {
        b.created_at_epoch_s
            .cmp(&a.created_at_epoch_s)
            .then_with(|| b.id.cmp(&a.id))
    });
    Ok(out)
}

pub fn restore_snapshot(sys: &dyn FsOps, id: &str) -> RootResult<SnapshotMeta> {
    validate_snapshot_id(id)?;
    let snap_dir = Path::new(SNAPSHOTS_DIR).join(id);
    let meta_path = snap_dir.join("meta.json");
    if !sys.is_file(&meta_path) {
        return Err(RootError::NotFound(meta_path.display().to_string()));
    }
    let meta: SnapshotMeta = serde_json::from_str(&sys.read_to_string(&meta_path)?)?;

    let live_aura = Path::new("/data/adb/modules/aura");
    let snap_aura = snap_dir.join("modules_aura");
    if meta.includes_aura_module && sys.is_dir(&snap_aura) {
        sys.remove_dir_all(live_aura)?;
        copy_dir_recursive(sys, &snap_aura, live_aura)?;
    }

    let live_legacy = Path::new("/data/adb/modules/dev.ice.aura");
    let snap_legacy = snap_dir.join("modules_dev_ice_aura");
    if meta.includes_legacy_aura_module && sys.is_dir(&snap_legacy) {
        sys.remove_dir_all(live_legacy)?;
        copy_dir_recursive(sys, &snap_legacy, live_legacy)?;
    }

    for (snap_name, live_path_str) in SNAPSHOT_DBS {
        let snap_file = snap_dir.join(snap_name);
        if sys.is_file(&snap_file) {
            let bytes = sys.read_bytes(&snap_file)?;
            sys.write_bytes(Path::new(live_path_str), &bytes)?;
        }
    }

    let snap_ksu_prof = snap_dir.join("ksu_profile");
    if sys.is_dir(&snap_ksu_prof) {
        let live_ksu_prof = Path::new("/data/adb/ksu/profile");
        sys.remove_dir_all(live_ksu_prof)?;
        copy_dir_recursive(sys, &snap_ksu_prof, live_ksu_prof)?;
    }

    Ok(meta)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::MockSys;

    #[test]
    fn boot_guard_triggers_safe_mode_on_third_failure_and_resets_on_completion() {
        let sys = MockSys::new();
        assert!(!read_boot_guard_status(&sys).unwrap().safe_mode);

        let s1 = record_boot_attempt(&sys).unwrap();
        assert_eq!(s1.fail_count, 1);
        assert!(!s1.safe_mode);

        let s2 = record_boot_attempt(&sys).unwrap();
        assert_eq!(s2.fail_count, 2);
        assert!(!s2.safe_mode);

        let s3 = record_boot_attempt(&sys).unwrap();
        assert_eq!(s3.fail_count, 3);
        assert!(s3.safe_mode);

        let ok = mark_boot_completed(&sys).unwrap();
        assert_eq!(ok.fail_count, 0);
        assert!(!ok.safe_mode);
        assert!(ok.last_boot_completed);
    }

    #[test]
    fn snapshot_create_and_restore_preserves_state_without_copying_apatch_key() {
        let sys = MockSys::new()
            .with_file("/data/adb/modules/aura/module.prop", "id=aura\nversion=1\n")
            .with_file("/data/adb/magisk.db", b"magisk-db-v1")
            .with_file("/data/adb/ap/package_config", b"pkg-cfg-v1")
            .with_file("/data/adb/aura/apatch.key", b"SuperSecretKey99");

        let meta = create_snapshot(&sys, "snap-001", 1_700_000_000, "Magisk").unwrap();
        assert!(meta.includes_aura_module);
        assert!(!sys.exists(Path::new("/data/adb/aura/snapshots/snap-001/apatch.key")));

        // Mutate live state
        sys.write_string(
            Path::new("/data/adb/modules/aura/module.prop"),
            "id=aura\nversion=2\n",
        )
        .unwrap();
        sys.write_bytes(Path::new("/data/adb/magisk.db"), b"corrupted")
            .unwrap();

        let snaps = list_snapshots(&sys).unwrap();
        assert_eq!(snaps.len(), 1);
        assert_eq!(snaps[0].id, "snap-001");

        restore_snapshot(&sys, "snap-001").unwrap();
        assert_eq!(
            sys.read_to_string(Path::new("/data/adb/modules/aura/module.prop"))
                .unwrap(),
            "id=aura\nversion=1\n"
        );
        assert_eq!(
            sys.read_bytes(Path::new("/data/adb/magisk.db")).unwrap(),
            b"magisk-db-v1"
        );
    }
}
