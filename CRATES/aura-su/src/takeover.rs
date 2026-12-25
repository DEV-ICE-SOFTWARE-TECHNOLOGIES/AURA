//! Atomic 6-phase Full-Takeover & Update orchestrator (`dev.ice.aura` -> `aura`)
//! with mandatory 4-gate self-test and snapshot rollback.

use std::path::{Path, PathBuf};

use aura_core::{ExecutionContext, RootFamily, RootVariant, SETTINGS_SCHEMA_VERSION};
use aura_pkg::sha256_hex;
use serde::{Deserialize, Serialize};

use crate::backend::probe_backend;
use crate::boot_guard::{self, SnapshotMeta};
use crate::error::{RootError, RootResult};
use crate::ipc::{
    AURA_TRIGGER_PACKAGE, AURAD_DIR, AURAD_STATE_PATH, IpcRequest, PeerCredentials, PeerRole,
    TRIGGER_CERT_PIN_PATH, TriggerAuthConfig, authorize_peer, authorize_request,
    extract_apk_signing_cert_sha256,
};
use crate::legacy::{detect_legacy_managers, uninstall_legacy_manager};
use crate::session_guard::LockedBootloaderGuard;
use crate::sys::SysEnv;

pub const CANONICAL_AURA_MODULE_ID: &str = "aura";
pub const LEGACY_AURA_MODULE_ID: &str = "dev.ice.aura";
pub const AURA_MODULE_DIR: &str = "/data/adb/modules/aura";
pub const LEGACY_AURA_MODULE_DIR: &str = "/data/adb/modules/dev.ice.aura";
pub const AURA_BIN_REL: &str = "system/bin/aura";
pub const AURA_TRIGGER_APK_REL: &str = "system/app/AuraTrigger/AuraTrigger.apk";
pub const AURA_TRIGGER_ASSET_APK_REL: &str = "aura-assets/AuraTrigger/AuraTrigger.apk";
pub const AURA_TRIGGER_ASSET_CERT_REL: &str = "aura-assets/AuraTrigger/trigger.cert.sha256";
pub const AURA_TRIGGER_CERT_REL: &str = "system/app/AuraTrigger/trigger.cert.sha256";

pub fn resolve_source_trigger_apk(sys: &dyn SysEnv, source_dir: &Path) -> Option<PathBuf> {
    for rel in [AURA_TRIGGER_ASSET_APK_REL, AURA_TRIGGER_APK_REL] {
        let cand = source_dir.join(rel);
        if sys.is_file(&cand) {
            return Some(cand);
        }
    }
    None
}

const REQUIRED_MODULE_SCRIPTS: &[&str] = &["service.sh", "post-fs-data.sh", "action.sh"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TakeoverConfig {
    pub dry_run: bool,
    pub source_dir: PathBuf,
    pub current_euid: u32,
    pub pid: u32,
    pub now_epoch_s: u64,
    pub version: String,
    pub pinned_trigger_cert_sha256: Option<String>,
    pub context: ExecutionContext,
    /// Must be explicitly opted in (`--replace-legacy-managers`) to uninstall existing root manager APKs.
    pub remove_legacy_managers: bool,
    /// Optional locked-bootloader guard flag. When true, takeover skips any boot-partition
    /// operation while still staging `/data/adb/modules/aura/` and the `late-load.d` hook.
    pub write_guard_active: bool,
}

impl Default for TakeoverConfig {
    fn default() -> Self {
        Self {
            dry_run: false,
            source_dir: PathBuf::from(AURA_MODULE_DIR),
            current_euid: 0,
            pid: 1,
            now_epoch_s: 0,
            version: env!("CARGO_PKG_VERSION").to_string(),
            pinned_trigger_cert_sha256: None,
            context: ExecutionContext::BootedAndroid,
            remove_legacy_managers: false,
            write_guard_active: false,
        }
    }
}

impl TakeoverConfig {
    pub fn with_guard(mut self, guard: &LockedBootloaderGuard) -> Self {
        self.write_guard_active = guard.write_guard_active();
        self
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GateResult {
    pub gate: u8,
    pub name: String,
    pub passed: bool,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelfTestReport {
    pub passed: bool,
    pub gates: Vec<GateResult>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TakeoverState {
    pub completed_at_epoch_s: u64,
    pub version: String,
    pub module_id: String,
    pub migrated_from_legacy_aura: bool,
    pub backend_family: Option<RootFamily>,
    pub backend_variant: Option<RootVariant>,
    pub snapshot_id: String,
    pub removed_legacy_managers: Vec<String>,
    pub magisk_stub_suppressed: bool,
    pub sole_manager: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TakeoverReport {
    pub dry_run: bool,
    pub succeeded: bool,
    pub rolled_back: bool,
    pub migrated_from_legacy_aura: bool,
    pub backend_family: Option<RootFamily>,
    pub backend_variant: Option<RootVariant>,
    pub snapshot_id: Option<String>,
    pub self_test: Option<SelfTestReport>,
    pub detected_legacy_managers: Vec<String>,
    pub removed_legacy_managers: Vec<String>,
    pub magisk_stub_suppressed: bool,
    #[serde(default)]
    pub write_guard_active: bool,
    #[serde(default)]
    pub late_load_hook_installed: bool,
    pub error: Option<String>,
}

/// Abstracts `aurad` hot-reload and live socket checks so takeover tests run deterministically
/// under `MockSys` while `aura-cli` uses real `UnixStream` + `SO_PEERCRED` in production.
pub trait TakeoverDaemonControl: Send + Sync {
    fn restart_and_wait_daemon(&self, sys: &dyn SysEnv, binary_path: &Path) -> RootResult<()>;
    fn ping_daemon_euid(&self, sys: &dyn SysEnv) -> RootResult<u32>;
    fn verify_socket_auth(&self, sys: &dyn SysEnv, auth: &TriggerAuthConfig) -> RootResult<()>;
}

/// Runs the mandatory 4-point post-staging self-test against `/data/adb/modules/aura` and `aurad`.
pub fn run_self_test(
    sys: &dyn SysEnv,
    ctx: ExecutionContext,
    daemon_ctrl: &dyn TakeoverDaemonControl,
    auth: &TriggerAuthConfig,
) -> SelfTestReport {
    let g1 = check_gate_1_daemon_uid(sys, daemon_ctrl);
    let g2 = check_gate_2_boot_persistence(sys);
    let g3 = check_gate_3_socket_auth(sys, daemon_ctrl, auth);
    let g4 = check_gate_4_backend_rw(sys, ctx);

    let gates = vec![g1, g2, g3, g4];
    let passed = gates.iter().all(|g| g.passed);
    SelfTestReport { passed, gates }
}

fn check_gate_1_daemon_uid(
    sys: &dyn SysEnv,
    daemon_ctrl: &dyn TakeoverDaemonControl,
) -> GateResult {
    match daemon_ctrl.ping_daemon_euid(sys) {
        Ok(0) => GateResult {
            gate: 1,
            name: "daemon_uid".into(),
            passed: true,
            detail: "aurad responded to Ping with euid == 0".into(),
        },
        Ok(uid) => GateResult {
            gate: 1,
            name: "daemon_uid".into(),
            passed: false,
            detail: format!("aurad reported non-root euid={uid}"),
        },
        Err(err) => GateResult {
            gate: 1,
            name: "daemon_uid".into(),
            passed: false,
            detail: format!("aurad Ping failed: {err}"),
        },
    }
}

fn check_gate_2_boot_persistence(sys: &dyn SysEnv) -> GateResult {
    let mod_root = Path::new(AURA_MODULE_DIR);

    for rel in REQUIRED_MODULE_SCRIPTS
        .iter()
        .copied()
        .chain(std::iter::once(AURA_BIN_REL))
    {
        let p = mod_root.join(rel);
        if !sys.is_file(&p) {
            return GateResult {
                gate: 2,
                name: "boot_persistence".into(),
                passed: false,
                detail: format!("missing required file {}", p.display()),
            };
        }
        match sys.get_permissions_mode(&p) {
            Ok(mode) if (mode & 0o777) == 0o755 => {}
            Ok(mode) => {
                return GateResult {
                    gate: 2,
                    name: "boot_persistence".into(),
                    passed: false,
                    detail: format!("expected mode 0755 on {}, got {mode:04o}", p.display()),
                };
            }
            Err(err) => {
                return GateResult {
                    gate: 2,
                    name: "boot_persistence".into(),
                    passed: false,
                    detail: format!("failed to stat {}: {err}", p.display()),
                };
            }
        }
    }

    let Some(apk_path) = resolve_source_trigger_apk(sys, mod_root) else {
        return GateResult {
            gate: 2,
            name: "boot_persistence".into(),
            passed: false,
            detail: format!(
                "missing AuraTrigger.apk at {} or {}",
                mod_root.join(AURA_TRIGGER_ASSET_APK_REL).display(),
                mod_root.join(AURA_TRIGGER_APK_REL).display()
            ),
        };
    };
    match sys.read_bytes(&apk_path) {
        Ok(b) if !b.is_empty() => {}
        Ok(_) => {
            return GateResult {
                gate: 2,
                name: "boot_persistence".into(),
                passed: false,
                detail: "AuraTrigger.apk is empty".into(),
            };
        }
        Err(err) => {
            return GateResult {
                gate: 2,
                name: "boot_persistence".into(),
                passed: false,
                detail: format!("failed to read AuraTrigger.apk: {err}"),
            };
        }
    }
    if let Ok(mode) = sys.get_permissions_mode(&apk_path)
        && (mode & 0o777) != 0o644
    {
        return GateResult {
            gate: 2,
            name: "boot_persistence".into(),
            passed: false,
            detail: format!("expected mode 0644 on AuraTrigger.apk, got {mode:04o}"),
        };
    }

    for script in REQUIRED_MODULE_SCRIPTS {
        let p_str = format!("{AURA_MODULE_DIR}/{script}");
        match sys.run("sh", &["-n", &p_str]) {
            Ok(out) if out.success() => {}
            Ok(out) => {
                return GateResult {
                    gate: 2,
                    name: "boot_persistence".into(),
                    passed: false,
                    detail: format!("sh -n {p_str} failed ({}): {}", out.status, out.stderr),
                };
            }
            Err(err) => {
                return GateResult {
                    gate: 2,
                    name: "boot_persistence".into(),
                    passed: false,
                    detail: format!("failed to run sh -n {p_str}: {err}"),
                };
            }
        }
    }

    let manifest_path = mod_root.join("aura.sha256");
    let Ok(manifest_raw) = sys.read_to_string(&manifest_path) else {
        return GateResult {
            gate: 2,
            name: "boot_persistence".into(),
            passed: false,
            detail: "missing aura.sha256 manifest".into(),
        };
    };

    let mut verified_entries = 0usize;
    let mut verified_bin = false;
    for line in manifest_raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some((expected_hash, rel)) = trimmed.split_once("  ") else {
            return GateResult {
                gate: 2,
                name: "boot_persistence".into(),
                passed: false,
                detail: format!("malformed aura.sha256 line: {trimmed}"),
            };
        };
        let target = mod_root.join(rel.trim());
        let Ok(bytes) = sys.read_bytes(&target) else {
            return GateResult {
                gate: 2,
                name: "boot_persistence".into(),
                passed: false,
                detail: format!(
                    "missing file referenced in aura.sha256: {}",
                    target.display()
                ),
            };
        };
        let actual_hash = sha256_hex(&bytes);
        if actual_hash != expected_hash.trim().to_ascii_lowercase() {
            return GateResult {
                gate: 2,
                name: "boot_persistence".into(),
                passed: false,
                detail: format!("SHA-256 mismatch for {rel}"),
            };
        }
        if rel.trim() == AURA_BIN_REL {
            verified_bin = true;
        }
        verified_entries += 1;
    }

    if verified_entries == 0 || !verified_bin {
        return GateResult {
            gate: 2,
            name: "boot_persistence".into(),
            passed: false,
            detail: "aura.sha256 did not verify system/bin/aura".into(),
        };
    }

    GateResult {
        gate: 2,
        name: "boot_persistence".into(),
        passed: true,
        detail: format!("verified {verified_entries} staged artifacts, modes, and `sh -n`"),
    }
}

fn check_gate_3_socket_auth(
    sys: &dyn SysEnv,
    daemon_ctrl: &dyn TakeoverDaemonControl,
    auth: &TriggerAuthConfig,
) -> GateResult {
    if let Err(err) = daemon_ctrl.verify_socket_auth(sys, auth) {
        return GateResult {
            gate: 3,
            name: "socket_auth".into(),
            passed: false,
            detail: format!("daemon socket auth verification failed: {err}"),
        };
    }

    // Policy invariant 1: unauthorized app UID must be rejected
    let unauth = authorize_peer(
        sys,
        PeerCredentials {
            pid: 99_999,
            uid: 10_999,
            gid: 10_999,
        },
        auth,
    );
    if unauth.is_ok() {
        return GateResult {
            gate: 3,
            name: "socket_auth".into(),
            passed: false,
            detail: "policy violation: unauthorized uid=10999 was accepted".into(),
        };
    }

    // Policy invariant 2: AuraTrigger role may ONLY call OpenGui
    if authorize_request(PeerRole::TriggerOpenGuiOnly, &IpcRequest::OpenGui).is_err() {
        return GateResult {
            gate: 3,
            name: "socket_auth".into(),
            passed: false,
            detail: "policy violation: TriggerOpenGuiOnly denied OpenGui".into(),
        };
    }
    for forbidden in [
        IpcRequest::GetSettingsSchema {
            context: ExecutionContext::BootedAndroid,
        },
        IpcRequest::RunTakeover {
            dry_run: false,
            replace_legacy_managers: false,
        },
        IpcRequest::ListModules,
    ] {
        if authorize_request(PeerRole::TriggerOpenGuiOnly, &forbidden).is_ok() {
            return GateResult {
                gate: 3,
                name: "socket_auth".into(),
                passed: false,
                detail: "policy violation: TriggerOpenGuiOnly allowed privileged opcode".into(),
            };
        }
    }

    // Policy invariant 3: pinned certificate must be configured and match installed APK if signed
    let Some(pin) = auth.pinned_cert_sha256.as_deref() else {
        return GateResult {
            gate: 3,
            name: "socket_auth".into(),
            passed: false,
            detail: "AuraTrigger certificate SHA-256 pin missing".into(),
        };
    };
    if pin.len() != 64 || !pin.chars().all(|c| c.is_ascii_hexdigit()) {
        return GateResult {
            gate: 3,
            name: "socket_auth".into(),
            passed: false,
            detail: "AuraTrigger certificate SHA-256 pin is malformed".into(),
        };
    }

    if let Some(apk_path) = resolve_source_trigger_apk(sys, Path::new(AURA_MODULE_DIR))
        && let Ok(apk_bytes) = sys.read_bytes(&apk_path)
        && let Ok(actual_pin) = extract_apk_signing_cert_sha256(&apk_bytes)
        && actual_pin != pin.to_ascii_lowercase()
    {
        return GateResult {
            gate: 3,
            name: "socket_auth".into(),
            passed: false,
            detail: format!("installed AuraTrigger.apk cert {actual_pin} != pin {pin}"),
        };
    }

    GateResult {
        gate: 3,
        name: "socket_auth".into(),
        passed: true,
        detail: "SO_PEERCRED, certificate pinning, and OpenGui-only stub gating verified".into(),
    }
}

fn check_gate_4_backend_rw(sys: &dyn SysEnv, ctx: ExecutionContext) -> GateResult {
    let backend = probe_backend(sys, ctx);
    let caps = backend.capabilities();
    if ctx == ExecutionContext::BootedAndroid
        && matches!(caps.family, None | Some(RootFamily::None))
    {
        return GateResult {
            gate: 4,
            name: "backend_rw".into(),
            passed: false,
            detail: "no active root backend detected in BootedAndroid context".into(),
        };
    }

    let schema = match backend.settings_schema(sys, ctx) {
        Ok(s) => s,
        Err(err) => {
            return GateResult {
                gate: 4,
                name: "backend_rw".into(),
                passed: false,
                detail: format!("settings_schema failed: {err}"),
            };
        }
    };

    if schema.schema_version != SETTINGS_SCHEMA_VERSION || schema.groups.is_empty() {
        return GateResult {
            gate: 4,
            name: "backend_rw".into(),
            passed: false,
            detail: "backend returned empty or mismatched SettingSchema".into(),
        };
    }

    let modules = match backend.list_modules(sys) {
        Ok(m) => m,
        Err(err) => {
            return GateResult {
                gate: 4,
                name: "backend_rw".into(),
                passed: false,
                detail: format!("list_modules failed: {err}"),
            };
        }
    };

    if !modules
        .iter()
        .any(|m| m.id == CANONICAL_AURA_MODULE_ID && m.enabled && !m.pending_remove)
    {
        return GateResult {
            gate: 4,
            name: "backend_rw".into(),
            passed: false,
            detail: "canonical module `aura` missing or disabled in /data/adb/modules".into(),
        };
    }

    GateResult {
        gate: 4,
        name: "backend_rw".into(),
        passed: true,
        detail: format!(
            "backend {:?} returned {} setting group(s) and {} module(s)",
            caps.variant,
            schema.groups.len(),
            modules.len()
        ),
    }
}

/// Executes the unified 6-phase atomic Full-Takeover & Update flow.
pub fn run_takeover(
    sys: &dyn SysEnv,
    cfg: &TakeoverConfig,
    daemon_ctrl: &dyn TakeoverDaemonControl,
) -> RootResult<TakeoverReport> {
    // Phase 1: Pre-Flight & Probe
    if cfg.current_euid != 0 {
        return Err(RootError::PermissionDenied(format!(
            "takeover requires euid == 0 (current euid={})",
            cfg.current_euid
        )));
    }
    if !sys.is_dir(Path::new("/data/adb")) {
        return Err(RootError::NotFound("/data/adb".into()));
    }

    let backend = probe_backend(sys, cfg.context);
    let caps = backend.capabilities().clone();
    let migrated_from_legacy_aura = sys.is_dir(Path::new(LEGACY_AURA_MODULE_DIR));
    let legacy_managers = detect_legacy_managers(sys);
    let detected_names: Vec<String> = legacy_managers
        .iter()
        .map(|e| e.package_name.clone())
        .collect();

    let required_sources = [
        "module.prop",
        AURA_BIN_REL,
        "service.sh",
        "post-fs-data.sh",
        "action.sh",
    ];
    for rel in required_sources {
        let src = cfg.source_dir.join(rel);
        if !sys.is_file(&src) {
            return Err(RootError::NotFound(src.display().to_string()));
        }
    }
    if resolve_source_trigger_apk(sys, &cfg.source_dir).is_none() {
        return Err(RootError::NotFound(
            cfg.source_dir
                .join(AURA_TRIGGER_ASSET_APK_REL)
                .display()
                .to_string(),
        ));
    }

    if cfg.dry_run {
        return Ok(TakeoverReport {
            dry_run: true,
            succeeded: true,
            rolled_back: false,
            migrated_from_legacy_aura,
            backend_family: caps.family,
            backend_variant: caps.variant,
            snapshot_id: None,
            self_test: None,
            detected_legacy_managers: detected_names,
            removed_legacy_managers: Vec::new(),
            magisk_stub_suppressed: false,
            write_guard_active: cfg.write_guard_active,
            late_load_hook_installed: false,
            error: None,
        });
    }

    // Phase 2: Snapshot & State Backup
    let snapshot_id = format!("takeover-{}", cfg.now_epoch_s);
    let snapshot_meta =
        boot_guard::create_snapshot(sys, &snapshot_id, cfg.now_epoch_s, &caps.version_name)?;

    // Phase 3: Atomic Staging of /data/adb/modules/aura/
    let staging_dir = PathBuf::from(format!("/data/adb/modules/.aura.staging.{}", cfg.pid));
    let backup_dir = PathBuf::from(format!("/data/adb/modules/.aura.old.{}", cfg.pid));
    let live_dir = Path::new(AURA_MODULE_DIR);

    let stage_result = stage_canonical_module(sys, cfg, &staging_dir);
    let cert_pin = match stage_result {
        Ok(pin) => pin,
        Err(err) => {
            let _ = sys.remove_dir_all(&staging_dir);
            return Err(err);
        }
    };

    // Atomic directory swap
    let _ = sys.remove_dir_all(&backup_dir);
    let had_existing_aura = sys.is_dir(live_dir);
    if had_existing_aura {
        sys.rename_path(live_dir, &backup_dir)?;
    }
    if let Err(err) = sys.rename_path(&staging_dir, live_dir) {
        if had_existing_aura {
            let _ = sys.rename_path(&backup_dir, live_dir);
        }
        let _ = sys.remove_dir_all(&staging_dir);
        return Err(err);
    }
    let _ = sys.remove_dir_all(&backup_dir);

    if migrated_from_legacy_aura {
        let _ = sys.remove_dir_all(Path::new(LEGACY_AURA_MODULE_DIR));
    }

    // Install KernelSU late-load.d hook if /data/adb/ksu exists and source bundles it.
    let late_load_hook_installed = install_ksu_late_load_hook(sys, &cfg.source_dir);

    // Phase 4: aurad Start / Hot-Reload
    let live_bin = live_dir.join(AURA_BIN_REL);
    if let Err(err) = daemon_ctrl.restart_and_wait_daemon(sys, &live_bin) {
        rollback_takeover(sys, &snapshot_meta)?;
        return Ok(TakeoverReport {
            dry_run: false,
            succeeded: false,
            rolled_back: true,
            migrated_from_legacy_aura,
            backend_family: caps.family,
            backend_variant: caps.variant,
            snapshot_id: Some(snapshot_id),
            self_test: None,
            detected_legacy_managers: detected_names,
            removed_legacy_managers: Vec::new(),
            magisk_stub_suppressed: false,
            write_guard_active: cfg.write_guard_active,
            late_load_hook_installed,
            error: Some(format!("Phase 4 daemon restart failed: {err}")),
        });
    }

    // Phase 5: Mandatory 4-Point Self-Test Gate
    let auth_cfg = TriggerAuthConfig {
        expected_package: AURA_TRIGGER_PACKAGE.into(),
        pinned_cert_sha256: cert_pin,
        socket_name: crate::ipc::AURAD_TRIGGER_ABSTRACT_NAME.into(),
    };
    let self_test = run_self_test(sys, cfg.context, daemon_ctrl, &auth_cfg);
    if !self_test.passed {
        rollback_takeover(sys, &snapshot_meta)?;
        let failed_summary: Vec<String> = self_test
            .gates
            .iter()
            .filter(|g| !g.passed)
            .map(|g| format!("Gate {} ({}): {}", g.gate, g.name, g.detail))
            .collect();
        return Ok(TakeoverReport {
            dry_run: false,
            succeeded: false,
            rolled_back: true,
            migrated_from_legacy_aura,
            backend_family: caps.family,
            backend_variant: caps.variant,
            snapshot_id: Some(snapshot_id),
            self_test: Some(self_test),
            detected_legacy_managers: detected_names,
            removed_legacy_managers: Vec::new(),
            magisk_stub_suppressed: false,
            write_guard_active: cfg.write_guard_active,
            late_load_hook_installed,
            error: Some(format!("Self-test failed: {}", failed_summary.join("; "))),
        });
    }

    // Phase 6: Opt-in Launcher Icon Placement, Legacy Manager Cleanup, Magisk Stub Suppression & Receipt
    // Note: `pm install` touches zero boot partitions, so AuraTrigger install remains allowed.
    // When `write_guard_active` is true and running KernelSU LKM, preserve `me.weishu.kernelsu`
    // so KernelSU's pinned `throne_uid` (manager-only app-profile ioctl) stays intact.
    let mut removed_legacy_managers = Vec::new();
    let magisk_stub_suppressed = if cfg.remove_legacy_managers {
        if cfg.context == ExecutionContext::BootedAndroid {
            let trigger_apk = resolve_source_trigger_apk(sys, live_dir)
                .unwrap_or_else(|| live_dir.join(AURA_TRIGGER_APK_REL));
            install_trigger_apk_best_effort(sys, &trigger_apk);
        }

        if !cfg.write_guard_active {
            for entry in &legacy_managers {
                uninstall_legacy_manager(sys, entry)?;
                removed_legacy_managers.push(entry.package_name.clone());
            }

            if caps.family == Some(RootFamily::Magisk) {
                suppress_magisk_stub_deployment(sys)?;
                true
            } else {
                false
            }
        } else {
            for entry in &legacy_managers {
                if caps.family == Some(RootFamily::KernelSu)
                    && entry.package_name == "me.weishu.kernelsu"
                {
                    continue;
                }
                uninstall_legacy_manager(sys, entry)?;
                removed_legacy_managers.push(entry.package_name.clone());
            }
            false
        }
    } else {
        false
    };

    let state = TakeoverState {
        completed_at_epoch_s: cfg.now_epoch_s,
        version: cfg.version.clone(),
        module_id: CANONICAL_AURA_MODULE_ID.into(),
        migrated_from_legacy_aura,
        backend_family: caps.family,
        backend_variant: caps.variant,
        snapshot_id: snapshot_id.clone(),
        removed_legacy_managers: removed_legacy_managers.clone(),
        magisk_stub_suppressed,
        sole_manager: cfg.remove_legacy_managers,
    };
    sys.create_dir_all(Path::new(AURAD_DIR))?;
    let _ = sys.set_permissions_mode(Path::new(AURAD_DIR), 0o750);
    let state_json = serde_json::to_string_pretty(&state)?;
    sys.write_string(Path::new(AURAD_STATE_PATH), &state_json)?;
    sys.set_permissions_mode(Path::new(AURAD_STATE_PATH), 0o600)?;

    Ok(TakeoverReport {
        dry_run: false,
        succeeded: true,
        rolled_back: false,
        migrated_from_legacy_aura,
        backend_family: caps.family,
        backend_variant: caps.variant,
        snapshot_id: Some(snapshot_id),
        self_test: Some(self_test),
        detected_legacy_managers: detected_names,
        removed_legacy_managers,
        magisk_stub_suppressed,
        write_guard_active: cfg.write_guard_active,
        late_load_hook_installed,
        error: None,
    })
}

pub const KSU_LATE_LOAD_HOOK_REL: &str = "late-load.d/99-aura-daemon.sh";
pub const KSU_LATE_LOAD_DIR: &str = "/data/adb/ksu/late-load.d";
pub const KSU_LATE_LOAD_HOOK_DST: &str = "/data/adb/ksu/late-load.d/99-aura-daemon.sh";

fn install_ksu_late_load_hook(sys: &dyn SysEnv, source_dir: &Path) -> bool {
    if !sys.is_dir(Path::new("/data/adb/ksu")) {
        return false;
    }
    let src = source_dir.join(KSU_LATE_LOAD_HOOK_REL);
    if !sys.is_file(&src) {
        return false;
    }
    let Ok(bytes) = sys.read_bytes(&src) else {
        return false;
    };
    let dst_dir = Path::new(KSU_LATE_LOAD_DIR);
    let dst = Path::new(KSU_LATE_LOAD_HOOK_DST);
    if sys.create_dir_all(dst_dir).is_err() {
        return false;
    }
    let _ = sys.set_permissions_mode(dst_dir, 0o755);
    if sys.write_bytes(dst, &bytes).is_err() {
        return false;
    }
    let _ = sys.set_permissions_mode(dst, 0o755);
    let _ = sys.sync_file(dst);
    true
}

fn install_trigger_apk_best_effort(sys: &dyn SysEnv, apk_path: &Path) {
    let Ok(bytes) = sys.read_bytes(apk_path) else {
        return;
    };
    if bytes.is_empty() {
        return;
    }
    let tmp_apk = Path::new("/data/local/tmp/aura_trigger_install.apk");
    if sys.write_bytes(tmp_apk, &bytes).is_ok() {
        let _ = sys.set_permissions_mode(tmp_apk, 0o644);
        let install_res = sys.run(
            "pm",
            &["install", "-r", "/data/local/tmp/aura_trigger_install.apk"],
        );
        let need_hyperos_fallback = match install_res {
            Ok(ref out) => {
                !out.success()
                    || out.stdout.contains("INSTALL_FAILED_USER_RESTRICTED")
                    || out.stderr.contains("INSTALL_FAILED_USER_RESTRICTED")
            }
            Err(_) => true,
        };
        if need_hyperos_fallback {
            let _ = sys.run(
                "cmd",
                &[
                    "package",
                    "install",
                    "-r",
                    "--bypass-low-target-sdk-block",
                    "/data/local/tmp/aura_trigger_install.apk",
                ],
            );
        }
        let _ = sys.remove_file(tmp_apk);
    }
}

fn stage_canonical_module(
    sys: &dyn SysEnv,
    cfg: &TakeoverConfig,
    staging_dir: &Path,
) -> RootResult<Option<String>> {
    sys.remove_dir_all(staging_dir)?;
    sys.create_dir_all(staging_dir)?;

    let mut manifest_lines = Vec::new();

    // 1. Canonical module.prop (migrate id=dev.ice.aura -> id=aura)
    let raw_prop = sys.read_to_string(&cfg.source_dir.join("module.prop"))?;
    let canonical_prop = normalize_module_prop_id(&raw_prop);
    let prop_dst = staging_dir.join("module.prop");
    sys.write_string(&prop_dst, &canonical_prop)?;
    sys.set_permissions_mode(&prop_dst, 0o644)?;
    sys.sync_file(&prop_dst)?;
    manifest_lines.push(format!(
        "{}  module.prop",
        sha256_hex(canonical_prop.as_bytes())
    ));

    // 2. Executable binary + scripts (0755)
    for rel in [AURA_BIN_REL, "service.sh", "post-fs-data.sh", "action.sh"] {
        let src = cfg.source_dir.join(rel);
        let dst = staging_dir.join(rel);
        let bytes = sys.read_bytes(&src)?;
        sys.write_bytes(&dst, &bytes)?;
        sys.set_permissions_mode(&dst, 0o755)?;
        sys.sync_file(&dst)?;
        manifest_lines.push(format!("{}  {rel}", sha256_hex(&bytes)));
    }

    // 3. Zero-UI Launcher Stub APK (0644)
    // Always stage inside aura-assets/ so companion mode does NOT expose a Launcher icon in /system/app.
    // Only stage into system/app/AuraTrigger/ when sole-manager mode is explicitly activated.
    let apk_src = resolve_source_trigger_apk(sys, &cfg.source_dir).ok_or_else(|| {
        RootError::NotFound(
            cfg.source_dir
                .join(AURA_TRIGGER_ASSET_APK_REL)
                .display()
                .to_string(),
        )
    })?;
    let apk_bytes = sys.read_bytes(&apk_src)?;
    if apk_bytes.is_empty() {
        return Err(RootError::Takeover(
            "source AuraTrigger.apk is empty".into(),
        ));
    }

    let asset_apk_dst = staging_dir.join(AURA_TRIGGER_ASSET_APK_REL);
    sys.write_bytes(&asset_apk_dst, &apk_bytes)?;
    sys.set_permissions_mode(&asset_apk_dst, 0o644)?;
    sys.sync_file(&asset_apk_dst)?;
    manifest_lines.push(format!(
        "{}  {AURA_TRIGGER_ASSET_APK_REL}",
        sha256_hex(&apk_bytes)
    ));

    if cfg.remove_legacy_managers {
        let apk_dst = staging_dir.join(AURA_TRIGGER_APK_REL);
        sys.write_bytes(&apk_dst, &apk_bytes)?;
        sys.set_permissions_mode(&apk_dst, 0o644)?;
        sys.sync_file(&apk_dst)?;
        manifest_lines.push(format!(
            "{}  {AURA_TRIGGER_APK_REL}",
            sha256_hex(&apk_bytes)
        ));
    }

    // Optional SELinux policy rule for AuraTrigger -> aurad IPC
    let sepolicy_src = cfg.source_dir.join("sepolicy.rule");
    if sys.is_file(&sepolicy_src) {
        let rule_bytes = sys.read_bytes(&sepolicy_src)?;
        let rule_dst = staging_dir.join("sepolicy.rule");
        sys.write_bytes(&rule_dst, &rule_bytes)?;
        sys.set_permissions_mode(&rule_dst, 0o644)?;
        sys.sync_file(&rule_dst)?;
    }

    // Optional cert pin file inside aura-assets/
    for cert_rel in [AURA_TRIGGER_ASSET_CERT_REL, AURA_TRIGGER_CERT_REL] {
        let cert_src = cfg.source_dir.join(cert_rel);
        if sys.is_file(&cert_src) {
            let cert_bytes = sys.read_bytes(&cert_src)?;
            let cert_dst = staging_dir.join(AURA_TRIGGER_ASSET_CERT_REL);
            sys.write_bytes(&cert_dst, &cert_bytes)?;
            sys.set_permissions_mode(&cert_dst, 0o644)?;
            sys.sync_file(&cert_dst)?;
            break;
        }
    }

    // 4. Integrity manifest
    let sha_body = format!("{}\n", manifest_lines.join("\n"));
    let sha_dst = staging_dir.join("aura.sha256");
    sys.write_string(&sha_dst, &sha_body)?;
    sys.set_permissions_mode(&sha_dst, 0o644)?;
    sys.sync_file(&sha_dst)?;

    // 5. Persist Trigger certificate pin under /data/adb/aura/trigger.cert.sha256 (0600)
    let resolved_pin = cfg
        .pinned_trigger_cert_sha256
        .clone()
        .or_else(|| extract_apk_signing_cert_sha256(&apk_bytes).ok());

    if let Some(pin) = &resolved_pin {
        sys.create_dir_all(Path::new(AURAD_DIR))?;
        let _ = sys.set_permissions_mode(Path::new(AURAD_DIR), 0o750);
        let pin_path = Path::new(TRIGGER_CERT_PIN_PATH);
        sys.write_string(pin_path, &format!("{pin}\n"))?;
        sys.set_permissions_mode(pin_path, 0o600)?;
        sys.sync_file(pin_path)?;
    }

    Ok(resolved_pin)
}

fn normalize_module_prop_id(raw: &str) -> String {
    let mut seen_id = false;
    let mut lines = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("id=") {
            lines.push(format!("id={CANONICAL_AURA_MODULE_ID}"));
            seen_id = true;
        } else {
            lines.push(line.trim_end_matches('\r').to_string());
        }
    }
    if !seen_id {
        lines.insert(0, format!("id={CANONICAL_AURA_MODULE_ID}"));
    }
    let mut out = lines.join("\n");
    if !out.ends_with('\n') {
        out.push('\n');
    }
    out
}

fn rollback_takeover(sys: &dyn SysEnv, snapshot: &SnapshotMeta) -> RootResult<()> {
    boot_guard::restore_snapshot(sys, &snapshot.id)?;
    if !snapshot.includes_aura_module {
        sys.remove_dir_all(Path::new(AURA_MODULE_DIR))?;
    }
    Ok(())
}

fn suppress_magisk_stub_deployment(sys: &dyn SysEnv) -> RootResult<()> {
    let magisk_stub = Path::new("/data/adb/magisk/stub.apk");
    if sys.exists(magisk_stub) {
        sys.remove_file(magisk_stub)?;
    }
    sys.create_dir_all(Path::new(AURAD_DIR))?;
    let guard_path = Path::new("/data/adb/aura/magisk_stub_guard");
    sys.write_string(guard_path, "suppress_stub=1\n")?;
    sys.set_permissions_mode(guard_path, 0o600)?;

    let _ = sys.run(
        "magisk",
        &["--sqlite", "DELETE FROM strings WHERE key='requester'"],
    );
    Ok(())
}
