//! Module-free AURA runtime installer (`/data/adb/aura/`), randomized Stealth-Trigger
//! provisioning (`trigger.json`), self-heal, re-randomization, and full uninstaller.

use std::path::{Path, PathBuf};

use aura_core::{ExecutionContext, RootFamily, SETTINGS_SCHEMA_VERSION};
use aura_pkg::{
    RepackTriggerRequest, generate_random_package_name, generate_random_socket_name,
    repack_and_sign_trigger_apk,
};
use serde::{Deserialize, Serialize};

use crate::backend::probe_backend;
use crate::error::{RootError, RootResult};
use crate::ipc::{
    AURA_TRIGGER_PACKAGE, AURAD_DIR, AURAD_PID_PATH, IpcRequest, PeerCredentials, PeerRole,
    TRIGGER_CERT_PIN_PATH, TriggerAuthConfig, authorize_peer, authorize_request,
    extract_apk_signing_cert_sha256, resolve_apk_path,
};
use crate::sources::EMBEDDED_SOURCES_JSON;
use crate::sys::SysEnv;
use crate::takeover::{
    AURA_MODULE_DIR, GateResult, LEGACY_AURA_MODULE_DIR, SelfTestReport, TakeoverDaemonControl,
};

pub const AURA_RUNTIME_DIR: &str = "/data/adb/aura";
pub const AURA_RUNTIME_BIN_DIR: &str = "/data/adb/aura/bin";
pub const AURA_RUNTIME_BIN: &str = "/data/adb/aura/bin/aura";
pub const AURA_RUNTIME_SU_BIN: &str = "/data/adb/aura/bin/su";
pub const AURA_RUNTIME_INIT_BIN: &str = "/data/adb/aura/bin/aura-init";
pub const AURA_RUNTIME_KMI_MANIFEST: &str = "/data/adb/aura/kmi-pool-manifest.json";
pub const AURA_RUNTIME_ASSETS_DIR: &str = "/data/adb/aura/assets";
pub const AURA_RUNTIME_TRIGGER_TEMPLATE: &str = "/data/adb/aura/assets/AuraTrigger.apk";
pub const AURA_RUNTIME_BRIDGE_DEX: &str = "/data/adb/aura/AuraBridge.dex";
pub const AURA_RUNTIME_SOURCES_PATH: &str = "/data/adb/aura/sources.json";
pub const AURA_TRIGGER_CONFIG_PATH: &str = "/data/adb/aura/trigger.json";
pub const AURA_SERVICE_D_DIR: &str = "/data/adb/service.d";
pub const AURA_SERVICE_D_HOOK: &str = "/data/adb/service.d/99-aura.sh";
pub const AURA_KSU_LATE_LOAD_DIR_PATH: &str = "/data/adb/ksu/late-load.d";
pub const AURA_KSU_LATE_LOAD_HOOK: &str = "/data/adb/ksu/late-load.d/99-aura.sh";
pub const AURA_LEGACY_KSU_LATE_LOAD_HOOK: &str = "/data/adb/ksu/late-load.d/99-aura-daemon.sh";

pub const AURA_CLI_SYMLINK_DIRS: &[&str] =
    &["/data/adb/ksu/bin", "/data/adb/ap/bin", "/data/adb/magisk"];

pub const DEFAULT_TRIGGER_LABELS: &[&str] = &[
    "AURA",
    "System Service",
    "Device Health",
    "Settings Helper",
    "System Update",
];

fn default_true() -> bool {
    true
}

/// Persisted randomized Stealth-Trigger metadata stored at `/data/adb/aura/trigger.json` (`0600`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TriggerConfig {
    pub package_name: String,
    pub cert_sha256: String,
    pub socket_name: String,
    pub label: String,
    #[serde(default = "default_true")]
    pub self_heal: bool,
    #[serde(default)]
    pub system_app: bool,
}

impl TriggerConfig {
    pub fn to_auth_config(&self) -> TriggerAuthConfig {
        TriggerAuthConfig {
            expected_package: self.package_name.clone(),
            pinned_cert_sha256: Some(self.cert_sha256.clone()),
            socket_name: self.socket_name.clone(),
        }
    }
}

/// Loads `/data/adb/aura/trigger.json` if present and valid.
pub fn load_trigger_config(sys: &dyn crate::sys::FsOps) -> Option<TriggerConfig> {
    let raw = sys
        .read_to_string(Path::new(AURA_TRIGGER_CONFIG_PATH))
        .ok()?;
    let cfg: TriggerConfig = serde_json::from_str(&raw).ok()?;
    if cfg.package_name.is_empty()
        || cfg.socket_name.is_empty()
        || cfg.cert_sha256.len() != 64
        || !cfg.cert_sha256.chars().all(|c| c.is_ascii_hexdigit())
    {
        return None;
    }
    Some(cfg)
}

/// Persists `TriggerConfig` to `/data/adb/aura/trigger.json` (`0600`) and mirrors the V2
/// certificate SHA-256 pin to `/data/adb/aura/trigger.cert.sha256` (`0600`).
pub fn save_trigger_config(sys: &dyn SysEnv, cfg: &TriggerConfig) -> RootResult<()> {
    sys.create_dir_all(Path::new(AURA_RUNTIME_DIR))?;
    let _ = sys.set_permissions_mode(Path::new(AURA_RUNTIME_DIR), 0o700);
    let json = serde_json::to_string_pretty(cfg)?;
    let cfg_path = Path::new(AURA_TRIGGER_CONFIG_PATH);
    sys.write_string(cfg_path, &format!("{json}\n"))?;
    sys.set_permissions_mode(cfg_path, 0o600)?;

    let pin_path = Path::new(TRIGGER_CERT_PIN_PATH);
    sys.write_string(pin_path, &format!("{}\n", cfg.cert_sha256))?;
    sys.set_permissions_mode(pin_path, 0o600)?;
    Ok(())
}

/// Configuration for module-free runtime installation into `/data/adb/aura/`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeInstallConfig {
    pub source_binary: PathBuf,
    pub source_trigger_template: Option<PathBuf>,
    pub source_bridge_dex: Option<PathBuf>,
    pub source_sources_json: Option<PathBuf>,
    pub source_aura_init: Option<PathBuf>,
    pub source_kmi_manifest: Option<PathBuf>,
    pub randomize_package: bool,
    pub label: String,
    pub self_heal: bool,
    /// Expert opt-in: bind trigger APK as a system app via `/data/adb/modules/aura` (default OFF).
    pub system_app: bool,
    pub write_guard_active: bool,
    pub context: ExecutionContext,
    pub current_euid: u32,
    pub version: String,
    pub now_epoch_s: u64,
}

impl Default for RuntimeInstallConfig {
    fn default() -> Self {
        Self {
            source_binary: PathBuf::from(AURA_RUNTIME_BIN),
            source_trigger_template: Some(PathBuf::from(AURA_RUNTIME_TRIGGER_TEMPLATE)),
            source_bridge_dex: None,
            source_sources_json: None,
            source_aura_init: None,
            source_kmi_manifest: None,
            randomize_package: true,
            label: "AURA".to_string(),
            self_heal: true,
            system_app: false,
            write_guard_active: false,
            context: ExecutionContext::BootedAndroid,
            current_euid: 0,
            version: env!("CARGO_PKG_VERSION").to_string(),
            now_epoch_s: 0,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeInstallReport {
    pub succeeded: bool,
    pub installed_binary: String,
    pub hooks_installed: Vec<String>,
    pub cli_symlinks: Vec<String>,
    pub trigger: Option<TriggerConfig>,
    pub legacy_cleaned: Vec<String>,
    pub system_app_module_created: bool,
    pub self_test: SelfTestReport,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UninstallReport {
    pub daemon_stopped: bool,
    pub uninstalled_packages: Vec<String>,
    pub removed_paths: Vec<String>,
}

/// Generates the POSIX `/data/adb/service.d/99-aura.sh` boot hook script.
pub fn render_service_d_hook_script() -> &'static str {
    "#!/system/bin/sh\n\
# AURA Module-Free Runtime Hook (/data/adb/service.d/99-aura.sh)\n\
AURA_DIR=\"/data/adb/aura\"\n\
AURA_BIN=\"$AURA_DIR/bin/aura\"\n\
[ -x \"$AURA_BIN\" ] || exit 0\n\
\n\
# Wait for boot completion before launching aurad & trigger self-heal\n\
i=0\n\
while [ \"$(getprop sys.boot_completed 2>/dev/null)\" != \"1\" ] && [ \"$i\" -lt 120 ]; do\n\
  sleep 1\n\
  i=$((i + 1))\n\
done\n\
\n\
\"$AURA_BIN\" boot-guard mark-booted >/dev/null 2>&1 || true\n\
\"$AURA_BIN\" trigger ensure >/dev/null 2>&1 || true\n\
\"$AURA_BIN\" daemon start --entry-stage post-fs-data >/dev/null 2>&1 &\n\
"
}

/// Generates the POSIX `/data/adb/ksu/late-load.d/99-aura.sh` KernelSU / Temp-Root hook script.
pub fn render_ksu_late_load_hook_script() -> &'static str {
    "#!/system/bin/sh\n\
# AURA KernelSU / Temp-Root Late-Load Hook (/data/adb/ksu/late-load.d/99-aura.sh)\n\
AURA_DIR=\"/data/adb/aura\"\n\
AURA_BIN=\"$AURA_DIR/bin/aura\"\n\
[ -x \"$AURA_BIN\" ] || exit 0\n\
\n\
\"$AURA_BIN\" trigger ensure >/dev/null 2>&1 || true\n\
\"$AURA_BIN\" daemon start --entry-stage late-load >/dev/null 2>&1 &\n\
"
}

fn sanitize_label(label: &str) -> String {
    let trimmed = label.trim();
    if trimmed.is_empty() {
        return "AURA".to_string();
    }
    let clean: String = trimmed
        .chars()
        .filter(|c| !c.is_control())
        .take(40)
        .collect();
    if clean.is_empty() {
        "AURA".to_string()
    } else {
        clean
    }
}

/// Installs an APK via `pm install -r`, falling back to streamed `cmd package install -r -S`
/// (required on Android 14–17 where `system_server` cannot open `/data/local/tmp` paths as root)
/// and HyperOS `--bypass-low-target-sdk-block`.
fn install_apk_with_hyperos_fallback(sys: &dyn SysEnv, apk_bytes: &[u8]) -> RootResult<()> {
    let staging_path = Path::new("/data/local/tmp/aura_trigger_install.apk");
    if let Some(parent) = staging_path.parent() {
        let _ = sys.create_dir_all(parent);
    }
    sys.write_bytes(staging_path, apk_bytes)?;
    let _ = sys.set_permissions_mode(staging_path, 0o644);

    let staging_str = staging_path.to_string_lossy().into_owned();
    let stream_cmd = format!(
        "cmd package install -r -S {} < {}",
        apk_bytes.len(),
        staging_str
    );
    let stream_bypass_cmd = format!(
        "cmd package install -r --bypass-low-target-sdk-block -S {} < {}",
        apk_bytes.len(),
        staging_str
    );
    let mut diag = Vec::new();

    let attempts: [(&str, Vec<&str>); 4] = [
        ("pm", vec!["install", "-r", &staging_str]),
        ("sh", vec!["-c", &stream_cmd]),
        ("sh", vec!["-c", &stream_bypass_cmd]),
        (
            "cmd",
            vec![
                "package",
                "install",
                "-r",
                "--bypass-low-target-sdk-block",
                &staging_str,
            ],
        ),
    ];

    let mut installed = Err(RootError::CommandFailed {
        cmd: "pm install -r / cmd package install".into(),
        status: 1,
        stderr: "no install attempts ran".into(),
    });
    let mut last_status = 1;
    for (bin, args) in attempts {
        match sys.run(bin, &args) {
            Ok(out) if out.success() => {
                installed = Ok(());
                break;
            }
            Ok(out) => {
                last_status = out.status;
                let msg = format!(
                    "{bin} {}: out='{}' err='{}'",
                    args.join(" "),
                    out.stdout.trim(),
                    out.stderr.trim()
                );
                diag.push(msg);
            }
            Err(err) => {
                diag.push(format!("{bin} err='{err}'"));
            }
        }
    }

    if installed.is_err() {
        installed = Err(RootError::CommandFailed {
            cmd: "pm install -r / cmd package install".into(),
            status: last_status,
            stderr: diag.join("; "),
        });
    }

    let _ = sys.remove_file(staging_path);
    installed
}

/// Uninstalls an Android package best-effort (user 0 and global fallback).
fn uninstall_package_best_effort(sys: &dyn SysEnv, pkg: &str) -> bool {
    if pkg.is_empty() {
        return false;
    }
    if let Ok(out) = sys.run("pm", &["uninstall", "--user", "0", pkg])
        && out.success()
    {
        return true;
    }
    if let Ok(out) = sys.run("pm", &["uninstall", pkg])
        && out.success()
    {
        return true;
    }
    false
}

/// Repacks, V2-signs, and installs the Zero-UI Stealth-Trigger APK, persisting `/data/adb/aura/trigger.json`.
pub fn provision_stealth_trigger(
    sys: &dyn SysEnv,
    template_apk_bytes: &[u8],
    randomize_package: bool,
    label: &str,
    self_heal: bool,
    system_app: bool,
) -> RootResult<TriggerConfig> {
    let package_name = if randomize_package {
        generate_random_package_name()
            .map_err(|e| RootError::Takeover(format!("stealth pkg rng failed: {e}")))?
    } else {
        "com.aura.trigger".to_string()
    };
    let socket_name = generate_random_socket_name()
        .map_err(|e| RootError::Takeover(format!("stealth socket rng failed: {e}")))?;
    let clean_label = sanitize_label(label);

    let req = RepackTriggerRequest {
        package_name: package_name.clone(),
        label: clean_label.clone(),
        socket_name: socket_name.clone(),
        signing_seed: None,
        cert_serial: None,
    };
    let repacked = repack_and_sign_trigger_apk(template_apk_bytes, &req)
        .map_err(|e| RootError::Takeover(format!("stealth trigger repack/sign failed: {e}")))?;

    if system_app {
        let mod_root = Path::new(AURA_MODULE_DIR);
        let sys_app_dir = mod_root.join("system/app/AuraTrigger");
        sys.create_dir_all(&sys_app_dir)?;
        let apk_dst = sys_app_dir.join("AuraTrigger.apk");
        sys.write_bytes(&apk_dst, &repacked.apk_bytes)?;
        sys.set_permissions_mode(&apk_dst, 0o644)?;
        let prop = format!(
            "id=aura\nname=AURA System Trigger Overlay\nversion=v{}\nversionCode=1\nauthor=DEV-ICE Software Technologies\ndescription=Optional system-app overlay for AURA Stealth Trigger\n",
            env!("CARGO_PKG_VERSION")
        );
        sys.write_string(&mod_root.join("module.prop"), &prop)?;
    }

    // Install into user space immediately so the launcher shortcut works without rebooting.
    install_apk_with_hyperos_fallback(sys, &repacked.apk_bytes)?;

    let cfg = TriggerConfig {
        package_name: repacked.package_name,
        cert_sha256: repacked.cert_sha256,
        socket_name: repacked.socket_name,
        label: repacked.label,
        self_heal,
        system_app,
    };
    save_trigger_config(sys, &cfg)?;
    Ok(cfg)
}

/// Checks whether the configured Stealth-Trigger APK is still installed; if `self_heal` is
/// enabled and it was uninstalled by the user or OS, re-provisions it automatically.
pub fn ensure_stealth_trigger(sys: &dyn SysEnv) -> RootResult<Option<TriggerConfig>> {
    let Some(existing) = load_trigger_config(sys) else {
        return Ok(None);
    };
    if !existing.self_heal {
        return Ok(Some(existing));
    }
    if resolve_apk_path(sys, &existing.package_name).is_some() {
        return Ok(Some(existing));
    }
    let tpl_path = Path::new(AURA_RUNTIME_TRIGGER_TEMPLATE);
    if !sys.is_file(tpl_path) {
        return Ok(Some(existing));
    }
    let tpl_bytes = sys.read_bytes(tpl_path)?;
    let healed = provision_stealth_trigger(
        sys,
        &tpl_bytes,
        true,
        &existing.label,
        existing.self_heal,
        existing.system_app,
    )?;
    Ok(Some(healed))
}

/// Re-randomizes the installed Stealth-Trigger APK (fresh `com.<rand8>.<rand6>` package,
/// fresh `@<rand12>` abstract socket, fresh ECDSA-P256 keypair), uninstalls the previous
/// package and legacy `dev.ice.aura.trigger`, persists `/data/adb/aura/trigger.json`, and
/// restarts `aurad` so the new abstract socket is immediately active.
pub fn re_randomize_trigger(
    sys: &dyn SysEnv,
    label_override: Option<&str>,
    daemon_ctrl: &dyn TakeoverDaemonControl,
) -> RootResult<TriggerConfig> {
    let previous = load_trigger_config(sys);
    let template_path = find_trigger_template_path(sys).ok_or_else(|| {
        RootError::NotFound(format!(
            "trigger APK template not found at {AURA_RUNTIME_TRIGGER_TEMPLATE}"
        ))
    })?;
    let template_bytes = sys.read_bytes(&template_path)?;

    let label = label_override
        .map(sanitize_label)
        .or_else(|| previous.as_ref().map(|p| p.label.clone()))
        .unwrap_or_else(|| "AURA".to_string());
    let self_heal = previous.as_ref().map(|p| p.self_heal).unwrap_or(true);
    let system_app = previous.as_ref().map(|p| p.system_app).unwrap_or(false);

    if let Some(prev) = &previous {
        let _ = uninstall_package_best_effort(sys, &prev.package_name);
    }
    let _ = uninstall_package_best_effort(sys, AURA_TRIGGER_PACKAGE);

    let new_cfg =
        provision_stealth_trigger(sys, &template_bytes, true, &label, self_heal, system_app)?;

    let runtime_bin = Path::new(AURA_RUNTIME_BIN);
    if sys.is_file(runtime_bin) {
        daemon_ctrl.restart_and_wait_daemon(sys, runtime_bin)?;
    }
    Ok(new_cfg)
}

/// Stages a Zero-UI `AuraTrigger.apk` template into `/data/adb/aura/assets/AuraTrigger.apk`
/// (`0644`), removes any previous randomized or legacy trigger package so there are zero
/// duplicate Launcher icons, repacks & V2-signs a fresh Stealth-Trigger APK, installs it via
/// `pm install -r` (with Android 14+/17 fallback), persists `trigger.json` + `trigger.cert.sha256`,
/// and optionally restarts `aurad` so the new abstract trigger socket is active immediately.
pub fn install_trigger_from_template(
    sys: &dyn SysEnv,
    template_override: Option<&Path>,
    randomize_package: bool,
    label: &str,
    self_heal: bool,
    system_app: bool,
    daemon_ctrl: Option<&dyn TakeoverDaemonControl>,
) -> RootResult<TriggerConfig> {
    let resolved_tpl = if let Some(explicit) = template_override {
        if !sys.is_file(explicit) {
            return Err(RootError::NotFound(format!(
                "trigger APK template not found at {}",
                explicit.display()
            )));
        }
        explicit.to_path_buf()
    } else {
        find_trigger_template_path(sys).ok_or_else(|| {
            RootError::NotFound(format!(
                "trigger APK template not found at {AURA_RUNTIME_TRIGGER_TEMPLATE} or /data/local/tmp/AuraTrigger.apk"
            ))
        })?
    };

    let template_bytes = sys.read_bytes(&resolved_tpl)?;
    sys.create_dir_all(Path::new(AURA_RUNTIME_DIR))?;
    let _ = sys.set_permissions_mode(Path::new(AURA_RUNTIME_DIR), 0o700);
    sys.create_dir_all(Path::new(AURA_RUNTIME_ASSETS_DIR))?;
    let _ = sys.set_permissions_mode(Path::new(AURA_RUNTIME_ASSETS_DIR), 0o700);

    let persisted_tpl = Path::new(AURA_RUNTIME_TRIGGER_TEMPLATE);
    if resolved_tpl != persisted_tpl {
        sys.write_bytes(persisted_tpl, &template_bytes)?;
        let _ = sys.set_permissions_mode(persisted_tpl, 0o644);
    }

    if let Some(prev) = load_trigger_config(sys) {
        let _ = uninstall_package_best_effort(sys, &prev.package_name);
    }
    let _ = uninstall_package_best_effort(sys, AURA_TRIGGER_PACKAGE);

    let cfg = provision_stealth_trigger(
        sys,
        &template_bytes,
        randomize_package,
        label,
        self_heal,
        system_app,
    )?;

    if let Some(ctrl) = daemon_ctrl {
        let runtime_bin = Path::new(AURA_RUNTIME_BIN);
        if sys.is_file(runtime_bin) {
            ctrl.restart_and_wait_daemon(sys, runtime_bin)?;
        }
    }
    Ok(cfg)
}

fn find_trigger_template_path(sys: &dyn SysEnv) -> Option<PathBuf> {
    for candidate in [
        AURA_RUNTIME_TRIGGER_TEMPLATE,
        "/data/local/tmp/AuraTrigger.apk",
        "/data/adb/modules/aura/aura-assets/AuraTrigger/AuraTrigger.apk",
        "/data/adb/modules/aura/system/app/AuraTrigger/AuraTrigger.apk",
    ] {
        let p = Path::new(candidate);
        if sys.is_file(p) {
            return Some(p.to_path_buf());
        }
    }
    None
}

/// Runs the 4-Gate Self-Test for the module-free `/data/adb/aura/` runtime.
pub fn run_runtime_self_test(
    sys: &dyn SysEnv,
    ctx: ExecutionContext,
    daemon_ctrl: &dyn TakeoverDaemonControl,
    auth: &TriggerAuthConfig,
) -> SelfTestReport {
    let g1 = check_runtime_gate_1_daemon(sys, daemon_ctrl);
    let g2 = check_runtime_gate_2_persistence(sys);
    let g3 = check_runtime_gate_3_socket_auth(sys, daemon_ctrl, auth);
    let g4 = check_runtime_gate_4_backend_rw(sys, ctx);

    let gates = vec![g1, g2, g3, g4];
    let passed = gates.iter().all(|g| g.passed);
    SelfTestReport { passed, gates }
}

fn check_runtime_gate_1_daemon(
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

fn check_runtime_gate_2_persistence(sys: &dyn SysEnv) -> GateResult {
    let bin = Path::new(AURA_RUNTIME_BIN);
    if !sys.is_file(bin) {
        return GateResult {
            gate: 2,
            name: "runtime_persistence".into(),
            passed: false,
            detail: format!("missing {AURA_RUNTIME_BIN}"),
        };
    }
    if let Ok(mode) = sys.get_permissions_mode(bin)
        && (mode & 0o777) != 0o755
    {
        return GateResult {
            gate: 2,
            name: "runtime_persistence".into(),
            passed: false,
            detail: format!("expected mode 0755 on {AURA_RUNTIME_BIN}, got {mode:04o}"),
        };
    }

    let hook = Path::new(AURA_SERVICE_D_HOOK);
    if !sys.is_file(hook) {
        return GateResult {
            gate: 2,
            name: "runtime_persistence".into(),
            passed: false,
            detail: format!("missing {AURA_SERVICE_D_HOOK}"),
        };
    }
    if let Ok(out) = sys.run("sh", &["-n", AURA_SERVICE_D_HOOK])
        && !out.success()
    {
        return GateResult {
            gate: 2,
            name: "runtime_persistence".into(),
            passed: false,
            detail: format!("sh -n {AURA_SERVICE_D_HOOK} failed: {}", out.stderr.trim()),
        };
    }

    let cfg_path = Path::new(AURA_TRIGGER_CONFIG_PATH);
    if sys.is_file(cfg_path)
        && let Ok(mode) = sys.get_permissions_mode(cfg_path)
        && (mode & 0o777) != 0o600
    {
        return GateResult {
            gate: 2,
            name: "runtime_persistence".into(),
            passed: false,
            detail: format!("expected mode 0600 on {AURA_TRIGGER_CONFIG_PATH}, got {mode:04o}"),
        };
    }

    GateResult {
        gate: 2,
        name: "runtime_persistence".into(),
        passed: true,
        detail: "verified /data/adb/aura/bin/aura (0755), 99-aura.sh hook, and trigger.json (0600)"
            .into(),
    }
}

fn check_runtime_gate_3_socket_auth(
    sys: &dyn SysEnv,
    daemon_ctrl: &dyn TakeoverDaemonControl,
    auth: &TriggerAuthConfig,
) -> GateResult {
    if let Err(err) = daemon_ctrl.verify_socket_auth(sys, auth) {
        return GateResult {
            gate: 3,
            name: "socket_auth".into(),
            passed: false,
            detail: format!("daemon socket auth failed: {err}"),
        };
    }

    // Policy invariant 1: unauthorized app UID must be rejected
    if authorize_peer(
        sys,
        PeerCredentials {
            pid: 99_999,
            uid: 10_999,
            gid: 10_999,
        },
        auth,
    )
    .is_ok()
    {
        return GateResult {
            gate: 3,
            name: "socket_auth".into(),
            passed: false,
            detail: "policy violation: unauthorized uid=10999 accepted".into(),
        };
    }

    // Policy invariant 2: Trigger role may ONLY call OpenGui
    if authorize_request(PeerRole::TriggerOpenGuiOnly, &IpcRequest::OpenGui).is_err()
        || authorize_request(PeerRole::TriggerOpenGuiOnly, &IpcRequest::UninstallAura).is_ok()
        || authorize_request(
            PeerRole::TriggerOpenGuiOnly,
            &IpcRequest::ReRandomizeTrigger { label: None },
        )
        .is_ok()
    {
        return GateResult {
            gate: 3,
            name: "socket_auth".into(),
            passed: false,
            detail: "policy violation: TriggerOpenGuiOnly opcode gating failed".into(),
        };
    }

    let Some(pin) = auth.pinned_cert_sha256.as_deref() else {
        return GateResult {
            gate: 3,
            name: "socket_auth".into(),
            passed: false,
            detail: "Stealth-Trigger certificate SHA-256 pin missing".into(),
        };
    };
    if pin.len() != 64 || !pin.chars().all(|c| c.is_ascii_hexdigit()) {
        return GateResult {
            gate: 3,
            name: "socket_auth".into(),
            passed: false,
            detail: "Stealth-Trigger certificate SHA-256 pin malformed".into(),
        };
    }

    if let Some(apk_path) = resolve_apk_path(sys, &auth.expected_package)
        && let Ok(apk_bytes) = sys.read_bytes(Path::new(&apk_path))
        && let Ok(actual_pin) = extract_apk_signing_cert_sha256(&apk_bytes)
        && actual_pin != pin.to_ascii_lowercase()
    {
        return GateResult {
            gate: 3,
            name: "socket_auth".into(),
            passed: false,
            detail: format!("installed trigger cert {actual_pin} != pinned {pin}"),
        };
    }

    GateResult {
        gate: 3,
        name: "socket_auth".into(),
        passed: true,
        detail: format!(
            "verified dynamic socket @{}, pkg {}, V2 cert pin & OpenGui-only guard",
            auth.socket_name, auth.expected_package
        ),
    }
}

fn check_runtime_gate_4_backend_rw(sys: &dyn SysEnv, ctx: ExecutionContext) -> GateResult {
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
    GateResult {
        gate: 4,
        name: "backend_rw".into(),
        passed: true,
        detail: format!(
            "backend {:?} verified ({} setting group(s), module-free runtime)",
            caps.variant,
            schema.groups.len()
        ),
    }
}

/// Installs AURA cleanly into `/data/adb/aura/` without creating a permanent `/data/adb/modules/aura`
/// entry (unless `cfg.system_app` was explicitly opted in on an unlocked bootloader).
pub fn install_module_free_runtime(
    sys: &dyn SysEnv,
    cfg: &RuntimeInstallConfig,
    daemon_ctrl: &dyn TakeoverDaemonControl,
) -> RootResult<RuntimeInstallReport> {
    if cfg.current_euid != 0 {
        return Err(RootError::PermissionDenied(format!(
            "AURA runtime install requires euid == 0 (current euid={})",
            cfg.current_euid
        )));
    }
    if cfg.system_app && cfg.write_guard_active {
        return Err(RootError::PermissionDenied(
            "LOCKED BL: System-App overlay is forbidden under LockedBootloaderGuard".into(),
        ));
    }
    if !sys.is_dir(Path::new("/data/adb")) {
        return Err(RootError::NotFound("/data/adb".into()));
    }
    if !sys.is_file(&cfg.source_binary) {
        return Err(RootError::NotFound(cfg.source_binary.display().to_string()));
    }

    // 1. Prepare /data/adb/aura directory hierarchy (0700)
    for dir in [
        AURA_RUNTIME_DIR,
        AURA_RUNTIME_BIN_DIR,
        AURA_RUNTIME_ASSETS_DIR,
    ] {
        sys.create_dir_all(Path::new(dir))?;
        let _ = sys.set_permissions_mode(Path::new(dir), 0o700);
    }

    // 2. Stage binary (`aura` & multi-call `su`), optional `aura-init`, `kmi-pool-manifest.json`,
    //    `AuraBridge.dex`, `sources.json`, and trigger template.
    let bin_bytes = sys.read_bytes(&cfg.source_binary)?;
    for dst_str in [AURA_RUNTIME_BIN, AURA_RUNTIME_SU_BIN] {
        let dst = Path::new(dst_str);
        let tmp_str = format!("{dst_str}.tmp");
        let tmp = Path::new(&tmp_str);
        if sys.write_bytes(tmp, &bin_bytes).is_ok()
            && sys.set_permissions_mode(tmp, 0o755).is_ok()
            && sys.rename_path(tmp, dst).is_ok()
        {
            continue;
        }
        sys.write_bytes(dst, &bin_bytes)?;
        sys.set_permissions_mode(dst, 0o755)?;
    }
    let bin_dst = Path::new(AURA_RUNTIME_BIN);

    if let Some(init_src) = &cfg.source_aura_init
        && sys.is_file(init_src)
    {
        let init_bytes = sys.read_bytes(init_src)?;
        let init_dst = Path::new(AURA_RUNTIME_INIT_BIN);
        sys.write_bytes(init_dst, &init_bytes)?;
        let _ = sys.set_permissions_mode(init_dst, 0o755);
    }

    if let Some(kmi_src) = &cfg.source_kmi_manifest
        && sys.is_file(kmi_src)
    {
        let kmi_bytes = sys.read_bytes(kmi_src)?;
        let kmi_dst = Path::new(AURA_RUNTIME_KMI_MANIFEST);
        sys.write_bytes(kmi_dst, &kmi_bytes)?;
        let _ = sys.set_permissions_mode(kmi_dst, 0o600);
    }

    if let Some(dex_src) = &cfg.source_bridge_dex
        && sys.is_file(dex_src)
    {
        let dex_bytes = sys.read_bytes(dex_src)?;
        let dex_dst = Path::new(AURA_RUNTIME_BRIDGE_DEX);
        sys.write_bytes(dex_dst, &dex_bytes)?;
        let _ = sys.set_permissions_mode(dex_dst, 0o644);
    }

    let sources_content = cfg
        .source_sources_json
        .as_deref()
        .and_then(|p| sys.read_to_string(p).ok())
        .unwrap_or_else(|| EMBEDDED_SOURCES_JSON.to_string());
    sys.write_string(Path::new(AURA_RUNTIME_SOURCES_PATH), &sources_content)?;
    let _ = sys.set_permissions_mode(Path::new(AURA_RUNTIME_SOURCES_PATH), 0o644);

    if !cfg.version.trim().is_empty() {
        let ver_path = Path::new(crate::updater::AURA_VERSION_PATH);
        sys.write_string(ver_path, &format!("{}\n", cfg.version.trim()))?;
        let _ = sys.set_permissions_mode(ver_path, 0o644);
    }

    let mut template_bytes: Option<Vec<u8>> = None;
    if let Some(tpl_src) = &cfg.source_trigger_template
        && sys.is_file(tpl_src)
    {
        let bytes = sys.read_bytes(tpl_src)?;
        let tpl_dst = Path::new(AURA_RUNTIME_TRIGGER_TEMPLATE);
        sys.write_bytes(tpl_dst, &bytes)?;
        let _ = sys.set_permissions_mode(tpl_dst, 0o644);
        template_bytes = Some(bytes);
    } else if sys.is_file(Path::new(AURA_RUNTIME_TRIGGER_TEMPLATE)) {
        template_bytes = sys
            .read_bytes(Path::new(AURA_RUNTIME_TRIGGER_TEMPLATE))
            .ok();
    }

    // 3. Install native autostart hooks (/data/adb/service.d/99-aura.sh + optional KSU late-load)
    let mut hooks_installed = Vec::new();
    sys.create_dir_all(Path::new(AURA_SERVICE_D_DIR))?;
    sys.write_string(
        Path::new(AURA_SERVICE_D_HOOK),
        render_service_d_hook_script(),
    )?;
    sys.set_permissions_mode(Path::new(AURA_SERVICE_D_HOOK), 0o755)?;
    hooks_installed.push(AURA_SERVICE_D_HOOK.to_string());

    if sys.is_dir(Path::new("/data/adb/ksu")) {
        sys.create_dir_all(Path::new(AURA_KSU_LATE_LOAD_DIR_PATH))?;
        sys.write_string(
            Path::new(AURA_KSU_LATE_LOAD_HOOK),
            render_ksu_late_load_hook_script(),
        )?;
        sys.set_permissions_mode(Path::new(AURA_KSU_LATE_LOAD_HOOK), 0o755)?;
        hooks_installed.push(AURA_KSU_LATE_LOAD_HOOK.to_string());
        if sys.is_file(Path::new(AURA_LEGACY_KSU_LATE_LOAD_HOOK)) {
            let _ = sys.remove_file(Path::new(AURA_LEGACY_KSU_LATE_LOAD_HOOK));
        }
    }

    // 4. Create CLI symlinks (no OverlayFS mount needed)
    let mut cli_symlinks = Vec::new();
    for dir in AURA_CLI_SYMLINK_DIRS {
        if sys.is_dir(Path::new(dir)) {
            let link_path = format!("{dir}/aura");
            if let Ok(out) = sys.run("ln", &["-sf", AURA_RUNTIME_BIN, &link_path])
                && out.success()
            {
                cli_symlinks.push(link_path);
            }
        }
    }

    // 5. Clean up legacy dev.ice.aura.trigger and legacy modules
    let mut legacy_cleaned = Vec::new();
    if let Some(prev) = load_trigger_config(sys)
        && uninstall_package_best_effort(sys, &prev.package_name)
    {
        legacy_cleaned.push(prev.package_name);
    }
    if uninstall_package_best_effort(sys, AURA_TRIGGER_PACKAGE) {
        legacy_cleaned.push(AURA_TRIGGER_PACKAGE.to_string());
    }
    if sys.is_dir(Path::new(LEGACY_AURA_MODULE_DIR)) {
        let _ = sys.remove_dir_all(Path::new(LEGACY_AURA_MODULE_DIR));
        legacy_cleaned.push(LEGACY_AURA_MODULE_DIR.to_string());
    }
    if !cfg.system_app && sys.is_dir(Path::new(AURA_MODULE_DIR)) {
        let _ = sys.remove_dir_all(Path::new(AURA_MODULE_DIR));
        legacy_cleaned.push(AURA_MODULE_DIR.to_string());
    }

    // 6. Provision randomized Stealth-Trigger APK (when in BootedAndroid & template available)
    let trigger = if let Some(tpl) = template_bytes {
        if cfg.context == ExecutionContext::BootedAndroid {
            Some(provision_stealth_trigger(
                sys,
                &tpl,
                cfg.randomize_package,
                &cfg.label,
                cfg.self_heal,
                cfg.system_app,
            )?)
        } else {
            None
        }
    } else {
        None
    };

    // 7. Start / reload aurad with the new runtime binary & trigger.json
    if cfg.context == ExecutionContext::BootedAndroid {
        daemon_ctrl.restart_and_wait_daemon(sys, bin_dst)?;
    }

    let auth = trigger
        .as_ref()
        .map(TriggerConfig::to_auth_config)
        .unwrap_or_else(|| TriggerAuthConfig::load_from_sys(sys, None));
    let self_test = if cfg.context == ExecutionContext::BootedAndroid {
        run_runtime_self_test(sys, cfg.context, daemon_ctrl, &auth)
    } else {
        SelfTestReport {
            passed: true,
            gates: vec![check_runtime_gate_2_persistence(sys)],
        }
    };

    Ok(RuntimeInstallReport {
        succeeded: self_test.passed,
        installed_binary: AURA_RUNTIME_BIN.to_string(),
        hooks_installed,
        cli_symlinks,
        trigger,
        legacy_cleaned,
        system_app_module_created: cfg.system_app,
        self_test,
    })
}

/// Completely removes AURA from the device: stops `aurad`, uninstalls the randomized
/// Stealth-Trigger APK (and any legacy `dev.ice.aura.trigger`), deletes all `99-aura.sh`
/// hooks, CLI symlinks, legacy module directories, and `/data/adb/aura/`.
pub fn uninstall_aura_completely(sys: &dyn SysEnv) -> RootResult<UninstallReport> {
    let mut removed_paths = Vec::new();
    let mut uninstalled_packages = Vec::new();
    let mut daemon_stopped = false;

    // 1. Read trigger.json before deleting /data/adb/aura/
    let trigger_cfg = load_trigger_config(sys);

    // 2. Stop running aurad (best-effort via PID file)
    if let Ok(raw_pid) = sys.read_to_string(Path::new(AURAD_PID_PATH)) {
        let pid_str = raw_pid.trim();
        if !pid_str.is_empty()
            && pid_str.chars().all(|c| c.is_ascii_digit())
            && let Ok(out) = sys.run("kill", &["-TERM", pid_str])
            && out.success()
        {
            daemon_stopped = true;
        }
    }

    // 3. Uninstall randomized Stealth-Trigger APK + legacy dev.ice.aura.trigger
    if let Some(cfg) = trigger_cfg
        && uninstall_package_best_effort(sys, &cfg.package_name)
    {
        uninstalled_packages.push(cfg.package_name);
    }
    if uninstall_package_best_effort(sys, AURA_TRIGGER_PACKAGE) {
        uninstalled_packages.push(AURA_TRIGGER_PACKAGE.to_string());
    }

    // 4. Remove boot hooks
    for hook in [
        AURA_SERVICE_D_HOOK,
        AURA_KSU_LATE_LOAD_HOOK,
        AURA_LEGACY_KSU_LATE_LOAD_HOOK,
    ] {
        let p = Path::new(hook);
        if sys.is_file(p) {
            let _ = sys.remove_file(p);
            removed_paths.push(hook.to_string());
        }
    }

    // 5. Remove CLI symlinks
    for dir in AURA_CLI_SYMLINK_DIRS {
        let link = format!("{dir}/aura");
        let p = Path::new(&link);
        if sys.exists(p) {
            let _ = sys.remove_file(p);
            removed_paths.push(link);
        }
    }

    // 6. Remove legacy or expert module directories
    for mod_dir in [AURA_MODULE_DIR, LEGACY_AURA_MODULE_DIR] {
        let p = Path::new(mod_dir);
        if sys.is_dir(p) {
            let _ = sys.remove_dir_all(p);
            removed_paths.push(mod_dir.to_string());
        }
    }

    // 7. Remove /data/adb/aura/
    let aura_dir = Path::new(AURAD_DIR);
    if sys.is_dir(aura_dir) {
        sys.remove_dir_all(aura_dir)?;
        removed_paths.push(AURAD_DIR.to_string());
    }

    Ok(UninstallReport {
        daemon_stopped,
        uninstalled_packages,
        removed_paths,
    })
}

#[cfg(test)]
mod tests {
    use std::io::{Cursor, Write};
    use std::sync::atomic::{AtomicUsize, Ordering};

    use aura_pkg::{TEMPLATE_TRIGGER_LABEL, TEMPLATE_TRIGGER_PACKAGE, TEMPLATE_TRIGGER_SOCKET};
    use zip::write::SimpleFileOptions;
    use zip::{CompressionMethod, ZipWriter};

    use super::*;
    use crate::sys::{CommandOutput, FsOps, MockSys};

    struct MockDaemonCtrl {
        restarts: AtomicUsize,
    }

    impl MockDaemonCtrl {
        fn new() -> Self {
            Self {
                restarts: AtomicUsize::new(0),
            }
        }
    }

    impl TakeoverDaemonControl for MockDaemonCtrl {
        fn restart_and_wait_daemon(
            &self,
            _sys: &dyn SysEnv,
            _binary_path: &Path,
        ) -> RootResult<()> {
            self.restarts.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }

        fn ping_daemon_euid(&self, _sys: &dyn SysEnv) -> RootResult<u32> {
            Ok(0)
        }

        fn verify_socket_auth(
            &self,
            _sys: &dyn SysEnv,
            auth: &TriggerAuthConfig,
        ) -> RootResult<()> {
            if auth.pinned_cert_sha256.is_some() && !auth.socket_name.is_empty() {
                Ok(())
            } else {
                Err(RootError::PermissionDenied("missing pin/socket".into()))
            }
        }
    }

    fn build_minimal_utf8_axml(strings: &[&str]) -> Vec<u8> {
        let mut string_data = Vec::new();
        let mut offsets = Vec::new();
        for s in strings {
            offsets.push(string_data.len() as u32);
            let bytes = s.as_bytes();
            string_data.push(s.chars().count() as u8);
            string_data.push(bytes.len() as u8);
            string_data.extend_from_slice(bytes);
            string_data.push(0);
        }
        while string_data.len() % 4 != 0 {
            string_data.push(0);
        }
        let header_size = 28u32;
        let strings_start = header_size + (strings.len() as u32) * 4;
        let pool_size = strings_start + string_data.len() as u32;

        let mut pool = Vec::new();
        pool.extend_from_slice(&0x0001u16.to_le_bytes());
        pool.extend_from_slice(&(header_size as u16).to_le_bytes());
        pool.extend_from_slice(&pool_size.to_le_bytes());
        pool.extend_from_slice(&(strings.len() as u32).to_le_bytes());
        pool.extend_from_slice(&0u32.to_le_bytes());
        pool.extend_from_slice(&(1u32 << 8).to_le_bytes()); // UTF8_FLAG
        pool.extend_from_slice(&strings_start.to_le_bytes());
        pool.extend_from_slice(&0u32.to_le_bytes());
        for off in offsets {
            pool.extend_from_slice(&off.to_le_bytes());
        }
        pool.extend_from_slice(&string_data);

        let total_size = 8 + pool.len() as u32;
        let mut axml = Vec::new();
        axml.extend_from_slice(&0x0003u16.to_le_bytes());
        axml.extend_from_slice(&8u16.to_le_bytes());
        axml.extend_from_slice(&total_size.to_le_bytes());
        axml.extend_from_slice(&pool);
        axml
    }

    fn build_template_trigger_apk() -> Vec<u8> {
        let axml = build_minimal_utf8_axml(&[
            "manifest",
            TEMPLATE_TRIGGER_PACKAGE,
            TEMPLATE_TRIGGER_LABEL,
            TEMPLATE_TRIGGER_SOCKET,
            "a.a.A",
        ]);
        let mut cursor = Cursor::new(Vec::new());
        {
            let mut w = ZipWriter::new(&mut cursor);
            let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
            w.start_file("AndroidManifest.xml", opts).unwrap();
            w.write_all(&axml).unwrap();
            w.start_file("classes.dex", opts).unwrap();
            w.write_all(b"dex\n039\0").unwrap();
            w.finish().unwrap();
        }
        cursor.into_inner()
    }

    #[test]
    fn module_free_install_provisions_randomized_trigger_hooks_symlinks_and_uninstalls_cleanly() {
        let tpl = build_template_trigger_apk();
        let sys = MockSys::new()
            .with_dir("/data/adb")
            .with_dir("/data/adb/ksu")
            .with_dir("/data/adb/ksu/bin")
            .with_dir("/data/adb/modules/aura")
            .with_dir("/data/adb/modules/dev.ice.aura")
            .with_file("/tmp/aura-arm64", b"\x7fELF_AURA_BIN".as_slice())
            .with_file("/tmp/AuraTrigger.apk", tpl)
            .with_command("magisk", &["-v"], CommandOutput::ok("28.1:MAGISK"))
            .with_command("magisk", &["-V"], CommandOutput::ok("28100"))
            .with_command("sh", &["-n", AURA_SERVICE_D_HOOK], CommandOutput::ok(""))
            .with_command(
                "ln",
                &["-sf", AURA_RUNTIME_BIN, "/data/adb/ksu/bin/aura"],
                CommandOutput::ok(""),
            )
            .with_command(
                "pm",
                &["install", "-r", "/data/local/tmp/aura_trigger_install.apk"],
                CommandOutput::ok("Success\n"),
            )
            .with_command(
                "pm",
                &["uninstall", "--user", "0", AURA_TRIGGER_PACKAGE],
                CommandOutput::ok("Success\n"),
            );

        let daemon = MockDaemonCtrl::new();
        let cfg = RuntimeInstallConfig {
            source_binary: PathBuf::from("/tmp/aura-arm64"),
            source_trigger_template: Some(PathBuf::from("/tmp/AuraTrigger.apk")),
            label: "System Service".into(),
            randomize_package: true,
            self_heal: true,
            system_app: false,
            write_guard_active: false,
            ..RuntimeInstallConfig::default()
        };

        let report = install_module_free_runtime(&sys, &cfg, &daemon).unwrap();
        assert!(report.succeeded, "self-test failed: {:?}", report.self_test);
        assert_eq!(daemon.restarts.load(Ordering::SeqCst), 1);
        assert!(sys.is_file(Path::new(AURA_RUNTIME_BIN)));
        assert!(sys.is_file(Path::new(AURA_SERVICE_D_HOOK)));
        assert!(sys.is_file(Path::new(AURA_KSU_LATE_LOAD_HOOK)));
        // Module-free: legacy /data/adb/modules/aura removed!
        assert!(!sys.is_dir(Path::new(AURA_MODULE_DIR)));
        assert!(!sys.is_dir(Path::new(LEGACY_AURA_MODULE_DIR)));
        assert_eq!(report.cli_symlinks, vec!["/data/adb/ksu/bin/aura"]);

        let trig = report.trigger.expect("trigger provisioned");
        assert!(trig.package_name.starts_with("com."));
        assert_ne!(trig.package_name, AURA_TRIGGER_PACKAGE);
        assert_eq!(trig.label, "System Service");
        assert_eq!(trig.socket_name.len(), 12);
        assert_eq!(trig.cert_sha256.len(), 64);
        assert_eq!(
            sys.get_permissions_mode(Path::new(AURA_TRIGGER_CONFIG_PATH))
                .unwrap(),
            0o600
        );

        // TriggerAuthConfig automatically loads randomized trigger.json
        let auth = TriggerAuthConfig::load_from_sys(&sys, None);
        assert_eq!(auth.expected_package, trig.package_name);
        assert_eq!(auth.socket_name, trig.socket_name);
        assert_eq!(
            auth.pinned_cert_sha256.as_deref(),
            Some(trig.cert_sha256.as_str())
        );

        // Re-randomize generates fresh package + socket + cert
        let sys = sys.with_command(
            "pm",
            &["uninstall", "--user", "0", &trig.package_name],
            CommandOutput::ok("Success\n"),
        );
        let trig2 = re_randomize_trigger(&sys, Some("Device Health"), &daemon).unwrap();
        assert_ne!(trig2.package_name, trig.package_name);
        assert_ne!(trig2.socket_name, trig.socket_name);
        assert_ne!(trig2.cert_sha256, trig.cert_sha256);
        assert_eq!(trig2.label, "Device Health");

        // Full uninstall removes /data/adb/aura/, hooks, symlinks, and trigger APK
        let sys = sys
            .with_file(AURAD_PID_PATH, "4242\n")
            .with_file("/data/adb/ksu/bin/aura", "symlink")
            .with_command("kill", &["-TERM", "4242"], CommandOutput::ok(""))
            .with_command(
                "pm",
                &["uninstall", "--user", "0", &trig2.package_name],
                CommandOutput::ok("Success\n"),
            );
        let uninst = uninstall_aura_completely(&sys).unwrap();
        assert!(uninst.daemon_stopped);
        assert!(uninst.uninstalled_packages.contains(&trig2.package_name));
        assert!(!sys.is_dir(Path::new(AURA_RUNTIME_DIR)));
        assert!(!sys.is_file(Path::new(AURA_SERVICE_D_HOOK)));
        assert!(!sys.is_file(Path::new(AURA_KSU_LATE_LOAD_HOOK)));
    }

    #[test]
    fn install_trigger_from_template_stages_replaces_old_and_restarts_daemon() {
        let tpl = build_template_trigger_apk();
        let old_cfg = TriggerConfig {
            package_name: "com.old00001.abc123".into(),
            cert_sha256: "aa".repeat(32),
            socket_name: "oldsocket123".into(),
            label: "Old".into(),
            self_heal: true,
            system_app: false,
        };
        let sys = MockSys::new()
            .with_dir("/data/adb")
            .with_dir(AURA_RUNTIME_DIR)
            .with_file(AURA_RUNTIME_BIN, b"\x7fELF_AURA_BIN".as_slice())
            .with_file("/data/local/tmp/AuraTrigger.apk", tpl)
            .with_file(
                AURA_TRIGGER_CONFIG_PATH,
                serde_json::to_string(&old_cfg).unwrap(),
            )
            .with_command(
                "pm",
                &["uninstall", "--user", "0", "com.old00001.abc123"],
                CommandOutput::ok("Success\n"),
            )
            .with_command(
                "pm",
                &["uninstall", "--user", "0", AURA_TRIGGER_PACKAGE],
                CommandOutput::ok("Success\n"),
            )
            .with_command(
                "pm",
                &["install", "-r", "/data/local/tmp/aura_trigger_install.apk"],
                CommandOutput::ok("Success\n"),
            );

        let daemon = MockDaemonCtrl::new();
        let cfg =
            install_trigger_from_template(&sys, None, true, "AURA", true, false, Some(&daemon))
                .unwrap();

        assert_eq!(daemon.restarts.load(Ordering::SeqCst), 1);
        assert!(sys.is_file(Path::new(AURA_RUNTIME_TRIGGER_TEMPLATE)));
        assert!(cfg.package_name.starts_with("com."));
        assert_ne!(cfg.package_name, "com.old00001.abc123");
        assert_ne!(cfg.socket_name, "oldsocket123");
        assert_eq!(cfg.label, "AURA");
        assert_eq!(cfg.cert_sha256.len(), 64);
        assert_eq!(
            sys.get_permissions_mode(Path::new(AURA_TRIGGER_CONFIG_PATH))
                .unwrap(),
            0o600
        );
        assert_eq!(
            sys.get_permissions_mode(Path::new(TRIGGER_CERT_PIN_PATH))
                .unwrap(),
            0o600
        );
        let loaded = load_trigger_config(&sys).unwrap();
        assert_eq!(loaded, cfg);
    }

    #[test]
    fn install_apk_falls_back_to_streamed_cmd_package_install() {
        let apk = b"PK\x03\x04dummy-apk-payload";
        let stream_cmd = format!(
            "cmd package install -r -S {} < /data/local/tmp/aura_trigger_install.apk",
            apk.len()
        );
        let sys = MockSys::new()
            .with_dir("/data/local/tmp")
            .with_command(
                "pm",
                &["install", "-r", "/data/local/tmp/aura_trigger_install.apk"],
                CommandOutput::err(2, "Can't open file"),
            )
            .with_command("sh", &["-c", &stream_cmd], CommandOutput::ok("Success\n"));

        install_apk_with_hyperos_fallback(&sys, apk).unwrap();
        assert!(!sys.is_file(Path::new("/data/local/tmp/aura_trigger_install.apk")));
    }

    #[test]
    fn locked_bootloader_forbids_system_app_overlay() {
        let sys = MockSys::new()
            .with_dir("/data/adb")
            .with_file("/tmp/aura-arm64", b"\x7fELF".as_slice());
        let daemon = MockDaemonCtrl::new();
        let cfg = RuntimeInstallConfig {
            source_binary: PathBuf::from("/tmp/aura-arm64"),
            system_app: true,
            write_guard_active: true,
            ..RuntimeInstallConfig::default()
        };
        let err = install_module_free_runtime(&sys, &cfg, &daemon).unwrap_err();
        assert!(err.to_string().contains("LOCKED BL"));
    }
}
