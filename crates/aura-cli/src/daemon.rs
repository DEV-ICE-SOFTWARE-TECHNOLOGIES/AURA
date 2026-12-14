//! `aurad` — Privileged (`uid=0`) AURA Unix-domain socket daemon with Zero-Trust
//! `SO_PEERCRED` + APK certificate SHA-256 pinning and debounced SurfaceControl launcher.

use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use aura_core::ExecutionContext;
use aura_platform::telemetry::collect_telemetry;
use aura_root::{
    AURA_MODULE_DIR, AURAD_PID_PATH, AURAD_SOCKET_PATH, AURAD_STATE_PATH, BootPatchArtifacts,
    BootPatchRequest, IpcRequest, IpcResponse, ModuleInstallOptions, PeerCredentials, PeerRole,
    SysEnv, TakeoverConfig, TakeoverDaemonControl, TakeoverState, TriggerAuthConfig,
    authorize_peer, authorize_request, boot_guard, detect_legacy_managers, inspect_boot_target,
    modules, patch_boot_image, probe_backend, run_self_test, run_takeover,
};

#[cfg(unix)]
use crate::ipc_client::IpcClient;

#[cfg(unix)]
pub trait GuiLauncher: Send + Sync {
    fn launch_surface_control_gui(&self) -> Result<(), String>;
}

#[cfg(not(unix))]
#[allow(dead_code)]
pub trait GuiLauncher: Send + Sync {
    fn launch_surface_control_gui(&self) -> Result<(), String>;
}

#[allow(dead_code)]
#[derive(Debug, Default)]
pub struct DefaultGuiLauncher;

impl GuiLauncher for DefaultGuiLauncher {
    #[cfg(target_os = "linux")]
    fn launch_surface_control_gui(&self) -> Result<(), String> {
        use std::process::{Command, Stdio};

        let bin = std::env::current_exe()
            .unwrap_or_else(|_| PathBuf::from(format!("{AURA_MODULE_DIR}/system/bin/aura")));

        let mut cmd = Command::new(&bin);
        cmd.args(["run", "--theme", "g100", "--backend", "android"])
            .env_remove("LD_PRELOAD")
            .env_remove("LD_LIBRARY_PATH")
            .env_remove("CLASSPATH")
            .env_remove("ASH_STANDALONE")
            .env(
                "PATH",
                "/system/bin:/system/xbin:/vendor/bin:/data/adb/ksu/bin:/data/adb/magisk:/data/adb/ap/bin",
            )
            .env("ANDROID_ROOT", "/system")
            .env("ANDROID_DATA", "/data")
            .stdin(Stdio::null());

        if let Ok(log) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open("/data/adb/aura/gui.log")
            && let Ok(log_err) = log.try_clone()
        {
            cmd.stdout(Stdio::from(log)).stderr(Stdio::from(log_err));
        } else {
            cmd.stdout(Stdio::null()).stderr(Stdio::null());
        }

        cmd.spawn().map_err(|e| {
            format!(
                "failed to spawn SurfaceControl GUI `{}`: {e}",
                bin.display()
            )
        })?;
        Ok(())
    }

    #[cfg(not(target_os = "linux"))]
    fn launch_surface_control_gui(&self) -> Result<(), String> {
        Err("SurfaceControl GUI requires Linux/Android hardware".into())
    }
}

#[cfg_attr(not(unix), allow(dead_code))]
pub struct LiveDaemonControl {
    pub socket_path: PathBuf,
    pub pid_path: PathBuf,
    pub trigger_cert_pin: Option<String>,
}

impl Default for LiveDaemonControl {
    fn default() -> Self {
        Self {
            socket_path: PathBuf::from(AURAD_SOCKET_PATH),
            pid_path: PathBuf::from(AURAD_PID_PATH),
            trigger_cert_pin: None,
        }
    }
}

impl LiveDaemonControl {
    pub fn new(socket_path: impl AsRef<Path>) -> Self {
        Self {
            socket_path: socket_path.as_ref().to_path_buf(),
            pid_path: PathBuf::from(AURAD_PID_PATH),
            trigger_cert_pin: None,
        }
    }
}

impl TakeoverDaemonControl for LiveDaemonControl {
    #[cfg(unix)]
    fn restart_and_wait_daemon(
        &self,
        sys: &dyn SysEnv,
        binary_path: &Path,
    ) -> aura_root::RootResult<()> {
        use std::process::{Command, Stdio};

        if let Ok(raw_pid) = sys.read_to_string(&self.pid_path)
            && let Ok(old_pid) = raw_pid.trim().parse::<i32>()
            && old_pid > 1
        {
            unsafe {
                libc::kill(old_pid, libc::SIGTERM);
            }
            std::thread::sleep(Duration::from_millis(200));
        }

        let _ = sys.remove_file(&self.socket_path);

        let mut cmd = Command::new(binary_path);
        let cur_path = std::env::var("PATH").unwrap_or_default();
        let merged_path = if cur_path.is_empty() {
            "/system/bin:/system/xbin:/vendor/bin".to_string()
        } else {
            format!("/system/bin:/system/xbin:/vendor/bin:{cur_path}")
        };
        cmd.arg("daemon")
            .arg("--socket")
            .arg(&self.socket_path)
            .env_remove("LD_PRELOAD")
            .env_remove("LD_LIBRARY_PATH")
            .env_remove("CLASSPATH")
            .env_remove("ASH_STANDALONE")
            .env("ANDROID_ROOT", "/system")
            .env("ANDROID_DATA", "/data")
            .env("PATH", merged_path)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        if let Some(pin) = &self.trigger_cert_pin {
            cmd.arg("--trigger-cert-sha256").arg(pin);
        }
        cmd.spawn().map_err(|e| {
            aura_root::RootError::Takeover(format!(
                "failed to spawn `{}` daemon: {e}",
                binary_path.display()
            ))
        })?;

        let client = IpcClient::new(&self.socket_path).with_timeout(Duration::from_millis(500));
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if let Ok(IpcResponse::Ok { .. }) = client.ping() {
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(50));
        }

        Err(aura_root::RootError::Takeover(format!(
            "timed out waiting for aurad socket `{}`",
            self.socket_path.display()
        )))
    }

    #[cfg(not(unix))]
    fn restart_and_wait_daemon(
        &self,
        _sys: &dyn SysEnv,
        _binary_path: &Path,
    ) -> aura_root::RootResult<()> {
        Err(aura_root::RootError::Takeover(
            "aurad daemon lifecycle requires Linux/Android".into(),
        ))
    }

    #[cfg(unix)]
    fn ping_daemon_euid(&self, _sys: &dyn SysEnv) -> aura_root::RootResult<u32> {
        let client = IpcClient::new(&self.socket_path);
        match client.ping() {
            Ok(IpcResponse::Ok { data }) => data
                .get("euid")
                .and_then(|v| v.as_u64())
                .and_then(|v| u32::try_from(v).ok())
                .ok_or_else(|| aura_root::RootError::Ipc("Ping response missing `euid`".into())),
            Ok(IpcResponse::Err { code, message, .. }) => {
                Err(aura_root::RootError::Ipc(format!("{code}: {message}")))
            }
            Err(err) => Err(aura_root::RootError::Ipc(err)),
        }
    }

    #[cfg(not(unix))]
    fn ping_daemon_euid(&self, _sys: &dyn SysEnv) -> aura_root::RootResult<u32> {
        Err(aura_root::RootError::Ipc(
            "aurad Ping requires Linux/Android".into(),
        ))
    }

    #[cfg(unix)]
    fn verify_socket_auth(
        &self,
        _sys: &dyn SysEnv,
        auth: &TriggerAuthConfig,
    ) -> aura_root::RootResult<()> {
        if auth.pinned_cert_sha256.is_none() {
            return Err(aura_root::RootError::PermissionDenied(
                "AuraTrigger certificate pin missing".into(),
            ));
        }
        let client = IpcClient::new(&self.socket_path);
        match client.ping() {
            Ok(IpcResponse::Ok { .. }) => Ok(()),
            Ok(IpcResponse::Err { code, message, .. }) => Err(
                aura_root::RootError::PermissionDenied(format!("{code}: {message}")),
            ),
            Err(err) => Err(aura_root::RootError::Ipc(err)),
        }
    }

    #[cfg(not(unix))]
    fn verify_socket_auth(
        &self,
        _sys: &dyn SysEnv,
        _auth: &TriggerAuthConfig,
    ) -> aura_root::RootResult<()> {
        Err(aura_root::RootError::Ipc(
            "aurad socket auth check requires Linux/Android".into(),
        ))
    }
}

#[cfg_attr(not(unix), allow(dead_code))]
pub struct DaemonState {
    pub started_at: Instant,
    pub euid: u32,
    pub socket_path: PathBuf,
    pub context: ExecutionContext,
    pub auth_config: TriggerAuthConfig,
    pub gui_launcher: Box<dyn GuiLauncher>,
    last_gui_launch: Mutex<Option<Instant>>,
    pub gui_debounce: Duration,
}

#[cfg_attr(not(unix), allow(dead_code))]
impl DaemonState {
    pub fn new(
        euid: u32,
        socket_path: PathBuf,
        context: ExecutionContext,
        auth_config: TriggerAuthConfig,
        gui_launcher: Box<dyn GuiLauncher>,
    ) -> Self {
        Self {
            started_at: Instant::now(),
            euid,
            socket_path,
            context,
            auth_config,
            gui_launcher,
            last_gui_launch: Mutex::new(None),
            gui_debounce: Duration::from_secs(2),
        }
    }

    pub fn authenticate(
        &self,
        sys: &dyn SysEnv,
        creds: PeerCredentials,
    ) -> Result<PeerRole, String> {
        match authorize_peer(sys, creds, &self.auth_config) {
            Ok(role) => Ok(role),
            Err(err) => {
                eprintln!(
                    "[aurad][audit] rejected connection pid={} uid={} gid={}: {err}",
                    creds.pid, creds.uid, creds.gid
                );
                Err(err.to_string())
            }
        }
    }

    pub fn handle_request(&self, sys: &dyn SysEnv, role: PeerRole, req: IpcRequest) -> IpcResponse {
        if let Err(err) = authorize_request(role, &req) {
            eprintln!("[aurad][audit] denied opcode for {:?}: {err}", role);
            return IpcResponse::err("EACCES", err.to_string(), false);
        }

        match req {
            IpcRequest::OpenGui => self.handle_open_gui(),
            IpcRequest::Ping => IpcResponse::ok(serde_json::json!({
                "pong": true,
                "euid": self.euid,
                "uptime_s": self.started_at.elapsed().as_secs(),
                "protocol_version": aura_root::IPC_PROTOCOL_VERSION,
            })),
            IpcRequest::GetStatus => {
                let backend = probe_backend(sys, self.context);
                let boot_guard = boot_guard::read_boot_guard_status(sys).ok();
                let takeover_state = sys
                    .read_to_string(Path::new(AURAD_STATE_PATH))
                    .ok()
                    .and_then(|s| serde_json::from_str::<TakeoverState>(&s).ok());
                IpcResponse::ok(serde_json::json!({
                    "euid": self.euid,
                    "uptime_s": self.started_at.elapsed().as_secs(),
                    "socket": self.socket_path.display().to_string(),
                    "capabilities": backend.capabilities(),
                    "boot_guard": boot_guard,
                    "takeover_state": takeover_state,
                }))
            }
            IpcRequest::GetTelemetry => match IpcResponse::ok_serialize(&collect_telemetry(120)) {
                Ok(resp) => resp,
                Err(err) => IpcResponse::err("SERIALIZE", err.to_string(), true),
            },
            IpcRequest::GetSettingsSchema { context } => {
                let backend = probe_backend(sys, context);
                match backend.settings_schema(sys, context) {
                    Ok(schema) => match IpcResponse::ok_serialize(&schema) {
                        Ok(r) => r,
                        Err(e) => IpcResponse::err("SERIALIZE", e.to_string(), true),
                    },
                    Err(err) => IpcResponse::err("SCHEMA_ERROR", err.to_string(), true),
                }
            }
            IpcRequest::ApplySetting { key, value } => {
                let backend = probe_backend(sys, self.context);
                match backend.apply_setting(sys, self.context, &key, value) {
                    Ok(res) => match IpcResponse::ok_serialize(&res) {
                        Ok(r) => r,
                        Err(e) => IpcResponse::err("SERIALIZE", e.to_string(), true),
                    },
                    Err(err) => IpcResponse::err("APPLY_ERROR", err.to_string(), true),
                }
            }
            IpcRequest::ListModules => match modules::list_modules(sys) {
                Ok(list) => match IpcResponse::ok_serialize(&list) {
                    Ok(r) => r,
                    Err(e) => IpcResponse::err("SERIALIZE", e.to_string(), true),
                },
                Err(err) => IpcResponse::err("MODULES_ERROR", err.to_string(), true),
            },
            IpcRequest::SetModuleEnabled { id, enabled } => {
                match modules::set_module_enabled(sys, &id, enabled) {
                    Ok(()) => IpcResponse::ok(serde_json::json!({ "id": id, "enabled": enabled })),
                    Err(err) => IpcResponse::err("MODULES_ERROR", err.to_string(), true),
                }
            }
            IpcRequest::SetModuleRemove { id, pending_remove } => {
                match modules::set_module_remove(sys, &id, pending_remove) {
                    Ok(()) => IpcResponse::ok(
                        serde_json::json!({ "id": id, "pending_remove": pending_remove }),
                    ),
                    Err(err) => IpcResponse::err("MODULES_ERROR", err.to_string(), true),
                }
            }
            IpcRequest::InstallModuleZip {
                zip_path,
                expected_sha256,
                ed25519_pubkey,
                ed25519_sig,
                selected_props,
                selected_dirs,
            } => {
                let opts = ModuleInstallOptions {
                    expected_sha256,
                    ed25519_pubkey,
                    ed25519_sig,
                    selected_props,
                    selected_dirs,
                };
                match modules::install_module_zip(sys, Path::new(&zip_path), &opts) {
                    Ok((id, sha256)) => {
                        IpcResponse::ok(serde_json::json!({ "id": id, "sha256": sha256 }))
                    }
                    Err(err) => IpcResponse::err("INSTALL_ERROR", err.to_string(), true),
                }
            }
            IpcRequest::RunTakeover {
                dry_run,
                replace_legacy_managers,
            } => {
                let source_dir = resolve_takeover_source_dir();
                let cfg = TakeoverConfig {
                    dry_run,
                    source_dir,
                    current_euid: self.euid,
                    pid: std::process::id(),
                    now_epoch_s: now_epoch_s(),
                    version: env!("CARGO_PKG_VERSION").to_string(),
                    pinned_trigger_cert_sha256: self.auth_config.pinned_cert_sha256.clone(),
                    context: self.context,
                    remove_legacy_managers: replace_legacy_managers,
                };
                let ctrl = LiveDaemonControl::new(&self.socket_path);
                match run_takeover(sys, &cfg, &ctrl) {
                    Ok(report) => match IpcResponse::ok_serialize(&report) {
                        Ok(r) => r,
                        Err(e) => IpcResponse::err("SERIALIZE", e.to_string(), true),
                    },
                    Err(err) => IpcResponse::err("TAKEOVER_ERROR", err.to_string(), true),
                }
            }
            IpcRequest::RunSelfTest => {
                let ctrl = LiveDaemonControl::new(&self.socket_path);
                let report = run_self_test(sys, self.context, &ctrl, &self.auth_config);
                match IpcResponse::ok_serialize(&report) {
                    Ok(r) => r,
                    Err(e) => IpcResponse::err("SERIALIZE", e.to_string(), true),
                }
            }
            IpcRequest::ListLegacyManagers => {
                let found = detect_legacy_managers(sys);
                match IpcResponse::ok_serialize(&found) {
                    Ok(r) => r,
                    Err(e) => IpcResponse::err("SERIALIZE", e.to_string(), true),
                }
            }
            IpcRequest::ListSnapshots => match boot_guard::list_snapshots(sys) {
                Ok(snaps) => match IpcResponse::ok_serialize(&snaps) {
                    Ok(r) => r,
                    Err(e) => IpcResponse::err("SERIALIZE", e.to_string(), true),
                },
                Err(err) => IpcResponse::err("SNAPSHOT_ERROR", err.to_string(), true),
            },
            IpcRequest::RestoreSnapshot { snapshot_id } => {
                match boot_guard::restore_snapshot(sys, &snapshot_id) {
                    Ok(meta) => match IpcResponse::ok_serialize(&meta) {
                        Ok(r) => r,
                        Err(e) => IpcResponse::err("SERIALIZE", e.to_string(), true),
                    },
                    Err(err) => IpcResponse::err("SNAPSHOT_ERROR", err.to_string(), true),
                }
            }
            IpcRequest::InspectBootTarget { method, slot } => {
                match inspect_boot_target(sys, method, slot.as_deref()) {
                    Ok(info) => match IpcResponse::ok_serialize(&info) {
                        Ok(r) => r,
                        Err(e) => IpcResponse::err("SERIALIZE", e.to_string(), true),
                    },
                    Err(err) => IpcResponse::err("BOOT_INSPECT_ERROR", err.to_string(), true),
                }
            }
            IpcRequest::PatchBootImage {
                method,
                variant,
                input_image,
                target_slot,
                superkey,
                kpm_paths,
                allow_ors_handover,
            } => {
                let mut req = BootPatchRequest::new(method, variant, self.context);
                req.flash_to_block = input_image.is_none();
                req.input_image = input_image.map(PathBuf::from);
                req.target_slot = target_slot;
                req.superkey = superkey;
                req.kpm_paths = kpm_paths.into_iter().map(PathBuf::from).collect();
                req.allow_ors_handover = allow_ors_handover;
                req.artifacts = BootPatchArtifacts::default();
                req.pid = std::process::id();

                match patch_boot_image(sys, &req) {
                    Ok(report) => match IpcResponse::ok_serialize(&report) {
                        Ok(r) => r,
                        Err(e) => IpcResponse::err("SERIALIZE", e.to_string(), true),
                    },
                    Err(err) => IpcResponse::err("BOOT_PATCH_ERROR", err.to_string(), true),
                }
            }
            IpcRequest::WebUiControl { .. } => IpcResponse::err(
                "NOT_IMPLEMENTED",
                "Localhost WebUI (Phase 4) is currently deferred",
                true,
            ),
        }
    }

    fn handle_open_gui(&self) -> IpcResponse {
        let now = Instant::now();
        let mut last = self.last_gui_launch.lock().expect("gui debounce lock");
        if let Some(prev) = *last
            && now.duration_since(prev) < self.gui_debounce
        {
            return IpcResponse::ok(serde_json::json!({
                "launched": false,
                "debounced": true,
            }));
        }

        match self.gui_launcher.launch_surface_control_gui() {
            Ok(()) => {
                *last = Some(now);
                IpcResponse::ok(serde_json::json!({
                    "launched": true,
                    "debounced": false,
                }))
            }
            Err(err) => IpcResponse::err("OPEN_GUI_ERROR", err, true),
        }
    }
}

fn resolve_takeover_source_dir() -> PathBuf {
    if let Ok(env_src) = std::env::var("AURA_MODULE_SOURCE") {
        let trimmed = env_src.trim();
        if !trimmed.is_empty() {
            let p = PathBuf::from(trimmed);
            if p.join("module.prop").is_file() {
                return p;
            }
        }
    }
    let live = PathBuf::from(AURA_MODULE_DIR);
    if live.join("module.prop").is_file() {
        return live;
    }
    let update = PathBuf::from("/data/adb/modules_update/aura");
    if update.join("module.prop").is_file() {
        return update;
    }
    live
}

pub fn now_epoch_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn current_euid() -> u32 {
    #[cfg(unix)]
    {
        unsafe { libc::geteuid() }
    }
    #[cfg(not(unix))]
    {
        0
    }
}

#[cfg(unix)]
mod unix_server {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::io::AsRawFd;
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::{Path, PathBuf};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    use aura_core::ExecutionContext;
    use aura_root::ipc::{
        AURAD_PID_PATH, AURAD_SOCKET_PATH, IpcEnvelope, IpcRequest, TriggerAuthConfig, read_frame,
        write_frame,
    };
    use aura_root::{PeerCredentials, RealSys};

    use super::{DaemonState, DefaultGuiLauncher, current_euid};

    static STOP_DAEMON: AtomicBool = AtomicBool::new(false);

    extern "C" fn on_signal(_sig: libc::c_int) {
        STOP_DAEMON.store(true, Ordering::SeqCst);
    }

    fn handle_client_stream(state: &DaemonState, sys: &RealSys, mut stream: UnixStream) {
        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

        let creds = match extract_peer_credentials(&stream) {
            Ok(c) => c,
            Err(err) => {
                eprintln!("[aurad][audit] failed to read peer credentials: {err}");
                return;
            }
        };

        let Ok(role) = state.authenticate(sys, creds) else {
            // Immediate drop with zero bytes written for unauthorized peers
            return;
        };

        if let Ok(env) = read_frame::<_, IpcRequest>(&mut stream) {
            let resp = state.handle_request(sys, role, env.payload);
            let out_env = IpcEnvelope::new(env.request_id, resp);
            let _ = write_frame(&mut stream, &out_env);
        }
    }

    #[cfg(target_os = "linux")]
    fn patch_live_selinux_trigger_policy() {
        let Ok(raw_ctx) = fs::read_to_string("/proc/self/attr/current") else {
            return;
        };
        let trimmed = raw_ctx.trim_end_matches('\0').trim();
        let Some(domain) = trimmed.split(':').nth(2) else {
            return;
        };
        let domain = domain.trim();
        if domain.is_empty()
            || !domain
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_')
        {
            return;
        }

        let rules = [
            format!(
                "allow untrusted_app_all {domain} unix_stream_socket {{ connectto read write getattr getopt }}"
            ),
            format!(
                "allow untrusted_app {domain} unix_stream_socket {{ connectto read write getattr getopt }}"
            ),
            format!(
                "allow priv_app {domain} unix_stream_socket {{ connectto read write getattr getopt }}"
            ),
            format!(
                "allow system_app {domain} unix_stream_socket {{ connectto read write getattr getopt }}"
            ),
        ];

        for rule in &rules {
            let mut applied = false;
            for (bin, args) in [
                (
                    "/data/adb/ksu/bin/ksud",
                    ["sepolicy", "patch", rule.as_str()].as_slice(),
                ),
                ("ksud", ["sepolicy", "patch", rule.as_str()].as_slice()),
                (
                    "/data/adb/magisk/magiskpolicy",
                    ["--live", rule.as_str()].as_slice(),
                ),
                ("magiskpolicy", ["--live", rule.as_str()].as_slice()),
                ("supolicy", ["--live", rule.as_str()].as_slice()),
            ] {
                if let Ok(status) = std::process::Command::new(bin)
                    .args(args)
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .status()
                    && status.success()
                {
                    applied = true;
                    break;
                }
            }
            if !applied {
                // Best-effort; sepolicy.rule also covers boot-time patching.
                let _ = rule;
            }
        }
    }

    #[cfg(target_os = "linux")]
    fn spawn_abstract_trigger_listener(state: Arc<DaemonState>) {
        use std::os::linux::net::SocketAddrExt;
        use std::os::unix::net::SocketAddr;

        use aura_root::AURAD_TRIGGER_ABSTRACT_NAME;

        let Ok(addr) = SocketAddr::from_abstract_name(AURAD_TRIGGER_ABSTRACT_NAME) else {
            return;
        };
        let Ok(listener) = UnixListener::bind_addr(&addr) else {
            eprintln!(
                "[aurad] failed to bind abstract trigger socket `@{AURAD_TRIGGER_ABSTRACT_NAME}`"
            );
            return;
        };
        let _ = listener.set_nonblocking(false);
        println!("aurad trigger abstract listener active on @{AURAD_TRIGGER_ABSTRACT_NAME}");

        std::thread::spawn(move || {
            let sys = RealSys;
            while !STOP_DAEMON.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((stream, _)) => handle_client_stream(&state, &sys, stream),
                    Err(_) => {
                        if STOP_DAEMON.load(Ordering::SeqCst) {
                            break;
                        }
                        std::thread::sleep(Duration::from_millis(25));
                    }
                }
            }
        });
    }

    fn extract_peer_credentials(stream: &UnixStream) -> Result<PeerCredentials, String> {
        #[cfg(target_os = "linux")]
        {
            let mut ucred = libc::ucred {
                pid: 0,
                uid: u32::MAX,
                gid: u32::MAX,
            };
            let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
            let rc = unsafe {
                libc::getsockopt(
                    stream.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_PEERCRED,
                    (&mut ucred as *mut libc::ucred).cast(),
                    &mut len,
                )
            };
            if rc != 0 {
                return Err(format!(
                    "SO_PEERCRED failed: {}",
                    std::io::Error::last_os_error()
                ));
            }
            Ok(PeerCredentials {
                pid: ucred.pid,
                uid: ucred.uid,
                gid: ucred.gid,
            })
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = stream;
            Ok(PeerCredentials {
                pid: std::process::id() as i32,
                uid: unsafe { libc::geteuid() },
                gid: unsafe { libc::getegid() },
            })
        }
    }

    pub fn run_daemon(args: &[String]) -> Result<(), String> {
        let mut socket_path = PathBuf::from(AURAD_SOCKET_PATH);
        let mut trigger_cert_override: Option<String> = None;
        let mut once = false;

        let mut i = 0;
        while i < args.len() {
            match args[i].as_str() {
                "--socket" => {
                    i += 1;
                    socket_path = PathBuf::from(args.get(i).ok_or("--socket requires a path")?);
                }
                "--trigger-cert-sha256" => {
                    i += 1;
                    trigger_cert_override = Some(
                        args.get(i)
                            .ok_or("--trigger-cert-sha256 requires hex")?
                            .clone(),
                    );
                }
                "--once" => {
                    once = true;
                }
                other => return Err(format!("unknown daemon option '{other}'")),
            }
            i += 1;
        }

        if let Some(parent) = socket_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o750));
        }

        if socket_path.exists() {
            let _ = fs::remove_file(&socket_path);
        }

        let listener = UnixListener::bind(&socket_path)
            .map_err(|e| format!("bind `{}` failed: {e}", socket_path.display()))?;
        let _ = fs::set_permissions(&socket_path, fs::Permissions::from_mode(0o660));
        let _ = listener.set_nonblocking(false);

        let pid_path = Path::new(AURAD_PID_PATH);
        if let Some(parent) = pid_path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let _ = fs::write(pid_path, format!("{}\n", std::process::id()));

        STOP_DAEMON.store(false, Ordering::SeqCst);
        unsafe {
            libc::signal(libc::SIGTERM, on_signal as *const () as libc::sighandler_t);
            libc::signal(libc::SIGINT, on_signal as *const () as libc::sighandler_t);
        }

        let sys = RealSys;
        let auth_cfg = TriggerAuthConfig::load_from_sys(&sys, trigger_cert_override);
        let state = Arc::new(DaemonState::new(
            current_euid(),
            socket_path.clone(),
            ExecutionContext::BootedAndroid,
            auth_cfg,
            Box::new(DefaultGuiLauncher),
        ));

        #[cfg(target_os = "linux")]
        if !once {
            patch_live_selinux_trigger_policy();
            spawn_abstract_trigger_listener(Arc::clone(&state));
        }

        println!(
            "aurad listening on {} (euid={})",
            socket_path.display(),
            state.euid
        );

        while !STOP_DAEMON.load(Ordering::SeqCst) {
            let Ok((stream, _)) = listener.accept() else {
                if STOP_DAEMON.load(Ordering::SeqCst) {
                    break;
                }
                continue;
            };

            handle_client_stream(&state, &sys, stream);

            if once {
                break;
            }
        }

        let _ = fs::remove_file(&socket_path);
        let _ = fs::remove_file(pid_path);
        Ok(())
    }
}

#[cfg(unix)]
pub use unix_server::run_daemon;

#[cfg(not(unix))]
pub fn run_daemon(_args: &[String]) -> Result<(), String> {
    Err("`aura daemon` requires Linux/Android Unix-domain sockets".into())
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use aura_pkg::sha256_hex;
    use aura_root::{CommandOutput, MockSys, build_test_v2_signed_apk};

    use super::*;

    struct MockGuiLauncher {
        launches: Arc<AtomicUsize>,
    }

    impl GuiLauncher for MockGuiLauncher {
        fn launch_surface_control_gui(&self) -> Result<(), String> {
            self.launches.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }

    #[test]
    fn daemon_state_authenticates_enforces_stub_opengui_only_and_debounces() {
        let cert_der = b"\x30\x82\x01\x00DAEMON_TEST_CERT";
        let pin = sha256_hex(cert_der);
        let apk = build_test_v2_signed_apk(cert_der);
        let apk_path = "/data/adb/modules/aura/system/app/AuraTrigger/AuraTrigger.apk";

        let sys = MockSys::new()
            .with_file(
                "/data/system/packages.list",
                "dev.ice.aura.trigger 10123 0 /data/user/0/dev.ice.aura.trigger default\n\
                 com.untrusted.other 10444 0 /data/user/0/com.untrusted.other default\n",
            )
            .with_file(apk_path, apk)
            .with_command("magisk", &["-v"], CommandOutput::ok("28.1:MAGISK"))
            .with_command("magisk", &["-V"], CommandOutput::ok("28100"))
            .with_command("getprop", &["ro.boot.slot_suffix"], CommandOutput::ok("_a"))
            .with_file("/proc/version", "Linux version 6.1.75-android14-11-g123");

        let launches = Arc::new(AtomicUsize::new(0));
        let daemon = DaemonState::new(
            0,
            PathBuf::from(AURAD_SOCKET_PATH),
            ExecutionContext::BootedAndroid,
            TriggerAuthConfig {
                expected_package: aura_root::AURA_TRIGGER_PACKAGE.into(),
                pinned_cert_sha256: Some(pin),
            },
            Box::new(MockGuiLauncher {
                launches: Arc::clone(&launches),
            }),
        );

        // Unauthorized UID rejected at authenticate()
        assert!(
            daemon
                .authenticate(
                    &sys,
                    PeerCredentials {
                        pid: 100,
                        uid: 10444,
                        gid: 10444,
                    },
                )
                .is_err()
        );

        // Root peer succeeds with Ping + GetSettingsSchema
        let root_role = daemon
            .authenticate(
                &sys,
                PeerCredentials {
                    pid: 200,
                    uid: 0,
                    gid: 0,
                },
            )
            .unwrap();
        assert_eq!(root_role, PeerRole::RootFull);
        assert!(matches!(
            daemon.handle_request(&sys, root_role, IpcRequest::Ping),
            IpcResponse::Ok { .. }
        ));
        assert!(matches!(
            daemon.handle_request(
                &sys,
                root_role,
                IpcRequest::GetSettingsSchema {
                    context: ExecutionContext::BootedAndroid,
                },
            ),
            IpcResponse::Ok { .. }
        ));

        // AuraTrigger peer succeeds ONLY with OpenGui (and second immediate call is debounced)
        let trigger_role = daemon
            .authenticate(
                &sys,
                PeerCredentials {
                    pid: 300,
                    uid: 10123,
                    gid: 10123,
                },
            )
            .unwrap();
        assert_eq!(trigger_role, PeerRole::TriggerOpenGuiOnly);

        let first = daemon.handle_request(&sys, trigger_role, IpcRequest::OpenGui);
        assert_eq!(
            first,
            IpcResponse::ok(serde_json::json!({ "launched": true, "debounced": false }))
        );
        let second = daemon.handle_request(&sys, trigger_role, IpcRequest::OpenGui);
        assert_eq!(
            second,
            IpcResponse::ok(serde_json::json!({ "launched": false, "debounced": true }))
        );
        assert_eq!(launches.load(Ordering::SeqCst), 1);

        // Privileged opcode from AuraTrigger must return EACCES
        let denied = daemon.handle_request(
            &sys,
            trigger_role,
            IpcRequest::RunTakeover {
                dry_run: false,
                replace_legacy_managers: false,
            },
        );
        assert!(matches!(
            denied,
            IpcResponse::Err { ref code, .. } if code == "EACCES"
        ));
    }

    #[cfg(unix)]
    #[test]
    fn unix_socket_roundtrip_with_real_so_peercred() {
        use std::os::unix::net::UnixListener;

        let dir = std::env::temp_dir().join(format!("aura_daemon_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("aurad.sock");

        let listener = UnixListener::bind(&sock).unwrap();
        let sock_clone = sock.clone();
        let handle = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let env: aura_root::IpcEnvelope<IpcRequest> =
                aura_root::read_frame(&mut stream).unwrap();
            assert_eq!(env.payload, IpcRequest::Ping);
            let resp = aura_root::IpcEnvelope::new(
                env.request_id,
                IpcResponse::ok(serde_json::json!({ "pong": true, "euid": 0 })),
            );
            aura_root::write_frame(&mut stream, &resp).unwrap();
        });

        let client = IpcClient::new(&sock_clone);
        let resp = client.ping().unwrap();
        assert!(matches!(resp, IpcResponse::Ok { .. }));
        handle.join().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn daemon_handles_inspect_boot_target_and_enforces_apatch_boot_only() {
        use aura_core::{RootFamily, RootVariant};

        let sys = MockSys::new()
            .with_command("getprop", &["ro.boot.slot_suffix"], CommandOutput::ok("_a"))
            .with_command("uname", &["-m"], CommandOutput::ok("aarch64"))
            .with_command(
                "uname",
                &["-r"],
                CommandOutput::ok("6.1.124-android14-11-g1234"),
            )
            .with_file("/dev/block/by-name/boot_a", vec![0xAAu8; 4096])
            .with_file("/dev/block/by-name/init_boot_a", vec![0xBBu8; 4096]);

        let daemon = DaemonState::new(
            0,
            PathBuf::from(AURAD_SOCKET_PATH),
            ExecutionContext::BootedAndroid,
            TriggerAuthConfig::default(),
            Box::new(MockGuiLauncher {
                launches: Arc::new(AtomicUsize::new(0)),
            }),
        );

        let inspect = daemon.handle_request(
            &sys,
            PeerRole::RootFull,
            IpcRequest::InspectBootTarget {
                method: RootFamily::APatch,
                slot: None,
            },
        );
        match inspect {
            IpcResponse::Ok { data } => {
                assert_eq!(data["partition_name"], "boot_a");
            }
            other => panic!("expected Ok from InspectBootTarget, got {other:?}"),
        }

        let rejected = daemon.handle_request(
            &sys,
            PeerRole::RootFull,
            IpcRequest::PatchBootImage {
                method: RootFamily::APatch,
                variant: RootVariant::APatch,
                input_image: Some("/tmp/init_boot_a.img".into()),
                target_slot: None,
                superkey: Some("AuraRootKey99".into()),
                kpm_paths: Vec::new(),
                allow_ors_handover: false,
            },
        );
        assert!(matches!(
            rejected,
            IpcResponse::Err { ref code, .. } if code == "BOOT_PATCH_ERROR"
        ));
    }
}
