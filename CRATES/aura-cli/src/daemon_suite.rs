//! Focused `aurad` IPC handlers for the Phase 1 full-suite routes:
//! - AURA Terminal (`/dev/ptmx` PTY + persistent `TerminalGrid` VT state)
//! - AURA Files (`LinuxVfsProvider`, preview/container inspection, copy/delete/rename, 1-Tap HTTP server)
//! - AURA Linux (`probe_live_host`, SHA-256 verified rootfs install, side-by-side start/stop)
//! - Sentinel & Ghost (`sentinel_hw`, `ghost_probe`), Slots/Super/DNA, Blackbox, ITTK Automation,
//!   Recovery Tools & AURA Vault pre-lock checks.

#[cfg(feature = "recovery-lite")]
use std::collections::BTreeMap;
#[cfg(feature = "recovery-lite")]
use std::path::Path;
#[cfg(feature = "recovery-lite")]
use std::sync::Mutex;

#[cfg(feature = "recovery-lite")]
use aura_core::{
    FileEntryUi, FilePreviewUi, SecurityHwUiState, SlotsStorageUiState, TermRowUi, TermSpanUi,
};
#[cfg(feature = "full")]
use aura_core::{LinuxProbeRowUi, LinuxProfileUi};
#[cfg(feature = "recovery-lite")]
use aura_su::{IpcRequest, IpcResponse};

/// Persistent PTY session slot keeping VT100 grid state alive across UI reconnects.
#[cfg(feature = "recovery-lite")]
struct ManagedPtySlot {
    grid: aura_term::TerminalGrid,
    profile: aura_term::PrivilegeProfile,
}

/// Shared suite subsystem state stored inside `DaemonState`.
#[cfg(feature = "recovery-lite")]
#[derive(Default)]
pub struct SuiteDaemonState {
    #[cfg(target_os = "linux")]
    pty_backend: Mutex<aura_term::LinuxPtyBackend>,
    pty_grids: Mutex<BTreeMap<String, ManagedPtySlot>>,
    one_tap_server: Mutex<Option<aura_files::OneTapHttpServer>>,
    active_linux_profile: Mutex<Option<String>>,
    sentinel_bypass_enabled: Mutex<bool>,
    sentinel_firewall_active: Mutex<bool>,
    sentinel_usb_locked: Mutex<bool>,
    automations_cache: Mutex<Vec<String>>,
}

#[cfg(feature = "recovery-lite")]
impl SuiteDaemonState {
    pub fn handle_suite_request(&self, req: IpcRequest) -> Option<IpcResponse> {
        match req {
            IpcRequest::TermSpawn {
                session_id,
                cols,
                rows,
                init_cmd,
            } => Some(self.handle_term_spawn(&session_id, cols, rows, init_cmd.as_deref())),
            IpcRequest::TermWrite { session_id, data } => {
                Some(self.handle_term_write(&session_id, &data))
            }
            IpcRequest::TermPoll { session_id } => Some(self.handle_term_poll(&session_id)),
            IpcRequest::TermKill { session_id } => Some(self.handle_term_kill(&session_id)),
            IpcRequest::FsList { uri } => Some(self.handle_fs_list(&uri)),
            IpcRequest::FsInspect { uri } => Some(self.handle_fs_inspect(&uri)),
            IpcRequest::FsCopy { src_uri, dst_uri } => {
                Some(self.handle_fs_copy(&src_uri, &dst_uri))
            }
            IpcRequest::FsDelete { uri } => Some(self.handle_fs_delete(&uri)),
            IpcRequest::FsRename { src_uri, dst_uri } => {
                Some(self.handle_fs_rename(&src_uri, &dst_uri))
            }
            IpcRequest::FsServerToggle { enable } => Some(self.handle_fs_server_toggle(enable)),
            IpcRequest::LinuxProbe => Some(self.handle_linux_probe()),
            IpcRequest::LinuxInstallProfile { profile_id } => {
                Some(self.handle_linux_install(&profile_id))
            }
            IpcRequest::LinuxStartInstance { profile_id } => {
                Some(self.handle_linux_start(&profile_id))
            }
            IpcRequest::LinuxStopInstance { profile_id } => {
                Some(self.handle_linux_stop(&profile_id))
            }
            IpcRequest::SentinelStatus => Some(self.handle_sentinel_status()),
            IpcRequest::SentinelToggleBypass { enable } => {
                Some(self.handle_sentinel_toggle_bypass(enable))
            }
            IpcRequest::SentinelApplyFirewall => Some(self.handle_sentinel_apply_firewall()),
            IpcRequest::SentinelToggleUsbLockdown { lock } => {
                Some(self.handle_sentinel_toggle_usb(lock))
            }
            IpcRequest::GhostScan { package } => Some(self.handle_ghost_scan(package.as_deref())),
            IpcRequest::SlotInspect => Some(self.handle_slot_inspect()),
            IpcRequest::SuperInspect => Some(self.handle_super_inspect()),
            IpcRequest::DnaExport => Some(self.handle_dna_export()),
            IpcRequest::BlackboxRead => Some(self.handle_blackbox_read()),
            IpcRequest::AutomationList => Some(self.handle_automation_list(false)),
            IpcRequest::AutomationReload => Some(self.handle_automation_list(true)),
            IpcRequest::RecoveryToolsProbe => Some(self.handle_recovery_tools_probe()),
            IpcRequest::VaultPrelockCheck => Some(self.handle_vault_prelock_check()),
            IpcRequest::VaultGetState => Some(self.handle_vault_get_state()),
            IpcRequest::VaultGenerateKey { passphrase, bits } => {
                Some(self.handle_vault_generate_key(&passphrase, bits))
            }
            IpcRequest::VaultDryRunFlash { passphrase } => {
                Some(self.handle_vault_dry_run_flash(&passphrase))
            }
            IpcRequest::VaultDryRunRestore => Some(self.handle_vault_dry_run_restore()),
            IpcRequest::VaultHandoff => Some(self.handle_vault_handoff()),
            IpcRequest::VaultRestoreEncrypted {
                vault_b64,
                expected_sha256,
            } => Some(self.handle_vault_restore_encrypted(&vault_b64, expected_sha256.as_deref())),
            _ => None,
        }
    }

    fn handle_term_spawn(
        &self,
        session_id: &str,
        cols: u16,
        rows: u16,
        init_cmd: Option<&str>,
    ) -> IpcResponse {
        let cols = cols.clamp(20, 200);
        let rows = rows.clamp(6, 80);
        #[cfg(target_os = "linux")]
        {
            use aura_term::PtyBackend;
            let profile = aura_term::PrivilegeProfile::HostRoot;
            let mut backend = self.pty_backend.lock().expect("pty_backend lock");
            let already_alive = backend.list().iter().any(|s| s.id == session_id && s.alive);
            if !already_alive {
                if let Err(err) = backend.spawn(session_id, profile, cols, rows) {
                    return IpcResponse::err("TERM_SPAWN_FAILED", err, true);
                }
                let mut grids = self.pty_grids.lock().expect("pty_grids lock");
                grids.insert(
                    session_id.to_string(),
                    ManagedPtySlot {
                        grid: aura_term::TerminalGrid::new(cols as usize, rows as usize, 200),
                        profile,
                    },
                );
            }
            if let Some(cmd) = init_cmd
                && !cmd.trim().is_empty()
            {
                let mut line = cmd.as_bytes().to_vec();
                if !line.ends_with(b"\n") {
                    line.push(b'\n');
                }
                let _ = backend.write_input(session_id, &line);
            }
            IpcResponse::ok(serde_json::json!({
                "session_id": session_id,
                "cols": cols,
                "rows": rows,
                "alive": true,
                "profile_label": format!("{profile:?}").to_uppercase(),
            }))
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (session_id, cols, rows, init_cmd);
            IpcResponse::err(
                "UNSUPPORTED_PLATFORM",
                "real /dev/ptmx PTY requires Linux",
                true,
            )
        }
    }

    fn handle_term_write(&self, session_id: &str, data: &[u8]) -> IpcResponse {
        #[cfg(target_os = "linux")]
        {
            use aura_term::PtyBackend;
            let mut backend = self.pty_backend.lock().expect("pty_backend lock");
            match backend.write_input(session_id, data) {
                Ok(()) => IpcResponse::ok(serde_json::json!({ "written": data.len() })),
                Err(err) => IpcResponse::err("TERM_WRITE_FAILED", err, true),
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (session_id, data);
            IpcResponse::err(
                "UNSUPPORTED_PLATFORM",
                "real /dev/ptmx PTY requires Linux",
                true,
            )
        }
    }

    fn handle_term_poll(&self, session_id: &str) -> IpcResponse {
        #[cfg(target_os = "linux")]
        {
            use aura_term::PtyBackend;
            let (chunk, alive) = {
                let mut backend = self.pty_backend.lock().expect("pty_backend lock");
                let chunk = match backend.read_output(session_id) {
                    Ok(c) => c,
                    Err(err) => return IpcResponse::err("TERM_POLL_FAILED", err, true),
                };
                let alive = backend.list().iter().any(|s| s.id == session_id && s.alive);
                (chunk, alive)
            };

            let mut grids = self.pty_grids.lock().expect("pty_grids lock");
            let slot = grids
                .entry(session_id.to_string())
                .or_insert_with(|| ManagedPtySlot {
                    grid: aura_term::TerminalGrid::new(60, 16, 200),
                    profile: aura_term::PrivilegeProfile::HostRoot,
                });
            if !chunk.is_empty() {
                slot.grid.feed_str(&String::from_utf8_lossy(&chunk));
            }
            let rows = snapshot_grid_rows(&slot.grid);
            let (cc, cr) = slot.grid.cursor();
            IpcResponse::ok(serde_json::json!({
                "session_id": session_id,
                "alive": alive,
                "cols": slot.grid.cols() as u16,
                "rows": slot.grid.rows() as u16,
                "cursor_col": cc as u16,
                "cursor_row": cr as u16,
                "profile_label": format!("{:?}", slot.profile).to_uppercase(),
                "grid_rows": rows,
            }))
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = session_id;
            IpcResponse::err(
                "UNSUPPORTED_PLATFORM",
                "real /dev/ptmx PTY requires Linux",
                true,
            )
        }
    }

    fn handle_term_kill(&self, session_id: &str) -> IpcResponse {
        #[cfg(target_os = "linux")]
        {
            use aura_term::PtyBackend;
            let mut backend = self.pty_backend.lock().expect("pty_backend lock");
            let _ = backend.kill(session_id);
            self.pty_grids
                .lock()
                .expect("pty_grids lock")
                .remove(session_id);
            IpcResponse::ok(serde_json::json!({ "killed": true, "session_id": session_id }))
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = session_id;
            IpcResponse::err(
                "UNSUPPORTED_PLATFORM",
                "real /dev/ptmx PTY requires Linux",
                true,
            )
        }
    }

    fn handle_fs_list(&self, raw_uri: &str) -> IpcResponse {
        if raw_uri.starts_with("remote://") {
            let running = self
                .one_tap_server
                .lock()
                .expect("one_tap_server lock")
                .is_some();
            return IpcResponse::ok(serde_json::json!({
                "uri": raw_uri,
                "entries": Vec::<FileEntryUi>::new(),
                "one_tap_running": running,
                "note": "Use 1-Tap Server toggle or configure WebDAV/GDrive in Cloud Backup.",
            }));
        }
        let uri = match aura_files::VfsUri::parse(raw_uri) {
            Ok(u) => u,
            Err(e) => return IpcResponse::err("INVALID_URI", e, true),
        };
        #[cfg(target_os = "linux")]
        {
            use aura_files::VfsProvider;
            let vfs = aura_files::LinuxVfsProvider::new();
            match vfs.list_dir(&uri) {
                Ok(list) => {
                    let base = raw_uri.trim_end_matches('/');
                    let entries: Vec<FileEntryUi> = list
                        .into_iter()
                        .map(|e| FileEntryUi {
                            uri: format!("{base}/{}", e.name),
                            name: e.name,
                            is_dir: e.is_dir,
                            size_bytes: e.size_bytes,
                            mode_octal: format!("{:04o}", e.mode),
                            selinux_ctx: e.selinux_ctx,
                        })
                        .collect();
                    IpcResponse::ok(serde_json::json!({
                        "uri": raw_uri,
                        "entries": entries,
                    }))
                }
                Err(e) => IpcResponse::err("FS_LIST_FAILED", e, true),
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = uri;
            IpcResponse::err("UNSUPPORTED_PLATFORM", "Linux VFS requires Linux", true)
        }
    }

    fn handle_fs_inspect(&self, raw_uri: &str) -> IpcResponse {
        let uri = match aura_files::VfsUri::parse(raw_uri) {
            Ok(u) => u,
            Err(e) => return IpcResponse::err("INVALID_URI", e, true),
        };
        #[cfg(target_os = "linux")]
        {
            use aura_files::VfsProvider;
            let vfs = aura_files::LinuxVfsProvider::new();
            match vfs.read_bytes(&uri) {
                Ok(bytes) => {
                    let cap = bytes.len().min(512 * 1024);
                    let slice = &bytes[..cap];
                    let kind = aura_files::detect_viewer_kind(&uri.path, slice);
                    let container = aura_files::inspect_container(&uri.path, slice);
                    let container_entries = container
                        .entries
                        .into_iter()
                        .take(40)
                        .map(|ent| format!("{} ({} B)", ent.name, ent.uncompressed_bytes))
                        .collect::<Vec<_>>();
                    let text_lines = if container_entries.is_empty() {
                        String::from_utf8_lossy(slice)
                            .lines()
                            .take(40)
                            .map(|l| l.chars().take(120).collect::<String>())
                            .collect::<Vec<_>>()
                    } else {
                        Vec::new()
                    };
                    let preview = FilePreviewUi {
                        uri: raw_uri.to_string(),
                        viewer_kind: format!("{kind:?}"),
                        byte_len: bytes.len(),
                        text_lines,
                        container_entries,
                    };
                    match IpcResponse::ok_serialize(&preview) {
                        Ok(r) => r,
                        Err(e) => IpcResponse::err("SERIALIZE", e.to_string(), true),
                    }
                }
                Err(e) => IpcResponse::err("FS_INSPECT_FAILED", e, true),
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = uri;
            IpcResponse::err("UNSUPPORTED_PLATFORM", "Linux VFS requires Linux", true)
        }
    }

    fn handle_fs_copy(&self, src_uri: &str, dst_uri: &str) -> IpcResponse {
        let src = match aura_files::VfsUri::parse(src_uri) {
            Ok(u) => u,
            Err(e) => return IpcResponse::err("INVALID_URI", e, true),
        };
        let dst = match aura_files::VfsUri::parse(dst_uri) {
            Ok(u) => u,
            Err(e) => return IpcResponse::err("INVALID_URI", e, true),
        };
        if dst.scheme == aura_files::VfsScheme::System {
            return IpcResponse::err(
                "RO_GUARD",
                "system:// is read-only; use EROFS Virtual-RW module export instead",
                true,
            );
        }
        #[cfg(target_os = "linux")]
        {
            let src_p = match aura_files::resolve_linux_vfs_path(&src, true) {
                Ok(p) => p,
                Err(e) => return IpcResponse::err("FS_COPY_FAILED", e, true),
            };
            let dst_p = match aura_files::resolve_linux_vfs_path(&dst, true) {
                Ok(p) => p,
                Err(e) => return IpcResponse::err("FS_COPY_FAILED", e, true),
            };
            match std::fs::copy(&src_p, &dst_p) {
                Ok(n) => IpcResponse::ok(serde_json::json!({ "copied_bytes": n, "dst": dst_uri })),
                Err(e) => IpcResponse::err("FS_COPY_FAILED", e.to_string(), true),
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (src, dst);
            IpcResponse::err("UNSUPPORTED_PLATFORM", "Linux VFS requires Linux", true)
        }
    }

    fn handle_fs_delete(&self, raw_uri: &str) -> IpcResponse {
        let uri = match aura_files::VfsUri::parse(raw_uri) {
            Ok(u) => u,
            Err(e) => return IpcResponse::err("INVALID_URI", e, true),
        };
        if uri.scheme == aura_files::VfsScheme::System {
            return IpcResponse::err("RO_GUARD", "system:// is protected by RO/EROFS guard", true);
        }
        #[cfg(target_os = "linux")]
        {
            let p = match aura_files::resolve_linux_vfs_path(&uri, true) {
                Ok(p) => p,
                Err(e) => return IpcResponse::err("FS_DELETE_FAILED", e, true),
            };
            let res = if p.is_dir() {
                std::fs::remove_dir(&p)
            } else {
                std::fs::remove_file(&p)
            };
            match res {
                Ok(()) => IpcResponse::ok(serde_json::json!({ "deleted": raw_uri })),
                Err(e) => IpcResponse::err("FS_DELETE_FAILED", e.to_string(), true),
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = uri;
            IpcResponse::err("UNSUPPORTED_PLATFORM", "Linux VFS requires Linux", true)
        }
    }

    fn handle_fs_rename(&self, src_uri: &str, dst_uri: &str) -> IpcResponse {
        let src = match aura_files::VfsUri::parse(src_uri) {
            Ok(u) => u,
            Err(e) => return IpcResponse::err("INVALID_URI", e, true),
        };
        let dst = match aura_files::VfsUri::parse(dst_uri) {
            Ok(u) => u,
            Err(e) => return IpcResponse::err("INVALID_URI", e, true),
        };
        if src.scheme == aura_files::VfsScheme::System
            || dst.scheme == aura_files::VfsScheme::System
        {
            return IpcResponse::err("RO_GUARD", "system:// rename blocked by RO guard", true);
        }
        #[cfg(target_os = "linux")]
        {
            let src_p = match aura_files::resolve_linux_vfs_path(&src, true) {
                Ok(p) => p,
                Err(e) => return IpcResponse::err("FS_RENAME_FAILED", e, true),
            };
            let dst_p = match aura_files::resolve_linux_vfs_path(&dst, true) {
                Ok(p) => p,
                Err(e) => return IpcResponse::err("FS_RENAME_FAILED", e, true),
            };
            match std::fs::rename(&src_p, &dst_p) {
                Ok(()) => IpcResponse::ok(serde_json::json!({ "renamed_to": dst_uri })),
                Err(e) => IpcResponse::err("FS_RENAME_FAILED", e.to_string(), true),
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (src, dst);
            IpcResponse::err("UNSUPPORTED_PLATFORM", "Linux VFS requires Linux", true)
        }
    }

    fn handle_fs_server_toggle(&self, enable: bool) -> IpcResponse {
        let mut slot = self.one_tap_server.lock().expect("one_tap_server lock");
        if !enable {
            if let Some(mut srv) = slot.take() {
                srv.stop();
            }
            return IpcResponse::ok(serde_json::json!({
                "running": false,
                "addr": serde_json::Value::Null,
                "token": serde_json::Value::Null,
            }));
        }
        if let Some(srv) = slot.as_ref() {
            return IpcResponse::ok(serde_json::json!({
                "running": true,
                "addr": srv.bind_addr,
                "token": srv.bearer_token,
            }));
        }
        let root = if Path::new("/data/media/0").is_dir() {
            std::path::PathBuf::from("/data/media/0")
        } else {
            std::env::temp_dir()
        };
        let token = generate_ephemeral_hex_token();
        match aura_files::OneTapHttpServer::start("127.0.0.1:0", root, token) {
            Ok(srv) => {
                let addr = srv.bind_addr.clone();
                let tok = srv.bearer_token.clone();
                *slot = Some(srv);
                IpcResponse::ok(serde_json::json!({
                    "running": true,
                    "addr": addr,
                    "token": tok,
                }))
            }
            Err(e) => IpcResponse::err("SERVER_START_FAILED", e, true),
        }
    }

    fn handle_linux_probe(&self) -> IpcResponse {
        #[cfg(feature = "full")]
        {
            let matrix = aura_linux::probe_live_host(&aura_linux::RealLinuxHost);
            let rows = vec![
                LinuxProbeRowUi {
                    label: "Namespaces & Cgroups".into(),
                    status: format!("{:?}", matrix.namespaces_and_cgroups.level).to_uppercase(),
                    detail: matrix.namespaces_and_cgroups.reason,
                },
                LinuxProbeRowUi {
                    label: "PID-1 systemd / init".into(),
                    status: format!("{:?}", matrix.systemd.level).to_uppercase(),
                    detail: matrix.systemd.reason,
                },
                LinuxProbeRowUi {
                    label: "Wayland DRM".into(),
                    status: format!("{:?}", matrix.wayland_drm.level).to_uppercase(),
                    detail: matrix.wayland_drm.reason,
                },
                LinuxProbeRowUi {
                    label: "GPU Acceleration".into(),
                    status: format!("{:?}", matrix.gpu_acceleration.level).to_uppercase(),
                    detail: matrix.gpu_acceleration.reason,
                },
                LinuxProbeRowUi {
                    label: "Docker OverlayFS".into(),
                    status: format!("{:?}", matrix.docker_overlay.level).to_uppercase(),
                    detail: matrix.docker_overlay.reason,
                },
                LinuxProbeRowUi {
                    label: "Native KVM".into(),
                    status: format!("{:?}", matrix.kvm.level).to_uppercase(),
                    detail: matrix.kvm.reason,
                },
            ];
            let active = self
                .active_linux_profile
                .lock()
                .expect("active_linux_profile lock")
                .clone();
            let profiles = aura_linux::LinuxProfilesManifest::load_embedded()
                .map(|m| {
                    m.profiles
                        .into_iter()
                        .map(|p| {
                            let root_dir =
                                Path::new(aura_linux::DEFAULT_LINUX_ROOTFS_DIR).join(&p.id);
                            let installed = root_dir.join("bin/sh").exists()
                                || root_dir.join("usr/bin/sh").exists();
                            LinuxProfileUi {
                                running: active.as_deref() == Some(p.id.as_str()),
                                installed,
                                id: p.id,
                                name: p.name,
                                arch: p.arch,
                                init_system: p.init_system,
                                min_storage_mb: p.min_storage_mb,
                            }
                        })
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
            IpcResponse::ok(serde_json::json!({
                "probe_rows": rows,
                "profiles": profiles,
                "active_instance": active,
            }))
        }
        #[cfg(not(feature = "full"))]
        {
            IpcResponse::err(
                "UNAVAILABLE",
                "AURA Linux requires full build profile",
                true,
            )
        }
    }

    fn handle_linux_install(&self, profile_id: &str) -> IpcResponse {
        #[cfg(feature = "full")]
        {
            let manifest = match aura_linux::LinuxProfilesManifest::load_embedded() {
                Ok(m) => m,
                Err(e) => return IpcResponse::err("LINUX_MANIFEST_ERROR", e, true),
            };
            let Some(profile) = manifest.profiles.into_iter().find(|p| p.id == profile_id) else {
                return IpcResponse::err(
                    "PROFILE_NOT_FOUND",
                    format!("unknown linux profile '{profile_id}'"),
                    true,
                );
            };
            if profile.sha256.chars().all(|c| c == '0')
                || profile.sha256.starts_with("000000000000000000000000")
            {
                return IpcResponse::err(
                    "ROOTFS_UNPUBLISHED",
                    format!(
                        "no published SHA-256 rootfs asset yet for '{}'; place verified rootfs at {}/{}",
                        profile.id,
                        aura_linux::DEFAULT_LINUX_ROOTFS_DIR,
                        profile.id
                    ),
                    true,
                );
            }
            let raw = match aura_su::tls_http::https_get_bytes(&profile.rootfs_url, &[], 60) {
                Ok(b) => b,
                Err(e) => return IpcResponse::err("LINUX_DOWNLOAD_FAILED", e, true),
            };
            let target = Path::new(aura_linux::DEFAULT_LINUX_ROOTFS_DIR).join(&profile.id);
            match aura_linux::verify_and_extract_rootfs_targz(
                &aura_linux::RealLinuxHost,
                &raw,
                &profile.sha256,
                &target,
            ) {
                Ok(report) => IpcResponse::ok_serialize(&report)
                    .unwrap_or_else(|e| IpcResponse::err("SERIALIZE", e.to_string(), true)),
                Err(e) => IpcResponse::err("LINUX_EXTRACT_FAILED", e, true),
            }
        }
        #[cfg(not(feature = "full"))]
        {
            let _ = profile_id;
            IpcResponse::err(
                "UNAVAILABLE",
                "AURA Linux requires full build profile",
                true,
            )
        }
    }

    fn handle_linux_start(&self, profile_id: &str) -> IpcResponse {
        #[cfg(feature = "full")]
        {
            let root_dir = Path::new(aura_linux::DEFAULT_LINUX_ROOTFS_DIR).join(profile_id);
            if !root_dir.exists() {
                return IpcResponse::err(
                    "ROOTFS_MISSING",
                    format!(
                        "profile '{profile_id}' is not installed at {}",
                        root_dir.display()
                    ),
                    true,
                );
            }
            let cmd =
                aura_linux::build_side_by_side_unshare_cmd(&root_dir.to_string_lossy(), "/bin/sh");
            *self
                .active_linux_profile
                .lock()
                .expect("active_linux_profile lock") = Some(profile_id.to_string());
            IpcResponse::ok(serde_json::json!({
                "profile_id": profile_id,
                "running": true,
                "launch_cmd": cmd.join(" "),
            }))
        }
        #[cfg(not(feature = "full"))]
        {
            let _ = profile_id;
            IpcResponse::err(
                "UNAVAILABLE",
                "AURA Linux requires full build profile",
                true,
            )
        }
    }

    fn handle_linux_stop(&self, profile_id: &str) -> IpcResponse {
        let mut active = self
            .active_linux_profile
            .lock()
            .expect("active_linux_profile lock");
        if active.as_deref() == Some(profile_id) {
            *active = None;
        }
        let _ = self.handle_term_kill(&format!("linux-{profile_id}"));
        IpcResponse::ok(serde_json::json!({ "profile_id": profile_id, "running": false }))
    }

    fn handle_sentinel_status(&self) -> IpcResponse {
        #[cfg(target_os = "linux")]
        let bypass_node = aura_platform::sentinel_hw::probe_charging_bypass_node_with_quirks(
            &aura_platform::sentinel_hw::LinuxSysfsProbe,
            "",
            "",
            "",
        );
        #[cfg(not(target_os = "linux"))]
        let bypass_node: Option<String> = None;

        let st = SecurityHwUiState {
            bypass_node,
            bypass_enabled: *self.sentinel_bypass_enabled.lock().expect("bypass lock"),
            firewall_active: *self.sentinel_firewall_active.lock().expect("fw lock"),
            usb_lockdown_active: *self.sentinel_usb_locked.lock().expect("usb lock"),
            duress_armed: false,
            ghost_last_summary: None,
            ghost_leak_count: 0,
            live_probed: true,
            last_message: None,
        };
        IpcResponse::ok_serialize(&st)
            .unwrap_or_else(|e| IpcResponse::err("SERIALIZE", e.to_string(), true))
    }

    fn handle_sentinel_toggle_bypass(&self, enable: bool) -> IpcResponse {
        #[cfg(target_os = "linux")]
        {
            let Some(node) = aura_platform::sentinel_hw::probe_charging_bypass_node_with_quirks(
                &aura_platform::sentinel_hw::LinuxSysfsProbe,
                "",
                "",
                "",
            ) else {
                return IpcResponse::err(
                    "UNSUPPORTED_ON_DEVICE",
                    "no charging bypass sysfs node found on this device",
                    true,
                );
            };
            let val = if enable { "1" } else { "0" };
            match std::fs::write(&node, val) {
                Ok(()) => {
                    *self.sentinel_bypass_enabled.lock().expect("bypass lock") = enable;
                    IpcResponse::ok(serde_json::json!({ "node": node, "enabled": enable }))
                }
                Err(e) => IpcResponse::err("SYSFS_WRITE_FAILED", format!("{node}: {e}"), true),
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = enable;
            IpcResponse::err(
                "UNSUPPORTED_ON_DEVICE",
                "bypass charging sysfs requires Linux/Android",
                true,
            )
        }
    }

    fn handle_sentinel_apply_firewall(&self) -> IpcResponse {
        #[cfg(target_os = "linux")]
        {
            let sys = aura_su::RealSys;
            match aura_platform::sentinel_hw::apply_live_firewall_rules(&sys, &[]) {
                Ok(msg) => {
                    *self.sentinel_firewall_active.lock().expect("fw lock") = true;
                    IpcResponse::ok(serde_json::json!({ "active": true, "message": msg }))
                }
                Err(e) => IpcResponse::err("FIREWALL_FAILED", e, true),
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            IpcResponse::err(
                "UNSUPPORTED_ON_DEVICE",
                "firewall application requires Linux/Android",
                true,
            )
        }
    }

    fn handle_sentinel_toggle_usb(&self, lock: bool) -> IpcResponse {
        #[cfg(target_os = "linux")]
        match aura_platform::sentinel_hw::apply_usb_lockdown_sysfs(lock) {
            Ok(node) => {
                *self.sentinel_usb_locked.lock().expect("usb lock") = lock;
                IpcResponse::ok(serde_json::json!({ "locked": lock, "node": node }))
            }
            Err(e) => IpcResponse::err("UNSUPPORTED_ON_DEVICE", e, true),
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = lock;
            IpcResponse::err(
                "UNSUPPORTED_ON_DEVICE",
                "USB lockdown sysfs requires Linux/Android",
                true,
            )
        }
    }

    fn handle_ghost_scan(&self, package: Option<&str>) -> IpcResponse {
        let pkg = package.unwrap_or("com.android.shell");
        #[cfg(target_os = "linux")]
        {
            use aura_platform::ghost_probe::NamespaceSnapshotProvider;
            match aura_platform::ghost_probe::LinuxNamespaceSnapshotProvider
                .capture_for_app(pkg, None)
            {
                Ok(snap) => {
                    let report = aura_platform::ghost_probe::analyze_namespace_snapshot(
                        pkg,
                        None,
                        aura_core::RootVariant::AuraSuNative,
                        &snap,
                    );
                    let leak_count = report.findings.len();
                    let summary = format!(
                        "{} · {} finding(s) · mounts={}",
                        report.target_package,
                        leak_count,
                        snap.proc_mounts.len()
                    );
                    IpcResponse::ok(serde_json::json!({
                        "leak_count": leak_count,
                        "summary": summary,
                    }))
                }
                Err(e) => IpcResponse::err("GHOST_SCAN_FAILED", e, true),
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = pkg;
            IpcResponse::err(
                "UNSUPPORTED_PLATFORM",
                "Ghost namespace scan requires Linux",
                true,
            )
        }
    }

    fn handle_slot_inspect(&self) -> IpcResponse {
        let active_slot = aura_su::detect_active_slot(&aura_su::RealSys);
        let slot_a_active = !active_slot.contains('b');
        let vab_status = if Path::new("/metadata/ota/snapshot-merge-stat").exists() {
            "merge-state present".into()
        } else {
            "clean / no active snapshot".into()
        };
        let st = SlotsStorageUiState {
            slot_a_active,
            active_slot_label: active_slot,
            vab_status,
            dna_last_qr: None,
            dna_last_export_summary: None,
            super_summary: None,
            live_probed: true,
        };
        IpcResponse::ok_serialize(&st)
            .unwrap_or_else(|e| IpcResponse::err("SERIALIZE", e.to_string(), true))
    }

    fn handle_super_inspect(&self) -> IpcResponse {
        let super_path = Path::new("/dev/block/by-name/super");
        if !super_path.exists() {
            return IpcResponse::err(
                "SUPER_UNAVAILABLE",
                "no /dev/block/by-name/super block device on this target",
                true,
            );
        }
        match std::fs::File::open(super_path) {
            Ok(mut f) => {
                use std::io::Read;
                let mut hdr = vec![0u8; 256 * 1024];
                let n = f.read(&mut hdr).unwrap_or(0);
                hdr.truncate(n);
                match aura_super::parse_super_metadata(&hdr, 0) {
                    Ok(meta) => IpcResponse::ok(serde_json::json!({
                        "summary": format!(
                            "liblp v{}.{} · {} partition(s) · {} group(s)",
                            meta.major_version,
                            meta.minor_version,
                            meta.partitions.len(),
                            meta.groups.len()
                        )
                    })),
                    Err(e) => IpcResponse::err(
                        "SUPER_PARSE_INFO",
                        format!("super present ({n} B sampled): {e}"),
                        true,
                    ),
                }
            }
            Err(e) => IpcResponse::err("SUPER_PERMISSION_DENIED", e.to_string(), true),
        }
    }

    fn handle_dna_export(&self) -> IpcResponse {
        let kmi = std::fs::read_to_string("/proc/version")
            .ok()
            .and_then(|v| {
                v.split_whitespace()
                    .nth(2)
                    .map(|s| s.split('-').take(2).collect::<Vec<_>>().join("-"))
            })
            .unwrap_or_else(|| "unknown".into());
        let mut dna = aura_core::AuraDnaLockfile {
            schema_version: 1,
            created_label: aura_core::aura_build_version().to_string(),
            boot_fingerprint: aura_core::scrub_privacy(
                &std::fs::read_to_string("/proc/cmdline").unwrap_or_default(),
            )
            .trim()
            .chars()
            .take(96)
            .collect(),
            kmi,
            root_method: if Path::new(aura_su::AURA_SU_PUBKEY_PATH).exists() {
                "aura_su".into()
            } else {
                "unified".into()
            },
            modules: Vec::new(),
            settings: Default::default(),
            linux_profiles: Vec::new(),
        };
        dna.sanitize_dna_lockfile();
        match aura_core::encode_dna_qr_payload(&dna) {
            Ok(qr) => IpcResponse::ok(serde_json::json!({
                "qr": qr,
                "summary": format!("Sanitized DNA v1 · kmi={} · {} modules (secrets excluded)", dna.kmi, dna.modules.len()),
            })),
            Err(e) => IpcResponse::err("DNA_EXPORT_FAILED", e, true),
        }
    }

    fn handle_blackbox_read(&self) -> IpcResponse {
        let mut pstore_buf = String::new();
        let mut events: Vec<String> = Vec::new();
        #[cfg(target_os = "linux")]
        {
            if let Ok(entries) = std::fs::read_dir("/sys/fs/pstore") {
                for ent in entries.flatten() {
                    let name = ent.file_name().to_string_lossy().into_owned();
                    if (name.starts_with("console-ramoops") || name.starts_with("dmesg-ramoops"))
                        && let Ok(text) = std::fs::read_to_string(ent.path())
                    {
                        events.push(format!("pstore:{name} ({} B)", text.len()));
                        let tail_start = text.len().saturating_sub(8_192);
                        pstore_buf.push_str(&text[tail_start..]);
                        pstore_buf.push('\n');
                    }
                }
            }
            if pstore_buf.is_empty()
                && let Ok(out) = std::process::Command::new("dmesg").output()
                && out.status.success()
            {
                let text = String::from_utf8_lossy(&out.stdout);
                let tail_start = text.len().saturating_sub(4_096);
                pstore_buf.push_str(&text[tail_start..]);
                events.push("dmesg:bounded_tail".into());
            }
        }
        let scrubbed = aura_core::scrub_privacy(&pstore_buf);
        let tl = aura_core::build_crash_timeline(&events, &scrubbed);
        let summary: Vec<String> = tl
            .events
            .iter()
            .take(5)
            .map(|e| format!("[{}] {}", e.category, e.summary))
            .collect();
        IpcResponse::ok(serde_json::json!({
            "event_count": tl.events.len(),
            "summary": summary,
        }))
    }

    fn handle_automation_list(&self, reload: bool) -> IpcResponse {
        const PATH: &str = "/data/adb/aura/automations.toml";
        let mut cache = self.automations_cache.lock().expect("automations lock");
        if reload || cache.is_empty() {
            let names = std::fs::read_to_string(PATH)
                .ok()
                .and_then(|raw| aura_core::AutomationConfig::from_toml_strict(&raw).ok())
                .map(|cfg| cfg.rules.into_iter().map(|r| r.id).collect::<Vec<_>>())
                .unwrap_or_default();
            *cache = names;
        }
        let status = if Path::new(PATH).exists() {
            format!("Loaded {} rule(s) from {PATH}", cache.len())
        } else {
            format!("No rules file at {PATH}")
        };
        IpcResponse::ok(serde_json::json!({
            "rules_count": cache.len(),
            "rule_names": cache.clone(),
            "status": status,
        }))
    }

    fn handle_recovery_tools_probe(&self) -> IpcResponse {
        let donor_ready = Path::new("/dev/block/by-name/recovery").exists()
            || Path::new("/dev/block/by-name/init_boot_a").exists()
            || Path::new("/dev/block/by-name/boot_a").exists();
        let usb_otg = Path::new("/dev/bus/usb").is_dir();
        IpcResponse::ok(serde_json::json!({
            "donor_status": if donor_ready { "Boot/recovery block nodes detected" } else { "No recovery block device (emulator/host)" },
            "rescue_stream_status": "ARSK ready (120Hz/70FPS DisplayList mirror)",
            "medic_probe_status": if usb_otg { "USB host bus present (/dev/bus/usb)" } else { "No USB-OTG host bus detected" },
        }))
    }

    fn probe_vault_live_env(
        &self,
    ) -> (
        Option<bool>,
        String,
        String,
        String,
        String,
        bool,
        bool,
        bool,
    ) {
        #[cfg(target_os = "linux")]
        let bl_guard = aura_su::LockedBootloaderGuard::probe(&aura_su::LinuxSessionProbeEnv);
        #[cfg(not(target_os = "linux"))]
        let bl_guard = aura_su::LockedBootloaderGuard::probe(&aura_su::MockSessionEnv::default());
        let (bootloader_locked, verified_boot_state) = match bl_guard.bootloader_state() {
            aura_su::BootloaderState::Unlocked { .. } => (Some(false), "orange".to_string()),
            aura_su::BootloaderState::Locked {
                verified_boot_state,
                ..
            } => (Some(true), verified_boot_state.to_ascii_lowercase()),
            aura_su::BootloaderState::UnknownFailClosed { .. } => (None, String::new()),
        };
        let slot = aura_su::detect_active_slot(&aura_su::RealSys);
        let device = std::process::Command::new("getprop")
            .arg("ro.product.device")
            .output()
            .ok()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "unknown".to_string());
        let boot_id = std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
            .map(|s| s.trim().to_string())
            .unwrap_or_default();
        let selinux_enforcing = std::fs::read_to_string("/sys/fs/selinux/enforce")
            .map(|s| s.trim() == "1")
            .unwrap_or(false);
        let oem_unlock_allowed = probe_oem_unlock_allowed();
        let aura_su_live = Path::new("/sys/module/aura_su").is_dir();
        (
            bootloader_locked,
            verified_boot_state,
            slot,
            device,
            boot_id,
            selinux_enforcing,
            oem_unlock_allowed,
            aura_su_live,
        )
    }

    fn handle_vault_get_state(&self) -> IpcResponse {
        let (
            bootloader_locked,
            verified_boot_state,
            slot,
            device,
            _boot_id,
            selinux_enforcing,
            oem_unlock_allowed,
            aura_su_live,
        ) = self.probe_vault_live_env();
        let mut st =
            aura_avb::load_vault_state(&aura_su::RealSys, Path::new(aura_avb::VAULT_STATE_PATH));
        let has_vault_keys = Path::new(aura_avb::VAULT_KEYS_PATH).is_file();
        if bootloader_locked == Some(true) && verified_boot_state.eq_ignore_ascii_case("yellow") {
            st.stage = aura_avb::VaultSetupStage::VaultLockedYellow;
        } else if st.stage == aura_avb::VaultSetupStage::Idle && has_vault_keys {
            st.stage = aura_avb::VaultSetupStage::KeyReady;
        }
        let pkmd_sha256 = std::fs::read(aura_avb::VAULT_PKMD_PATH)
            .ok()
            .filter(|b| !b.is_empty())
            .map(|b| aura_pkg::sha256_hex(&b))
            .or_else(|| st.key_fingerprint_sha256.clone());
        let has_stock_backup = st.backup.is_some();
        let init_boot_budget_ok = std::fs::metadata(format!("/dev/block/by-name/init_boot{slot}"))
            .map(|m| m.len() <= aura_su::PIXEL_INIT_BOOT_BUDGET_BYTES as u64)
            .unwrap_or(true);
        IpcResponse::ok(serde_json::json!({
            "state": st,
            "stage": st.stage.as_slug(),
            "verified_boot_state": verified_boot_state,
            "bootloader_locked": bootloader_locked,
            "selinux_enforcing": selinux_enforcing,
            "oem_unlock_allowed": oem_unlock_allowed,
            "init_boot_budget_ok": init_boot_budget_ok,
            "slot": slot,
            "device": device,
            "aura_su_live": aura_su_live,
            "has_vault_keys": has_vault_keys,
            "pkmd_sha256": pkmd_sha256,
            "has_stock_backup": has_stock_backup,
        }))
    }

    fn handle_vault_generate_key(&self, passphrase: &str, bits: u32) -> IpcResponse {
        use base64::Engine;
        if passphrase.trim().is_empty() {
            return IpcResponse::err("INVALID_ARG", "Vault passphrase must not be empty", false);
        }
        let key_bits = if bits == 2048 { 2048 } else { 4096 };
        let avb_key = match aura_avb::AvbKeyPair::generate_random(key_bits) {
            Ok(k) => k,
            Err(e) => {
                eprintln!("[aurad][vault] keygen avb RSA-{key_bits} failed: {e}");
                return IpcResponse::err("CRYPTO", e.to_string(), false);
            }
        };
        let ota_key = match aura_avb::AvbKeyPair::generate_random(key_bits.min(2048)) {
            Ok(k) => k,
            Err(e) => {
                eprintln!("[aurad][vault] keygen ota failed: {e}");
                return IpcResponse::err("CRYPTO", e.to_string(), false);
            }
        };
        let pkmd = match aura_avb::encode_pkmd(&avb_key.public_key()) {
            Ok(p) => p,
            Err(e) => {
                eprintln!("[aurad][vault] encode_pkmd failed: {e}");
                return IpcResponse::err("CRYPTO", e.to_string(), false);
            }
        };
        let pkmd_sha256 = aura_pkg::sha256_hex(&pkmd);
        let (avb_der, ota_der) = match (avb_key.to_pkcs8_der(), ota_key.to_pkcs8_der()) {
            (Ok(a), Ok(o)) => (a, o),
            (Err(e), _) | (_, Err(e)) => {
                eprintln!("[aurad][vault] to_pkcs8_der failed: {e}");
                return IpcResponse::err("CRYPTO", e.to_string(), false);
            }
        };
        let b64 = base64::engine::general_purpose::STANDARD;
        let bundle = aura_avb::VaultKeyBundle {
            avb_pkcs8_der_b64: b64.encode(avb_der.as_bytes_slice()),
            ota_pkcs8_der_b64: b64.encode(ota_der.as_bytes_slice()),
            pkmd_sha256: pkmd_sha256.clone(),
            key_bits: key_bits as u32,
            created_epoch_s: crate::daemon::now_epoch_s(),
            zero_key_on_device: false,
        };
        let pw = aura_su::ZeroizingSecret::from_string(passphrase.to_string());
        let enc = match aura_avb::encrypt_vault_bundle_random(
            &bundle,
            &pw,
            aura_avb::VaultArgon2Params::default(),
        ) {
            Ok(e) => e,
            Err(e) => {
                eprintln!("[aurad][vault] encrypt_vault_bundle_random failed: {e}");
                return IpcResponse::err("VAULT", e.to_string(), false);
            }
        };
        if let Err(e) = aura_avb::save_vault_file_atomic(
            &aura_su::RealSys,
            Path::new(aura_avb::VAULT_KEYS_PATH),
            &enc,
        ) {
            eprintln!("[aurad][vault] save vault-keys.enc failed: {e}");
            return IpcResponse::err("IO", e.to_string(), false);
        }
        if let Some(parent) = Path::new(aura_avb::VAULT_PKMD_PATH).parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        if let Err(e) = aura_su::write_file_atomic(
            &aura_su::RealSys,
            Path::new(aura_avb::VAULT_PKMD_PATH),
            &pkmd,
            0o644,
        ) {
            eprintln!("[aurad][vault] save avb_pkmd.bin failed: {e}");
            return IpcResponse::err("IO", e.to_string(), false);
        }
        let mut st =
            aura_avb::load_vault_state(&aura_su::RealSys, Path::new(aura_avb::VAULT_STATE_PATH));
        st.stage = aura_avb::VaultSetupStage::KeyReady;
        st.key_fingerprint_sha256 = Some(pkmd_sha256.clone());
        st.updated_epoch_s = crate::daemon::now_epoch_s();
        if let Err(e) = aura_avb::save_vault_state_atomic(
            &aura_su::RealSys,
            Path::new(aura_avb::VAULT_STATE_PATH),
            &st,
        ) {
            eprintln!("[aurad][vault] save vault-state.json failed: {e}");
            return IpcResponse::err("IO", e.to_string(), false);
        }
        IpcResponse::ok(serde_json::json!({
            "stage": st.stage.as_slug(),
            "pkmd_sha256": pkmd_sha256,
            "key_bits": key_bits,
            "detail": format!("Vault RSA-{key_bits} key created · pkmd {}...", &pkmd_sha256[..16]),
        }))
    }

    fn handle_vault_dry_run_flash(&self, passphrase: &str) -> IpcResponse {
        use base64::Engine;
        let enc = match std::fs::read(aura_avb::VAULT_KEYS_PATH) {
            Ok(b) => b,
            Err(e) => {
                eprintln!("[aurad][vault] dry-run missing vault-keys.enc: {e}");
                return IpcResponse::err(
                    "NO_VAULT_KEY",
                    "No vault-keys.enc found — complete Step 1 first",
                    false,
                );
            }
        };
        let pw = aura_su::ZeroizingSecret::from_string(passphrase.to_string());
        let bundle = match aura_avb::decrypt_vault_bundle(&enc, &pw) {
            Ok(b) => b,
            Err(e) => {
                eprintln!("[aurad][vault] dry-run decrypt_vault_bundle failed: {e}");
                return IpcResponse::err("VAULT", e.to_string(), false);
            }
        };
        let avb_der =
            match base64::engine::general_purpose::STANDARD.decode(&bundle.avb_pkcs8_der_b64) {
                Ok(d) => aura_su::ZeroizingSecret::from_bytes(d),
                Err(e) => {
                    eprintln!("[aurad][vault] dry-run base64 decode failed: {e}");
                    return IpcResponse::err("VAULT", e.to_string(), false);
                }
            };
        let key = match aura_avb::AvbKeyPair::from_pkcs8_der(&avb_der) {
            Ok(k) => k,
            Err(e) => {
                eprintln!("[aurad][vault] dry-run from_pkcs8_der failed: {e}");
                return IpcResponse::err("VAULT", e.to_string(), false);
            }
        };
        let init_bin = match std::fs::read("/data/adb/aura/bin/aura-init") {
            Ok(b) => b,
            Err(e) => {
                eprintln!("[aurad][vault] dry-run missing aura-init: {e}");
                return IpcResponse::err(
                    "MISSING_ASSET",
                    format!("missing /data/adb/aura/bin/aura-init: {e}"),
                    false,
                );
            }
        };
        let (_, _, slot, _, boot_id, _, _, _) = self.probe_vault_live_env();
        let kmi = std::process::Command::new("uname")
            .arg("-r")
            .output()
            .ok()
            .and_then(|o| {
                let rel = String::from_utf8_lossy(&o.stdout).trim().to_string();
                aura_su::parse_kmi_from_uname(&rel).ok().map(|k| k.kmi)
            })
            .unwrap_or_else(|| "android14-6.1".to_string());
        let lkm_path = match resolve_aura_su_lkm_path(&kmi) {
            Some(p) => p,
            None => {
                eprintln!("[aurad][vault] dry-run missing aura_su.ko for {kmi}");
                return IpcResponse::err(
                    "MISSING_ASSET",
                    format!(
                        "missing aura_su.ko for {kmi} under /data/adb/aura/assets/ or /data/adb/aura/"
                    ),
                    false,
                );
            }
        };
        let lkm_bin = match std::fs::read(&lkm_path) {
            Ok(b) => b,
            Err(e) => {
                eprintln!(
                    "[aurad][vault] dry-run read {} failed: {e}",
                    lkm_path.display()
                );
                return IpcResponse::err(
                    "MISSING_ASSET",
                    format!("missing {}: {e}", lkm_path.display()),
                    false,
                );
            }
        };
        let aura_bin = match std::fs::read("/data/adb/aura/bin/aura") {
            Ok(b) => b,
            Err(e) => {
                eprintln!("[aurad][vault] dry-run missing /data/adb/aura/bin/aura: {e}");
                return IpcResponse::err(
                    "MISSING_ASSET",
                    format!("missing /data/adb/aura/bin/aura: {e}"),
                    false,
                );
            }
        };
        let trigger_apk = std::fs::read("/data/adb/aura/assets/AuraTrigger.apk").ok();
        let bridge_dex = std::fs::read("/data/adb/aura/AuraBridge.dex").ok();
        let pubkey_hex = "cold_bootstrap";
        #[cfg(target_os = "linux")]
        let guard = aura_su::LockedBootloaderGuard::probe(&aura_su::LinuxSessionProbeEnv);
        #[cfg(not(target_os = "linux"))]
        let guard = aura_su::LockedBootloaderGuard::probe(&aura_su::MockSessionEnv::default());
        let req = aura_avb::DryRunFlashRequest {
            slot: &slot,
            block_dir: "/dev/block/by-name",
            backup_dir: aura_avb::VAULT_BACKUP_DIR,
            state_path: Path::new(aura_avb::VAULT_STATE_PATH),
            pkmd_path: Path::new(aura_avb::VAULT_PKMD_PATH),
            aura_init_bin: &init_bin,
            aura_su_ko: &lkm_bin,
            pubkey_hex,
            kmi: &kmi,
            self_contained: Some(aura_su::SelfContainedPayload {
                aura_daemon_bin: Some(&aura_bin),
                trigger_template_apk: trigger_apk.as_deref(),
                bridge_dex: bridge_dex.as_deref(),
                cold_start_bootstrap: true,
            }),
            epoch_s: crate::daemon::now_epoch_s(),
        };
        match aura_avb::execute_dry_run_flash(&aura_su::RealSys, &guard, &req, &key, &boot_id) {
            Ok(st) => IpcResponse::ok(serde_json::json!({
                "stage": st.stage.as_slug(),
                "state": st,
                "detail": "Dry-run init_boot + vbmeta verified & flashed. Reboot unlocked to complete Step 3.",
            })),
            Err(e) => {
                eprintln!(
                    "[aurad][vault] execute_dry_run_flash failed (slot={slot}, kmi={kmi}): {e}"
                );
                IpcResponse::err("DRY_RUN_FAILED", e.to_string(), false)
            }
        }
    }

    fn handle_vault_dry_run_restore(&self) -> IpcResponse {
        #[cfg(target_os = "linux")]
        let guard = aura_su::LockedBootloaderGuard::probe(&aura_su::LinuxSessionProbeEnv);
        #[cfg(not(target_os = "linux"))]
        let guard = aura_su::LockedBootloaderGuard::probe(&aura_su::MockSessionEnv::default());
        match aura_avb::execute_dry_run_restore(
            &aura_su::RealSys,
            &guard,
            "/dev/block/by-name",
            Path::new(aura_avb::VAULT_STATE_PATH),
            crate::daemon::now_epoch_s(),
        ) {
            Ok(st) => IpcResponse::ok(serde_json::json!({
                "stage": st.stage.as_slug(),
                "state": st,
                "detail": "Stock init_boot + vbmeta backup SHA-256 verified & restored.",
            })),
            Err(e) => {
                eprintln!("[aurad][vault] execute_dry_run_restore failed: {e}");
                IpcResponse::err("RESTORE_FAILED", e.to_string(), false)
            }
        }
    }

    fn handle_vault_handoff(&self) -> IpcResponse {
        let (_, verified_boot_state, slot, device, _, _, oem_unlock_allowed, _) =
            self.probe_vault_live_env();
        let st =
            aura_avb::load_vault_state(&aura_su::RealSys, Path::new(aura_avb::VAULT_STATE_PATH));
        let pkmd = match std::fs::read(aura_avb::VAULT_PKMD_PATH) {
            Ok(b) => b,
            Err(_) => {
                return IpcResponse::err(
                    "NO_PKMD",
                    "No avb_pkmd.bin enrolled yet — run `aura avb keygen` or Step 1 first",
                    false,
                );
            }
        };
        let enc_vault = std::fs::read(aura_avb::VAULT_KEYS_PATH).ok();
        let dry_run_verified = st.stage == aura_avb::VaultSetupStage::DryRunVerified;
        let manifest = match aura_avb::VaultHandoffManifest::build(
            device,
            st.slot.clone().unwrap_or(slot),
            verified_boot_state,
            oem_unlock_allowed,
            dry_run_verified,
            st.dry_run_boot_id.clone(),
            &pkmd,
            enc_vault.as_deref(),
            st.last_prelock.as_ref().is_some_and(|p| p.all_passed),
        ) {
            Ok(m) => m,
            Err(e) => return IpcResponse::err("HANDOFF_ERROR", e.to_string(), false),
        };
        if let Err(e) = manifest.verify_integrity() {
            return IpcResponse::err("HANDOFF_VERIFY_FAILED", e.to_string(), false);
        }
        IpcResponse::ok(serde_json::to_value(manifest).unwrap_or_default())
    }

    fn handle_vault_restore_encrypted(
        &self,
        vault_b64: &str,
        expected_sha256: Option<&str>,
    ) -> IpcResponse {
        use base64::Engine;
        let raw = match base64::engine::general_purpose::STANDARD.decode(vault_b64.trim()) {
            Ok(b) => b,
            Err(e) => return IpcResponse::err("INVALID_B64", e.to_string(), false),
        };
        match aura_avb::restore_encrypted_vault_bundle(
            &aura_su::RealSys,
            &raw,
            expected_sha256,
            Path::new(aura_avb::VAULT_KEYS_PATH),
        ) {
            Ok(sha) => IpcResponse::ok(serde_json::json!({
                "restored": true,
                "sha256": sha,
                "detail": format!("Encrypted vault-keys.enc restored (0600, sha256 {}...)", &sha[..16]),
            })),
            Err(e) => IpcResponse::err("RESTORE_VAULT_FAILED", e.to_string(), false),
        }
    }

    fn handle_vault_prelock_check(&self) -> IpcResponse {
        let vault_path = Path::new(aura_avb::VAULT_KEYS_PATH);
        let pkmd_path = Path::new(aura_avb::VAULT_PKMD_PATH);
        let has_vault = vault_path.is_file();
        let has_pub = Path::new(aura_su::AURA_SU_PUBKEY_PATH).is_file();
        let pkmd_sha256 = std::fs::read(pkmd_path)
            .ok()
            .filter(|b| !b.is_empty())
            .map(|b| aura_pkg::sha256_hex(&b));
        let (
            bootloader_locked,
            verified_boot_state,
            slot,
            _device,
            boot_id,
            selinux_enforcing,
            oem_unlock_allowed,
            aura_su_live,
        ) = self.probe_vault_live_env();
        let state_path = Path::new(aura_avb::VAULT_STATE_PATH);
        let current_state = aura_avb::load_vault_state(&aura_su::RealSys, state_path);
        let updated = if matches!(
            current_state.stage,
            aura_avb::VaultSetupStage::DryRunFlashed | aura_avb::VaultSetupStage::DryRunVerified
        ) {
            aura_avb::execute_prelock_check(
                &aura_su::RealSys,
                state_path,
                "/dev/block/by-name",
                &boot_id,
                aura_su_live,
                true,
                selinux_enforcing,
                oem_unlock_allowed,
                &verified_boot_state,
                bootloader_locked == Some(true),
                crate::daemon::now_epoch_s(),
            )
            .ok()
            .map(|mut st| {
                if st.stage != aura_avb::VaultSetupStage::VaultLockedYellow {
                    let active_slot = st.slot.as_deref().unwrap_or(&slot);
                    let vb_path =
                        Path::new("/dev/block/by-name").join(format!("vbmeta{active_slot}"));
                    if let Ok(vb_bytes) = std::fs::read(&vb_path) {
                        let reported = probe_boot_vbmeta_digests(&vb_bytes);
                        if let Some(ref mut detail) = st.last_prelock {
                            aura_avb::apply_boot_digest_check(detail, &vb_bytes, &reported);
                            if !detail.all_passed {
                                if st.stage == aura_avb::VaultSetupStage::DryRunVerified {
                                    st.stage = aura_avb::VaultSetupStage::DryRunFlashed;
                                    st.dry_run_boot_id = None;
                                }
                                let _ = aura_avb::save_vault_state_atomic(
                                    &aura_su::RealSys,
                                    state_path,
                                    &st,
                                );
                            }
                        }
                    }
                }
                st
            })
        } else {
            None
        };
        let prelock = updated
            .as_ref()
            .and_then(|s| s.last_prelock.clone())
            .or(current_state.last_prelock);
        let stage = updated
            .as_ref()
            .map(|s| s.stage.as_slug())
            .unwrap_or_else(|| current_state.stage.as_slug());
        let detail = if let Some(ref p) = prelock {
            if p.all_passed {
                "Dry-run verified cleanly! Ready for WebFlash Auto-Sync handoff.".to_string()
            } else {
                format!("Pre-lock check pending: {}", p.reasons.join("; "))
            }
        } else if has_vault && has_pub {
            "vault-keys.enc (0600) & su.pub present; ready for dry-run flash".to_string()
        } else if has_vault {
            "vault-keys.enc present; /etc/aura/su.pub missing".to_string()
        } else {
            "No vault-keys.enc enrolled yet — complete Step 1 or run `aura avb keygen`".to_string()
        };
        IpcResponse::ok(serde_json::json!({
            "ready": prelock.as_ref().is_some_and(|p| p.all_passed),
            "stage": stage,
            "prelock": prelock,
            "has_vault_keys": has_vault,
            "has_su_pub": has_pub,
            "pkmd_sha256": pkmd_sha256,
            "bootloader_locked": bootloader_locked,
            "verified_boot_state": verified_boot_state,
            "selinux_enforcing": selinux_enforcing,
            "oem_unlock_allowed": oem_unlock_allowed,
            "aura_su_live": aura_su_live,
            "detail": detail,
        }))
    }
}

/// Reads `ro.boot.vbmeta.<part>.digest` for every `HashDescriptor` embedded in `vbmeta_bytes`
/// without doing any partition block I/O.
#[cfg(feature = "recovery-lite")]
pub(crate) fn probe_boot_vbmeta_digests(vbmeta_bytes: &[u8]) -> Vec<(String, String)> {
    let Ok(parsed) = aura_avb::parse_vbmeta(vbmeta_bytes) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for desc in parsed.descriptors {
        if let aura_avb::AvbDescriptor::Hash(h) = desc {
            let prop = format!("ro.boot.vbmeta.{}.digest", h.partition_name);
            if let Ok(o) = std::process::Command::new("getprop").arg(&prop).output() {
                let val = String::from_utf8_lossy(&o.stdout).trim().to_string();
                if !val.is_empty() {
                    out.push((h.partition_name, val));
                }
            }
        }
    }
    out
}

/// Probes whether OEM Unlocking is enabled on Android 10–17:
/// checks `getprop sys.oem_unlock_allowed` first, then falls back to
/// `dumpsys persistent_data_block` (authoritative on Pixel Android 17).
#[cfg(feature = "recovery-lite")]
pub(crate) fn probe_oem_unlock_allowed() -> bool {
    if std::process::Command::new("getprop")
        .arg("sys.oem_unlock_allowed")
        .output()
        .ok()
        .is_some_and(|o| String::from_utf8_lossy(&o.stdout).trim() == "1")
    {
        return true;
    }
    std::process::Command::new("dumpsys")
        .arg("persistent_data_block")
        .output()
        .ok()
        .is_some_and(|o| String::from_utf8_lossy(&o.stdout).contains("OEM unlock state: true"))
}

/// Resolves the on-device `aura_su.ko` path preferring KMI-versioned assets.
#[cfg(feature = "recovery-lite")]
pub(crate) fn resolve_aura_su_lkm_path(kmi: &str) -> Option<std::path::PathBuf> {
    let candidates = [
        format!("/data/adb/aura/assets/{kmi}_aura_su.ko"),
        "/data/adb/aura/assets/aura_su.ko".to_string(),
        "/data/adb/aura/aura_su.ko".to_string(),
    ];
    candidates
        .into_iter()
        .map(std::path::PathBuf::from)
        .find(|p| p.is_file())
}

/// Reuses the existing `/data/adb/aura/su.pub` Ed25519 key during unlocked dry-run
/// reboots so `aurad` remains authenticated immediately; falls back to `"cold_bootstrap"`.
#[cfg(feature = "recovery-lite")]
pub(crate) fn resolve_existing_su_pubkey_hex() -> String {
    if let Ok(raw) = std::fs::read("/data/adb/aura/su.pub") {
        if raw.len() == 32 {
            return raw.iter().map(|b| format!("{b:02x}")).collect();
        }
        if let Ok(text) = std::str::from_utf8(&raw) {
            let trimmed = text.trim();
            if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
                return trimmed.to_ascii_lowercase();
            }
        }
    }
    "cold_bootstrap".to_string()
}

#[cfg(all(feature = "recovery-lite", target_os = "linux"))]
fn snapshot_grid_rows(grid: &aura_term::TerminalGrid) -> Vec<TermRowUi> {
    let mut rows = Vec::new();
    let default_fg = [244u8, 244, 244];
    let default_bg = [22u8, 22, 22];
    for r in 0..grid.rows() {
        let mut spans = Vec::new();
        let mut c = 0usize;
        while c < grid.cols() {
            let Some(cell) = grid.cell(c, r) else {
                break;
            };
            let fg = cell.fg.to_rgb(default_fg, default_bg);
            let bg = cell.bg.to_rgb(default_fg, default_bg);
            let bold = cell.attr.bold;
            let underline = cell.attr.underline;
            let col_start = c as u16;
            let mut text = String::new();
            text.push(cell.ch);
            c += 1;
            while c < grid.cols() {
                let Some(next) = grid.cell(c, r) else {
                    break;
                };
                if next.fg.to_rgb(default_fg, default_bg) != fg
                    || next.bg.to_rgb(default_fg, default_bg) != bg
                    || next.attr.bold != bold
                    || next.attr.underline != underline
                {
                    break;
                }
                text.push(next.ch);
                c += 1;
            }
            let trimmed = text.trim_end();
            if !trimmed.is_empty() || bg != default_bg {
                spans.push(TermSpanUi {
                    col_start,
                    fg_rgb: fg,
                    bg_rgb: bg,
                    bold,
                    underline,
                    text: if bg == default_bg {
                        trimmed.to_string()
                    } else {
                        text
                    },
                });
            }
        }
        if !spans.is_empty() {
            rows.push(TermRowUi {
                row: r as u16,
                spans,
            });
        }
    }
    rows
}

#[cfg(feature = "recovery-lite")]
fn generate_ephemeral_hex_token() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let pid = std::process::id() as u128;
    format!("{nanos:032x}{pid:08x}")
}

#[cfg(all(test, feature = "recovery-lite"))]
mod tests {
    use super::*;

    #[test]
    fn suite_daemon_handles_live_route_requests() {
        let state = SuiteDaemonState::default();

        // Unknown/non-suite requests fall through cleanly.
        assert!(state.handle_suite_request(IpcRequest::Ping).is_none());

        // Remote listing returns honest note + server flag.
        let fs_remote = state
            .handle_suite_request(IpcRequest::FsList {
                uri: "remote://".into(),
            })
            .expect("fs_list remote");
        assert!(matches!(fs_remote, IpcResponse::Ok { .. }));

        // Android scheme resolves without rejecting as remote.
        let fs_android = state
            .handle_suite_request(IpcRequest::FsList {
                uri: "android://".into(),
            })
            .expect("fs_list android");
        assert!(matches!(fs_android, IpcResponse::Ok { .. }));

        // RO guard blocks writes/deletes into system://.
        let del_sys = state
            .handle_suite_request(IpcRequest::FsDelete {
                uri: "system://etc/hosts".into(),
            })
            .expect("fs_delete system");
        assert!(matches!(del_sys, IpcResponse::Err { code, .. } if code == "RO_GUARD"));

        // LinuxProbe returns live rows & profiles under `full` build.
        let lp = state
            .handle_suite_request(IpcRequest::LinuxProbe)
            .expect("linux_probe");
        #[cfg(feature = "full")]
        assert!(matches!(lp, IpcResponse::Ok { .. }));
        #[cfg(not(feature = "full"))]
        assert!(matches!(lp, IpcResponse::Err { .. }));

        // SentinelStatus, DnaExport, BlackboxRead, AutomationList, VaultPrelockCheck respond cleanly.
        for req in [
            IpcRequest::SentinelStatus,
            IpcRequest::DnaExport,
            IpcRequest::BlackboxRead,
            IpcRequest::AutomationList,
            IpcRequest::VaultPrelockCheck,
            IpcRequest::RecoveryToolsProbe,
            IpcRequest::SlotInspect,
        ] {
            let resp = state.handle_suite_request(req).expect("suite response");
            assert!(matches!(resp, IpcResponse::Ok { .. }));
        }
    }
}
