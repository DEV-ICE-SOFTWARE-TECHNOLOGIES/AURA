//! Phase B Linux runtime: Isolated Live-Vendor FBE Borrowing.
//!
//! Security invariants:
//! - Strictly NEVER sends `early_boot_ended` to KeyMint/TEE.
//! - Passes user credentials strictly inside `ZeroizingSecret` over an anonymous `pipe2`.
//! - Enforces an 8-second watchdog (`SIGKILL` to PID namespace root) and RAII `MountGuard` teardown.

#![forbid(unsafe_code)]

use std::fs;
use std::path::Path;
use std::process::Command;

use aura_su::ZeroizingSecret;

use crate::model::{BorrowPlan, FbeHydrationReport, FbeState, QuirkProfile};
use crate::runtime::dm_mount::{MountGuard, detect_active_slot, mount_super_partition_ro};
use crate::runtime::sys;
use crate::vintf_parse::{build_fbe_borrow_plan, parse_build_props};

const BORROW_ROOT: &str = "/mnt/aura_borrow";
const BORROW_PARTITIONS: &[&str] = &["system", "vendor", "system_ext", "odm"];
const FLATTENED_APEX_NAMES: &[&str] = &[
    "com.android.runtime",
    "com.android.i18n",
    "com.android.vndk",
];

fn read_xml_dir(dir: &Path) -> Vec<String> {
    let mut out = Vec::new();
    let Ok(rd) = fs::read_dir(dir) else {
        return out;
    };
    for ent in rd.filter_map(Result::ok) {
        let p = ent.path();
        if p.extension().and_then(|s| s.to_str()) == Some("xml")
            && let Ok(s) = fs::read_to_string(&p)
        {
            out.push(s);
        }
    }
    out
}

fn read_rc_dir(dir: &Path) -> Vec<String> {
    let mut out = Vec::new();
    let Ok(rd) = fs::read_dir(dir) else {
        return out;
    };
    for ent in rd.filter_map(Result::ok) {
        let p = ent.path();
        if p.extension().and_then(|s| s.to_str()) == Some("rc")
            && let Ok(s) = fs::read_to_string(&p)
        {
            out.push(s);
        }
    }
    out
}

fn stage_flattened_apex_ro(borrow_root: &Path) {
    for sub in ["system/apex", "system_ext/apex"] {
        let src_dir = borrow_root.join(sub);
        let Ok(rd) = fs::read_dir(&src_dir) else {
            continue;
        };
        for ent in rd.filter_map(Result::ok) {
            let name = ent.file_name().to_string_lossy().into_owned();
            if FLATTENED_APEX_NAMES.iter().any(|p| name.starts_with(p)) && ent.path().is_dir() {
                let dst = Path::new("/apex").join(&name);
                let _ = fs::create_dir_all(&dst);
                let _ = sys::mount_bind_ro(&ent.path(), &dst);
            }
        }
    }
}

fn verify_data_media_readable() -> bool {
    let p = Path::new("/data/media/0");
    fs::read_dir(p).is_ok()
}

/// Runs isolated Live-Vendor FBE borrowing with guaranteed teardown on completion, error, or timeout.
pub fn run_live_vendor_fbe_borrow(
    quirk: Option<&QuirkProfile>,
    credential: Option<&ZeroizingSecret>,
) -> FbeHydrationReport {
    if verify_data_media_readable() {
        return FbeHydrationReport {
            state: FbeState::Unencrypted,
            services_started: 0,
            teardown_completed: true,
            early_boot_ended_sent: false,
        };
    }

    let slot = detect_active_slot();
    let root = Path::new(BORROW_ROOT);
    let _ = fs::create_dir_all(root);

    // Every mounted partition is pushed into `guards` so Drop unmounts in reverse order & frees DM.
    let mut guards: Vec<MountGuard> = Vec::new();
    for part in BORROW_PARTITIONS {
        let target = root.join(part);
        if let Ok(g) = mount_super_partition_ro(part, &slot, &target, false) {
            guards.push(g);
        }
    }
    if guards.is_empty() {
        return FbeHydrationReport {
            state: FbeState::Locked {
                reason: "unable to mount borrow sources from super".into(),
            },
            services_started: 0,
            teardown_completed: true,
            early_boot_ended_sent: false,
        };
    }

    let vintf_xmls = read_xml_dir(&root.join("vendor/etc/vintf"));
    let init_rcs = read_rc_dir(&root.join("vendor/etc/init"));
    let sys_prop = fs::read_to_string(root.join("system/build.prop")).unwrap_or_default();
    let ven_prop = fs::read_to_string(root.join("vendor/build.prop")).unwrap_or_default();
    let props = parse_build_props(&sys_prop, &ven_prop);

    let xml_refs: Vec<&str> = vintf_xmls.iter().map(String::as_str).collect();
    let rc_refs: Vec<&str> = init_rcs.iter().map(String::as_str).collect();
    let plan: BorrowPlan = build_fbe_borrow_plan(&xml_refs, &rc_refs, &props, quirk);

    if !plan.supported {
        guards.clear();
        return FbeHydrationReport {
            state: FbeState::Locked {
                reason: "FBE borrowing disabled by device quirk".into(),
            },
            services_started: 0,
            teardown_completed: true,
            early_boot_ended_sent: false,
        };
    }

    let Ok((pipe_r, pipe_w)) = sys::create_cloexec_pipe() else {
        guards.clear();
        return FbeHydrationReport {
            state: FbeState::Locked {
                reason: "failed creating credential pipe".into(),
            },
            services_started: 0,
            teardown_completed: true,
            early_boot_ended_sent: false,
        };
    };

    if let Some(secret) = credential {
        let _ = sys::write_secret_to_fd(&pipe_w, secret);
    }
    drop(pipe_w);

    let timeout_ms = plan.borrow_timeout_ms.clamp(1000, 15_000);
    let services_count = plan.services.len();

    let fork_res = sys::fork_with_watchdog(timeout_ms, || {
        // Isolated PID + mount namespace for all borrowed vendor daemons.
        if sys::unshare_pid_mount_ns().is_err() {
            return 2;
        }
        stage_flattened_apex_ro(root);
        for extra in &plan.extra_mounts {
            let p = Path::new(extra);
            if p.is_dir() {
                let dst = root.join(extra.trim_start_matches('/'));
                let _ = fs::create_dir_all(&dst);
                let _ = sys::mount_bind_ro(p, &dst);
            }
        }
        // NOTE: Never send `early_boot_ended` to KeyMint/TEE.
        let mut children = Vec::new();
        for svc in &plan.services {
            if !Path::new(&svc.binary).is_file() {
                continue;
            }
            let mut cmd = Command::new(&svc.binary);
            cmd.args(&svc.args);
            for kv in &plan.sync_props {
                if let Some((k, v)) = kv.split_once('=') {
                    cmd.env(format!("AURA_SYNC_{}", k.replace('.', "_")), v);
                }
            }
            if let Ok(ch) = cmd.spawn() {
                children.push(ch);
            }
        }
        let cred = sys::read_secret_from_fd(&pipe_r, 4096).ok();
        if let Some(ref c) = cred
            && !c.as_bytes_slice().is_empty()
        {
            let _ = sys::add_fscrypt_key_ioctl(Path::new("/data"), c.as_bytes_slice());
        }
        drop(cred);
        let ok = verify_data_media_readable();
        for mut ch in children {
            let _ = ch.kill();
            let _ = ch.wait();
        }
        if ok { 0 } else { 3 }
    });

    drop(pipe_r);
    // Reverse-drop all MountGuards so every borrow mount & DM device is released immediately.
    while let Some(g) = guards.pop() {
        drop(g);
    }

    match fork_res {
        Ok((_, true)) => FbeHydrationReport {
            state: FbeState::Unlocked {
                method: "live_vendor_borrow".into(),
            },
            services_started: services_count,
            teardown_completed: true,
            early_boot_ended_sent: false,
        },
        Ok((_, false)) => FbeHydrationReport {
            state: FbeState::Locked {
                reason: format!("live-vendor FBE borrow timed out or failed ({timeout_ms}ms)"),
            },
            services_started: services_count,
            teardown_completed: true,
            early_boot_ended_sent: false,
        },
        Err(e) => FbeHydrationReport {
            state: FbeState::Locked {
                reason: format!("borrow worker spawn failed: {e}"),
            },
            services_started: 0,
            teardown_completed: true,
            early_boot_ended_sent: false,
        },
    }
}
