//! Minimal static PID 1 wrapper (`aura-init`) for AURA-SU `init_boot.img` integration.
//!
//! Responsibilities (strictly fail-safe):
//!   1. Read `/etc/aura/su.pub` and `/etc/aura/boot.cfg` from early initramfs.
//!   2. Load `/aura_su.ko` via `SYS_finit_module` with pinned Ed25519 key & boot params.
//!   3. Log a single diagnostic line to `/dev/kmsg`.
//!   4. Unconditionally `execv("/init.real", argv)` so stock Android always boots normally,
//!      even if module loading fails for any reason.

#[cfg(target_os = "linux")]
fn linux_main() {
    use std::ffi::CString;
    use std::fs::{self, OpenOptions};
    use std::io::Write;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::io::IntoRawFd;

    fn kmsg(msg: &str) {
        if let Ok(mut f) = OpenOptions::new().write(true).open("/dev/kmsg") {
            let _ = writeln!(f, "<6>aura-init: {msg}");
        }
    }

    let mut pubkey_hex = fs::read_to_string("/aura_su.pub")
        .or_else(|_| fs::read_to_string("/etc/aura/su.pub"))
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    let mut kmi = String::from("unknown");
    let mut trust_mode = String::from("2");
    let mut slot = String::from("_a");
    let mut skip_lkm = false;
    let mut cold_start_bootstrap = false;
    let mut hooks_enable = String::from("1");
    let mut daemon_path: Option<String> = None;
    if let Ok(cfg) =
        fs::read_to_string("/aura_boot.cfg").or_else(|_| fs::read_to_string("/etc/aura/boot.cfg"))
    {
        for line in cfg.lines() {
            if let Some(v) = line.strip_prefix("kmi=") {
                kmi = v.trim().to_string();
            } else if let Some(v) = line.strip_prefix("trust_mode=") {
                trust_mode = v.trim().to_string();
            } else if let Some(v) = line.strip_prefix("slot=") {
                slot = v.trim().to_string();
            } else if let Some(v) = line.strip_prefix("skip_lkm=") {
                skip_lkm = matches!(v.trim(), "1" | "true");
            } else if let Some(v) = line.strip_prefix("cold_start_bootstrap=") {
                cold_start_bootstrap = matches!(v.trim(), "1" | "true");
            } else if let Some(v) = line.strip_prefix("hooks_enable=") {
                hooks_enable = if matches!(v.trim(), "0" | "false") {
                    String::from("0")
                } else {
                    String::from("1")
                };
            } else if let Some(v) = line.strip_prefix("daemon_path=") {
                let trimmed = v.trim();
                if trimmed.starts_with('/') {
                    daemon_path = Some(trimmed.to_string());
                }
            }
        }
    }

    // Empty-/data Cold-Start Bootstrap: generate an ephemeral Ed25519 keypair in early init
    // before zygote when configured with `cold_start_bootstrap=1` and no pinned key yet.
    if cold_start_bootstrap && (pubkey_hex.is_empty() || pubkey_hex == "cold_bootstrap") {
        let mut seed = [0u8; 32];
        let mut got_random = false;
        // SAFETY: valid buffer pointer and length for SYS_getrandom.
        let gr_rc =
            unsafe { libc::syscall(libc::SYS_getrandom, seed.as_mut_ptr(), seed.len(), 0u32) };
        if gr_rc == 32 {
            got_random = true;
        } else if let Ok(mut f) = fs::File::open("/dev/urandom") {
            use std::io::Read;
            if f.read_exact(&mut seed).is_ok() {
                got_random = true;
            }
        }
        if got_random {
            use std::os::unix::fs::PermissionsExt;
            let sk = ed25519_dalek::SigningKey::from_bytes(&seed);
            let pk = sk.verifying_key().to_bytes();
            let mut seed_hex = hex::encode(seed);
            pubkey_hex = hex::encode(pk);
            if fs::write("/dev/.aura_cold_su.key", seed_hex.as_bytes()).is_ok() {
                let _ = fs::set_permissions(
                    "/dev/.aura_cold_su.key",
                    fs::Permissions::from_mode(0o600),
                );
                kmsg("cold-start: generated ephemeral Ed25519 su.key handoff");
            }
            // SAFETY: volatile zeroization prevents compiler elision.
            unsafe {
                for b in seed_hex.as_bytes_mut() {
                    std::ptr::write_volatile(b, 0);
                }
            }
        } else {
            kmsg("warn: cold-start CSPRNG failed; continuing without generated key");
        }
        // SAFETY: volatile zeroization of raw seed.
        for b in &mut seed {
            unsafe {
                std::ptr::write_volatile(b, 0);
            }
        }
    }

    // Stage optional self-contained runtime artifacts into tmpfs (`/dev/.aura_stage`, 0700)
    // before restoring stock `/init`.
    if std::path::Path::new("/aura_daemon.lz4").is_file()
        || std::path::Path::new("/aura_trigger_tpl.apk").is_file()
    {
        use std::os::unix::fs::PermissionsExt;
        let stage_dir = std::path::Path::new("/dev/.aura_stage");
        if fs::create_dir_all(stage_dir).is_ok() {
            let _ = fs::set_permissions(stage_dir, fs::Permissions::from_mode(0o700));
            for (src, dst, mode) in [
                (
                    "/aura_daemon.lz4",
                    "/dev/.aura_stage/aura_daemon.lz4",
                    0o600,
                ),
                (
                    "/aura_trigger_tpl.apk",
                    "/dev/.aura_stage/aura_trigger_tpl.apk",
                    0o644,
                ),
            ] {
                if std::path::Path::new(src).is_file() && fs::copy(src, dst).is_ok() {
                    let _ = fs::set_permissions(dst, fs::Permissions::from_mode(mode));
                }
            }
        }
    }

    if skip_lkm {
        kmsg("skip_lkm=1; bypassing finit_module");
    } else {
        let mut params = format!(
            "pubkey_hex={pubkey_hex} boot_mode=0 trust_mode={trust_mode} kmi_str={kmi} active_slot={slot} hooks_enable={hooks_enable}"
        );
        if let Some(dp) = &daemon_path {
            params.push_str(&format!(" daemon_path={dp}"));
        }
        match fs::File::open("/aura_su.ko") {
            Ok(file) => {
                let fd = file.into_raw_fd();
                if let Ok(c_params) = CString::new(params) {
                    // SAFETY: valid open fd and NUL-terminated module parameter string.
                    let rc =
                        unsafe { libc::syscall(libc::SYS_finit_module, fd, c_params.as_ptr(), 0) };
                    if rc == 0 {
                        kmsg("finit_module /aura_su.ko OK");
                    } else {
                        // SAFETY: reading thread-local errno immediately after syscall failure.
                        let err = unsafe { *libc::__errno_location() };
                        kmsg(&format!(
                            "finit_module /aura_su.ko FAILED rc={rc} errno={err}"
                        ));
                    }
                }
                // SAFETY: close raw fd opened above.
                unsafe { libc::close(fd) };
            }
            Err(e) => kmsg(&format!("open /aura_su.ko failed: {e}")),
        }
    }

    // Remove temporary ramdisk artifacts and atomically restore stock Android `/init`
    // so first_stage_init's `execv("/init", ["init", "selinux_setup"])` never loops.
    let _ = fs::remove_file("/aura_su.ko");
    let _ = fs::remove_file("/aura_su.pub");
    let _ = fs::remove_file("/aura_boot.cfg");
    let _ = fs::remove_file("/aura_daemon.lz4");
    let _ = fs::remove_file("/aura_trigger_tpl.apk");
    let exec_path = if fs::rename("/init.real", "/init").is_ok() {
        "/init"
    } else {
        kmsg("warn: rename(/init.real, /init) failed; falling back to /init.real");
        "/init.real"
    };

    // Preserve original argv and unconditionally hand control back to Android init.
    let mut argv_c: Vec<CString> = std::env::args_os()
        .filter_map(|a| CString::new(a.as_bytes()).ok())
        .collect();
    if argv_c.is_empty() {
        argv_c.push(CString::new("/init").expect("static cstr"));
    } else {
        argv_c[0] = CString::new("/init").expect("static cstr");
    }
    let mut argv_ptrs: Vec<*const libc::c_char> = argv_c.iter().map(|s| s.as_ptr()).collect();
    argv_ptrs.push(std::ptr::null());

    let real_init = CString::new(exec_path).expect("static cstr");
    // SAFETY: NUL-terminated path and NULL-terminated argv array.
    unsafe {
        libc::execv(real_init.as_ptr(), argv_ptrs.as_ptr());
    }
    kmsg("CRITICAL: execv(android init) failed");
}

#[cfg(target_os = "linux")]
fn main() {
    linux_main();
}

#[cfg(not(target_os = "linux"))]
fn main() {}
