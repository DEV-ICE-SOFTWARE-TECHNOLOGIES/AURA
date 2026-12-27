//! Minimal static PID 1 wrapper (`aura-init`) for AURA-SU `init_boot.img` integration.
//!
//! Responsibilities (strictly fail-safe):
//!   1. Read `/aura_su.pub` and `/aura_boot.cfg` from early initramfs.
//!   2. For self-contained empty-`/data` images (`aura_daemon.gz` / `aura_daemon.lz4`),
//!      decompress the daemon strictly before `SwitchRoot`, hold unlinked read-only FDs
//!      (`3..=8`) inside a short-lived forked child (zero writes, `SIGTERM` exit, 180 s cap),
//!      and point `daemon_path=/proc/<holder_pid>/fd/3`.
//!   3. Load `/aura_su.ko` via `SYS_finit_module` with pinned Ed25519 key & boot params.
//!   4. Unconditionally restore `/init.real -> /init` and `execv("/init", argv)` so stock
//!      Android always boots normally, even if staging or module loading fails.

#[cfg(target_os = "linux")]
static HOLDER_STOP: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

#[cfg(target_os = "linux")]
extern "C" fn holder_sigterm_handler(_sig: libc::c_int) {
    HOLDER_STOP.store(true, std::sync::atomic::Ordering::SeqCst);
}

#[cfg(target_os = "linux")]
fn linux_main() {
    use std::ffi::CString;
    use std::fs::{self, OpenOptions};
    use std::io::{Read, Write};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::io::IntoRawFd;

    fn kmsg(msg: &str) {
        if let Ok(mut f) = OpenOptions::new().write(true).open("/dev/kmsg") {
            let _ = writeln!(f, "<6>aura-init: {msg}");
        }
    }

    fn open_ro_fd(path: &str) -> libc::c_int {
        let Ok(c) = CString::new(path) else {
            return -1;
        };
        // SAFETY: NUL-terminated path with O_RDONLY only.
        unsafe { libc::open(c.as_ptr(), libc::O_RDONLY) }
    }

    fn zeroize_bytes(buf: &mut [u8]) {
        for b in buf {
            // SAFETY: volatile zeroization prevents compiler elision.
            unsafe {
                std::ptr::write_volatile(b, 0);
            }
        }
    }

    fn spawn_fd_holder(src_fds: [libc::c_int; 6]) -> Option<libc::pid_t> {
        // SAFETY: fork in single-threaded early PID 1 before threads exist.
        let pid = unsafe { libc::fork() };
        if pid < 0 {
            return None;
        }
        if pid == 0 {
            // Move all source FDs above slot 16 first so target slots 3..=8 never collide.
            let mut high = [-1 as libc::c_int; 6];
            for (i, &fd) in src_fds.iter().enumerate() {
                if fd >= 0 {
                    // SAFETY: valid open fd duplicated to >= 16 via F_DUPFD.
                    let nfd = unsafe { libc::fcntl(fd, libc::F_DUPFD, 16) };
                    if nfd >= 0 {
                        high[i] = nfd;
                    }
                }
            }
            for &fd in &src_fds {
                if fd >= 0 {
                    // SAFETY: closing original descriptor after moving high.
                    unsafe { libc::close(fd) };
                }
            }
            for fd in 3..=15 {
                // SAFETY: clearing target slots 3..=8 and low scratch FDs.
                unsafe { libc::close(fd) };
            }
            for (i, &fd) in high.iter().enumerate() {
                if fd >= 0 {
                    let target = (3 + i) as libc::c_int;
                    // SAFETY: moving FD cleanly into fixed slot 3..=8.
                    unsafe {
                        libc::dup2(fd, target);
                        libc::close(fd);
                    }
                }
            }
            // SAFETY: installing simple async-signal-safe SIGTERM handler.
            unsafe {
                libc::signal(
                    libc::SIGTERM,
                    holder_sigterm_handler as *const () as libc::sighandler_t,
                );
            }
            // Hold read-only unlinked FDs alive up to 180 s (or until aurad sends SIGTERM).
            for _ in 0..180 {
                if HOLDER_STOP.load(std::sync::atomic::Ordering::SeqCst) {
                    break;
                }
                // SAFETY: sleeping 1 s in holder child process.
                unsafe { libc::sleep(1) };
            }
            // SAFETY: immediate exit without running parent destructors/atexit.
            unsafe { libc::_exit(0) };
        }
        Some(pid)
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
    let mut cold_seed_hex: Option<String> = None;
    if cold_start_bootstrap && (pubkey_hex.is_empty() || pubkey_hex == "cold_bootstrap") {
        let mut seed = [0u8; 32];
        let mut got_random = false;
        // SAFETY: valid buffer pointer and length for SYS_getrandom.
        let gr_rc =
            unsafe { libc::syscall(libc::SYS_getrandom, seed.as_mut_ptr(), seed.len(), 0u32) };
        if gr_rc == 32 {
            got_random = true;
        } else if let Ok(mut f) = fs::File::open("/dev/urandom")
            && f.read_exact(&mut seed).is_ok()
        {
            got_random = true;
        }
        if got_random {
            let sk = ed25519_dalek::SigningKey::from_bytes(&seed);
            let pk = sk.verifying_key().to_bytes();
            cold_seed_hex = Some(hex::encode(seed));
            pubkey_hex = hex::encode(pk);
            kmsg("cold-start: generated ephemeral Ed25519 su.key handoff");
        } else {
            kmsg("warn: cold-start CSPRNG failed; continuing without generated key");
        }
        zeroize_bytes(&mut seed);
    }

    // SwitchRoot-proof FD holder: decompress embedded daemon to `/aura_daemon.bin`, close write FD,
    // reopen all self-contained assets read-only (`3..=8`), unlink them, and fork holder child.
    let daemon_gz_present = std::path::Path::new("/aura_daemon.gz").is_file();
    let daemon_lz4_present = std::path::Path::new("/aura_daemon.lz4").is_file();
    if daemon_gz_present || daemon_lz4_present {
        let tmp_bin = "/aura_daemon.bin";
        let decomp_ok = if daemon_gz_present {
            match fs::File::open("/aura_daemon.gz") {
                Ok(src) => match fs::File::create(tmp_bin) {
                    Ok(mut dst) => {
                        let mut dec = flate2::read::GzDecoder::new(src);
                        let res = std::io::copy(&mut dec, &mut dst).and_then(|_| dst.sync_all());
                        drop(dst);
                        res.is_ok()
                    }
                    Err(e) => {
                        kmsg(&format!("warn: create {tmp_bin} failed: {e}"));
                        false
                    }
                },
                Err(e) => {
                    kmsg(&format!("warn: open /aura_daemon.gz failed: {e}"));
                    false
                }
            }
        } else {
            match fs::read("/aura_daemon.lz4")
                .ok()
                .and_then(|raw| aura_su::boot_img_core::decompress_lz4_legacy(&raw).ok())
            {
                Some(bin) => fs::write(tmp_bin, &bin).is_ok(),
                None => {
                    kmsg("warn: decompress /aura_daemon.lz4 failed");
                    false
                }
            }
        };

        if decomp_ok {
            let _ = fs::set_permissions(tmp_bin, fs::Permissions::from_mode(0o700));
            let fd_daemon = open_ro_fd(tmp_bin);
            let _ = fs::remove_file(tmp_bin);

            let fd_trigger = open_ro_fd("/aura_trigger_tpl.apk");
            let fd_seed = if let Some(ref mut hex_seed) = cold_seed_hex {
                let sp = "/aura_cold_su.key";
                let ok = fs::write(sp, hex_seed.as_bytes()).is_ok();
                zeroize_bytes(unsafe { hex_seed.as_bytes_mut() });
                if ok {
                    let _ = fs::set_permissions(sp, fs::Permissions::from_mode(0o600));
                    let fd = open_ro_fd(sp);
                    let _ = fs::remove_file(sp);
                    fd
                } else {
                    -1
                }
            } else {
                -1
            };
            let fd_ko = open_ro_fd("/aura_su.ko");
            let fd_init = open_ro_fd("/init");
            let fd_dex = open_ro_fd("/aura_bridge.dex");

            let fds = [fd_daemon, fd_trigger, fd_seed, fd_ko, fd_init, fd_dex];
            if fd_daemon >= 0
                && let Some(holder_pid) = spawn_fd_holder(fds)
            {
                daemon_path = Some(format!("/proc/{holder_pid}/fd/3"));
                kmsg(&format!(
                    "cold-start: FD holder pid={holder_pid} armed (/proc/{holder_pid}/fd/3)"
                ));
            } else {
                kmsg("warn: cold-start FD holder failed to arm");
            }
            for fd in fds {
                if fd >= 0 {
                    // SAFETY: closing parent's copies after fork (or on failure).
                    unsafe { libc::close(fd) };
                }
            }
        } else {
            let _ = fs::remove_file(tmp_bin);
            kmsg("warn: cold-start daemon decompression failed; skipping holder");
        }
    }

    if let Some(ref mut hex_seed) = cold_seed_hex {
        // SAFETY: ensure seed buffer is always scrubbed even when no daemon was embedded.
        zeroize_bytes(unsafe { hex_seed.as_bytes_mut() });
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
    let _ = fs::remove_file("/aura_daemon.gz");
    let _ = fs::remove_file("/aura_daemon.lz4");
    let _ = fs::remove_file("/aura_trigger_tpl.apk");
    let _ = fs::remove_file("/aura_bridge.dex");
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
