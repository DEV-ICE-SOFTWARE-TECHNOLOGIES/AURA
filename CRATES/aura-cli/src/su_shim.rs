//! Minimal Pure-Rust multi-call `su` compatibility shim (`argv[0]` basename == `"su"`).
//!
//! Invoked exclusively when the kernel redirects an allowlisted UID holding
//! `AURA_SU_FLAG_EXPOSE_LEGACY_SU_SHIM` to `/data/adb/aura/bin/su`.
//! Global `/system/bin/su` is never created on disk (Zero-Touch default).

use std::env;
use std::path::Path;
use std::process::{Command, ExitCode};

/// Checks if the current process was invoked as `su` and executes the requested root shell.
pub fn maybe_exec_su_shim() -> Option<ExitCode> {
    let argv0 = env::args_os().next()?;
    let base = Path::new(&argv0).file_name()?.to_str()?;
    if base != "su" {
        return None;
    }
    Some(run_su_shim(&env::args().skip(1).collect::<Vec<_>>()))
}

fn run_su_shim(args: &[String]) -> ExitCode {
    #[cfg(all(target_os = "linux", feature = "full"))]
    {
        let ruid = unsafe { libc::getuid() };
        let euid = unsafe { libc::geteuid() };
        if ruid != 0 && euid != 0 {
            eprintln!("su: permission denied");
            return ExitCode::from(126);
        }
        if ruid != 0 && euid == 0 {
            unsafe {
                libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
            }
            let argv_preview = if args.is_empty() {
                "su".to_string()
            } else {
                let mut s = format!("su {}", args.join(" "));
                s.truncate(120);
                s
            };
            let comm = std::fs::read_to_string("/proc/self/comm")
                .map(|s| s.trim().chars().take(15).collect::<String>())
                .unwrap_or_else(|_| "su".into());
            let mut transport =
                match aura_su::NetlinkTransport::connect(aura_su::TrustMode::AuraFull, None) {
                    Ok(t) => t,
                    Err(e) => {
                        unsafe {
                            let _ = libc::setresuid(ruid, ruid, ruid);
                        }
                        eprintln!("su: permission denied ({e})");
                        return ExitCode::from(126);
                    }
                };
            let dec = match transport.prompt_wait(&comm, &argv_preview, 20) {
                Ok(d) => d,
                Err(_) => {
                    unsafe {
                        let _ = libc::setresuid(ruid, ruid, ruid);
                    }
                    eprintln!("su: permission denied (timeout)");
                    return ExitCode::from(126);
                }
            };
            match dec.decision {
                aura_su::PromptDecisionKind::AllowFull
                | aura_su::PromptDecisionKind::AllowOneShot => {
                    let g_rc = unsafe { libc::setresgid(0, 0, 0) };
                    let u_rc = unsafe { libc::setresuid(0, 0, 0) };
                    if g_rc != 0 || u_rc != 0 {
                        eprintln!("su: failed to commit root credentials");
                        return ExitCode::from(126);
                    }
                }
                aura_su::PromptDecisionKind::AllowScoped => {
                    unsafe {
                        let _ = libc::setresuid(ruid, ruid, ruid);
                    }
                    eprintln!("su: granted scoped role (not full root shell)");
                    return ExitCode::from(126);
                }
                aura_su::PromptDecisionKind::DenyOnce | aura_su::PromptDecisionKind::DenyPerm => {
                    unsafe {
                        let _ = libc::setresuid(ruid, ruid, ruid);
                    }
                    eprintln!("su: permission denied");
                    return ExitCode::from(126);
                }
            }
        }
    }

    let mut shell = String::from("/system/bin/sh");
    let mut command: Option<String> = None;
    let mut i = 0usize;

    while i < args.len() {
        let arg = args[i].as_str();
        match arg {
            "-v" | "--version" => {
                println!("27.0:AURA-SU");
                return ExitCode::SUCCESS;
            }
            "-V" => {
                println!("27000");
                return ExitCode::SUCCESS;
            }
            "-h" | "--help" => {
                println!("AURA-SU 27.0 compatibility shim");
                return ExitCode::SUCCESS;
            }
            "-mm"
            | "--mount-master"
            | "-M"
            | "-"
            | "-l"
            | "--login"
            | "-p"
            | "--preserve-environment" => {
                i += 1;
            }
            "-cn" | "--context" => {
                i += 2;
            }
            "-s" | "--shell" => {
                if let Some(s) = args.get(i + 1) {
                    shell = s.clone();
                }
                i += 2;
            }
            "-c" | "--command" => {
                if i + 1 < args.len() {
                    command = Some(args[i + 1..].join(" "));
                }
                break;
            }
            "0" | "root" => {
                i += 1;
            }
            _ => {
                i += 1;
            }
        }
    }

    let mut cmd = Command::new(&shell);
    if let Some(c) = command {
        cmd.arg("-c").arg(c);
    }

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        let err = cmd.exec();
        eprintln!("su: failed to exec {shell}: {err}");
        ExitCode::from(127)
    }
    #[cfg(not(unix))]
    {
        let _ = cmd;
        ExitCode::FAILURE
    }
}
