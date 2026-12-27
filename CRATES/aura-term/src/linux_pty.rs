//! Real Linux `/dev/ptmx` PTY backend (`#[cfg(target_os = "linux")]`).
//!
//! Uses pure `libc` syscalls/ioctls compatible with both `musl` and Android `Bionic`
//! (`O_RDWR | O_NOCTTY | O_NONBLOCK`, `TIOCSPTLCK`, `TIOCGPTN`, `TIOCSCTTY`, `TIOCSWINSZ`).

use std::collections::BTreeMap;
use std::ffi::{CStr, CString};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use crate::profile::PrivilegeProfile;
use crate::pty::{PtyBackend, PtySessionInfo};

// Linux PTY ioctls (identical across aarch64 and x86_64).
#[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
const TIOCSPTLCK: libc::c_ulong = 0x4004_5431;
#[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
const TIOCGPTN: libc::c_ulong = 0x8004_5430;
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
const TIOCSPTLCK: libc::c_ulong = libc::TIOCSPTLCK;
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
const TIOCGPTN: libc::c_ulong = libc::TIOCGPTN;

struct LivePtySession {
    info: PtySessionInfo,
    master_fd: libc::c_int,
    child_pid: libc::pid_t,
}

impl LivePtySession {
    fn is_alive(&mut self) -> bool {
        if !self.info.alive {
            return false;
        }
        let mut status: libc::c_int = 0;
        let rc = unsafe { libc::waitpid(self.child_pid, &mut status, libc::WNOHANG) };
        if rc == self.child_pid || rc < 0 {
            self.info.alive = false;
        }
        self.info.alive
    }

    fn set_winsize(&self, cols: u16, rows: u16) -> Result<(), String> {
        let ws = libc::winsize {
            ws_row: rows.max(1),
            ws_col: cols.max(1),
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        let rc = unsafe { libc::ioctl(self.master_fd, libc::TIOCSWINSZ as _, &ws) };
        if rc < 0 {
            return Err(format!(
                "TIOCSWINSZ failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        Ok(())
    }

    fn shutdown(&mut self) {
        if self.info.alive {
            unsafe {
                libc::kill(self.child_pid, libc::SIGHUP);
            }
            let mut status: libc::c_int = 0;
            for _ in 0..20 {
                let rc = unsafe { libc::waitpid(self.child_pid, &mut status, libc::WNOHANG) };
                if rc == self.child_pid || rc < 0 {
                    self.info.alive = false;
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            if self.info.alive {
                unsafe {
                    libc::kill(self.child_pid, libc::SIGKILL);
                    libc::waitpid(self.child_pid, &mut status, 0);
                }
                self.info.alive = false;
            }
        }
        if self.master_fd >= 0 {
            unsafe {
                libc::close(self.master_fd);
            }
            self.master_fd = -1;
        }
    }
}

impl Drop for LivePtySession {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Real Linux `/dev/ptmx` PTY backend for `aurad` and `aura term`.
#[derive(Default)]
pub struct LinuxPtyBackend {
    sessions: BTreeMap<String, LivePtySession>,
    shell_override: Option<String>,
}

impl LinuxPtyBackend {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_shell(shell: impl Into<String>) -> Self {
        Self {
            sessions: BTreeMap::new(),
            shell_override: Some(shell.into()),
        }
    }

    /// Resizes an active PTY session window.
    pub fn resize(&mut self, id: &str, cols: u16, rows: u16) -> Result<(), String> {
        let sess = self
            .sessions
            .get_mut(id)
            .ok_or_else(|| format!("unknown session '{id}'"))?;
        sess.set_winsize(cols, rows)?;
        sess.info.cols = cols.max(1);
        sess.info.rows = rows.max(1);
        Ok(())
    }

    fn resolve_shell(&self, profile: PrivilegeProfile) -> String {
        if let Some(ref s) = self.shell_override {
            return s.clone();
        }
        let candidates: &[&str] = match profile {
            PrivilegeProfile::HostRoot | PrivilegeProfile::RecoveryEmergency => {
                &["/system/bin/sh", "/bin/sh", "/usr/bin/sh"]
            }
            PrivilegeProfile::ContainerUser => &["/bin/sh", "/system/bin/sh", "/usr/bin/sh"],
        };
        for c in candidates {
            if Path::new(c).exists() {
                return (*c).to_string();
            }
        }
        "/bin/sh".to_string()
    }

    fn open_ptmx_and_slave() -> Result<(libc::c_int, CString), String> {
        let ptmx = CString::new("/dev/ptmx").map_err(|e| e.to_string())?;
        let master_fd = unsafe {
            libc::open(
                ptmx.as_ptr(),
                libc::O_RDWR | libc::O_NOCTTY | libc::O_NONBLOCK,
            )
        };
        if master_fd < 0 {
            return Err(format!(
                "open /dev/ptmx failed: {}",
                std::io::Error::last_os_error()
            ));
        }

        let mut unlock: libc::c_int = 0;
        if unsafe { libc::ioctl(master_fd, TIOCSPTLCK as _, &mut unlock) } < 0 {
            let err = std::io::Error::last_os_error();
            unsafe { libc::close(master_fd) };
            return Err(format!("TIOCSPTLCK failed: {err}"));
        }

        let mut pty_num: libc::c_uint = 0;
        if unsafe { libc::ioctl(master_fd, TIOCGPTN as _, &mut pty_num) } < 0 {
            let err = std::io::Error::last_os_error();
            unsafe { libc::close(master_fd) };
            return Err(format!("TIOCGPTN failed: {err}"));
        }

        let slave_path = format!("/dev/pts/{pty_num}");
        let slave_c = CString::new(slave_path).map_err(|e| {
            unsafe { libc::close(master_fd) };
            e.to_string()
        })?;
        Ok((master_fd, slave_c))
    }
}

impl PtyBackend for LinuxPtyBackend {
    fn spawn(
        &mut self,
        id: &str,
        profile: PrivilegeProfile,
        cols: u16,
        rows: u16,
    ) -> Result<(), String> {
        if self.sessions.contains_key(id) {
            self.kill(id)?;
        }
        let (master_fd, slave_c) = Self::open_ptmx_and_slave()?;
        let shell = self.resolve_shell(profile);
        let shell_c = CString::new(Path::new(&shell).as_os_str().as_bytes()).map_err(|e| {
            unsafe { libc::close(master_fd) };
            e.to_string()
        })?;
        let term_env = CString::new("TERM=xterm-256color").expect("static env");
        let argv = [shell_c.as_ptr(), std::ptr::null()];
        let envp = [term_env.as_ptr(), std::ptr::null()];

        let pid = unsafe { libc::fork() };
        if pid < 0 {
            let err = std::io::Error::last_os_error();
            unsafe { libc::close(master_fd) };
            return Err(format!("fork failed: {err}"));
        }

        if pid == 0 {
            // Child process: detach session, open slave PTY as controlling terminal, exec shell.
            unsafe {
                libc::close(master_fd);
                if libc::setsid() < 0 {
                    libc::_exit(126);
                }
                let slave_fd = libc::open(slave_c.as_ptr(), libc::O_RDWR);
                if slave_fd < 0 {
                    libc::_exit(125);
                }
                let _ = libc::ioctl(slave_fd, libc::TIOCSCTTY as _, 0);
                libc::dup2(slave_fd, 0);
                libc::dup2(slave_fd, 1);
                libc::dup2(slave_fd, 2);
                if slave_fd > 2 {
                    libc::close(slave_fd);
                }
                libc::execve(
                    CStr::from_ptr(shell_c.as_ptr()).as_ptr(),
                    argv.as_ptr(),
                    envp.as_ptr(),
                );
                libc::_exit(127);
            }
        }

        let session = LivePtySession {
            info: PtySessionInfo {
                id: id.to_string(),
                profile,
                cols: cols.max(1),
                rows: rows.max(1),
                alive: true,
            },
            master_fd,
            child_pid: pid,
        };
        let _ = session.set_winsize(cols, rows);
        self.sessions.insert(id.to_string(), session);
        Ok(())
    }

    fn write_input(&mut self, id: &str, data: &[u8]) -> Result<(), String> {
        let sess = self
            .sessions
            .get_mut(id)
            .ok_or_else(|| format!("unknown session '{id}'"))?;
        let mut written = 0usize;
        while written < data.len() {
            let n = unsafe {
                libc::write(
                    sess.master_fd,
                    data[written..].as_ptr() as *const libc::c_void,
                    data.len() - written,
                )
            };
            if n > 0 {
                written += n as usize;
            } else if n < 0 {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EAGAIN)
                    || err.raw_os_error() == Some(libc::EWOULDBLOCK)
                {
                    std::thread::sleep(std::time::Duration::from_millis(2));
                    continue;
                }
                return Err(format!("PTY write failed: {err}"));
            } else {
                break;
            }
        }
        Ok(())
    }

    fn read_output(&mut self, id: &str) -> Result<Vec<u8>, String> {
        let sess = self
            .sessions
            .get_mut(id)
            .ok_or_else(|| format!("unknown session '{id}'"))?;
        let mut out = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            let n = unsafe {
                libc::read(
                    sess.master_fd,
                    buf.as_mut_ptr() as *mut libc::c_void,
                    buf.len(),
                )
            };
            if n > 0 {
                out.extend_from_slice(&buf[..n as usize]);
                if out.len() >= 65536 {
                    break;
                }
            } else if n < 0 {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EAGAIN)
                    || err.raw_os_error() == Some(libc::EWOULDBLOCK)
                    || err.raw_os_error() == Some(libc::EIO)
                {
                    break;
                }
                return Err(format!("PTY read failed: {err}"));
            } else {
                break;
            }
        }
        let _ = sess.is_alive();
        Ok(out)
    }

    fn kill(&mut self, id: &str) -> Result<(), String> {
        let mut sess = self
            .sessions
            .remove(id)
            .ok_or_else(|| format!("unknown session '{id}'"))?;
        sess.shutdown();
        Ok(())
    }

    fn list(&self) -> Vec<PtySessionInfo> {
        self.sessions.values().map(|s| s.info.clone()).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vt::TerminalGrid;

    #[test]
    fn linux_pty_spawns_shell_runs_command_and_feeds_vt_grid() {
        let mut pty = LinuxPtyBackend::with_shell("/bin/sh");
        pty.spawn("t1", PrivilegeProfile::ContainerUser, 80, 24)
            .expect("spawn /bin/sh on /dev/ptmx");
        pty.write_input("t1", b"echo AURA_PTY_OK\nexit\n")
            .expect("write input");

        let mut collected = Vec::new();
        for _ in 0..40 {
            let chunk = pty.read_output("t1").expect("read output");
            collected.extend_from_slice(&chunk);
            if String::from_utf8_lossy(&collected).contains("AURA_PTY_OK") {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }

        let text = String::from_utf8_lossy(&collected);
        assert!(
            text.contains("AURA_PTY_OK"),
            "unexpected PTY output: {text:?}"
        );

        let mut grid = TerminalGrid::new(80, 24, 100);
        grid.feed_str(&text);
        let dirty = grid.take_dirty_rle_rows();
        assert!(!dirty.is_empty());

        pty.kill("t1").expect("kill session");
        assert!(pty.list().is_empty());
    }
}
