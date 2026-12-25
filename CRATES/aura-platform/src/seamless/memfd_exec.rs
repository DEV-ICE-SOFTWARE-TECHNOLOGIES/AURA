//! Sealed `memfd_create` + SHA-256 self-verification + `F_ADD_SEALS` + `execveat(..., AT_EMPTY_PATH)`
//! execution guard for Path B (RAM Soft-Recovery).

use sha2::{Digest, Sha256};
use thiserror::Error;

/// Standard Linux kernel file sealing constants (`linux/fcntl.h`).
pub const F_SEAL_SEAL: i32 = 0x0001;
pub const F_SEAL_SHRINK: i32 = 0x0002;
pub const F_SEAL_GROW: i32 = 0x0004;
pub const F_SEAL_WRITE: i32 = 0x0008;
pub const REQUIRED_SEALS: i32 = F_SEAL_WRITE | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL;

#[derive(Debug, Error)]
pub enum MemfdError {
    #[error("refusing to load empty binary into sealed memfd")]
    EmptyBinary,
    #[error("SHA-256 self-check mismatch (expected {expected}, got {actual})")]
    HashMismatch { expected: String, actual: String },
    #[error("memfd syscall `{op}` failed with errno {errno}")]
    SyscallFailed { op: &'static str, errno: i32 },
    #[error("missing required memfd seals (expected 0x{expected:x}, got 0x{actual:x})")]
    MissingSeals { expected: i32, actual: i32 },
    #[error("sealed memfd execution requires Linux")]
    UnsupportedPlatform,
}

/// OS-free verified plan for launching a self-checked binary from a sealed anonymous `memfd`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemfdExecPlan {
    pub binary_sha256: String,
    pub binary_len: usize,
    pub argv: Vec<String>,
    pub required_seals: i32,
}

impl MemfdExecPlan {
    /// Verifies `binary` integrity against `expected_sha256` before allocating any kernel `memfd`.
    pub fn prepare_and_verify(
        binary: &[u8],
        expected_sha256: &str,
        argv: Vec<String>,
    ) -> Result<Self, MemfdError> {
        if binary.is_empty() {
            return Err(MemfdError::EmptyBinary);
        }
        let mut h = Sha256::new();
        h.update(binary);
        let actual = hex::encode(h.finalize());
        let expected = expected_sha256.trim().to_ascii_lowercase();
        if actual != expected {
            return Err(MemfdError::HashMismatch { expected, actual });
        }
        Ok(Self {
            binary_sha256: actual,
            binary_len: binary.len(),
            argv,
            required_seals: REQUIRED_SEALS,
        })
    }
}

#[cfg(target_os = "linux")]
pub struct SealedMemfd {
    fd: std::os::unix::io::RawFd,
    pub sha256: String,
    pub len: usize,
}

#[cfg(target_os = "linux")]
impl SealedMemfd {
    const MFD_CLOEXEC: libc::c_uint = 0x0001;
    const MFD_ALLOW_SEALING: libc::c_uint = 0x0002;
    const F_ADD_SEALS: libc::c_int = 1033;
    const F_GET_SEALS: libc::c_int = 1034;
    const AT_EMPTY_PATH: libc::c_int = 0x1000;

    fn last_errno() -> i32 {
        std::io::Error::last_os_error().raw_os_error().unwrap_or(-1)
    }

    /// Creates an anonymous `memfd`, writes `binary`, re-reads & verifies its SHA-256,
    /// applies `F_SEAL_WRITE | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL`, and asserts
    /// all seals are enforced by the kernel.
    pub fn create_and_seal(
        name: &str,
        binary: &[u8],
        expected_sha256: &str,
    ) -> Result<Self, MemfdError> {
        let plan = MemfdExecPlan::prepare_and_verify(binary, expected_sha256, Vec::new())?;
        let c_name = std::ffi::CString::new(name).map_err(|_| MemfdError::SyscallFailed {
            op: "CString::new",
            errno: libc::EINVAL,
        })?;

        let fd = unsafe {
            libc::syscall(
                libc::SYS_memfd_create,
                c_name.as_ptr(),
                Self::MFD_CLOEXEC | Self::MFD_ALLOW_SEALING,
            )
        } as std::os::unix::io::RawFd;
        if fd < 0 {
            return Err(MemfdError::SyscallFailed {
                op: "memfd_create",
                errno: Self::last_errno(),
            });
        }

        // Write full payload
        let mut written = 0usize;
        while written < binary.len() {
            let n = unsafe {
                libc::write(
                    fd,
                    binary[written..].as_ptr() as *const libc::c_void,
                    binary.len() - written,
                )
            };
            if n <= 0 {
                let err = Self::last_errno();
                unsafe { libc::close(fd) };
                return Err(MemfdError::SyscallFailed {
                    op: "write",
                    errno: err,
                });
            }
            written += n as usize;
        }

        // Rewind & re-hash from the kernel memfd before sealing
        if unsafe { libc::lseek(fd, 0, libc::SEEK_SET) } < 0 {
            let err = Self::last_errno();
            unsafe { libc::close(fd) };
            return Err(MemfdError::SyscallFailed {
                op: "lseek",
                errno: err,
            });
        }
        let mut readback = vec![0u8; binary.len()];
        let mut read_total = 0usize;
        while read_total < readback.len() {
            let n = unsafe {
                libc::read(
                    fd,
                    readback[read_total..].as_mut_ptr() as *mut libc::c_void,
                    readback.len() - read_total,
                )
            };
            if n <= 0 {
                let err = Self::last_errno();
                unsafe { libc::close(fd) };
                return Err(MemfdError::SyscallFailed {
                    op: "read",
                    errno: err,
                });
            }
            read_total += n as usize;
        }
        let mut h = Sha256::new();
        h.update(&readback);
        let actual_rb = hex::encode(h.finalize());
        if actual_rb != plan.binary_sha256 {
            unsafe { libc::close(fd) };
            return Err(MemfdError::HashMismatch {
                expected: plan.binary_sha256,
                actual: actual_rb,
            });
        }

        // Apply full immutable seals
        if unsafe { libc::fcntl(fd, Self::F_ADD_SEALS, REQUIRED_SEALS) } < 0 {
            let err = Self::last_errno();
            unsafe { libc::close(fd) };
            return Err(MemfdError::SyscallFailed {
                op: "fcntl(F_ADD_SEALS)",
                errno: err,
            });
        }
        let active_seals = unsafe { libc::fcntl(fd, Self::F_GET_SEALS) };
        if active_seals < 0 {
            let err = Self::last_errno();
            unsafe { libc::close(fd) };
            return Err(MemfdError::SyscallFailed {
                op: "fcntl(F_GET_SEALS)",
                errno: err,
            });
        }
        if (active_seals & REQUIRED_SEALS) != REQUIRED_SEALS {
            unsafe { libc::close(fd) };
            return Err(MemfdError::MissingSeals {
                expected: REQUIRED_SEALS,
                actual: active_seals,
            });
        }

        Ok(Self {
            fd,
            sha256: plan.binary_sha256,
            len: plan.binary_len,
        })
    }

    pub fn as_raw_fd(&self) -> std::os::unix::io::RawFd {
        self.fd
    }

    /// Executes the sealed anonymous binary directly via `execveat(fd, "", argv, envp, AT_EMPTY_PATH)`.
    pub fn execveat_self(&self, argv: &[&str], envp: &[&str]) -> Result<(), MemfdError> {
        let empty = std::ffi::CString::new("").unwrap();
        let c_args: Vec<std::ffi::CString> = argv
            .iter()
            .filter_map(|s| std::ffi::CString::new(*s).ok())
            .collect();
        let mut arg_ptrs: Vec<*const libc::c_char> = c_args.iter().map(|s| s.as_ptr()).collect();
        arg_ptrs.push(std::ptr::null());

        let c_envs: Vec<std::ffi::CString> = envp
            .iter()
            .filter_map(|s| std::ffi::CString::new(*s).ok())
            .collect();
        let mut env_ptrs: Vec<*const libc::c_char> = c_envs.iter().map(|s| s.as_ptr()).collect();
        env_ptrs.push(std::ptr::null());

        let rc = unsafe {
            libc::syscall(
                libc::SYS_execveat,
                self.fd,
                empty.as_ptr(),
                arg_ptrs.as_ptr(),
                env_ptrs.as_ptr(),
                Self::AT_EMPTY_PATH,
            )
        };
        if rc < 0 {
            return Err(MemfdError::SyscallFailed {
                op: "execveat",
                errno: Self::last_errno(),
            });
        }
        Ok(())
    }
}

#[cfg(target_os = "linux")]
impl Drop for SealedMemfd {
    fn drop(&mut self) {
        if self.fd >= 0 {
            unsafe {
                libc::close(self.fd);
            }
            self.fd = -1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sha256_of(bytes: &[u8]) -> String {
        let mut h = Sha256::new();
        h.update(bytes);
        hex::encode(h.finalize())
    }

    #[test]
    fn memfd_exec_plan_verifies_sha256_and_rejects_empty_or_tampered() {
        let bin = b"\x7fELF-aura-test-payload";
        let digest = sha256_of(bin);

        let plan = MemfdExecPlan::prepare_and_verify(bin, &digest, vec!["aura".into()]).unwrap();
        assert_eq!(plan.binary_len, bin.len());
        assert_eq!(plan.required_seals, REQUIRED_SEALS);

        assert!(matches!(
            MemfdExecPlan::prepare_and_verify(b"", &digest, vec![]),
            Err(MemfdError::EmptyBinary)
        ));
        assert!(matches!(
            MemfdExecPlan::prepare_and_verify(b"\x7fELF-tampered", &digest, vec![]),
            Err(MemfdError::HashMismatch { .. })
        ));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_memfd_sealing_rejects_subsequent_write_with_eperm() {
        let bin = b"\x7fELF-aura-seal-test";
        let digest = sha256_of(bin);
        let memfd = SealedMemfd::create_and_seal("aura-seal-test", bin, &digest).unwrap();

        let rc = unsafe { libc::write(memfd.as_raw_fd(), b"X".as_ptr() as *const _, 1) };
        assert_eq!(rc, -1);
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::EPERM)
        );
    }
}
