use std::path::PathBuf;

use thiserror::Error;

#[derive(Debug, Error)]
pub enum RootError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("command `{cmd}` failed (exit {status}): {stderr}")]
    CommandFailed {
        cmd: String,
        status: i32,
        stderr: String,
    },

    #[error("path or resource not found: {0}")]
    NotFound(String),

    #[error("permission denied: {0}")]
    PermissionDenied(String),

    #[error("invalid setting `{key}`: {reason}")]
    InvalidSetting { key: String, reason: String },

    #[error("setting `{key}` is unsupported in current execution context")]
    UnsupportedInContext { key: String },

    #[error("capability unsupported by active backend for `{key}`")]
    UnsupportedCapability { key: String },

    #[error("invalid APatch SuperKey: {0}")]
    InvalidSuperKey(String),

    #[error("invalid or unsupported KMI: {0}")]
    InvalidKmi(String),

    #[error("APatch must target `boot` only, never `init_boot`: {0}")]
    ApatchBootOnlyViolation(PathBuf),

    #[error("artifact verification failed: {0}")]
    ArtifactVerificationFailed(String),

    #[cfg(feature = "full")]
    #[error("archive error: {0}")]
    Archive(#[from] aura_pkg::ArchiveError),

    #[error("verification error: {0}")]
    Verify(#[from] aura_pkg::VerifyError),

    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("boot guard error: {0}")]
    BootGuard(String),

    #[error("root backend error: {0}")]
    Backend(String),

    #[error("IPC error: {0}")]
    Ipc(String),

    #[error("takeover error: {0}")]
    Takeover(String),

    #[error("seamless security error: {0}")]
    Seamless(String),

    #[error("locked bootloader write guard blocked operation: {0}")]
    LockedBootloader(#[from] crate::session_guard::GuardError),

    #[error("soft-reboot unavailable (cold reboot blocked to preserve temp root): {0}")]
    SoftRebootUnavailable(String),
}

pub type RootResult<T> = Result<T, RootError>;
