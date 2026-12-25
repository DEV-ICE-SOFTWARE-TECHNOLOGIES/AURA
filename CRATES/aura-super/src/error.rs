//! Error types for `aura-super` (`liblp`, pre-flight, RO2RW & DFE).

use thiserror::Error;

pub type SuperResult<T> = Result<T, SuperError>;

#[derive(Debug, Error)]
pub enum SuperError {
    #[error("invalid liblp geometry: {0}")]
    InvalidGeometry(String),
    #[error("invalid liblp metadata header: {0}")]
    InvalidHeader(String),
    #[error("liblp checksum mismatch for {field}: expected {expected}, actual {actual}")]
    ChecksumMismatch {
        field: &'static str,
        expected: String,
        actual: String,
    },
    #[error("unsupported or corrupt super image: {0}")]
    CorruptImage(String),
    #[error("partition not found: {0}")]
    PartitionNotFound(String),
    #[error(
        "insufficient space in {location}: required {required_bytes} bytes, available {available_bytes} bytes"
    )]
    InsufficientSpace {
        location: String,
        required_bytes: u64,
        available_bytes: u64,
    },
    #[error(
        "virtual A/B merge is active or snapshotted ({status}); destructive super operations are blocked"
    )]
    VabMergeActive { status: String },
    #[error("direct flash requires PhysicalInputGate confirmation digest")]
    ConfirmationRequired,
    #[error("logical partitions are still mounted: {0}")]
    PartitionsMounted(String),
    #[error("mandatory super backup missing or invalid: {0}")]
    BackupError(String),
    #[error("DFE patch error: {0}")]
    DfeError(String),
    #[error("locked bootloader guard blocked super/vbmeta write: {0}")]
    LockedBootloader(#[from] aura_su::GuardError),
    #[error("root engine error: {0}")]
    Root(#[from] aura_su::RootError),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("serialization error: {0}")]
    Serde(String),
}
