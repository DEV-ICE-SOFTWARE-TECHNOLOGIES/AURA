//! AROMA Package & Cryptography Engine — Pure-Rust ZIP inspection, SHA-256, and Ed25519.

pub mod archive;
pub mod verify;

pub use archive::{ArchiveError, PackageArchive};
pub use verify::{VerifyError, sha256_hex, verify_ed25519, verify_sha256};
