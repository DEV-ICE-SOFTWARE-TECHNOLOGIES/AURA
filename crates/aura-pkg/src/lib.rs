//! AURA Package & Cryptography Engine — Pure-Rust ZIP inspection, packaging, SHA-256, Ed25519 & Installer.

pub mod archive;
pub mod installer;
pub mod verify;

pub use archive::{ArchiveError, PackageArchive};
pub use installer::{execute_live_package_install, inspect_zip_package, pack_directory_to_zip};
pub use verify::{VerifyError, sha256_hex, verify_ed25519, verify_sha256};
