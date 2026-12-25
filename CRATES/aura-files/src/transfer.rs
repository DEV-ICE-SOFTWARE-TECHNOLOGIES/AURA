//! Persistent pause/resume Transfer Queue with SHA-256 verification and conflict strategies.

use aura_pkg::sha256_hex;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConflictStrategy {
    Overwrite,
    #[default]
    Skip,
    Rename,
    Compare,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransferState {
    Queued,
    Running,
    Paused,
    Verified,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferJob {
    pub id: String,
    pub src: String,
    pub dst: String,
    pub total_bytes: u64,
    pub done_bytes: u64,
    pub verify_sha256: bool,
    pub expected_sha256: Option<String>,
    pub conflict: ConflictStrategy,
    pub state: TransferState,
}

impl TransferJob {
    pub fn verify_bytes(&mut self, data: &[u8]) -> bool {
        if !self.verify_sha256 {
            self.state = TransferState::Verified;
            return true;
        }
        let actual = sha256_hex(data);
        let ok = self
            .expected_sha256
            .as_deref()
            .map(|exp| exp.eq_ignore_ascii_case(&actual))
            .unwrap_or(true);
        self.state = if ok {
            TransferState::Verified
        } else {
            TransferState::Failed
        };
        ok
    }
}
