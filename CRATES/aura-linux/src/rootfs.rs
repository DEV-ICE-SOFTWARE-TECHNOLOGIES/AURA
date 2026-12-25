//! Rootfs storage & snapshot lifecycle manager (loop images, `aura-super`/LUKS2, `/aura/shared`).

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RootfsStorage {
    LoopImage { path: String, fs: String },
    SuperLogical { partition: String, luks2: bool },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinuxSnapshot {
    pub id: String,
    pub instance_id: String,
    pub created_epoch_s: u64,
    pub note: String,
}

#[derive(Debug, Clone, Default)]
pub struct SnapshotStore {
    snapshots: Vec<LinuxSnapshot>,
}

impl SnapshotStore {
    pub fn create(
        &mut self,
        instance_id: &str,
        id: &str,
        epoch_s: u64,
        note: &str,
    ) -> LinuxSnapshot {
        let snap = LinuxSnapshot {
            id: id.to_string(),
            instance_id: instance_id.to_string(),
            created_epoch_s: epoch_s,
            note: note.to_string(),
        };
        self.snapshots.push(snap.clone());
        snap
    }

    pub fn list(&self, instance_id: &str) -> Vec<&LinuxSnapshot> {
        self.snapshots
            .iter()
            .filter(|s| s.instance_id == instance_id)
            .collect()
    }

    pub fn remove(&mut self, id: &str) -> bool {
        let before = self.snapshots.len();
        self.snapshots.retain(|s| s.id != id);
        self.snapshots.len() != before
    }
}
