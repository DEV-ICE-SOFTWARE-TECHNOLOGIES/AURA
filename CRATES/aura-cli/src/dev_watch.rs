//! `aura dev watch` — Wireless SHA-256 delta-diff sync planner & colored log classifier.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct FileManifest {
    pub files: BTreeMap<String, String>, // relative path -> sha256 hex
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeltaPlan {
    pub upload: Vec<String>,
    pub remove: Vec<String>,
}

/// Computes the exact delta between local and remote SHA-256 file manifests.
pub fn compute_delta(local: &FileManifest, remote: &FileManifest) -> DeltaPlan {
    let mut upload = Vec::new();
    let mut remove = Vec::new();
    for (path, hash) in &local.files {
        if remote.files.get(path) != Some(hash) {
            upload.push(path.clone());
        }
    }
    for path in remote.files.keys() {
        if !local.files.contains_key(path) {
            remove.push(path.clone());
        }
    }
    upload.sort();
    remove.sort();
    DeltaPlan { upload, remove }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogSeverity {
    Info,
    Warn,
    Crash,
}

/// Classifies streamed `dmesg`/`logcat`/`aurad` lines for colorized terminal output.
pub fn classify_log_line(line: &str) -> LogSeverity {
    let low = line.to_ascii_lowercase();
    if low.contains("kernel panic")
        || low.contains("fatal")
        || low.contains("sigsegv")
        || low.contains("oops")
    {
        LogSeverity::Crash
    } else if low.contains("warn") || low.contains("retry") || low.contains("avc: denied") {
        LogSeverity::Warn
    } else {
        LogSeverity::Info
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delta_diff_and_log_classifier_work() {
        let mut local = FileManifest::default();
        local.files.insert("module.prop".into(), "aaa".into());
        local.files.insert("service.sh".into(), "bbb_new".into());
        let mut remote = FileManifest::default();
        remote.files.insert("module.prop".into(), "aaa".into());
        remote.files.insert("service.sh".into(), "bbb_old".into());
        remote.files.insert("stale.tmp".into(), "ccc".into());

        let plan = compute_delta(&local, &remote);
        assert_eq!(plan.upload, vec!["service.sh"]);
        assert_eq!(plan.remove, vec!["stale.tmp"]);

        assert_eq!(
            classify_log_line("Kernel panic - not syncing"),
            LogSeverity::Crash
        );
        assert_eq!(classify_log_line("avc: denied { read }"), LogSeverity::Warn);
        assert_eq!(classify_log_line("aurad ready"), LogSeverity::Info);
    }
}
