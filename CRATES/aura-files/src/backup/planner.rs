//! Auto-naming, presets, cache/junk excludes & hybrid backup planner.

#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};

pub const DEFAULT_HYBRID_THRESHOLD_BYTES: u64 = 10 * 1024 * 1024; // 10 MiB
pub const DEFAULT_BUNDLE_TARGET_BYTES: u64 = 128 * 1024 * 1024; // 128 MiB

pub const DEFAULT_EXCLUDE_PATTERNS: &[&str] = &[
    "Android/data/*/cache/**",
    "Android/obb/**/*.tmp",
    ".thumbnails/**",
    "**/cache/**",
    "**/code_cache/**",
    "**/.Trash*/**",
    "**/*.tmp",
    "**/*.bak.tmp",
    "data/adb/aura/attest/**",
    "**/aura/attest/**",
    "data/adb/aura/su.key",
    "**/aura/su.key",
    "data/adb/aura/vault-keys.enc",
    "**/aura/vault-keys.enc",
    "**/vault-keys.enc",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackupPreset {
    #[default]
    PreUnlockEssentials,
    FullDevice,
    RawUserdata,
}

impl BackupPreset {
    pub fn from_slug(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "pre_unlock_essentials" | "pre-unlock" | "pre_unlock" => {
                Some(Self::PreUnlockEssentials)
            }
            "full_device" | "full" => Some(Self::FullDevice),
            "raw_userdata" | "raw" => Some(Self::RawUserdata),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PreUnlockEssentials => "pre_unlock_essentials",
            Self::FullDevice => "full_device",
            Self::RawUserdata => "raw_userdata",
        }
    }

    pub const fn includes_appdata(self) -> bool {
        matches!(self, Self::FullDevice)
    }

    pub const fn includes_meta(self) -> bool {
        matches!(self, Self::PreUnlockEssentials | Self::FullDevice)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackupMode {
    #[default]
    Hybrid,
    OneToOne,
}

impl BackupMode {
    pub fn from_slug(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "hybrid" => Some(Self::Hybrid),
            "1to1" | "one_to_one" | "direct" => Some(Self::OneToOne),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CompressionAlgo {
    #[default]
    Lz4,
    Gzip,
}

impl CompressionAlgo {
    pub const fn extension(self) -> &'static str {
        match self {
            Self::Lz4 => ".tar.lz4",
            Self::Gzip => ".tar.gz",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceCategory {
    #[default]
    MediaFile,
    MetaFile,
    AppData,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceFileEntry {
    pub rel_path: String,
    pub size_bytes: u64,
    pub uid: u32,
    pub gid: u32,
    pub mode: u32,
    pub selinux_context: Option<String>,
    pub category: SourceCategory,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundlePlan {
    pub bundle_name: String,
    pub members: Vec<SourceFileEntry>,
    pub raw_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupPlan {
    pub backup_name: String,
    pub device_codename: String,
    pub preset: BackupPreset,
    pub mode: BackupMode,
    pub compression: CompressionAlgo,
    pub encrypted: bool,
    pub threshold_bytes: u64,
    pub meta_files: Vec<SourceFileEntry>,
    pub direct_files: Vec<SourceFileEntry>,
    pub bundles: Vec<BundlePlan>,
    pub app_data: Vec<SourceFileEntry>,
    pub excluded_count: usize,
    pub total_source_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BackupNameDecision {
    Fresh(String),
    ResumeIncomplete(String),
    CollisionNext { name: String, existing: Vec<String> },
}

/// Normalizes `ro.product.device` into uppercase ASCII alphanumerics (`myron` -> `MYRON`).
pub fn sanitize_device_codename(raw: &str) -> String {
    let cleaned: String = raw
        .trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_uppercase())
        .collect();
    if cleaned.is_empty() {
        "ANDROID".to_string()
    } else {
        cleaned
    }
}

/// Compute auto-name `{DEVICE_UPPER}-BACKUP-{YYMMDD}`, offering resume on incomplete runs
/// or adding collision suffix `-02`, `-03`, ...
pub fn compute_backup_name(
    device: &str,
    yymmdd: &str,
    existing: &[(String, bool)],
) -> BackupNameDecision {
    let dev = sanitize_device_codename(device);
    let date: String = yymmdd
        .chars()
        .filter(|c| c.is_ascii_digit())
        .take(6)
        .collect();
    let base = format!("{dev}-BACKUP-{date}");

    let matching: Vec<&(String, bool)> = existing
        .iter()
        .filter(|(n, _)| *n == base || n.starts_with(&format!("{base}-")))
        .collect();

    if matching.is_empty() {
        return BackupNameDecision::Fresh(base);
    }

    if let Some((inc_name, _)) = matching.iter().find(|(_, complete)| !*complete) {
        return BackupNameDecision::ResumeIncomplete(inc_name.clone());
    }

    let mut suffix = 2u32;
    loop {
        let cand = format!("{base}-{suffix:02}");
        if !matching.iter().any(|(n, _)| n == &cand) {
            return BackupNameDecision::CollisionNext {
                name: cand,
                existing: matching.iter().map(|(n, _)| n.clone()).collect(),
            };
        }
        suffix += 1;
    }
}

/// Minimal pure-Rust glob matcher supporting `*` (single segment), `**` (any depth), and `?`.
fn glob_match_segments(pat: &[&str], text: &[&str]) -> bool {
    if pat.is_empty() {
        return text.is_empty();
    }
    if pat[0] == "**" {
        return glob_match_segments(&pat[1..], text)
            || (!text.is_empty() && glob_match_segments(pat, &text[1..]));
    }
    if text.is_empty() {
        return false;
    }
    if wildcard_match_str(pat[0], text[0]) {
        glob_match_segments(&pat[1..], &text[1..])
    } else {
        false
    }
}

fn wildcard_match_str(pat: &str, text: &str) -> bool {
    let p: Vec<char> = pat.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti = 0usize;

    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi].eq_ignore_ascii_case(&t[ti])) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_pi = Some(pi);
            star_ti = ti;
            pi += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

/// Check if a relative path matches default or user-supplied exclude patterns.
pub fn is_excluded(rel_path: &str, extra_excludes: &[String]) -> bool {
    let normalized = rel_path.trim_start_matches('/');
    let text_segs: Vec<&str> = normalized.split('/').filter(|s| !s.is_empty()).collect();
    if text_segs.is_empty() {
        return true;
    }
    for pat in DEFAULT_EXCLUDE_PATTERNS
        .iter()
        .copied()
        .chain(extra_excludes.iter().map(String::as_str))
    {
        let pat_segs: Vec<&str> = pat.split('/').filter(|s| !s.is_empty()).collect();
        if glob_match_segments(&pat_segs, &text_segs) {
            return true;
        }
    }
    false
}

/// Partition source entries into `meta/`, `files/` (1:1 direct), `bundles/` (RAM stream), and `appdata/`.
#[allow(clippy::too_many_arguments)]
pub fn plan_backup(
    backup_name: &str,
    device_codename: &str,
    preset: BackupPreset,
    mode: BackupMode,
    threshold_bytes: u64,
    bundle_target_bytes: u64,
    compression: CompressionAlgo,
    encrypted: bool,
    entries: &[SourceFileEntry],
    extra_excludes: &[String],
) -> BackupPlan {
    let mut meta_files = Vec::new();
    let mut direct_files = Vec::new();
    let mut small_files = Vec::new();
    let mut app_data = Vec::new();
    let mut excluded_count = 0usize;
    let mut total_source_bytes = 0u64;

    for e in entries {
        match e.category {
            SourceCategory::MetaFile => {
                if preset.includes_meta() {
                    total_source_bytes = total_source_bytes.saturating_add(e.size_bytes);
                    meta_files.push(e.clone());
                }
            }
            SourceCategory::AppData => {
                if preset.includes_appdata() {
                    total_source_bytes = total_source_bytes.saturating_add(e.size_bytes);
                    app_data.push(e.clone());
                }
            }
            SourceCategory::MediaFile => {
                if is_excluded(&e.rel_path, extra_excludes) {
                    excluded_count += 1;
                    continue;
                }
                total_source_bytes = total_source_bytes.saturating_add(e.size_bytes);
                if mode == BackupMode::OneToOne || e.size_bytes >= threshold_bytes {
                    direct_files.push(e.clone());
                } else {
                    small_files.push(e.clone());
                }
            }
        }
    }

    let target = bundle_target_bytes.max(1024);
    let mut bundles = Vec::new();
    let mut cur_members = Vec::new();
    let mut cur_bytes = 0u64;
    let ext = if encrypted {
        ".aenc"
    } else {
        compression.extension()
    };

    for sf in small_files {
        if !cur_members.is_empty() && cur_bytes.saturating_add(sf.size_bytes) > target {
            let idx = bundles.len() + 1;
            bundles.push(BundlePlan {
                bundle_name: format!("bundle-{idx:04}{ext}"),
                members: std::mem::take(&mut cur_members),
                raw_bytes: cur_bytes,
            });
            cur_bytes = 0;
        }
        cur_bytes = cur_bytes.saturating_add(sf.size_bytes);
        cur_members.push(sf);
    }
    if !cur_members.is_empty() {
        let idx = bundles.len() + 1;
        bundles.push(BundlePlan {
            bundle_name: format!("bundle-{idx:04}{ext}"),
            members: cur_members,
            raw_bytes: cur_bytes,
        });
    }

    BackupPlan {
        backup_name: backup_name.to_string(),
        device_codename: sanitize_device_codename(device_codename),
        preset,
        mode,
        compression,
        encrypted,
        threshold_bytes,
        meta_files,
        direct_files,
        bundles,
        app_data,
        excluded_count,
        total_source_bytes,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auto_naming_handles_fresh_resume_and_collision() {
        assert_eq!(
            compute_backup_name("myron", "261220", &[]),
            BackupNameDecision::Fresh("MYRON-BACKUP-261220".into())
        );
        assert_eq!(
            compute_backup_name("myron", "261220", &[("MYRON-BACKUP-261220".into(), false)]),
            BackupNameDecision::ResumeIncomplete("MYRON-BACKUP-261220".into())
        );
        assert_eq!(
            compute_backup_name(
                "myron",
                "261220",
                &[
                    ("MYRON-BACKUP-261220".into(), true),
                    ("MYRON-BACKUP-261220-02".into(), true),
                ]
            ),
            BackupNameDecision::CollisionNext {
                name: "MYRON-BACKUP-261220-03".into(),
                existing: vec![
                    "MYRON-BACKUP-261220".into(),
                    "MYRON-BACKUP-261220-02".into(),
                ],
            }
        );
    }

    #[test]
    fn excludes_caches_and_partitions_hybrid_files() {
        assert!(is_excluded("Android/data/com.foo/cache/img.bin", &[]));
        assert!(is_excluded(".thumbnails/1234.jpg", &[]));
        assert!(is_excluded("DCIM/foo.tmp", &[]));
        assert!(is_excluded("data/adb/aura/attest/dev.key", &[]));
        assert!(is_excluded("data/adb/aura/su.key", &[]));
        assert!(is_excluded("data/adb/aura/vault-keys.enc", &[]));
        assert!(is_excluded("backup/aura/vault-keys.enc", &[]));
        assert!(!is_excluded("DCIM/Camera/IMG_0001.jpg", &[]));

        let entries = vec![
            SourceFileEntry {
                rel_path: "DCIM/video.mp4".into(),
                size_bytes: 25 * 1024 * 1024,
                uid: 0,
                gid: 0,
                mode: 0o660,
                selinux_context: None,
                category: SourceCategory::MediaFile,
            },
            SourceFileEntry {
                rel_path: "DCIM/photo1.jpg".into(),
                size_bytes: 2 * 1024 * 1024,
                uid: 0,
                gid: 0,
                mode: 0o660,
                selinux_context: None,
                category: SourceCategory::MediaFile,
            },
            SourceFileEntry {
                rel_path: ".thumbnails/thumb.jpg".into(),
                size_bytes: 64 * 1024,
                uid: 0,
                gid: 0,
                mode: 0o660,
                selinux_context: None,
                category: SourceCategory::MediaFile,
            },
            SourceFileEntry {
                rel_path: "aura-state.lock.toml".into(),
                size_bytes: 1024,
                uid: 0,
                gid: 0,
                mode: 0o600,
                selinux_context: None,
                category: SourceCategory::MetaFile,
            },
        ];

        let plan = plan_backup(
            "MYRON-BACKUP-261220",
            "myron",
            BackupPreset::PreUnlockEssentials,
            BackupMode::Hybrid,
            DEFAULT_HYBRID_THRESHOLD_BYTES,
            DEFAULT_BUNDLE_TARGET_BYTES,
            CompressionAlgo::Lz4,
            false,
            &entries,
            &[],
        );
        assert_eq!(plan.direct_files.len(), 1);
        assert_eq!(plan.bundles.len(), 1);
        assert_eq!(plan.bundles[0].bundle_name, "bundle-0001.tar.lz4");
        assert_eq!(plan.meta_files.len(), 1);
        assert_eq!(plan.excluded_count, 1);
    }
}
