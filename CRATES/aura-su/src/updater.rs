//! AURA Self-Updater with Pure-Rust `rustls` HTTPS transport, mandatory SHA-256
//! (+ optional Ed25519) verification, and atomic 6-phase takeover execution with
//! automatic snapshot rollback.

use std::path::{Path, PathBuf};

use aura_core::AuraOptions;
use aura_pkg::{PackageArchive, verify_ed25519, verify_sha256};
use serde::{Deserialize, Serialize};

use crate::sys::{FsOps, SysEnv};
use crate::takeover::{TakeoverConfig, TakeoverDaemonControl, TakeoverReport, run_takeover};

pub const AURA_VERSION_PATH: &str = "/data/adb/aura/version";
pub const AURA_BOOT_STAMP_PATH: &str = "/data/adb/aura/boot_stamp.json";
pub const AURA_LAST_OTA_ZIP_PATH: &str = "/data/adb/aura/last-ota-update.zip";
pub const GITHUB_LATEST_RELEASE_API: &str =
    "https://api.github.com/repos/DEV-ICE-SOFTWARE-TECHNOLOGIES/AURA/releases/latest";
pub const GITHUB_RELEASES_LIST_API: &str =
    "https://api.github.com/repos/DEV-ICE-SOFTWARE-TECHNOLOGIES/AURA/releases?per_page=10";

/// GitHub release channel selector (`stable` vs `prerelease`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpdateChannel {
    #[default]
    Stable,
    Prerelease,
}

impl UpdateChannel {
    pub fn from_slug(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "prerelease" | "pre" | "beta" | "canary" => Self::Prerelease,
            _ => Self::Stable,
        }
    }

    pub fn api_url(self) -> &'static str {
        match self {
            Self::Stable => GITHUB_LATEST_RELEASE_API,
            Self::Prerelease => GITHUB_RELEASES_LIST_API,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseAssetInfo {
    pub version: String,
    pub asset_name: String,
    pub download_url: String,
    pub sha256sums_url: String,
    #[serde(default)]
    pub ed25519_sig_hex: Option<String>,
    #[serde(default)]
    pub attestation_url: Option<String>,
    #[serde(default)]
    pub release_notes: Option<String>,
    #[serde(default)]
    pub published_at: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateCheckResult {
    pub current_version: String,
    pub latest_version: String,
    pub update_available: bool,
    pub asset: Option<ReleaseAssetInfo>,
}

#[derive(Debug, Clone)]
pub struct UpdateApplyRequest {
    pub current_version: String,
    pub expected_pubkey_hex: Option<String>,
    pub staging_dir: PathBuf,
    pub takeover_config: TakeoverConfig,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BootUpdateStatus {
    #[default]
    Unchanged,
    RepatchedNeedsReboot,
    PendingManualOrRecovery,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct BootComponentStamp {
    pub version: String,
    pub kmi: String,
    #[serde(default)]
    pub aura_init_sha256: Option<String>,
    #[serde(default)]
    pub aura_su_ko_sha256: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateApplyReport {
    pub version: String,
    pub verified_sha256: String,
    pub ed25519_verified: bool,
    pub takeover: TakeoverReport,
    #[serde(default)]
    pub boot_status: BootUpdateStatus,
    #[serde(default)]
    pub boot_detail: String,
    #[serde(default)]
    pub staged_ota_zip_path: Option<String>,
    #[serde(default)]
    pub reboot_recommended: bool,
}

/// Pluggable release transport (Pure-Rust `rustls` HTTPS in production, `MockUpdateSource` in tests).
pub trait UpdateSource {
    fn fetch_latest_release(&self) -> Result<ReleaseAssetInfo, String>;
    fn fetch_bytes(&self, url: &str) -> Result<Vec<u8>, String>;
}

/// Production release source backed by GitHub Releases REST API using Pure-Rust `rustls`
/// (Android CA-store + `webpki-roots` fallback; zero `curl` / zero C-TLS dependency).
#[derive(Debug, Clone)]
pub struct GithubReleaseSource {
    pub api_url: String,
    pub channel: UpdateChannel,
}

impl Default for GithubReleaseSource {
    fn default() -> Self {
        Self {
            api_url: GITHUB_LATEST_RELEASE_API.to_string(),
            channel: UpdateChannel::Stable,
        }
    }
}

impl GithubReleaseSource {
    pub fn for_channel(channel: UpdateChannel) -> Self {
        Self {
            api_url: channel.api_url().to_string(),
            channel,
        }
    }
}

fn parse_release_object(val: &serde_json::Value) -> Result<ReleaseAssetInfo, String> {
    let tag = val
        .get("tag_name")
        .and_then(serde_json::Value::as_str)
        .ok_or("release JSON missing tag_name")?
        .to_string();
    let assets = val
        .get("assets")
        .and_then(serde_json::Value::as_array)
        .ok_or("release JSON missing assets array")?;
    let zip_asset = assets
        .iter()
        .find(|a| {
            a.get("name")
                .and_then(serde_json::Value::as_str)
                .is_some_and(|n| {
                    let low = n.to_ascii_lowercase();
                    low.starts_with("aura-v") && low.ends_with(".zip")
                })
        })
        .or_else(|| {
            assets.iter().find(|a| {
                a.get("name")
                    .and_then(serde_json::Value::as_str)
                    .is_some_and(|n| {
                        let low = n.to_ascii_lowercase();
                        low.starts_with("aura-online-setup-") && low.ends_with(".zip")
                    })
            })
        })
        .or_else(|| {
            assets.iter().find(|a| {
                a.get("name")
                    .and_then(serde_json::Value::as_str)
                    .is_some_and(|n| {
                        let low = n.to_ascii_lowercase();
                        low.starts_with("aura-") && low.ends_with(".zip")
                    })
            })
        })
        .or_else(|| {
            assets.iter().find(|a| {
                a.get("name")
                    .and_then(serde_json::Value::as_str)
                    .is_some_and(|n| n.to_ascii_lowercase().ends_with(".zip"))
            })
        })
        .ok_or("release contains no .zip artifact")?;
    let sums_asset = assets
        .iter()
        .find(|a| {
            a.get("name")
                .and_then(serde_json::Value::as_str)
                .is_some_and(|n| n.to_ascii_lowercase().contains("sha256"))
        })
        .ok_or("release contains no SHA256SUMS.txt asset")?;

    let asset_name = zip_asset
        .get("name")
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default()
        .to_string();
    let download_url = zip_asset
        .get("browser_download_url")
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default()
        .to_string();
    let sha256sums_url = sums_asset
        .get("browser_download_url")
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default()
        .to_string();
    let attestation_url = val
        .get("html_url")
        .and_then(serde_json::Value::as_str)
        .map(str::to_string);
    let release_notes = val
        .get("body")
        .and_then(serde_json::Value::as_str)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let published_at = val
        .get("published_at")
        .and_then(serde_json::Value::as_str)
        .map(str::to_string);

    Ok(ReleaseAssetInfo {
        version: tag,
        asset_name,
        download_url,
        sha256sums_url,
        ed25519_sig_hex: None,
        attestation_url,
        release_notes,
        published_at,
    })
}

impl UpdateSource for GithubReleaseSource {
    fn fetch_latest_release(&self) -> Result<ReleaseAssetInfo, String> {
        let raw = self.fetch_bytes(&self.api_url)?;
        let val: serde_json::Value =
            serde_json::from_slice(&raw).map_err(|e| format!("parse GitHub release JSON: {e}"))?;
        if let Some(arr) = val.as_array() {
            let candidate = arr
                .iter()
                .find(|item| {
                    let is_draft = item
                        .get("draft")
                        .and_then(serde_json::Value::as_bool)
                        .unwrap_or(false);
                    let is_pre = item
                        .get("prerelease")
                        .and_then(serde_json::Value::as_bool)
                        .unwrap_or(false);
                    !is_draft && (self.channel == UpdateChannel::Prerelease || !is_pre)
                })
                .ok_or("no matching GitHub release found for selected channel")?;
            return parse_release_object(candidate);
        }
        parse_release_object(&val)
    }

    fn fetch_bytes(&self, url: &str) -> Result<Vec<u8>, String> {
        if !url.starts_with("https://") {
            return Err(format!("refusing non-HTTPS update URL: {url}"));
        }
        #[cfg(feature = "https-ota")]
        {
            let headers = [("Accept", "application/vnd.github+json")];
            crate::tls_http::https_get_bytes(url, &headers, 60)
        }
        #[cfg(not(feature = "https-ota"))]
        {
            Err(
                "HTTPS OTA updates are disabled in this build (compile with feature `https-ota`)"
                    .into(),
            )
        }
    }
}

/// Detects the installed AURA version in priority order:
/// 1. Compile-time `AURA_RELEASE_TAG` env var (set by `.github/workflows/release.yml`)
/// 2. `/data/adb/aura/version` (written by Setup & OTA self-updater)
/// 3. `/data/adb/modules/aura/module.prop` (`version=...`)
/// 4. `/data/adb/aura/state.json` (`"version": "..."`)
/// 5. `fallback` (`CARGO_PKG_VERSION`)
pub fn detect_installed_aura_version(sys: &dyn FsOps, fallback: &str) -> String {
    if let Some(tag) = option_env!("AURA_RELEASE_TAG") {
        let clean = tag.trim();
        if !clean.is_empty() {
            return clean.to_string();
        }
    }
    if let Ok(ver_raw) = sys.read_to_string(Path::new(AURA_VERSION_PATH)) {
        let clean = ver_raw.trim();
        if !clean.is_empty() {
            return clean.to_string();
        }
    }
    if let Ok(prop) = sys.read_to_string(Path::new("/data/adb/modules/aura/module.prop")) {
        for line in prop.lines() {
            if let Some(v) = line.trim().strip_prefix("version=") {
                let clean = v.trim();
                if !clean.is_empty() {
                    return clean.to_string();
                }
            }
        }
    }
    if let Ok(state_raw) = sys.read_to_string(Path::new(crate::ipc::AURAD_STATE_PATH))
        && let Ok(state) = serde_json::from_str::<crate::takeover::TakeoverState>(&state_raw)
        && !state.version.trim().is_empty()
    {
        return state.version;
    }
    fallback.to_string()
}

/// Extract expected 64-char SHA-256 hex digest for `asset_name` from `SHA256SUMS.txt`.
pub fn parse_sha256sums(sums_text: &str, asset_name: &str) -> Option<String> {
    let target = asset_name.trim();
    for line in sums_text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let Some(hash) = parts.next() else {
            continue;
        };
        let Some(raw_name) = parts.next() else {
            continue;
        };
        let name = raw_name.trim_start_matches('*');
        if (name == target || name.ends_with(&format!("/{target}")))
            && hash.len() == 64
            && hash.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Some(hash.to_ascii_lowercase());
        }
    }
    None
}

fn parse_version_nums(raw: &str) -> Vec<u64> {
    raw.trim()
        .trim_start_matches(['v', 'V'])
        .split(['.', '-', '_'])
        .filter_map(|seg| {
            let digits: String = seg.chars().take_while(|c| c.is_ascii_digit()).collect();
            if digits.is_empty() {
                None
            } else {
                digits.parse::<u64>().ok()
            }
        })
        .collect()
}

/// Returns `true` when `latest` represents a newer release tag than `current`.
pub fn is_newer_version(current: &str, latest: &str) -> bool {
    let cur = current.trim().trim_start_matches(['v', 'V']);
    let lat = latest.trim().trim_start_matches(['v', 'V']);
    if cur.eq_ignore_ascii_case(lat) {
        return false;
    }
    let cnums = parse_version_nums(cur);
    let lnums = parse_version_nums(lat);
    if !cnums.is_empty() && !lnums.is_empty() {
        if cnums.len() == 1 && lnums.len() == 1 {
            return lnums[0] > cnums[0];
        }
        if lnums != cnums {
            return lnums > cnums;
        }
    }
    lat > cur
}

/// Query `source` and report whether a newer AURA release is available.
pub fn check_for_update(
    current_version: &str,
    source: &dyn UpdateSource,
) -> Result<UpdateCheckResult, String> {
    let asset = source.fetch_latest_release()?;
    let update_available = is_newer_version(current_version, &asset.version);
    Ok(UpdateCheckResult {
        current_version: current_version.to_string(),
        latest_version: asset.version.clone(),
        update_available,
        asset: Some(asset),
    })
}

/// Download, cryptographically verify (`SHA-256` mandatory, `Ed25519` optional/pinned),
/// safely extract into `staging_dir`, and execute the atomic 6-phase takeover with rollback.
pub fn apply_self_update(
    sys: &dyn SysEnv,
    daemon: &dyn TakeoverDaemonControl,
    source: &dyn UpdateSource,
    req: &UpdateApplyRequest,
) -> Result<UpdateApplyReport, String> {
    let asset = source.fetch_latest_release()?;
    if !asset.download_url.starts_with("https://") || !asset.sha256sums_url.starts_with("https://")
    {
        return Err("update aborted: release URLs must use https://".into());
    }

    let sums_bytes = source.fetch_bytes(&asset.sha256sums_url)?;
    let sums_text = std::str::from_utf8(&sums_bytes)
        .map_err(|_| "update aborted: SHA256SUMS.txt is not valid UTF-8".to_string())?;
    let expected_sha = parse_sha256sums(sums_text, &asset.asset_name).ok_or_else(|| {
        format!(
            "update aborted: '{}' missing from SHA256SUMS.txt",
            asset.asset_name
        )
    })?;

    let zip_bytes = source.fetch_bytes(&asset.download_url)?;
    verify_sha256(&zip_bytes, &expected_sha)
        .map_err(|e| format!("update aborted (SHA-256 verification failed): {e}"))?;

    let mut ed25519_verified = false;
    if let Some(pk_hex) = &req.expected_pubkey_hex {
        let sig_hex = asset.ed25519_sig_hex.as_deref().ok_or(
            "update aborted: pinned Ed25519 public key supplied but release has no signature",
        )?;
        verify_ed25519(&zip_bytes, pk_hex, sig_hex)
            .map_err(|e| format!("update aborted (Ed25519 signature invalid): {e}"))?;
        ed25519_verified = true;
    }

    // Preserve a copy of the verified OTA ZIP for Recovery / WebFastboot if it ships boot assets.
    let raw_zip_for_recovery = zip_bytes.clone();

    // Clean any stale staging files and extract safely (Zip-Slip guarded by PackageArchive::from_bytes).
    let _ = sys.remove_dir_all(&req.staging_dir);
    let _ = sys.create_dir_all(&req.staging_dir);
    let archive =
        PackageArchive::from_bytes(zip_bytes).map_err(|e| format!("invalid update ZIP: {e}"))?;
    let entries = archive
        .list_entries()
        .map_err(|e| format!("list update ZIP: {e}"))?;
    let has_boot_assets = entries
        .iter()
        .any(|e| e == "aura-assets/aura-init" || e.starts_with("aura-assets/kmi-pool/"));
    for rel in entries {
        if rel.ends_with('/') {
            continue;
        }
        let data = archive
            .read_entry(&rel)
            .map_err(|e| format!("read '{rel}' from update ZIP: {e}"))?;
        let dst = req.staging_dir.join(&rel);
        sys.write_bytes(&dst, &data)
            .map_err(|e| format!("stage '{}': {e}", dst.display()))?;
    }

    let staged_ota_zip_path = if has_boot_assets && !req.takeover_config.dry_run {
        let dst = Path::new(AURA_LAST_OTA_ZIP_PATH);
        if atomic_install_file(sys, dst, &raw_zip_for_recovery, 0o644).is_ok() {
            Some(AURA_LAST_OTA_ZIP_PATH.to_string())
        } else {
            None
        }
    } else {
        None
    };

    let mut cfg = req.takeover_config.clone();
    cfg.source_dir = req.staging_dir.clone();
    cfg.version = asset.version.clone();
    if cfg.pinned_trigger_cert_sha256.is_none() {
        for rel in [
            crate::takeover::AURA_TRIGGER_ASSET_CERT_REL,
            crate::takeover::AURA_TRIGGER_CERT_REL,
        ] {
            if let Ok(raw) = sys.read_to_string(&req.staging_dir.join(rel)) {
                let clean = raw.trim();
                if clean.len() == 64 {
                    cfg.pinned_trigger_cert_sha256 = Some(clean.to_string());
                    break;
                }
            }
        }
    }
    let existing_options = sys
        .read_to_string(Path::new(crate::options_store::AURA_OPTIONS_PATH))
        .ok();
    // Preserve Sole-Manager mode across OTA updates when bootloader is unlocked.
    if !cfg.remove_legacy_managers
        && !cfg.write_guard_active
        && let Ok(state_raw) = sys.read_to_string(Path::new(crate::ipc::AURAD_STATE_PATH))
        && let Ok(prev_state) = serde_json::from_str::<crate::takeover::TakeoverState>(&state_raw)
        && prev_state.sole_manager
    {
        cfg.remove_legacy_managers = true;
    }
    let is_module_free = sys.is_file(Path::new(crate::runtime_install::AURA_RUNTIME_BIN))
        && !sys.is_dir(Path::new(crate::takeover::AURA_MODULE_DIR));

    if is_module_free {
        let takeover = apply_module_free_self_update(
            sys,
            daemon,
            &req.staging_dir,
            &asset.version,
            &req.takeover_config,
        )?;
        let (boot_status, boot_detail, reboot_recommended) = evaluate_and_sync_boot_component(
            sys,
            &req.staging_dir,
            &asset.version,
            &req.takeover_config,
            staged_ota_zip_path.as_deref(),
        );
        let _ = sys.remove_dir_all(&req.staging_dir);
        return Ok(UpdateApplyReport {
            version: asset.version,
            verified_sha256: expected_sha,
            ed25519_verified,
            takeover,
            boot_status,
            boot_detail,
            staged_ota_zip_path,
            reboot_recommended,
        });
    }

    let takeover = run_takeover(sys, &cfg, daemon)
        .map_err(|e| format!("atomic takeover failed (rollback executed if needed): {e}"))?;
    let _ = sys.write_string(
        Path::new(AURA_VERSION_PATH),
        &format!("{}\n", asset.version),
    );
    let _ = sys.set_permissions_mode(Path::new(AURA_VERSION_PATH), 0o644);
    let (boot_status, boot_detail, reboot_recommended) = evaluate_and_sync_boot_component(
        sys,
        &req.staging_dir,
        &asset.version,
        &cfg,
        staged_ota_zip_path.as_deref(),
    );
    let _ = sys.remove_dir_all(&req.staging_dir);
    // Ensure persistent options remain untouched across OTA updates.
    if let Some(prev_opts_raw) = existing_options
        && sys
            .read_to_string(Path::new(crate::options_store::AURA_OPTIONS_PATH))
            .is_err()
        && let Ok(opts) = AuraOptions::from_toml_lenient(&prev_opts_raw)
    {
        let _ = crate::options_store::save_options_atomic(
            sys,
            Path::new(crate::options_store::AURA_OPTIONS_PATH),
            &opts,
        );
    }

    Ok(UpdateApplyReport {
        version: asset.version,
        verified_sha256: expected_sha,
        ed25519_verified,
        takeover,
        boot_status,
        boot_detail,
        staged_ota_zip_path,
        reboot_recommended,
    })
}

fn read_boot_stamp(sys: &dyn SysEnv) -> Option<BootComponentStamp> {
    let raw = sys.read_to_string(Path::new(AURA_BOOT_STAMP_PATH)).ok()?;
    serde_json::from_str(&raw).ok()
}

fn write_boot_stamp(sys: &dyn SysEnv, stamp: &BootComponentStamp) {
    if let Ok(json) = serde_json::to_string_pretty(stamp) {
        let _ = atomic_install_file(
            sys,
            Path::new(AURA_BOOT_STAMP_PATH),
            format!("{json}\n").as_bytes(),
            0o600,
        );
    }
}

/// Checks whether staged `aura-init` / `aura_su.ko` differ from `/data/adb/aura/boot_stamp.json`.
/// Never touches any partition when `write_guard_active` is true (fail-closed) or when block
/// devices / keys are unavailable; in those cases keeps `last-ota-update.zip` staged for Recovery.
fn evaluate_and_sync_boot_component(
    sys: &dyn SysEnv,
    staging_dir: &Path,
    new_version: &str,
    cfg: &TakeoverConfig,
    staged_zip: Option<&str>,
) -> (BootUpdateStatus, String, bool) {
    if cfg.dry_run {
        return (
            BootUpdateStatus::Unchanged,
            "Dry-run: boot/init_boot untouched.".to_string(),
            false,
        );
    }

    let aura_su_present = sys.is_file(Path::new(crate::uapi::AURA_SU_PUBKEY_PATH))
        || sys.is_dir(Path::new("/sys/module/aura_su"));
    if !aura_su_present {
        return (
            BootUpdateStatus::Unchanged,
            "No active AURA-SU init_boot detected; userspace-only update complete.".to_string(),
            false,
        );
    }

    let staged_init_path = staging_dir.join("aura-assets/aura-init");
    let new_init_bytes = sys.read_bytes(&staged_init_path).ok();
    let new_init_sha = new_init_bytes.as_deref().map(aura_pkg::sha256_hex);

    // Match the device's KMI asset inside the staged pool (if bundled).
    let staged_manifest_path = staging_dir.join("aura-assets/kmi-pool-manifest.json");
    let staged_manifest = sys
        .read_to_string(&staged_manifest_path)
        .ok()
        .and_then(|s| crate::kmi_pool::KmiPoolManifest::from_json(&s).ok());
    let prev_stamp = read_boot_stamp(sys);
    let current_kmi = prev_stamp
        .as_ref()
        .map(|s| s.kmi.clone())
        .filter(|k| !k.is_empty())
        .unwrap_or_default();

    let new_ko_sha = staged_manifest
        .as_ref()
        .and_then(|m| {
            m.entries
                .iter()
                .find(|e| !current_kmi.is_empty() && e.kmi == current_kmi)
        })
        .map(|e| e.sha256.clone());

    if new_init_sha.is_none() && new_ko_sha.is_none() {
        return (
            BootUpdateStatus::Unchanged,
            "OTA archive contains no boot/kernel component updates.".to_string(),
            false,
        );
    }

    if let Some(ref prev) = prev_stamp {
        let init_same = new_init_sha.is_none() || prev.aura_init_sha256 == new_init_sha;
        let ko_same = new_ko_sha.is_none() || prev.aura_su_ko_sha256 == new_ko_sha;
        if init_same && ko_same {
            return (
                BootUpdateStatus::Unchanged,
                "aura-init and aura_su.ko match active boot stamp — no reboot needed.".to_string(),
                false,
            );
        }
    }

    if cfg.write_guard_active {
        return (
            BootUpdateStatus::PendingManualOrRecovery,
            "Bootloader locked (WriteGuard active): flash updated init_boot via WebFastboot or Recovery."
                .to_string(),
            true,
        );
    }

    // Attempt safe live repatch of active-slot init_boot only when all prerequisites exist.
    #[cfg(target_os = "linux")]
    if let (Some(init_bytes), Some(zip_path), Some(manifest)) = (
        new_init_bytes.as_deref(),
        staged_zip,
        staged_manifest.as_ref(),
    ) && let Ok(pubkey_hex) = sys.read_to_string(Path::new(crate::uapi::AURA_SU_PUBKEY_PATH))
    {
        let pubkey_hex = pubkey_hex.trim().to_string();
        let slot = crate::backend::detect_active_slot(sys);
        let init_boot_part = format!("init_boot{slot}");
        let boot_part = format!("boot{slot}");
        if let (Ok(init_boot_blk), Ok(boot_blk)) = (
            crate::boot_patch::resolve_partition_block(sys, &init_boot_part),
            crate::boot_patch::resolve_partition_block(sys, &boot_part),
        ) && let (Ok(init_boot_bytes), Ok(boot_bytes)) =
            (sys.read_bytes(&init_boot_blk), sys.read_bytes(&boot_blk))
        {
            let guard = crate::session_guard::LockedBootloaderGuard::probe(
                &crate::session_guard::LinuxSessionProbeEnv,
            );
            if let Ok(permit) = guard
                .issue_write_permit(crate::session_guard::ProtectedOperation::BootPartitionWrite)
            {
                let source = crate::kmi_pool::OfflineZipLkmSource {
                    zip_path: PathBuf::from(zip_path),
                };
                match crate::kmi_pool::patch_init_boot_from_kmi_pool(
                    manifest,
                    &source,
                    &crate::kmi_pool::AuraSuPoolPatchParams {
                        boot_image_bytes: &boot_bytes,
                        init_boot_bytes: &init_boot_bytes,
                        aura_init_bin: init_bytes,
                        pubkey_hex: &pubkey_hex,
                        trust_mode: crate::uapi::TrustMode::AuraFull,
                        slot: &slot,
                        max_output_size: Some(init_boot_bytes.len()),
                        skip_lkm: false,
                        hooks_enable: true,
                        daemon_path: Some(crate::runtime_install::AURA_RUNTIME_BIN),
                        flash_to_block: true,
                    },
                    Some(&permit),
                ) {
                    Ok((patched, _report, entry)) => {
                        let tmp_img =
                            PathBuf::from(format!("/data/adb/aura/.{init_boot_part}.ota.img"));
                        if sys.write_bytes(&tmp_img, &patched).is_ok() {
                            let target = crate::boot_patch::BootTargetInfo {
                                method: aura_core::RootFamily::AuraSu,
                                active_slot: slot.clone(),
                                target_slot: slot,
                                is_ab: true,
                                is_inactive_slot: false,
                                partition_kind: crate::boot_patch::PartitionKind::InitBoot,
                                partition_name: init_boot_part.clone(),
                                block_device: init_boot_blk,
                                partition_size: init_boot_bytes.len() as u64,
                                kmi: None,
                                is_arm64: crate::boot_patch::is_arm64_arch(sys),
                            };
                            let flash_res = crate::boot_patch::flash_boot_image_to_block(
                                sys, &target, &tmp_img, &patched, &permit,
                            );
                            let _ = sys.remove_file(&tmp_img);
                            if flash_res.is_ok() {
                                write_boot_stamp(
                                    sys,
                                    &BootComponentStamp {
                                        version: new_version.to_string(),
                                        kmi: entry.kmi.clone(),
                                        aura_init_sha256: new_init_sha,
                                        aura_su_ko_sha256: Some(entry.sha256.clone()),
                                    },
                                );
                                return (
                                    BootUpdateStatus::RepatchedNeedsReboot,
                                    format!(
                                        "Repatched & flashed {init_boot_part} (kmi={}, {} B). Reboot to activate.",
                                        entry.kmi,
                                        patched.len()
                                    ),
                                    true,
                                );
                            }
                        }
                    }
                    Err(e) => {
                        return (
                            BootUpdateStatus::PendingManualOrRecovery,
                            format!(
                                "Boot repatch skipped ({e}); flash staged OTA ZIP via Recovery."
                            ),
                            true,
                        );
                    }
                }
            }
        }
    }

    #[cfg(not(target_os = "linux"))]
    let _ = (new_version, staged_zip);

    (
        BootUpdateStatus::PendingManualOrRecovery,
        "Updated aura-init / aura_su.ko detected; reboot to Recovery or run Setup to flash init_boot."
            .to_string(),
        true,
    )
}

fn atomic_install_file(
    sys: &dyn SysEnv,
    dst: &Path,
    bytes: &[u8],
    mode: u32,
) -> Result<(), String> {
    if let Some(parent) = dst.parent() {
        let _ = sys.create_dir_all(parent);
    }
    let name = dst.file_name().and_then(|n| n.to_str()).unwrap_or("file");
    let tmp = dst.with_file_name(format!(".{name}.ota.tmp"));
    sys.write_bytes(&tmp, bytes)
        .map_err(|e| format!("write {}: {e}", tmp.display()))?;
    sys.set_permissions_mode(&tmp, mode)
        .map_err(|e| format!("chmod {}: {e}", tmp.display()))?;
    sys.rename_path(&tmp, dst)
        .map_err(|e| format!("rename {} -> {}: {e}", tmp.display(), dst.display()))?;
    Ok(())
}

fn apply_module_free_self_update(
    sys: &dyn SysEnv,
    daemon: &dyn TakeoverDaemonControl,
    staging_dir: &Path,
    new_version: &str,
    cfg: &TakeoverConfig,
) -> Result<TakeoverReport, String> {
    if cfg.current_euid != 0 {
        return Err(format!(
            "module-free OTA update requires euid == 0 (current euid={})",
            cfg.current_euid
        ));
    }
    let staged_aura = staging_dir.join(crate::takeover::AURA_BIN_REL);
    if !sys.is_file(&staged_aura) {
        return Err(format!(
            "update ZIP missing required binary '{}'",
            crate::takeover::AURA_BIN_REL
        ));
    }

    let caps = crate::backend::probe_backend(sys, cfg.context)
        .capabilities()
        .clone();
    if cfg.dry_run {
        let _ = sys.remove_dir_all(staging_dir);
        return Ok(TakeoverReport {
            dry_run: true,
            succeeded: true,
            rolled_back: false,
            migrated_from_legacy_aura: false,
            backend_family: caps.family,
            backend_variant: caps.variant,
            snapshot_id: None,
            self_test: None,
            detected_legacy_managers: Vec::new(),
            removed_legacy_managers: Vec::new(),
            magisk_stub_suppressed: false,
            write_guard_active: cfg.write_guard_active,
            late_load_hook_installed: false,
            error: None,
        });
    }

    let live_aura = Path::new(crate::runtime_install::AURA_RUNTIME_BIN);
    let live_su = Path::new("/data/adb/aura/bin/su");
    let live_ver = Path::new(AURA_VERSION_PATH);
    let prev_aura_bytes = sys.read_bytes(live_aura).ok();
    let prev_su_bytes = sys.read_bytes(live_su).ok();
    let prev_ver_bytes = sys.read_bytes(live_ver).ok();

    let new_aura_bytes = sys
        .read_bytes(&staged_aura)
        .map_err(|e| format!("read staged aura binary: {e}"))?;

    atomic_install_file(sys, live_aura, &new_aura_bytes, 0o755)?;
    atomic_install_file(sys, live_su, &new_aura_bytes, 0o755)?;

    for (rel, dst_str, mode) in [
        (
            "aura-assets/aura-init",
            crate::runtime_install::AURA_RUNTIME_INIT_BIN,
            0o755u32,
        ),
        (
            crate::takeover::AURA_TRIGGER_ASSET_APK_REL,
            crate::runtime_install::AURA_RUNTIME_TRIGGER_TEMPLATE,
            0o644u32,
        ),
        (
            "aura-assets/kmi-pool-manifest.json",
            crate::runtime_install::AURA_RUNTIME_KMI_MANIFEST,
            0o600u32,
        ),
    ] {
        let src = staging_dir.join(rel);
        if sys.is_file(&src)
            && let Ok(bytes) = sys.read_bytes(&src)
        {
            let _ = atomic_install_file(sys, Path::new(dst_str), &bytes, mode);
        }
    }
    atomic_install_file(
        sys,
        live_ver,
        format!("{}\n", new_version.trim()).as_bytes(),
        0o644,
    )?;

    let restart_res = daemon
        .restart_and_wait_daemon(sys, live_aura)
        .and_then(|()| {
            let euid = daemon.ping_daemon_euid(sys)?;
            if euid != 0 {
                return Err(crate::error::RootError::Ipc(format!(
                    "restarted aurad reported non-root euid={euid}"
                )));
            }
            Ok(())
        });

    if let Err(err) = restart_res {
        if let Some(old) = &prev_aura_bytes {
            let _ = atomic_install_file(sys, live_aura, old, 0o755);
        }
        if let Some(old_su) = &prev_su_bytes {
            let _ = atomic_install_file(sys, live_su, old_su, 0o755);
        }
        if let Some(old_ver) = &prev_ver_bytes {
            let _ = atomic_install_file(sys, live_ver, old_ver, 0o644);
        } else {
            let _ = sys.remove_file(live_ver);
        }
        let _ = daemon.restart_and_wait_daemon(sys, live_aura);
        let _ = sys.remove_dir_all(staging_dir);
        return Err(format!(
            "updated aurad verification failed (rolled back): {err}"
        ));
    }

    Ok(TakeoverReport {
        dry_run: false,
        succeeded: true,
        rolled_back: false,
        migrated_from_legacy_aura: false,
        backend_family: caps.family,
        backend_variant: caps.variant,
        snapshot_id: None,
        self_test: None,
        detected_legacy_managers: Vec::new(),
        removed_legacy_managers: Vec::new(),
        magisk_stub_suppressed: false,
        write_guard_active: cfg.write_guard_active,
        late_load_hook_installed: false,
        error: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::io::Write;
    use std::path::Path;

    use aura_core::ExecutionContext;
    use aura_pkg::{sha256_hex, sign_ed25519};
    use zip::write::SimpleFileOptions;

    use crate::error::RootError;
    use crate::ipc::{TriggerAuthConfig, build_test_v2_signed_apk};
    use crate::sys::{CommandOutput, FsOps, MockSys};

    struct MockUpdateSource {
        asset: ReleaseAssetInfo,
        files: BTreeMap<String, Vec<u8>>,
    }

    impl UpdateSource for MockUpdateSource {
        fn fetch_latest_release(&self) -> Result<ReleaseAssetInfo, String> {
            Ok(self.asset.clone())
        }
        fn fetch_bytes(&self, url: &str) -> Result<Vec<u8>, String> {
            self.files
                .get(url)
                .cloned()
                .ok_or_else(|| format!("mock 404: {url}"))
        }
    }

    struct MockDaemon {
        gate1_ok: bool,
    }

    impl TakeoverDaemonControl for MockDaemon {
        fn restart_and_wait_daemon(
            &self,
            _sys: &dyn SysEnv,
            _binary_path: &Path,
        ) -> crate::error::RootResult<()> {
            Ok(())
        }
        fn ping_daemon_euid(&self, _sys: &dyn SysEnv) -> crate::error::RootResult<u32> {
            if self.gate1_ok {
                Ok(0)
            } else {
                Err(RootError::Ipc("gate 1 simulated failure".into()))
            }
        }
        fn verify_socket_auth(
            &self,
            _sys: &dyn SysEnv,
            _auth: &TriggerAuthConfig,
        ) -> crate::error::RootResult<()> {
            Ok(())
        }
    }

    fn build_update_zip(apk_bytes: &[u8]) -> Vec<u8> {
        let mut buf = Vec::new();
        {
            let mut zw = zip::ZipWriter::new(std::io::Cursor::new(&mut buf));
            let opts = SimpleFileOptions::default();
            for (name, data) in [
                (
                    "module.prop",
                    b"id=aura\nname=AURA\nversion=V261299\nversionCode=261299\nauthor=DEV-ICE\ndescription=AURA\n".as_slice(),
                ),
                ("system/bin/aura", b"\x7fELF_AURA_NEW".as_slice()),
                ("system/app/AuraTrigger/AuraTrigger.apk", apk_bytes),
                ("service.sh", b"#!/system/bin/sh\nexit 0\n".as_slice()),
                ("post-fs-data.sh", b"#!/system/bin/sh\nexit 0\n".as_slice()),
                ("action.sh", b"#!/system/bin/sh\nexit 0\n".as_slice()),
            ] {
                zw.start_file(name, opts).unwrap();
                zw.write_all(data).unwrap();
            }
            zw.finish().unwrap();
        }
        buf
    }

    fn setup_sys_and_source(
        tamper_sha: bool,
        tamper_sig: bool,
    ) -> (MockSys, MockUpdateSource, String, String) {
        let cert_der = b"\x30\x82\x01\x00UPDATER_CERT";
        let cert_pin = sha256_hex(cert_der);
        let apk_bytes = build_test_v2_signed_apk(cert_der);
        let zip_bytes = build_update_zip(&apk_bytes);
        let real_sha = sha256_hex(&zip_bytes);

        let seed = [42u8; 32];
        let (pk_hex, real_sig) = sign_ed25519(&zip_bytes, &hex::encode(seed)).unwrap();
        let sig_hex = if tamper_sig {
            "00".repeat(64)
        } else {
            real_sig
        };

        let dl_url = "https://example.invalid/AURA-V261299.zip".to_string();
        let sums_url = "https://example.invalid/SHA256SUMS.txt".to_string();
        let sums_body = if tamper_sha {
            format!("{}  AURA-V261299.zip\n", "ff".repeat(32))
        } else {
            format!("{real_sha}  AURA-V261299.zip\n")
        };

        let mut files = BTreeMap::new();
        files.insert(dl_url.clone(), zip_bytes);
        files.insert(sums_url.clone(), sums_body.into_bytes());

        let source = MockUpdateSource {
            asset: ReleaseAssetInfo {
                version: "V261299".into(),
                asset_name: "AURA-V261299.zip".into(),
                download_url: dl_url,
                sha256sums_url: sums_url,
                ed25519_sig_hex: Some(sig_hex),
                attestation_url: None,
                release_notes: Some("Test release notes".into()),
                published_at: Some("2026-12-20T00:00:00Z".into()),
            },
            files,
        };

        let sys = MockSys::new()
            .with_dir("/data/adb/modules")
            .with_file(
                "/data/adb/modules/aura/module.prop",
                "id=aura\nname=AURA\nversion=V261222\nversionCode=261222\nauthor=DEV-ICE\ndescription=OLD\n",
            )
            .with_file("/data/adb/modules/aura/system/bin/aura", b"\x7fELF_AURA_OLD")
            .with_file("/data/adb/modules/aura/service.sh", "#!/system/bin/sh\nexit 0\n")
            .with_file("/data/adb/modules/aura/post-fs-data.sh", "#!/system/bin/sh\nexit 0\n")
            .with_file("/data/adb/modules/aura/action.sh", "#!/system/bin/sh\nexit 0\n")
            .with_command("magisk", &["-v"], CommandOutput::ok("28.1:MAGISK"))
            .with_command("magisk", &["-V"], CommandOutput::ok("28100"))
            .with_command("magisk", &["--sqlite", "SELECT value FROM settings WHERE key='zygisk'"], CommandOutput::ok("value=1\n"))
            .with_command("magisk", &["--sqlite", "SELECT value FROM settings WHERE key='denylist'"], CommandOutput::ok("value=1\n"))
            .with_command("magisk", &["--sqlite", "SELECT value FROM settings WHERE key='mnt_ns'"], CommandOutput::ok("value=0\n"))
            .with_command("magisk", &["--sqlite", "SELECT value FROM settings WHERE key='multiuser_mode'"], CommandOutput::ok("value=0\n"))
            .with_command("magisk", &["--denylist", "ls"], CommandOutput::ok(""))
            .with_command("getprop", &["ro.boot.slot_suffix"], CommandOutput::ok("_a"))
            .with_command("sh", &["-n", "/data/adb/modules/aura/service.sh"], CommandOutput::ok(""))
            .with_command("sh", &["-n", "/data/adb/modules/aura/post-fs-data.sh"], CommandOutput::ok(""))
            .with_command("sh", &["-n", "/data/adb/modules/aura/action.sh"], CommandOutput::ok(""))
            .with_file("/proc/version", "Linux version 6.1.75-android14-11-g123");

        (sys, source, cert_pin, pk_hex)
    }

    #[test]
    fn self_updater_happy_path_verifies_sha256_ed25519_and_runs_atomic_takeover() {
        let (sys, source, cert_pin, pk_hex) = setup_sys_and_source(false, false);
        let check = check_for_update("V261222", &source).unwrap();
        assert!(check.update_available);
        assert_eq!(check.latest_version, "V261299");

        let req = UpdateApplyRequest {
            current_version: "V261222".into(),
            expected_pubkey_hex: Some(pk_hex),
            staging_dir: PathBuf::from("/tmp/aura-update-stage"),
            takeover_config: TakeoverConfig {
                dry_run: false,
                source_dir: PathBuf::from("/tmp/aura-update-stage"),
                current_euid: 0,
                pid: 99,
                now_epoch_s: 1_766_220_000,
                version: "V261299".into(),
                pinned_trigger_cert_sha256: Some(cert_pin),
                context: ExecutionContext::BootedAndroid,
                remove_legacy_managers: false,
                write_guard_active: false,
            },
        };
        let report =
            apply_self_update(&sys, &MockDaemon { gate1_ok: true }, &source, &req).unwrap();
        assert!(report.ed25519_verified);
        assert!(report.takeover.self_test.as_ref().unwrap().passed);
        assert_eq!(
            FsOps::read_bytes(&sys, Path::new("/data/adb/modules/aura/system/bin/aura")).unwrap(),
            b"\x7fELF_AURA_NEW"
        );
    }

    #[test]
    fn self_updater_aborts_hard_on_sha256_mismatch_without_touching_module_dir() {
        let (sys, source, cert_pin, pk_hex) = setup_sys_and_source(true, false);
        let req = UpdateApplyRequest {
            current_version: "V261222".into(),
            expected_pubkey_hex: Some(pk_hex),
            staging_dir: PathBuf::from("/tmp/aura-update-stage"),
            takeover_config: TakeoverConfig {
                pinned_trigger_cert_sha256: Some(cert_pin),
                ..TakeoverConfig::default()
            },
        };
        let err =
            apply_self_update(&sys, &MockDaemon { gate1_ok: true }, &source, &req).unwrap_err();
        assert!(err.contains("SHA-256"), "unexpected error: {err}");
        assert_eq!(
            FsOps::read_bytes(&sys, Path::new("/data/adb/modules/aura/system/bin/aura")).unwrap(),
            b"\x7fELF_AURA_OLD"
        );
    }

    #[test]
    fn self_updater_aborts_hard_on_ed25519_signature_mismatch() {
        let (sys, source, cert_pin, pk_hex) = setup_sys_and_source(false, true);
        let req = UpdateApplyRequest {
            current_version: "V261222".into(),
            expected_pubkey_hex: Some(pk_hex),
            staging_dir: PathBuf::from("/tmp/aura-update-stage"),
            takeover_config: TakeoverConfig {
                pinned_trigger_cert_sha256: Some(cert_pin),
                ..TakeoverConfig::default()
            },
        };
        let err =
            apply_self_update(&sys, &MockDaemon { gate1_ok: true }, &source, &req).unwrap_err();
        assert!(err.contains("Ed25519"), "unexpected error: {err}");
        assert_eq!(
            FsOps::read_bytes(&sys, Path::new("/data/adb/modules/aura/system/bin/aura")).unwrap(),
            b"\x7fELF_AURA_OLD"
        );
    }

    #[test]
    fn self_updater_rolls_back_atomically_when_takeover_gate_fails() {
        let (sys, source, cert_pin, pk_hex) = setup_sys_and_source(false, false);
        let req = UpdateApplyRequest {
            current_version: "V261222".into(),
            expected_pubkey_hex: Some(pk_hex),
            staging_dir: PathBuf::from("/tmp/aura-update-stage"),
            takeover_config: TakeoverConfig {
                dry_run: false,
                source_dir: PathBuf::from("/tmp/aura-update-stage"),
                current_euid: 0,
                pid: 99,
                now_epoch_s: 1_766_220_001,
                version: "V261299".into(),
                pinned_trigger_cert_sha256: Some(cert_pin),
                context: ExecutionContext::BootedAndroid,
                remove_legacy_managers: false,
                write_guard_active: false,
            },
        };
        let report =
            apply_self_update(&sys, &MockDaemon { gate1_ok: false }, &source, &req).unwrap();
        assert!(!report.takeover.succeeded);
        assert!(report.takeover.rolled_back);
        assert!(!report.takeover.self_test.as_ref().unwrap().passed);
        // Old binary must be restored cleanly after rollback.
        assert_eq!(
            FsOps::read_bytes(&sys, Path::new("/data/adb/modules/aura/system/bin/aura")).unwrap(),
            b"\x7fELF_AURA_OLD"
        );
    }

    #[test]
    fn self_updater_preserves_options_toml_across_update() {
        let (sys, source, cert_pin, pk_hex) = setup_sys_and_source(false, false);
        let opt_path = Path::new(crate::options_store::AURA_OPTIONS_PATH);
        let opts = AuraOptions {
            theme: aura_core::ThemeId::White,
            language: aura_core::Language::De,
            ..Default::default()
        };
        crate::options_store::save_options_atomic(&sys, opt_path, &opts).unwrap();

        let req = UpdateApplyRequest {
            current_version: "V261222".into(),
            expected_pubkey_hex: Some(pk_hex),
            staging_dir: PathBuf::from("/tmp/aura-update-stage"),
            takeover_config: TakeoverConfig {
                dry_run: false,
                source_dir: PathBuf::from("/tmp/aura-update-stage"),
                current_euid: 0,
                pid: 99,
                now_epoch_s: 1_766_220_000,
                version: "V261299".into(),
                pinned_trigger_cert_sha256: Some(cert_pin),
                context: ExecutionContext::BootedAndroid,
                remove_legacy_managers: false,
                write_guard_active: false,
            },
        };
        apply_self_update(&sys, &MockDaemon { gate1_ok: true }, &source, &req).unwrap();
        let after = crate::options_store::load_options(&sys, opt_path);
        assert_eq!(after.theme, aura_core::ThemeId::White);
        assert_eq!(after.language, aura_core::Language::De);
        assert_eq!(detect_installed_aura_version(&sys, "fallback"), "V261299");
    }

    #[test]
    fn version_compare_and_sha256sums_parser_work() {
        assert!(is_newer_version("V261222", "V261225"));
        assert!(!is_newer_version("V261222", "V261222"));
        assert!(!is_newer_version("V261222", "V261219"));
        let sample = format!("{} *AURA-V261299.zip\n", "ab".repeat(32));
        assert_eq!(
            parse_sha256sums(&sample, "AURA-V261299.zip").as_deref(),
            Some("ab".repeat(32).as_str())
        );
    }

    #[test]
    fn parse_release_object_prefers_unified_aura_zip_and_detects_version_file() {
        let json = serde_json::json!({
            "tag_name": "V261253",
            "assets": [
                {
                    "name": "aura-arm64",
                    "browser_download_url": "https://example.com/aura-arm64"
                },
                {
                    "name": "AURA-V261253.zip",
                    "browser_download_url": "https://example.com/AURA-V261253.zip"
                },
                {
                    "name": "SHA256SUMS.txt",
                    "browser_download_url": "https://example.com/SHA256SUMS.txt"
                }
            ]
        });
        let info = parse_release_object(&json).unwrap();
        assert_eq!(info.asset_name, "AURA-V261253.zip");
        assert_eq!(info.download_url, "https://example.com/AURA-V261253.zip");

        let sys = MockSys::new().with_file(AURA_VERSION_PATH, "V261252\n");
        assert_eq!(detect_installed_aura_version(&sys, "0.1.0"), "V261252");
    }

    #[test]
    fn module_free_self_update_swaps_binary_and_rolls_back_on_daemon_failure() {
        let zip_bytes = build_update_zip(b"APK_STUB");
        let zip_sha = sha256_hex(&zip_bytes);
        let dl_url = "https://github.com/DEV-ICE-SOFTWARE-TECHNOLOGIES/AURA/releases/download/V261299/AURA-V261299.zip";
        let sums_url = "https://github.com/DEV-ICE-SOFTWARE-TECHNOLOGIES/AURA/releases/download/V261299/SHA256SUMS.txt";
        let mut files = BTreeMap::new();
        files.insert(
            sums_url.to_string(),
            format!("{zip_sha}  AURA-V261299.zip\n").into_bytes(),
        );
        files.insert(dl_url.to_string(), zip_bytes);
        let source = MockUpdateSource {
            asset: ReleaseAssetInfo {
                version: "V261299".into(),
                asset_name: "AURA-V261299.zip".into(),
                download_url: dl_url.into(),
                sha256sums_url: sums_url.into(),
                ed25519_sig_hex: None,
                attestation_url: None,
                release_notes: None,
                published_at: None,
            },
            files,
        };

        let sys = MockSys::new()
            .with_dir("/data/adb/aura/bin")
            .with_file("/data/adb/aura/bin/aura", b"OLD_BIN")
            .with_file("/data/adb/aura/bin/su", b"OLD_BIN")
            .with_file(AURA_VERSION_PATH, "V261250\n");

        let req = UpdateApplyRequest {
            current_version: "V261250".into(),
            expected_pubkey_hex: None,
            staging_dir: PathBuf::from("/tmp/aura-mf-stage"),
            takeover_config: TakeoverConfig {
                current_euid: 0,
                context: ExecutionContext::BootedAndroid,
                ..TakeoverConfig::default()
            },
        };

        // Failure rolls back cleanly.
        let err =
            apply_self_update(&sys, &MockDaemon { gate1_ok: false }, &source, &req).unwrap_err();
        assert!(err.contains("rolled back"), "unexpected error: {err}");
        assert_eq!(
            FsOps::read_bytes(&sys, Path::new("/data/adb/aura/bin/aura")).unwrap(),
            b"OLD_BIN"
        );
        assert_eq!(
            FsOps::read_to_string(&sys, Path::new(AURA_VERSION_PATH))
                .unwrap()
                .trim(),
            "V261250"
        );

        // Success replaces aura, su, and /data/adb/aura/version atomically.
        let report =
            apply_self_update(&sys, &MockDaemon { gate1_ok: true }, &source, &req).unwrap();
        assert!(report.takeover.succeeded);
        assert_eq!(report.version, "V261299");
        assert_eq!(
            FsOps::read_bytes(&sys, Path::new("/data/adb/aura/bin/aura")).unwrap(),
            b"\x7fELF_AURA_NEW"
        );
        assert_eq!(
            FsOps::read_bytes(&sys, Path::new("/data/adb/aura/bin/su")).unwrap(),
            b"\x7fELF_AURA_NEW"
        );
        assert_eq!(
            FsOps::read_to_string(&sys, Path::new(AURA_VERSION_PATH))
                .unwrap()
                .trim(),
            "V261299"
        );
        assert_eq!(report.boot_status, BootUpdateStatus::Unchanged);
        assert!(!report.reboot_recommended);
    }

    #[test]
    fn boot_component_sync_detects_changed_init_and_respects_write_guard() {
        let mut zip_buf = std::io::Cursor::new(Vec::new());
        {
            let mut zw = zip::ZipWriter::new(&mut zip_buf);
            let opts = SimpleFileOptions::default();
            zw.start_file(crate::takeover::AURA_BIN_REL, opts).unwrap();
            zw.write_all(b"\x7fELF_AURA_NEW").unwrap();
            zw.start_file("aura-assets/aura-init", opts).unwrap();
            zw.write_all(b"\x7fELF_INIT_V2").unwrap();
            zw.finish().unwrap();
        }
        let zip_bytes = zip_buf.into_inner();
        let zip_sha = sha256_hex(&zip_bytes);
        let dl_url = "https://github.com/DEV-ICE-SOFTWARE-TECHNOLOGIES/AURA/releases/download/V261300/AURA-V261300.zip";
        let sums_url = "https://github.com/DEV-ICE-SOFTWARE-TECHNOLOGIES/AURA/releases/download/V261300/SHA256SUMS.txt";
        let mut files = BTreeMap::new();
        files.insert(
            sums_url.to_string(),
            format!("{zip_sha}  AURA-V261300.zip\n").into_bytes(),
        );
        files.insert(dl_url.to_string(), zip_bytes);
        let source = MockUpdateSource {
            asset: ReleaseAssetInfo {
                version: "V261300".into(),
                asset_name: "AURA-V261300.zip".into(),
                download_url: dl_url.into(),
                sha256sums_url: sums_url.into(),
                ed25519_sig_hex: None,
                attestation_url: None,
                release_notes: None,
                published_at: None,
            },
            files,
        };

        let matching_stamp = serde_json::to_string(&BootComponentStamp {
            version: "V261299".into(),
            kmi: "android14-6.1".into(),
            aura_init_sha256: Some(sha256_hex(b"\x7fELF_INIT_V2")),
            aura_su_ko_sha256: None,
        })
        .unwrap();

        // 1. Matching boot stamp -> Unchanged, no reboot needed.
        let sys_same = MockSys::new()
            .with_dir("/data/adb/aura/bin")
            .with_file("/data/adb/aura/bin/aura", b"OLD")
            .with_file("/data/adb/aura/bin/su", b"OLD")
            .with_file(crate::uapi::AURA_SU_PUBKEY_PATH, "aa".repeat(32))
            .with_file(AURA_BOOT_STAMP_PATH, matching_stamp);
        let req_unlocked = UpdateApplyRequest {
            current_version: "V261299".into(),
            expected_pubkey_hex: None,
            staging_dir: PathBuf::from("/tmp/aura-boot-stage-1"),
            takeover_config: TakeoverConfig {
                current_euid: 0,
                write_guard_active: false,
                context: ExecutionContext::BootedAndroid,
                ..TakeoverConfig::default()
            },
        };
        let r_same = apply_self_update(
            &sys_same,
            &MockDaemon { gate1_ok: true },
            &source,
            &req_unlocked,
        )
        .unwrap();
        assert_eq!(r_same.boot_status, BootUpdateStatus::Unchanged);
        assert!(!r_same.reboot_recommended);
        assert_eq!(
            r_same.staged_ota_zip_path.as_deref(),
            Some(AURA_LAST_OTA_ZIP_PATH)
        );

        // 2. Changed aura-init with locked BL WriteGuard -> PendingManualOrRecovery, zero writes.
        let sys_locked = MockSys::new()
            .with_dir("/data/adb/aura/bin")
            .with_file("/data/adb/aura/bin/aura", b"OLD")
            .with_file("/data/adb/aura/bin/su", b"OLD")
            .with_file(crate::uapi::AURA_SU_PUBKEY_PATH, "aa".repeat(32));
        let req_locked = UpdateApplyRequest {
            current_version: "V261299".into(),
            expected_pubkey_hex: None,
            staging_dir: PathBuf::from("/tmp/aura-boot-stage-2"),
            takeover_config: TakeoverConfig {
                current_euid: 0,
                write_guard_active: true,
                context: ExecutionContext::BootedAndroid,
                ..TakeoverConfig::default()
            },
        };
        let r_locked = apply_self_update(
            &sys_locked,
            &MockDaemon { gate1_ok: true },
            &source,
            &req_locked,
        )
        .unwrap();
        assert_eq!(
            r_locked.boot_status,
            BootUpdateStatus::PendingManualOrRecovery
        );
        assert!(r_locked.reboot_recommended);
        assert!(r_locked.boot_detail.contains("WriteGuard"));

        // 3. Unlocked AURA-SU with no live block nodes -> PendingManualOrRecovery + staged ZIP.
        let r_noblock = apply_self_update(
            &sys_locked,
            &MockDaemon { gate1_ok: true },
            &source,
            &req_unlocked,
        )
        .unwrap();
        assert_eq!(
            r_noblock.boot_status,
            BootUpdateStatus::PendingManualOrRecovery
        );
        assert!(r_noblock.reboot_recommended);
        assert_eq!(
            r_noblock.staged_ota_zip_path.as_deref(),
            Some(AURA_LAST_OTA_ZIP_PATH)
        );
    }
}
