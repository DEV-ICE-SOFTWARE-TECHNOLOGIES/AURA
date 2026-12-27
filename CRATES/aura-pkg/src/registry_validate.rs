//! Schema validator for the AURA Online Hub registry (`REGISTRY/registry.json` & `REGISTRY/registry.tsv`).
//!
//! Enforces strict HTTPS URLs, valid SHA-256 / Ed25519 hex digests, exclusion of legacy
//! AROMA/ANI packages, and consistency between `registry.json` and `registry.tsv`.

use aura_core::registry::{
    is_excluded_legacy_project, is_excluded_runtime_self_entry, parse_registry_tsv,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub const ALLOWED_HUB_TEMPLATES: &[&str] = &[
    "module",
    "mod",
    "rom",
    "gapps",
    "ittk",
    "linux",
    "kernel",
    "system-tool",
];

#[derive(Debug, Error)]
pub enum RegistryValidationError {
    #[error("JSON parse error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("registry schema violation: {0}")]
    Schema(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegistryJsonDocument {
    pub schema_version: u32,
    pub generated_at: String,
    pub count: usize,
    pub projects: Vec<RegistryJsonEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegistryJsonEntry {
    pub repo: String,
    pub name: String,
    #[serde(default)]
    pub owner: String,
    #[serde(default)]
    pub description: String,
    pub template: String,
    pub tag: String,
    #[serde(default)]
    pub release_name: String,
    pub zip_name: String,
    pub download_url: String,
    pub sha256_url: String,
    #[serde(default)]
    pub sha256: Option<String>,
    #[serde(default)]
    pub ed25519_pubkey: Option<String>,
    #[serde(default)]
    pub size_bytes: u64,
    #[serde(default)]
    pub size_mb: String,
    #[serde(default)]
    pub topics: Vec<String>,
    #[serde(default)]
    pub updated_at: String,
    #[serde(default)]
    pub homepage: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegistryValidationReport {
    pub valid: bool,
    pub json_count: usize,
    pub tsv_count: usize,
    pub repos: Vec<String>,
}

pub const ALLOWED_STARTER_KINDS: &[&str] = &[
    "module-template",
    "mod-template",
    "rom-template",
    "ittk-automation",
    "linux-profile-pack",
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StarterCatalogDocument {
    pub schema_version: u32,
    pub starters: Vec<StarterCatalogEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StarterCatalogEntry {
    pub id: String,
    pub name: String,
    pub kind: String,
    pub summary: String,
    pub repo_path: String,
    #[serde(default)]
    pub action_preset: Option<String>,
    #[serde(default)]
    pub studio_preset: Option<String>,
    #[serde(default)]
    pub tags: Vec<String>,
}

/// Validates `REGISTRY/starter-catalog.json` schema conformance and safe relative paths.
pub fn validate_starter_catalog(raw_json: &str) -> Result<usize, RegistryValidationError> {
    let doc: StarterCatalogDocument = serde_json::from_str(raw_json)?;
    if doc.schema_version != 1 {
        return Err(RegistryValidationError::Schema(format!(
            "unsupported starter-catalog schema_version {} (expected 1)",
            doc.schema_version
        )));
    }
    if doc.starters.is_empty() {
        return Err(RegistryValidationError::Schema(
            "starter-catalog.json must contain at least one starter entry".into(),
        ));
    }
    let mut seen_ids = Vec::with_capacity(doc.starters.len());
    for entry in &doc.starters {
        let id = entry.id.trim();
        if id.is_empty() || entry.name.trim().is_empty() || entry.summary.trim().is_empty() {
            return Err(RegistryValidationError::Schema(format!(
                "starter entry '{id}' has empty id, name, or summary"
            )));
        }
        if seen_ids.iter().any(|s: &String| s == id) {
            return Err(RegistryValidationError::Schema(format!(
                "duplicate starter id '{id}'"
            )));
        }
        if !ALLOWED_STARTER_KINDS.contains(&entry.kind.trim()) {
            return Err(RegistryValidationError::Schema(format!(
                "starter '{id}' has unsupported kind '{}'",
                entry.kind
            )));
        }
        let rp = entry.repo_path.trim();
        if rp.is_empty() || rp.starts_with('/') || rp.contains("..") {
            return Err(RegistryValidationError::Schema(format!(
                "starter '{id}' has unsafe repo_path '{rp}'"
            )));
        }
        seen_ids.push(id.to_string());
    }
    Ok(doc.starters.len())
}

fn is_valid_https_url(url: &str) -> bool {
    let u = url.trim();
    u.starts_with("https://") && u.len() > 12 && !u.chars().any(char::is_whitespace)
}

fn is_valid_hex_64(raw: &str) -> bool {
    let s = raw.trim();
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Validates `registry.json` and `registry.tsv` together, ensuring strict schema conformance
/// and exact repository synchronization.
pub fn validate_registry_pair(
    registry_json: &str,
    registry_tsv: &str,
) -> Result<RegistryValidationReport, RegistryValidationError> {
    let doc: RegistryJsonDocument = serde_json::from_str(registry_json)?;
    if doc.schema_version != 1 {
        return Err(RegistryValidationError::Schema(format!(
            "unsupported schema_version {} (expected 1)",
            doc.schema_version
        )));
    }
    if doc.count != doc.projects.len() {
        return Err(RegistryValidationError::Schema(format!(
            "count field ({}) does not match projects.len() ({})",
            doc.count,
            doc.projects.len()
        )));
    }

    let mut seen_repos = Vec::with_capacity(doc.projects.len());
    for entry in &doc.projects {
        let repo = entry.repo.trim();
        let parts: Vec<&str> = repo.split('/').collect();
        if parts.len() != 2 || parts[0].is_empty() || parts[1].is_empty() {
            return Err(RegistryValidationError::Schema(format!(
                "invalid repo slug '{repo}' (expected owner/name)"
            )));
        }
        if seen_repos
            .iter()
            .any(|r: &String| r.eq_ignore_ascii_case(repo))
        {
            return Err(RegistryValidationError::Schema(format!(
                "duplicate repo entry '{repo}'"
            )));
        }
        if is_excluded_legacy_project(repo, &entry.name, &entry.zip_name) {
            return Err(RegistryValidationError::Schema(format!(
                "legacy AROMA/ANI project '{repo}' is not permitted in AURA Online Hub"
            )));
        }
        if is_excluded_runtime_self_entry(repo, &entry.template, &entry.zip_name) {
            return Err(RegistryValidationError::Schema(format!(
                "AURA runtime entry '{repo}' ('{}') is not permitted in Online Hub — AURA updates via its built-in Self-Updater",
                entry.zip_name
            )));
        }
        if entry.name.trim().is_empty() || entry.tag.trim().is_empty() {
            return Err(RegistryValidationError::Schema(format!(
                "repo '{repo}' has empty name or tag"
            )));
        }
        if !ALLOWED_HUB_TEMPLATES.contains(&entry.template.trim().to_ascii_lowercase().as_str()) {
            return Err(RegistryValidationError::Schema(format!(
                "repo '{repo}' has unsupported template/category '{}'",
                entry.template
            )));
        }
        if !entry.zip_name.trim().to_ascii_lowercase().ends_with(".zip") {
            return Err(RegistryValidationError::Schema(format!(
                "repo '{repo}' zip_name '{}' must end with .zip",
                entry.zip_name
            )));
        }
        if !is_valid_https_url(&entry.download_url) {
            return Err(RegistryValidationError::Schema(format!(
                "repo '{repo}' download_url must be a valid https:// URL"
            )));
        }
        if !is_valid_https_url(&entry.sha256_url) {
            return Err(RegistryValidationError::Schema(format!(
                "repo '{repo}' sha256_url must be a valid https:// URL"
            )));
        }
        if let Some(sha) = &entry.sha256
            && !is_valid_hex_64(sha)
        {
            return Err(RegistryValidationError::Schema(format!(
                "repo '{repo}' sha256 must be 64 hex chars"
            )));
        }
        if let Some(pk) = &entry.ed25519_pubkey
            && !is_valid_hex_64(pk)
        {
            return Err(RegistryValidationError::Schema(format!(
                "repo '{repo}' ed25519_pubkey must be 64 hex chars"
            )));
        }
        seen_repos.push(repo.to_string());
    }

    let tsv_entries = parse_registry_tsv(registry_tsv);
    if tsv_entries.len() != doc.projects.len() {
        return Err(RegistryValidationError::Schema(format!(
            "registry.tsv count ({}) out of sync with registry.json count ({})",
            tsv_entries.len(),
            doc.projects.len()
        )));
    }
    for tsv_entry in &tsv_entries {
        if !seen_repos.iter().any(|r| r == &tsv_entry.repo) {
            return Err(RegistryValidationError::Schema(format!(
                "registry.tsv repo '{}' missing from registry.json",
                tsv_entry.repo
            )));
        }
        if !is_valid_https_url(&tsv_entry.download_url) {
            return Err(RegistryValidationError::Schema(format!(
                "registry.tsv repo '{}' has invalid download_url",
                tsv_entry.repo
            )));
        }
    }

    Ok(RegistryValidationReport {
        valid: true,
        json_count: doc.projects.len(),
        tsv_count: tsv_entries.len(),
        repos: seen_repos,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_real_repo_registry_json_and_tsv() {
        let json = include_str!("../../../REGISTRY/registry.json");
        let tsv = include_str!("../../../REGISTRY/registry.tsv");
        let report = validate_registry_pair(json, tsv).unwrap();
        assert!(report.valid);
        assert_eq!(report.json_count, report.tsv_count);
        for repo in &report.repos {
            assert!(!is_excluded_runtime_self_entry(repo, "", ""));
        }
    }

    #[test]
    fn rejects_aura_runtime_self_entry_and_allows_empty_registry() {
        let empty_json = r#"{
            "schema_version": 1,
            "generated_at": "2026-12-27T00:00:00Z",
            "count": 0,
            "projects": []
        }"#;
        let empty_tsv = "# AURA Registry v1\n";
        let ok = validate_registry_pair(empty_json, empty_tsv).unwrap();
        assert!(ok.valid);
        assert_eq!(ok.json_count, 0);

        let runtime_tpl = r#"{
            "schema_version": 1,
            "generated_at": "2026-12-27T00:00:00Z",
            "count": 1,
            "projects": [{
                "repo": "dev/custom-runtime",
                "name": "Custom Runtime",
                "template": "runtime",
                "tag": "V1",
                "zip_name": "custom.zip",
                "download_url": "https://example.com/custom.zip",
                "sha256_url": "https://example.com/SHA256SUMS.txt"
            }]
        }"#;
        assert!(validate_registry_pair(runtime_tpl, "").is_err());

        let self_repo = r#"{
            "schema_version": 1,
            "generated_at": "2026-12-27T00:00:00Z",
            "count": 1,
            "projects": [{
                "repo": "DEV-ICE-SOFTWARE-TECHNOLOGIES/AURA",
                "name": "AURA",
                "template": "module",
                "tag": "V261201",
                "zip_name": "AURA-V261201.zip",
                "download_url": "https://example.com/AURA-V261201.zip",
                "sha256_url": "https://example.com/SHA256SUMS.txt"
            }]
        }"#;
        assert!(validate_registry_pair(self_repo, "").is_err());
    }

    #[test]
    fn validates_real_starter_catalog_and_ittk_recipes() {
        let starters_raw = include_str!("../../../REGISTRY/starter-catalog.json");
        let count = validate_starter_catalog(starters_raw).unwrap();
        assert!(count >= 5);

        for (name, toml_src) in [
            (
                "usb-c-linux-desk.toml",
                include_str!("../../../REGISTRY/automations/usb-c-linux-desk.toml"),
            ),
            (
                "gaming-bypass-charging.toml",
                include_str!("../../../REGISTRY/automations/gaming-bypass-charging.toml"),
            ),
            (
                "night-desk-guard.toml",
                include_str!("../../../REGISTRY/automations/night-desk-guard.toml"),
            ),
        ] {
            let cfg = aura_core::AutomationConfig::from_toml_strict(toml_src)
                .unwrap_or_else(|e| panic!("{name} failed strict validation: {e}"));
            assert!(!cfg.rules.is_empty(), "{name} should declare rules");
        }
    }

    #[test]
    fn rejects_http_url_legacy_aroma_and_tsv_mismatch() {
        let bad_http = r#"{
            "schema_version": 1,
            "generated_at": "2026-12-20T00:00:00Z",
            "count": 1,
            "projects": [{
                "repo": "dev/mod",
                "name": "Mod",
                "template": "module",
                "tag": "v1",
                "zip_name": "mod.zip",
                "download_url": "http://insecure.example/mod.zip",
                "sha256_url": "https://example.com/SHA256SUMS.txt"
            }]
        }"#;
        assert!(validate_registry_pair(bad_http, "").is_err());

        let legacy_aroma = r#"{
            "schema_version": 1,
            "generated_at": "2026-12-20T00:00:00Z",
            "count": 1,
            "projects": [{
                "repo": "dev/AROMA-Legacy",
                "name": "AROMA Legacy",
                "template": "module",
                "tag": "v1",
                "zip_name": "aroma.zip",
                "download_url": "https://example.com/aroma.zip",
                "sha256_url": "https://example.com/SHA256SUMS.txt"
            }]
        }"#;
        assert!(validate_registry_pair(legacy_aroma, "").is_err());
    }
}
