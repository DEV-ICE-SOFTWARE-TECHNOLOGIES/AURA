//! AURA Online Hub Registry — zero-dependency parser for the ecosystem `registry.tsv` index.
//!
//! Ships with a compile-time snapshot (`REGISTRY/registry.tsv`) so the Online Hub is immediately
//! populated offline / in Recovery / in WebAssembly, and supports live online refresh from GitHub.

use serde::{Deserialize, Serialize};

/// Raw GitHub URL of the auto-synced AURA ecosystem registry index.
pub const ONLINE_HUB_TSV_URL: &str = "https://raw.githubusercontent.com/DEV-ICE-SOFTWARE-TECHNOLOGIES/AURA/main/REGISTRY/registry.tsv";

/// Compile-time snapshot of the AURA Online Hub registry for offline & Recovery use.
pub const EMBEDDED_REGISTRY_TSV: &str = include_str!("../../../REGISTRY/registry.tsv");

/// Compile-time snapshot of the curated Online Hub starter catalog (templates, ITTK, Linux).
pub const EMBEDDED_STARTER_CATALOG_JSON: &str =
    include_str!("../../../REGISTRY/starter-catalog.json");

/// Curated starter catalog entry displayed in the Online Hub (offline & online).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StarterCatalogItem {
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

#[derive(Debug, Clone, Deserialize)]
struct StarterCatalogDoc {
    starters: Vec<StarterCatalogItem>,
}

/// Parse `REGISTRY/starter-catalog.json` into curated starter entries.
pub fn parse_starter_catalog_json(raw: &str) -> Vec<StarterCatalogItem> {
    serde_json::from_str::<StarterCatalogDoc>(raw)
        .map(|d| d.starters)
        .unwrap_or_default()
}

/// Return the embedded compile-time snapshot of curated Online Hub starters.
pub fn default_starter_catalog() -> Vec<StarterCatalogItem> {
    parse_starter_catalog_json(EMBEDDED_STARTER_CATALOG_JSON)
}

/// Single registered AURA-powered project in the Online Hub.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HubProject {
    pub repo: String,
    pub name: String,
    pub template: String,
    pub tag: String,
    pub size_mb: String,
    pub zip_name: String,
    pub download_url: String,
    pub sha256_url: String,
    pub description: String,
}

/// Returns true if an entry belongs to legacy AROMA / ANI projects (excluded from AURA Online Hub).
pub fn is_excluded_legacy_project(repo: &str, name: &str, zip_name: &str) -> bool {
    let combined = format!("{repo} {name} {zip_name}").to_ascii_lowercase();
    if combined.contains("aroma") {
        return true;
    }
    for token in combined.split(|c: char| !c.is_ascii_alphanumeric() && c != '-' && c != '_') {
        if token == "ani" || token.starts_with("ani-") || token.starts_with("ani_") {
            return true;
        }
    }
    false
}

/// Parse pipe-delimited `registry.tsv` into structured [`HubProject`] entries (AURA-only).
pub fn parse_registry_tsv(raw: &str) -> Vec<HubProject> {
    let mut out = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let cols: Vec<&str> = trimmed.splitn(9, '|').collect();
        if cols.len() < 7 {
            continue;
        }
        let repo = cols[0].trim();
        let name = cols[1].trim();
        let zip_name = cols[5].trim();
        let download_url = cols[6].trim();
        if repo.is_empty() || name.is_empty() || download_url.is_empty() {
            continue;
        }
        if is_excluded_legacy_project(repo, name, zip_name) {
            continue;
        }
        out.push(HubProject {
            repo: repo.to_owned(),
            name: name.to_owned(),
            template: cols[2].trim().to_owned(),
            tag: cols[3].trim().to_owned(),
            size_mb: cols[4].trim().to_owned(),
            zip_name: zip_name.to_owned(),
            download_url: download_url.to_owned(),
            sha256_url: cols.get(7).copied().unwrap_or("").trim().to_owned(),
            description: cols.get(8).copied().unwrap_or("").trim().to_owned(),
        });
    }
    out
}

/// Return the embedded compile-time snapshot of registered AURA Online Hub projects.
pub fn default_hub_projects() -> Vec<HubProject> {
    parse_registry_tsv(EMBEDDED_REGISTRY_TSV)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_embedded_registry_snapshot() {
        let projects = default_hub_projects();
        assert!(!projects.is_empty());
        assert_eq!(projects[0].repo, "DEV-ICE-SOFTWARE-TECHNOLOGIES/AURA");
        assert!(projects[0].download_url.ends_with(".zip"));
    }

    #[test]
    fn skips_comments_and_malformed_rows() {
        let sample = "\
# comment line
bad|row
Owner/Mod|My Mod|module|V261202|4.2|my-mod.zip|https://example.com/my-mod.zip|https://example.com/SHA256SUMS.txt|Fast module
";
        let list = parse_registry_tsv(sample);
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].name, "My Mod");
        assert_eq!(list[0].template, "module");
        assert_eq!(list[0].tag, "V261202");
        assert_eq!(list[0].description, "Fast module");
    }

    #[test]
    fn excludes_aroma_and_ani_zips_from_aura_hub() {
        let sample = "\
Miustone/ANI-RootHiding-AIO|ANI-RootHiding-AIO|module|latest|35.9|ANI-RootHiding-AIO.zip|https://example.com/ANI.zip||ANI stack
Miustone/AROMA-Next-AnyKernel3|AROMA-Next-AnyKernel3|rom|latest|6.6|AROMA-Next-AnyKernel3.zip|https://example.com/AROMA.zip||AROMA kernel
DEV-ICE-SOFTWARE-TECHNOLOGIES/AURA-Audio|AURA Audio|module|V261202|2.1|AURA-Audio.zip|https://example.com/AURA-Audio.zip||Pure AURA module
";
        let list = parse_registry_tsv(sample);
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].repo, "DEV-ICE-SOFTWARE-TECHNOLOGIES/AURA-Audio");
    }
}
