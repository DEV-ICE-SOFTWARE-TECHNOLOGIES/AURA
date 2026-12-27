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

/// Returns true if an entry represents the AURA runtime itself (updates via Self-Updater only).
pub fn is_excluded_runtime_self_entry(repo: &str, template: &str, zip_name: &str) -> bool {
    if repo
        .trim()
        .eq_ignore_ascii_case("DEV-ICE-SOFTWARE-TECHNOLOGIES/AURA")
    {
        return true;
    }
    if template.trim().eq_ignore_ascii_case("runtime") {
        return true;
    }
    let zn = zip_name.trim().to_ascii_lowercase();
    zn.starts_with("aura-v") && zn.ends_with(".zip")
}

/// Parse pipe-delimited `registry.tsv` into structured [`HubProject`] entries (user packages only).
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
        let template = cols[2].trim();
        let zip_name = cols[5].trim();
        let download_url = cols[6].trim();
        if repo.is_empty() || name.is_empty() || download_url.is_empty() {
            continue;
        }
        if is_excluded_legacy_project(repo, name, zip_name) {
            continue;
        }
        if is_excluded_runtime_self_entry(repo, template, zip_name) {
            continue;
        }
        out.push(HubProject {
            repo: repo.to_owned(),
            name: name.to_owned(),
            template: template.to_owned(),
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
        for p in &projects {
            assert!(!is_excluded_runtime_self_entry(
                &p.repo,
                &p.template,
                &p.zip_name
            ));
            assert!(!is_excluded_legacy_project(&p.repo, &p.name, &p.zip_name));
            assert!(p.download_url.ends_with(".zip"));
        }
    }

    #[test]
    fn excludes_aura_runtime_self_entries() {
        let sample = "\
DEV-ICE-SOFTWARE-TECHNOLOGIES/AURA|AURA|runtime|V261201|2.7|AURA-V261201.zip|https://example.com/AURA-V261201.zip||Runtime
Someone/Fork|Fork|runtime|V1|1.0|fork.zip|https://example.com/fork.zip||Runtime fork
Someone/Rehosted|AURA|module|V261260|4.0|AURA-V261260.zip|https://example.com/AURA-V261260.zip||Self zip
Owner/Mod1|Mod One|module|V1|1.0|mod1.zip|https://example.com/mod1.zip||Module
Owner/Mod2|Mod Two|mod|V1|1.0|mod2.zip|https://example.com/mod2.zip||Mod
Owner/Rom|Custom ROM|rom|V1|1024.0|rom.zip|https://example.com/rom.zip||ROM
Owner/GApps|AURA GApps|gapps|V1|120.0|gapps.zip|https://example.com/gapps.zip||GApps
Owner/Ittk|ITTK Pack|ittk|V1|0.2|ittk.zip|https://example.com/ittk.zip||ITTK
Owner/Linux|Linux Profile|linux|V1|0.5|linux.zip|https://example.com/linux.zip||Linux
";
        let list = parse_registry_tsv(sample);
        let templates: Vec<&str> = list.iter().map(|p| p.template.as_str()).collect();
        assert_eq!(
            templates,
            vec!["module", "mod", "rom", "gapps", "ittk", "linux"]
        );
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
