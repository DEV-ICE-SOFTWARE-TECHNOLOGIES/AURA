//! AURA Online Hub Registry — zero-dependency parser for the ecosystem `registry.tsv` index.
//!
//! Ships with a compile-time snapshot (`registry/registry.tsv`) so the Online Hub is immediately
//! populated offline / in Recovery / in WebAssembly, and supports live online refresh from GitHub.

/// Raw GitHub URL of the auto-synced AURA ecosystem registry index.
pub const ONLINE_HUB_TSV_URL: &str = "https://raw.githubusercontent.com/DEV-ICE-SOFTWARE-TECHNOLOGIES/AURA/main/registry/registry.tsv";

/// Compile-time snapshot of the AURA Online Hub registry for offline & Recovery use.
pub const EMBEDDED_REGISTRY_TSV: &str = include_str!("../../../registry/registry.tsv");

/// Single registered AURA-powered project in the Online Hub.
#[derive(Debug, Clone, PartialEq, Eq)]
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

/// Parse pipe-delimited `registry.tsv` into structured [`HubProject`] entries.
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
        let download_url = cols[6].trim();
        if repo.is_empty() || name.is_empty() || download_url.is_empty() {
            continue;
        }
        out.push(HubProject {
            repo: repo.to_owned(),
            name: name.to_owned(),
            template: cols[2].trim().to_owned(),
            tag: cols[3].trim().to_owned(),
            size_mb: cols[4].trim().to_owned(),
            zip_name: cols[5].trim().to_owned(),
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
}
