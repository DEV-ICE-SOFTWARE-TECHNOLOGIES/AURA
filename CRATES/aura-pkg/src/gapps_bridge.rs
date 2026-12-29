//! Unified 3-tier AURA-GApps source resolver for the DIOS Installer:
//! 1. Embedded Offline (`addons/aura-gapps/` inside DIOS ZIP)
//! 2. Local Sidecar ZIP (`AURA-GApps-Offline-API<XX>-*.zip` next to DIOS ZIP)
//! 3. Dynamic Online (`catalog-<api>.toml` + `.sig` from `AURA-GApps`)
//!
//! Core resolver is OS-free & `#![forbid(unsafe_code)]`; ZIP I/O is gated behind
//! `feature = "archive"` and HTTPS fetch behind `feature = "net"`.

#![forbid(unsafe_code)]

use thiserror::Error;

use crate::chunks::{CatalogChunkEntry, ChunkCatalog, ChunkError, verify_and_parse_catalog};
use crate::dios_manifest::DiosGappsAddonSection;

#[derive(Debug, Error)]
pub enum GappsBridgeError {
    #[error("catalog/chunk error: {0}")]
    Chunk(#[from] ChunkError),
    #[error("no verified AURA-GApps catalog available (embedded, sidecar, or online)")]
    Unavailable,
    #[error("missing AURA-GApps public_key_hex")]
    MissingPublicKey,
    #[error("I/O error: {0}")]
    Io(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GappsSourceTier {
    EmbeddedOffline,
    LocalSidecar,
    DynamicOnline,
}

impl GappsSourceTier {
    pub const fn badge(self) -> &'static str {
        match self {
            Self::EmbeddedOffline => "EMBEDDED · OFFLINE",
            Self::LocalSidecar => "SIDECAR · OFFLINE",
            Self::DynamicOnline => "ONLINE · STREAM",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum GappsProfilePreset {
    Vanilla,
    MicroG,
    Core,
    #[default]
    DiosPixelGemini,
    Custom,
}

impl GappsProfilePreset {
    pub fn from_profile_name(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "vanilla" | "none" => Self::Vanilla,
            "microg" | "core_microg" => Self::MicroG,
            "core" | "core_gms" => Self::Core,
            "profile_dios_snapdragon" | "profile_dios_pixel" | "dios_pixel" | "full" => {
                Self::DiosPixelGemini
            }
            _ => Self::Custom,
        }
    }
}

/// Verified AURA-GApps catalog plus the tier it was resolved from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedGappsSource {
    pub tier: GappsSourceTier,
    pub source_label: String,
    pub catalog: ChunkCatalog,
    pub source_path: Option<String>,
}

/// Mockable source adapter providing `(catalog_toml_bytes, sig_hex, label, optional_path)`.
pub trait GappsCatalogProvider {
    fn read_embedded(&self, embedded_dir: &str) -> Option<(Vec<u8>, String, String)>;
    fn find_and_read_sidecar(&self, glob: &str) -> Option<(Vec<u8>, String, String, String)>;
    fn fetch_online(
        &self,
        catalog_url: &str,
        catalog_sig_url: &str,
    ) -> Result<(Vec<u8>, String), GappsBridgeError>;
}

/// Resolves the highest-priority verified AURA-GApps source:
/// **Embedded Offline -> Local Sidecar -> Dynamic Online**.
/// Every tier MUST pass Ed25519 signature verification before returning.
pub fn resolve_gapps_source(
    addon: &DiosGappsAddonSection,
    provider: &dyn GappsCatalogProvider,
    allow_online: bool,
) -> Result<ResolvedGappsSource, GappsBridgeError> {
    let pubkey = addon.public_key_hex.trim();
    if pubkey.len() != 64 || !pubkey.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(GappsBridgeError::MissingPublicKey);
    }

    // Priority 1: Embedded offline chunks inside the DIOS ZIP.
    if !addon.embedded_dir.is_empty()
        && let Some((cat_bytes, sig_hex, label)) = provider.read_embedded(&addon.embedded_dir)
    {
        let catalog = verify_and_parse_catalog(&cat_bytes, pubkey, sig_hex.trim())?;
        return Ok(ResolvedGappsSource {
            tier: GappsSourceTier::EmbeddedOffline,
            source_label: label,
            catalog,
            source_path: None,
        });
    }

    // Priority 2: Verified local sidecar ZIP next to the DIOS ZIP.
    if !addon.sidecar_glob.is_empty()
        && let Some((cat_bytes, sig_hex, label, path)) =
            provider.find_and_read_sidecar(&addon.sidecar_glob)
    {
        let catalog = verify_and_parse_catalog(&cat_bytes, pubkey, sig_hex.trim())?;
        return Ok(ResolvedGappsSource {
            tier: GappsSourceTier::LocalSidecar,
            source_label: label,
            catalog,
            source_path: Some(path),
        });
    }

    // Priority 3: Dynamic online catalog stream (only when allowed & configured).
    if allow_online && !addon.catalog_url.is_empty() && !addon.catalog_sig_url.is_empty() {
        let (cat_bytes, sig_hex) =
            provider.fetch_online(&addon.catalog_url, &addon.catalog_sig_url)?;
        let catalog = verify_and_parse_catalog(&cat_bytes, pubkey, sig_hex.trim())?;
        return Ok(ResolvedGappsSource {
            tier: GappsSourceTier::DynamicOnline,
            source_label: addon.catalog_url.clone(),
            catalog,
            source_path: None,
        });
    }

    Err(GappsBridgeError::Unavailable)
}

/// Non-recursive `*`/`?` filename glob matcher (safe against backtracking bombs).
pub fn glob_matches_filename(pattern: &str, name: &str) -> bool {
    let p = pattern.as_bytes();
    let t = name.as_bytes();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti = 0usize;
    while ti < t.len() {
        if pi < p.len() && (p[pi] == b'?' || p[pi].eq_ignore_ascii_case(&t[ti])) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star_pi = Some(pi);
            pi += 1;
            star_ti = ti;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

/// Selects matching chunks from a verified `ChunkCatalog` for a preset or explicit ID list.
pub fn select_chunks_for_profile(
    catalog: &ChunkCatalog,
    preset: GappsProfilePreset,
    custom_ids: &[String],
) -> Vec<CatalogChunkEntry> {
    catalog
        .chunks
        .iter()
        .filter(|entry| {
            let id = entry.id.to_ascii_lowercase();
            match preset {
                GappsProfilePreset::Vanilla => false,
                GappsProfilePreset::MicroG => id.contains("microg"),
                GappsProfilePreset::Core => id.contains("core") && !id.contains("microg"),
                GappsProfilePreset::DiosPixelGemini => !id.contains("microg"),
                GappsProfilePreset::Custom => custom_ids
                    .iter()
                    .any(|cid| cid.eq_ignore_ascii_case(&entry.id)),
            }
        })
        .cloned()
        .collect()
}

/// Returns `(total_compressed_bytes, total_unpacked_mb)` for selected chunks.
pub fn compute_chunks_size(chunks: &[CatalogChunkEntry]) -> (u64, u32) {
    let bytes = chunks.iter().map(|c| c.size_bytes).sum();
    let unpacked_mb = chunks.iter().map(|c| c.unpacked_mb).sum();
    (bytes, unpacked_mb)
}

/// Local ZIP + sibling sidecar + optional HTTPS provider (excluded from `wasm32`).
#[cfg(feature = "archive")]
pub struct LocalZipGappsProvider {
    pub dios_zip_path: std::path::PathBuf,
}

#[cfg(feature = "archive")]
impl LocalZipGappsProvider {
    pub fn new(dios_zip_path: impl Into<std::path::PathBuf>) -> Self {
        Self {
            dios_zip_path: dios_zip_path.into(),
        }
    }

    fn read_catalog_pair_from_zip(
        zip_path: &std::path::Path,
        prefix: &str,
    ) -> Option<(Vec<u8>, String)> {
        use std::io::Read;
        let file = std::fs::File::open(zip_path).ok()?;
        let mut archive = zip::ZipArchive::new(file).ok()?;
        let norm_prefix = prefix.trim_matches('/');
        let mut cat_name: Option<String> = None;
        for i in 0..archive.len() {
            let entry = archive.by_index(i).ok()?;
            let name = entry.name().ok()?.into_owned();
            let in_dir = if norm_prefix.is_empty() {
                !name.contains('/')
            } else {
                name.strip_prefix(&format!("{norm_prefix}/"))
                    .is_some_and(|rest| !rest.contains('/'))
            };
            let base = name.rsplit('/').next().unwrap_or(&name);
            if in_dir && base.starts_with("catalog") && base.ends_with(".toml") {
                cat_name = Some(name);
                break;
            }
        }
        let cat_path = cat_name?;
        let sig_path = format!("{cat_path}.sig");
        let mut cat_bytes = Vec::new();
        archive
            .by_name(&cat_path)
            .ok()?
            .read_to_end(&mut cat_bytes)
            .ok()?;
        let mut sig_str = String::new();
        archive
            .by_name(&sig_path)
            .ok()?
            .read_to_string(&mut sig_str)
            .ok()?;
        Some((cat_bytes, sig_str.trim().to_string()))
    }

    /// Reads and SHA-256 verifies a chunk from an Embedded or Sidecar ZIP source.
    pub fn read_verified_chunk_bytes(
        &self,
        source: &ResolvedGappsSource,
        entry: &CatalogChunkEntry,
        embedded_dir: &str,
    ) -> Result<Vec<u8>, GappsBridgeError> {
        use crate::chunks::validate_safe_chunk_path;
        use crate::verify::verify_sha256;
        use std::io::Read;

        let safe_name = validate_safe_chunk_path(&entry.filename)?;
        match source.tier {
            GappsSourceTier::EmbeddedOffline => {
                let path = format!("{}/{safe_name}", embedded_dir.trim_matches('/'));
                let file = std::fs::File::open(&self.dios_zip_path)
                    .map_err(|e| GappsBridgeError::Io(e.to_string()))?;
                let mut archive =
                    zip::ZipArchive::new(file).map_err(|e| GappsBridgeError::Io(e.to_string()))?;
                let mut bytes = Vec::new();
                archive
                    .by_name(&path)
                    .map_err(|e| GappsBridgeError::Io(format!("{path}: {e}")))?
                    .read_to_end(&mut bytes)
                    .map_err(|e| GappsBridgeError::Io(e.to_string()))?;
                verify_sha256(&bytes, &entry.sha256).map_err(ChunkError::from)?;
                Ok(bytes)
            }
            GappsSourceTier::LocalSidecar => {
                let sidecar = source
                    .source_path
                    .as_deref()
                    .ok_or(GappsBridgeError::Unavailable)?;
                let file = std::fs::File::open(sidecar)
                    .map_err(|e| GappsBridgeError::Io(e.to_string()))?;
                let mut archive =
                    zip::ZipArchive::new(file).map_err(|e| GappsBridgeError::Io(e.to_string()))?;
                let mut bytes = Vec::new();
                let mut found = false;
                for i in 0..archive.len() {
                    let mut zf = archive
                        .by_index(i)
                        .map_err(|e| GappsBridgeError::Io(e.to_string()))?;
                    let nm = zf
                        .name()
                        .map_err(|e| GappsBridgeError::Io(e.to_string()))?
                        .into_owned();
                    if nm == safe_name || nm.ends_with(&format!("/{safe_name}")) {
                        zf.read_to_end(&mut bytes)
                            .map_err(|e| GappsBridgeError::Io(e.to_string()))?;
                        found = true;
                        break;
                    }
                }
                if !found {
                    return Err(GappsBridgeError::Io(format!(
                        "chunk '{safe_name}' not found in sidecar {sidecar}"
                    )));
                }
                verify_sha256(&bytes, &entry.sha256).map_err(ChunkError::from)?;
                Ok(bytes)
            }
            GappsSourceTier::DynamicOnline => {
                #[cfg(feature = "net")]
                {
                    let mut urls = Vec::new();
                    if let Some(ref u) = entry.url {
                        urls.push(u.clone());
                    } else if let Some(ref base) = source.catalog.base_url {
                        urls.push(format!("{}/{safe_name}", base.trim_end_matches('/')));
                    }
                    urls.extend(entry.mirrors.iter().cloned());
                    Ok(crate::chunks::download_verified_chunk(
                        &urls,
                        &entry.sha256,
                        120,
                        |_, _| {},
                    )?)
                }
                #[cfg(not(feature = "net"))]
                {
                    Err(GappsBridgeError::Unavailable)
                }
            }
        }
    }
}

#[cfg(feature = "archive")]
impl GappsCatalogProvider for LocalZipGappsProvider {
    fn read_embedded(&self, embedded_dir: &str) -> Option<(Vec<u8>, String, String)> {
        let (cat, sig) = Self::read_catalog_pair_from_zip(&self.dios_zip_path, embedded_dir)?;
        Some((cat, sig, format!("embedded:{embedded_dir}")))
    }

    fn find_and_read_sidecar(&self, glob: &str) -> Option<(Vec<u8>, String, String, String)> {
        let parent = self.dios_zip_path.parent()?;
        let mut matches: Vec<std::path::PathBuf> = std::fs::read_dir(parent)
            .ok()?
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| {
                p != &self.dios_zip_path
                    && p.is_file()
                    && p.file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|n| glob_matches_filename(glob, n))
            })
            .collect();
        matches.sort();
        for cand in matches {
            if let Some((cat, sig)) = Self::read_catalog_pair_from_zip(&cand, "")
                .or_else(|| Self::read_catalog_pair_from_zip(&cand, "chunks"))
            {
                let label = cand
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("sidecar.zip")
                    .to_string();
                return Some((cat, sig, label, cand.to_string_lossy().into_owned()));
            }
        }
        None
    }

    fn fetch_online(
        &self,
        catalog_url: &str,
        catalog_sig_url: &str,
    ) -> Result<(Vec<u8>, String), GappsBridgeError> {
        #[cfg(feature = "net")]
        {
            let cat = crate::chunks::fetch_https_bytes(&[catalog_url.to_string()], 30, |_, _| {})?;
            let sig_bytes =
                crate::chunks::fetch_https_bytes(&[catalog_sig_url.to_string()], 30, |_, _| {})?;
            let sig = String::from_utf8(sig_bytes)
                .map_err(|_| GappsBridgeError::Io("catalog sig is not UTF-8".into()))?;
            Ok((cat, sig.trim().to_string()))
        }
        #[cfg(not(feature = "net"))]
        {
            let _ = (catalog_url, catalog_sig_url);
            Err(GappsBridgeError::Unavailable)
        }
    }
}

/// Parameters for deterministic zero-recompression `merge-offline` bundling.
#[cfg(feature = "archive")]
#[derive(Debug, Clone)]
pub struct MergeOfflineOptions {
    pub dios_zip: std::path::PathBuf,
    pub gapps_zip: std::path::PathBuf,
    pub out_zip: std::path::PathBuf,
    pub profile: Option<String>,
    pub modules: Vec<String>,
    pub pubkey_hex: Option<String>,
}

/// Output summary produced by `merge_offline_dios_bundle`.
#[cfg(feature = "archive")]
#[derive(Debug, Clone, serde::Serialize)]
pub struct MergeOfflineReport {
    pub output_path: String,
    pub allowed_devices: Vec<String>,
    pub gapps_chunks_embedded: usize,
    pub total_gapps_bytes: u64,
    pub output_sha256: String,
}

/// Merges a minimal `DIOS-{device}.aura.zip` with a verified `AURA-GApps-Offline-API<XX>-*.zip`
/// using zero-recompression (`raw_copy_file` + `Stored`) into a 1-pass offline bundle.
#[cfg(feature = "archive")]
pub fn merge_offline_dios_bundle(
    opts: &MergeOfflineOptions,
) -> Result<MergeOfflineReport, GappsBridgeError> {
    use crate::chunks::validate_safe_chunk_path;
    use crate::dios_manifest::{DiosGappsMode, parse_dios_manifest};
    use crate::verify::{sha256_hex, verify_sha256};
    use std::io::{Read, Write};
    use zip::write::SimpleFileOptions;
    use zip::{CompressionMethod, ZipArchive, ZipWriter};

    let dios_file = std::fs::File::open(&opts.dios_zip)
        .map_err(|e| GappsBridgeError::Io(format!("open dios zip: {e}")))?;
    let mut dios_arc =
        ZipArchive::new(dios_file).map_err(|e| GappsBridgeError::Io(format!("dios zip: {e}")))?;

    let mut manifest_entry_name: Option<String> = None;
    let mut manifest_raw = String::new();
    for i in 0..dios_arc.len() {
        let mut ent = dios_arc
            .by_index(i)
            .map_err(|e| GappsBridgeError::Io(e.to_string()))?;
        let name = ent
            .name()
            .map_err(|e| GappsBridgeError::Io(e.to_string()))?
            .into_owned();
        validate_safe_chunk_path(&name)?;
        if manifest_entry_name.is_none()
            && !name.contains('/')
            && ((name.starts_with("dios-") && name.ends_with("-manifest.toml"))
                || name == "manifest.toml")
        {
            ent.read_to_string(&mut manifest_raw)
                .map_err(|e| GappsBridgeError::Io(e.to_string()))?;
            manifest_entry_name = Some(name);
        }
    }
    let manifest_name = manifest_entry_name
        .ok_or_else(|| GappsBridgeError::Io("DIOS manifest not found in DIOS ZIP".into()))?;
    let mut manifest =
        parse_dios_manifest(&manifest_raw).map_err(|e| GappsBridgeError::Io(e.to_string()))?;

    let pubkey = opts
        .pubkey_hex
        .as_deref()
        .or_else(|| {
            manifest
                .addons
                .gapps
                .as_ref()
                .map(|g| g.public_key_hex.as_str())
        })
        .unwrap_or("")
        .trim()
        .to_string();
    if pubkey.len() != 64 || !pubkey.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(GappsBridgeError::MissingPublicKey);
    }

    let (cat_bytes, sig_str) =
        LocalZipGappsProvider::read_catalog_pair_from_zip(&opts.gapps_zip, "")
            .or_else(|| {
                LocalZipGappsProvider::read_catalog_pair_from_zip(&opts.gapps_zip, "chunks")
            })
            .ok_or_else(|| {
                GappsBridgeError::Io("catalog*.toml + .sig not found in GApps ZIP".into())
            })?;
    let catalog = verify_and_parse_catalog(&cat_bytes, &pubkey, &sig_str)?;

    let selected: Vec<CatalogChunkEntry> = if !opts.modules.is_empty() {
        select_chunks_for_profile(&catalog, GappsProfilePreset::Custom, &opts.modules)
    } else if let Some(ref prof) = opts.profile {
        select_chunks_for_profile(&catalog, GappsProfilePreset::from_profile_name(prof), &[])
    } else {
        catalog.chunks.clone()
    };

    let gapps_file = std::fs::File::open(&opts.gapps_zip)
        .map_err(|e| GappsBridgeError::Io(format!("open gapps zip: {e}")))?;
    let mut gapps_arc =
        ZipArchive::new(gapps_file).map_err(|e| GappsBridgeError::Io(format!("gapps zip: {e}")))?;
    for i in 0..gapps_arc.len() {
        let ent = gapps_arc
            .by_index(i)
            .map_err(|e| GappsBridgeError::Io(e.to_string()))?;
        let nm_chk = ent
            .name()
            .map_err(|e| GappsBridgeError::Io(e.to_string()))?;
        validate_safe_chunk_path(&nm_chk)?;
    }

    if let Some(ref mut g) = manifest.addons.gapps {
        g.mode = DiosGappsMode::EmbeddedOffline;
        g.embedded_dir = "addons/aura-gapps".into();
        g.public_key_hex = pubkey.clone();
    }
    let updated_manifest =
        toml::to_string_pretty(&manifest).map_err(|e| GappsBridgeError::Io(e.to_string()))?;

    let tmp_out = opts.out_zip.with_extension("zip.tmp");
    if let Some(parent) = tmp_out.parent()
        && !parent.as_os_str().is_empty()
    {
        let _ = std::fs::create_dir_all(parent);
    }
    let out_file = std::fs::File::create(&tmp_out)
        .map_err(|e| GappsBridgeError::Io(format!("create output zip: {e}")))?;
    let mut writer = ZipWriter::new(out_file);

    // 1. Copy existing DIOS ZIP entries without recompression, rewriting only manifest.
    for i in 0..dios_arc.len() {
        let ent = dios_arc
            .by_index(i)
            .map_err(|e| GappsBridgeError::Io(e.to_string()))?;
        let nm = ent
            .name()
            .map_err(|e| GappsBridgeError::Io(e.to_string()))?
            .into_owned();
        if nm == manifest_name || nm.starts_with("addons/aura-gapps/") {
            continue;
        }
        writer
            .raw_copy_file(ent)
            .map_err(|e| GappsBridgeError::Io(e.to_string()))?;
    }

    let stored = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
    writer
        .start_file(&manifest_name, stored)
        .map_err(|e| GappsBridgeError::Io(e.to_string()))?;
    writer
        .write_all(updated_manifest.as_bytes())
        .map_err(|e| GappsBridgeError::Io(e.to_string()))?;

    // 2. Embed verified GApps catalog + signature + selected chunks using STORE (0 recompression).
    writer
        .start_file("addons/aura-gapps/catalog.toml", stored)
        .map_err(|e| GappsBridgeError::Io(e.to_string()))?;
    writer
        .write_all(&cat_bytes)
        .map_err(|e| GappsBridgeError::Io(e.to_string()))?;
    writer
        .start_file("addons/aura-gapps/catalog.toml.sig", stored)
        .map_err(|e| GappsBridgeError::Io(e.to_string()))?;
    writer
        .write_all(sig_str.as_bytes())
        .map_err(|e| GappsBridgeError::Io(e.to_string()))?;

    let mut total_gapps_bytes = 0u64;
    for chunk in &selected {
        let safe_name = validate_safe_chunk_path(&chunk.filename)?;
        let mut chunk_bytes = Vec::new();
        let mut found = false;
        for i in 0..gapps_arc.len() {
            let mut zf = gapps_arc
                .by_index(i)
                .map_err(|e| GappsBridgeError::Io(e.to_string()))?;
            let nm = zf
                .name()
                .map_err(|e| GappsBridgeError::Io(e.to_string()))?
                .into_owned();
            if nm == safe_name || nm.ends_with(&format!("/{safe_name}")) {
                zf.read_to_end(&mut chunk_bytes)
                    .map_err(|e| GappsBridgeError::Io(e.to_string()))?;
                found = true;
                break;
            }
        }
        if !found {
            let _ = std::fs::remove_file(&tmp_out);
            return Err(GappsBridgeError::Io(format!(
                "chunk '{safe_name}' missing from GApps ZIP"
            )));
        }
        if let Err(e) = verify_sha256(&chunk_bytes, &chunk.sha256) {
            let _ = std::fs::remove_file(&tmp_out);
            return Err(ChunkError::from(e).into());
        }
        writer
            .start_file(format!("addons/aura-gapps/{safe_name}"), stored)
            .map_err(|e| GappsBridgeError::Io(e.to_string()))?;
        writer
            .write_all(&chunk_bytes)
            .map_err(|e| GappsBridgeError::Io(e.to_string()))?;
        total_gapps_bytes += chunk_bytes.len() as u64;
    }

    writer
        .finish()
        .map_err(|e| GappsBridgeError::Io(e.to_string()))?;
    std::fs::rename(&tmp_out, &opts.out_zip)
        .map_err(|e| GappsBridgeError::Io(format!("rename output zip: {e}")))?;

    let final_bytes =
        std::fs::read(&opts.out_zip).map_err(|e| GappsBridgeError::Io(e.to_string()))?;
    Ok(MergeOfflineReport {
        output_path: opts.out_zip.to_string_lossy().into_owned(),
        allowed_devices: manifest.compat.allowed_devices,
        gapps_chunks_embedded: selected.len(),
        total_gapps_bytes,
        output_sha256: sha256_hex(&final_bytes),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::verify::sign_ed25519;

    const TEST_SEED: &str = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";

    fn signed_catalog() -> (String, Vec<u8>, String) {
        let sha = "11".repeat(32);
        let toml = format!(
            "schema_version = 1\napi_level = 37\nrelease_tag = \"api37-1\"\n\
             [[chunks]]\nid = \"core_gms\"\nfilename = \"core_gms.tar.zst\"\nsha256 = \"{sha}\"\nsize_bytes = 1000\nunpacked_mb = 220\n\
             [[chunks]]\nid = \"core_microg\"\nfilename = \"core_microg.tar.zst\"\nsha256 = \"{sha}\"\nsize_bytes = 300\nunpacked_mb = 60\n\
             [[chunks]]\nid = \"pixel_gemini\"\nfilename = \"pixel_gemini.tar.zst\"\nsha256 = \"{sha}\"\nsize_bytes = 2000\nunpacked_mb = 480\n"
        );
        let bytes = toml.into_bytes();
        let (pk, sig) = sign_ed25519(&bytes, TEST_SEED).unwrap();
        (pk, bytes, sig)
    }

    struct MockProvider {
        embedded: Option<(Vec<u8>, String, String)>,
        sidecar: Option<(Vec<u8>, String, String, String)>,
        online: Option<(Vec<u8>, String)>,
    }

    impl GappsCatalogProvider for MockProvider {
        fn read_embedded(&self, _dir: &str) -> Option<(Vec<u8>, String, String)> {
            self.embedded.clone()
        }
        fn find_and_read_sidecar(&self, _glob: &str) -> Option<(Vec<u8>, String, String, String)> {
            self.sidecar.clone()
        }
        fn fetch_online(
            &self,
            _cat: &str,
            _sig: &str,
        ) -> Result<(Vec<u8>, String), GappsBridgeError> {
            self.online.clone().ok_or(GappsBridgeError::Unavailable)
        }
    }

    #[test]
    fn resolves_three_tier_priority_and_rejects_tampered_catalog() {
        let (pk, cat, sig) = signed_catalog();
        let addon = DiosGappsAddonSection {
            mode: crate::dios_manifest::DiosGappsMode::DynamicOnline,
            default_profile: "profile_dios_snapdragon".into(),
            catalog_url: "https://example.invalid/catalog-api37.toml".into(),
            catalog_sig_url: "https://example.invalid/catalog-api37.toml.sig".into(),
            public_key_hex: pk.clone(),
            embedded_dir: "addons/aura-gapps".into(),
            sidecar_glob: "AURA-GApps-Offline-API37-*.zip".into(),
        };

        // 1. Embedded wins over sidecar and online
        let p_all = MockProvider {
            embedded: Some((cat.clone(), sig.clone(), "emb".into())),
            sidecar: Some((cat.clone(), sig.clone(), "side".into(), "/x.zip".into())),
            online: Some((cat.clone(), sig.clone())),
        };
        assert_eq!(
            resolve_gapps_source(&addon, &p_all, true).unwrap().tier,
            GappsSourceTier::EmbeddedOffline
        );

        // 2. Sidecar wins over online
        let p_side = MockProvider {
            embedded: None,
            sidecar: Some((cat.clone(), sig.clone(), "side".into(), "/x.zip".into())),
            online: Some((cat.clone(), sig.clone())),
        };
        let r_side = resolve_gapps_source(&addon, &p_side, true).unwrap();
        assert_eq!(r_side.tier, GappsSourceTier::LocalSidecar);
        assert_eq!(r_side.source_path.as_deref(), Some("/x.zip"));

        // 3. Online used only when allow_online == true
        let p_on = MockProvider {
            embedded: None,
            sidecar: None,
            online: Some((cat.clone(), sig.clone())),
        };
        assert!(resolve_gapps_source(&addon, &p_on, false).is_err());
        let r_on = resolve_gapps_source(&addon, &p_on, true).unwrap();
        assert_eq!(r_on.tier, GappsSourceTier::DynamicOnline);

        // Selection + size calculation
        let sel_pixel =
            select_chunks_for_profile(&r_on.catalog, GappsProfilePreset::DiosPixelGemini, &[]);
        assert_eq!(sel_pixel.len(), 2);
        assert_eq!(compute_chunks_size(&sel_pixel), (3000, 700));
        let sel_microg = select_chunks_for_profile(&r_on.catalog, GappsProfilePreset::MicroG, &[]);
        assert_eq!(sel_microg.len(), 1);
        assert_eq!(sel_microg[0].id, "core_microg");

        // Tampered catalog rejected
        let mut bad = cat.clone();
        bad[0] = b'X';
        let p_bad = MockProvider {
            embedded: Some((bad, sig, "bad".into())),
            sidecar: None,
            online: None,
        };
        assert!(resolve_gapps_source(&addon, &p_bad, false).is_err());
        assert!(glob_matches_filename(
            "AURA-GApps-Offline-API37-*.zip",
            "AURA-GApps-Offline-API37-20261229.zip"
        ));
    }

    #[cfg(feature = "archive")]
    #[test]
    fn merge_offline_roundtrip_embeds_stored_gapps_and_resolves_offline() {
        use std::io::Write;
        use zip::write::SimpleFileOptions;
        use zip::{CompressionMethod, ZipArchive, ZipWriter};

        let dir = std::env::temp_dir().join(format!("aura_dios_merge_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let chunk_bytes = b"COMPRESSED-ZSTD-GAPPS-BYTES".to_vec();
        let chunk_sha = crate::verify::sha256_hex(&chunk_bytes);
        let cat_toml = format!(
            "schema_version = 1\napi_level = 37\nrelease_tag = \"api37-test\"\n\
             [[chunks]]\nid = \"core_gms\"\nfilename = \"core_gms.tar.zst\"\nsha256 = \"{chunk_sha}\"\nsize_bytes = {}\nunpacked_mb = 200\n",
            chunk_bytes.len()
        );
        let (pk, sig) = sign_ed25519(cat_toml.as_bytes(), TEST_SEED).unwrap();

        let stored = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
        let dios_zip = dir.join("DIOS-myron.aura.zip");
        {
            let f = std::fs::File::create(&dios_zip).unwrap();
            let mut zw = ZipWriter::new(f);
            let man = format!(
                "schema_version = 2\nui_mode = \"installer-only\"\npackage_kind = \"dios_rom\"\n\
                 version = \"17.0-TEST\"\nandroid_api = 37\n\
                 [compat]\nallowed_devices = [\"myron\"]\nsoc_platform = \"sm8850\"\navb_lock_mode = \"orange-unlocked\"\n\
                 [addons.gapps]\nmode = \"dynamic_online\"\ndefault_profile = \"profile_dios_snapdragon\"\n\
                 public_key_hex = \"{pk}\"\nembedded_dir = \"addons/aura-gapps\"\nsidecar_glob = \"AURA-GApps-Offline-API37-*.zip\"\n"
            );
            zw.start_file("dios-myron-manifest.toml", stored).unwrap();
            zw.write_all(man.as_bytes()).unwrap();
            zw.start_file("payload.part00.zst", stored).unwrap();
            zw.write_all(b"DIOS-PAYLOAD").unwrap();
            zw.finish().unwrap();
        }

        let gapps_zip = dir.join("AURA-GApps-Offline-API37-20261229.zip");
        {
            let f = std::fs::File::create(&gapps_zip).unwrap();
            let mut zw = ZipWriter::new(f);
            zw.start_file("catalog-api37.toml", stored).unwrap();
            zw.write_all(cat_toml.as_bytes()).unwrap();
            zw.start_file("catalog-api37.toml.sig", stored).unwrap();
            zw.write_all(sig.as_bytes()).unwrap();
            zw.start_file("chunks/core_gms.tar.zst", stored).unwrap();
            zw.write_all(&chunk_bytes).unwrap();
            zw.finish().unwrap();
        }

        // First verify Sidecar auto-detection works before merging
        let sidecar_prov = LocalZipGappsProvider::new(&dios_zip);
        let addon_sidecar = DiosGappsAddonSection {
            mode: crate::dios_manifest::DiosGappsMode::DynamicOnline,
            default_profile: "profile_dios_snapdragon".into(),
            catalog_url: String::new(),
            catalog_sig_url: String::new(),
            public_key_hex: pk.clone(),
            embedded_dir: "addons/aura-gapps".into(),
            sidecar_glob: "AURA-GApps-Offline-API37-*.zip".into(),
        };
        assert_eq!(
            resolve_gapps_source(&addon_sidecar, &sidecar_prov, false)
                .unwrap()
                .tier,
            GappsSourceTier::LocalSidecar
        );

        // Merge into 1-pass Offline bundle
        let merged_zip = dir.join("DIOS-myron-Offline.aura.zip");
        let rep = merge_offline_dios_bundle(&MergeOfflineOptions {
            dios_zip: dios_zip.clone(),
            gapps_zip: gapps_zip.clone(),
            out_zip: merged_zip.clone(),
            profile: Some("profile_dios_snapdragon".into()),
            modules: Vec::new(),
            pubkey_hex: None,
        })
        .unwrap();
        assert_eq!(rep.gapps_chunks_embedded, 1);
        assert_eq!(rep.total_gapps_bytes, chunk_bytes.len() as u64);

        // Verify STORE compression and manifest rewrite to embedded_offline
        let arc = ZipArchive::new(std::fs::File::open(&merged_zip).unwrap()).unwrap();
        assert!(
            arc.index_for_name("addons/aura-gapps/core_gms.tar.zst")
                .is_some()
        );
        drop(arc);
        let emb_prov = LocalZipGappsProvider::new(&merged_zip);
        let resolved = resolve_gapps_source(&addon_sidecar, &emb_prov, false).unwrap();
        assert_eq!(resolved.tier, GappsSourceTier::EmbeddedOffline);
        let got_chunk = emb_prov
            .read_verified_chunk_bytes(&resolved, &resolved.catalog.chunks[0], "addons/aura-gapps")
            .unwrap();
        assert_eq!(got_chunk, chunk_bytes);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
