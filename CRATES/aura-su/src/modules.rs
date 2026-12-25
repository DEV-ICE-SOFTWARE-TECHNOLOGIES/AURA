use std::path::Path;

use aura_core::{InstalledModule, WizardManifest};
use aura_pkg::{PackageArchive, sha256_hex, verify_ed25519, verify_sha256};

use crate::error::{RootError, RootResult};
use crate::sys::FsOps;

pub const ADB_MODULES_DIR: &str = "/data/adb/modules";
pub const ADB_MODULES_UPDATE_DIR: &str = "/data/adb/modules_update";

#[derive(Debug, Clone, Default)]
pub struct ModuleInstallOptions {
    pub expected_sha256: Option<String>,
    pub ed25519_pubkey: Option<String>,
    pub ed25519_sig: Option<String>,
    pub selected_props: Vec<String>,
    pub selected_dirs: Vec<String>,
}

pub fn validate_module_id(id: &str) -> RootResult<String> {
    if id.is_empty()
        || id == "."
        || id == ".."
        || id.contains('/')
        || id.contains('\\')
        || id.contains('\0')
    {
        return Err(RootError::InvalidSetting {
            key: "module.id".into(),
            reason: format!("unsafe module id `{id}`"),
        });
    }
    let sanitized: String = id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.') {
                c
            } else {
                '_'
            }
        })
        .collect();
    if sanitized.is_empty() {
        return Err(RootError::InvalidSetting {
            key: "module.id".into(),
            reason: "empty module id".into(),
        });
    }
    Ok(sanitized)
}

pub fn parse_module_prop(fallback_id: &str, raw: &str) -> InstalledModule {
    let mut id = fallback_id.to_string();
    let mut name = fallback_id.to_string();
    let mut version = String::from("unknown");
    let mut author = String::from("unknown");
    let mut description = String::new();

    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = trimmed.split_once('=') {
            match k.trim() {
                "id" if !v.trim().is_empty() => id = v.trim().to_string(),
                "name" if !v.trim().is_empty() => name = v.trim().to_string(),
                "version" if !v.trim().is_empty() => version = v.trim().to_string(),
                "author" if !v.trim().is_empty() => author = v.trim().to_string(),
                "description" => description = v.trim().to_string(),
                _ => {}
            }
        }
    }

    InstalledModule {
        id,
        name,
        version,
        author,
        description,
        enabled: true,
        pending_remove: false,
        vfs_scope: None,
        legacy_script: false,
    }
}

/// Lists all installed systemless modules under `/data/adb/modules/*`.
pub fn list_modules(sys: &dyn FsOps) -> RootResult<Vec<InstalledModule>> {
    let root = Path::new(ADB_MODULES_DIR);
    if !sys.is_dir(root) {
        return Ok(Vec::new());
    }

    let mut modules = Vec::new();
    for dir_name in sys.read_dir_names(root)? {
        if dir_name.starts_with('.') {
            continue;
        }
        let mod_dir = root.join(&dir_name);
        if !sys.is_dir(&mod_dir) {
            continue;
        }
        let prop_path = mod_dir.join("module.prop");
        let mut info = if sys.is_file(&prop_path) {
            let raw = sys.read_to_string(&prop_path)?;
            parse_module_prop(&dir_name, &raw)
        } else {
            InstalledModule {
                id: dir_name.clone(),
                name: dir_name.clone(),
                version: "unknown".into(),
                author: "unknown".into(),
                description: String::new(),
                enabled: true,
                pending_remove: false,
                vfs_scope: None,
                legacy_script: false,
            }
        };
        info.enabled = !sys.exists(&mod_dir.join("disable"));
        info.pending_remove = sys.exists(&mod_dir.join("remove"));
        modules.push(info);
    }

    modules.sort_by(|a, b| a.id.cmp(&b.id));
    Ok(modules)
}

pub fn set_module_enabled(sys: &dyn FsOps, id: &str, enabled: bool) -> RootResult<()> {
    let safe_id = validate_module_id(id)?;
    let mod_dir = Path::new(ADB_MODULES_DIR).join(&safe_id);
    if !sys.is_dir(&mod_dir) {
        return Err(RootError::NotFound(mod_dir.display().to_string()));
    }
    let marker = mod_dir.join("disable");
    if enabled {
        sys.remove_file(&marker)?;
    } else {
        sys.write_bytes(&marker, b"")?;
    }
    Ok(())
}

pub fn set_module_remove(sys: &dyn FsOps, id: &str, pending_remove: bool) -> RootResult<()> {
    let safe_id = validate_module_id(id)?;
    let mod_dir = Path::new(ADB_MODULES_DIR).join(&safe_id);
    if !sys.is_dir(&mod_dir) {
        return Err(RootError::NotFound(mod_dir.display().to_string()));
    }
    let marker = mod_dir.join("remove");
    if pending_remove {
        sys.write_bytes(&marker, b"")?;
    } else {
        sys.remove_file(&marker)?;
    }
    Ok(())
}

/// Verifies (SHA-256, optional Ed25519, Zip-Slip guard) and stages a module ZIP into
/// `/data/adb/modules_update/<id>`, marking `/data/adb/modules/<id>/update`.
pub fn install_module_zip(
    sys: &dyn FsOps,
    zip_path: &Path,
    opts: &ModuleInstallOptions,
) -> RootResult<(String, String)> {
    let bytes = sys.read_bytes(zip_path)?;
    let actual_sha256 = sha256_hex(&bytes);

    if let Some(expected) = &opts.expected_sha256 {
        verify_sha256(&bytes, expected)?;
    }
    if let (Some(pk), Some(sig)) = (&opts.ed25519_pubkey, &opts.ed25519_sig) {
        verify_ed25519(&bytes, pk, sig)?;
    } else if opts.ed25519_pubkey.is_some() || opts.ed25519_sig.is_some() {
        return Err(RootError::ArtifactVerificationFailed(
            "both ed25519_pubkey and ed25519_sig must be provided together".into(),
        ));
    }

    let archive = PackageArchive::from_bytes(bytes)?;
    let entries = archive.list_entries()?;

    let manifest = load_manifest_or_module_prop(&archive, zip_path)?;
    let safe_id = validate_module_id(&manifest.id)?;

    let stage_dir = Path::new(ADB_MODULES_UPDATE_DIR).join(&safe_id);
    let live_dir = Path::new(ADB_MODULES_DIR).join(&safe_id);
    sys.create_dir_all(&stage_dir)?;

    for entry in &entries {
        if entry.ends_with('/') || entry.starts_with("META-INF/") {
            continue;
        }
        let should_extract = opts.selected_dirs.is_empty()
            || entry == "module.prop"
            || entry == "system.prop"
            || entry == "aura-manifest.toml"
            || entry == "aura-manifest.json"
            || opts
                .selected_dirs
                .iter()
                .any(|dir| dir == "." || entry.starts_with(dir));
        if !should_extract {
            continue;
        }
        let raw = archive.read_entry(entry)?;
        sys.write_bytes(&stage_dir.join(entry), &raw)?;
    }

    let stage_prop = stage_dir.join("module.prop");
    if !sys.is_file(&stage_prop) {
        let prop_body = format!(
            "id={safe_id}\nname={}\nversion={}\nversionCode=1\nauthor={}\ndescription={}\n",
            manifest.name, manifest.version, manifest.author, manifest.description
        );
        sys.write_string(&stage_prop, &prop_body)?;
    }

    if !opts.selected_props.is_empty() {
        let sys_prop_path = stage_dir.join("system.prop");
        let mut body = sys.read_to_string(&sys_prop_path).unwrap_or_default();
        if !body.is_empty() && !body.ends_with('\n') {
            body.push('\n');
        }
        body.push_str("# Generated by AURA\n");
        for prop in &opts.selected_props {
            body.push_str(prop);
            body.push('\n');
        }
        sys.write_string(&sys_prop_path, &body)?;
    }

    sys.create_dir_all(&live_dir)?;
    sys.write_bytes(&live_dir.join("update"), b"")?;
    if !sys.is_file(&live_dir.join("module.prop"))
        && let Ok(raw) = sys.read_bytes(&stage_prop)
    {
        sys.write_bytes(&live_dir.join("module.prop"), &raw)?;
    }

    Ok((safe_id, actual_sha256))
}

fn load_manifest_or_module_prop(
    archive: &PackageArchive,
    zip_path: &Path,
) -> RootResult<WizardManifest> {
    if let Ok(m) = archive.load_manifest() {
        return Ok(m);
    }
    if let Ok(raw) = archive.read_entry("META-INF/aura-manifest.toml") {
        let text = String::from_utf8_lossy(&raw).into_owned();
        return Ok(WizardManifest::from_toml(&text).map_err(aura_pkg::ArchiveError::from)?);
    }
    if let Ok(raw) = archive.read_entry("META-INF/aura-manifest.json") {
        let text = String::from_utf8_lossy(&raw).into_owned();
        return Ok(WizardManifest::from_json(&text).map_err(aura_pkg::ArchiveError::from)?);
    }
    if let Ok(raw) = archive.read_entry("module.prop") {
        let fname = zip_path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("module.zip");
        let text = String::from_utf8_lossy(&raw).into_owned();
        return Ok(WizardManifest::from_magisk_module_prop(fname, &text));
    }
    Err(RootError::Archive(aura_pkg::ArchiveError::MissingManifest))
}

#[cfg(test)]
mod tests {
    use std::io::{Cursor, Write};

    use zip::write::SimpleFileOptions;
    use zip::{CompressionMethod, ZipWriter};

    use super::*;
    use crate::sys::MockSys;

    fn build_module_zip(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut cursor = Cursor::new(Vec::new());
        {
            let mut writer = ZipWriter::new(&mut cursor);
            let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
            for (name, data) in files {
                writer.start_file(*name, opts).unwrap();
                writer.write_all(data).unwrap();
            }
            writer.finish().unwrap();
        }
        cursor.into_inner()
    }

    #[test]
    fn lists_toggles_and_marks_modules_for_removal() {
        let sys = MockSys::new()
            .with_file(
                "/data/adb/modules/playintegrity/module.prop",
                "id=playintegrity\nname=Play Integrity\nversion=v1\nauthor=dev\ndescription=PIF\n",
            )
            .with_file(
                "/data/adb/modules/audio_mod/module.prop",
                "id=audio_mod\nname=Audio Mod\nversion=v2\nauthor=dev\ndescription=Audio\n",
            )
            .with_file("/data/adb/modules/audio_mod/disable", b"");

        let mods = list_modules(&sys).unwrap();
        assert_eq!(mods.len(), 2);
        assert_eq!(mods[0].id, "audio_mod");
        assert!(!mods[0].enabled);
        assert!(!mods[0].pending_remove);
        assert_eq!(mods[1].id, "playintegrity");
        assert!(mods[1].enabled);

        set_module_enabled(&sys, "audio_mod", true).unwrap();
        set_module_remove(&sys, "playintegrity", true).unwrap();

        let mods2 = list_modules(&sys).unwrap();
        assert!(mods2[0].enabled);
        assert!(mods2[1].pending_remove);
    }

    #[test]
    fn installs_verified_zip_and_rejects_zip_slip_or_bad_sha256() {
        let zip_bytes = build_module_zip(&[
            (
                "module.prop",
                b"id=sample_mod\nname=Sample\nversion=1.0\nauthor=AURA\ndescription=Test\n",
            ),
            ("service.sh", b"#!/system/bin/sh\necho ok\n"),
        ]);
        let digest = sha256_hex(&zip_bytes);

        let sys = MockSys::new().with_file("/sdcard/sample.zip", &zip_bytes);

        // Wrong SHA-256 rejected
        let bad_opts = ModuleInstallOptions {
            expected_sha256: Some("0000".into()),
            ..ModuleInstallOptions::default()
        };
        assert!(install_module_zip(&sys, Path::new("/sdcard/sample.zip"), &bad_opts).is_err());

        // Valid SHA-256 stages cleanly
        let good_opts = ModuleInstallOptions {
            expected_sha256: Some(digest.clone()),
            selected_props: vec!["persist.aura.test=1".into()],
            ..ModuleInstallOptions::default()
        };
        let (mod_id, actual_hash) =
            install_module_zip(&sys, Path::new("/sdcard/sample.zip"), &good_opts).unwrap();
        assert_eq!(mod_id, "sample_mod");
        assert_eq!(actual_hash, digest);
        assert!(sys.is_file(Path::new("/data/adb/modules_update/sample_mod/service.sh")));
        assert!(sys.is_file(Path::new("/data/adb/modules/sample_mod/update")));
        assert!(
            sys.read_to_string(Path::new("/data/adb/modules_update/sample_mod/system.prop"))
                .unwrap()
                .contains("persist.aura.test=1")
        );

        // Zip-Slip rejected
        let evil_zip = build_module_zip(&[("../evil.sh", b"bad")]);
        let sys_evil = MockSys::new().with_file("/sdcard/evil.zip", &evil_zip);
        assert!(
            install_module_zip(
                &sys_evil,
                Path::new("/sdcard/evil.zip"),
                &ModuleInstallOptions::default()
            )
            .is_err()
        );
    }
}
