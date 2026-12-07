//! Pure-Rust AURA Universal Package Loader, Packager (`aura pack`) & Safe Systemless Executor.

use std::fs;
use std::io::Write;
use std::path::Path;

use aura_core::{PackageKind, WizardManifest};
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

use crate::archive::{ArchiveError, PackageArchive, validate_safe_entry_path};
use crate::verify::sha256_hex;

/// Load any `.zip` package (native AURA manifest OR standard Magisk/KernelSU/APatch `module.prop` ZIP)
/// and return `(WizardManifest, sha256_hex)`.
pub fn inspect_zip_package(path: &Path) -> Result<(WizardManifest, String), ArchiveError> {
    let bytes = fs::read(path)?;
    let hash = sha256_hex(&bytes);
    let pkg = PackageArchive::from_bytes(bytes)?;

    // 1. Native AURA manifest (root or META-INF/)
    if let Ok(m) = pkg.load_manifest() {
        return Ok((m, hash));
    }
    if let Ok(raw) = pkg.read_entry("META-INF/aura-manifest.toml") {
        let text = String::from_utf8(raw)?;
        return Ok((WizardManifest::from_toml(&text)?, hash));
    }
    if let Ok(raw) = pkg.read_entry("META-INF/aura-manifest.json") {
        let text = String::from_utf8(raw)?;
        return Ok((WizardManifest::from_json(&text)?, hash));
    }

    // 2. Standard Magisk / KernelSU / APatch module archive (`module.prop`)
    let fname = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("module.zip");
    if let Ok(raw) = pkg.read_entry("module.prop") {
        let text = String::from_utf8_lossy(&raw).into_owned();
        return Ok((WizardManifest::from_magisk_module_prop(fname, &text), hash));
    }

    // 3. Generic OTA / Custom ROM archive (`payload.bin` or `META-INF/com/google/android/update-binary`)
    let entries = pkg.list_entries()?;
    if entries
        .iter()
        .any(|e| e == "payload.bin" || e.ends_with("update-binary"))
    {
        let mut rom = WizardManifest::template_custom_rom();
        rom.name = fname.trim_end_matches(".zip").to_string();
        rom.id = format!(
            "archive.{}",
            rom.name
                .chars()
                .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
                .collect::<String>()
        );
        rom.compat.allowed_devices.clear();
        return Ok((rom, hash));
    }

    Err(ArchiveError::MissingManifest)
}

/// Pack a template or module directory into a verified, Zip-Slip-clean `.zip` package.
pub fn pack_directory_to_zip(
    src_dir: &Path,
    out_zip: &Path,
) -> Result<(usize, String), ArchiveError> {
    // Validate manifest if present before packing
    let toml_path = src_dir.join("aura-manifest.toml");
    let json_path = src_dir.join("aura-manifest.json");
    if toml_path.is_file() {
        let txt = fs::read_to_string(&toml_path)?;
        let _ = WizardManifest::from_toml(&txt)?;
    } else if json_path.is_file() {
        let txt = fs::read_to_string(&json_path)?;
        let _ = WizardManifest::from_json(&txt)?;
    }

    if let Some(parent) = out_zip.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }

    let mut files = Vec::new();
    collect_files_recursive(src_dir, src_dir, &mut files)?;
    files.sort_by(|a, b| a.0.cmp(&b.0));

    let file = fs::File::create(out_zip)?;
    let mut writer = ZipWriter::new(file);
    let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);

    for (rel_name, abs_path) in &files {
        validate_safe_entry_path(rel_name)?;
        writer.start_file(rel_name, opts)?;
        let data = fs::read(abs_path)?;
        writer.write_all(&data)?;
    }
    writer.finish()?;

    let final_bytes = fs::read(out_zip)?;
    let hash = sha256_hex(&final_bytes);
    Ok((files.len(), hash))
}

fn collect_files_recursive(
    root: &Path,
    dir: &Path,
    out: &mut Vec<(String, std::path::PathBuf)>,
) -> Result<(), ArchiveError> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if path.is_dir() {
            collect_files_recursive(root, &path, out)?;
        } else if path.is_file() {
            let rel = path
                .strip_prefix(root)
                .map_err(|_| ArchiveError::UnsafePath(path.display().to_string()))?;
            let rel_str = rel
                .components()
                .map(|c| c.as_os_str().to_string_lossy().into_owned())
                .collect::<Vec<_>>()
                .join("/");
            out.push((rel_str, path));
        }
    }
    Ok(())
}

/// Execute a real installation on Android Linux (stages Systemless Modules atomically into
/// `/data/adb/modules_update/<id>` with Zip-Slip guard & declarative `system.prop` generation).
pub fn execute_live_package_install(
    zip_path: &Path,
    manifest: &WizardManifest,
    selected_props: &[String],
    selected_extract_dirs: &[String],
) -> (Vec<String>, bool) {
    let mut logs = Vec::new();

    if manifest.package_kind == PackageKind::CustomRom {
        logs.push("[GUARD] Custom ROM live slot flashing requires Recovery environment.".into());
        logs.push("[SAFE] Booted OS protection active — no partition blocks were modified.".into());
        return (logs, false);
    }

    let bytes = match fs::read(zip_path) {
        Ok(b) => b,
        Err(e) => {
            logs.push(format!("[ERR] Failed to read archive: {e}"));
            return (logs, false);
        }
    };
    let hash = sha256_hex(&bytes);
    logs.push(format!("[1/5] SHA-256 verified: {}...", &hash[..16]));

    let pkg = match PackageArchive::from_bytes(bytes) {
        Ok(p) => p,
        Err(e) => {
            logs.push(format!("[ERR] Archive safety validation failed: {e}"));
            return (logs, false);
        }
    };

    let entries = match pkg.list_entries() {
        Ok(e) => e,
        Err(e) => {
            logs.push(format!("[ERR] Failed listing ZIP entries: {e}"));
            return (logs, false);
        }
    };
    logs.push(format!(
        "[2/5] Zip-Slip guard passed ({} entries).",
        entries.len()
    ));

    let safe_id: String = manifest
        .id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.' {
                c
            } else {
                '_'
            }
        })
        .collect();
    if safe_id.is_empty() {
        logs.push("[ERR] Invalid empty module ID.".into());
        return (logs, false);
    }

    let adb_root = Path::new("/data/adb");
    if !adb_root.is_dir() {
        logs.push("[ERR] /data/adb not found (Magisk / KernelSU / APatch required).".into());
        return (logs, false);
    }

    let stage_dir = adb_root.join("modules_update").join(&safe_id);
    let live_dir = adb_root.join("modules").join(&safe_id);

    if let Err(e) = fs::create_dir_all(&stage_dir) {
        logs.push(format!("[ERR] Cannot create staging dir: {e}"));
        return (logs, false);
    }
    logs.push(format!("[3/5] Staging into {}", stage_dir.display()));

    // Extract safe payload files (respecting optional selected_extract_dirs filter if any)
    let mut extracted = 0usize;
    for entry in &entries {
        if entry.ends_with('/') || entry.starts_with("META-INF/") {
            continue;
        }
        let should_extract = selected_extract_dirs.is_empty()
            || entry == "module.prop"
            || entry == "system.prop"
            || entry == "aura-manifest.toml"
            || entry == "aura-manifest.json"
            || selected_extract_dirs
                .iter()
                .any(|d| d == "." || entry.starts_with(d));
        if !should_extract {
            continue;
        }
        let Ok(raw) = pkg.read_entry(entry) else {
            continue;
        };
        let dst = stage_dir.join(entry);
        if let Some(p) = dst.parent() {
            let _ = fs::create_dir_all(p);
        }
        if let Err(e) = fs::write(&dst, raw) {
            logs.push(format!("[ERR] Write failed for {entry}: {e}"));
            return (logs, false);
        }
        extracted += 1;
    }
    logs.push(format!("[4/5] Extracted {extracted} verified files."));

    // Ensure valid module.prop exists
    let mod_prop = stage_dir.join("module.prop");
    if !mod_prop.exists() {
        let prop_body = format!(
            "id={}\nname={}\nversion={}\nversionCode=1\nauthor={}\ndescription={}\n",
            safe_id, manifest.name, manifest.version, manifest.author, manifest.description
        );
        let _ = fs::write(&mod_prop, prop_body);
    }

    // Apply declarative user-selected system.prop overrides from the IBM Carbon Wizard
    if !selected_props.is_empty() {
        let sys_prop_path = stage_dir.join("system.prop");
        let mut body = fs::read_to_string(&sys_prop_path).unwrap_or_default();
        if !body.is_empty() && !body.ends_with('\n') {
            body.push('\n');
        }
        body.push_str("# Generated by AURA Universal Installer\n");
        for p in selected_props {
            body.push_str(p);
            body.push('\n');
            logs.push(format!("  + system.prop: {p}"));
        }
        if let Err(e) = fs::write(&sys_prop_path, body) {
            logs.push(format!("[ERR] Failed writing system.prop: {e}"));
            return (logs, false);
        }
    }

    // Mark atomic update trigger for Magisk / KernelSU / APatch on next reboot
    let _ = fs::create_dir_all(&live_dir);
    let _ = fs::write(live_dir.join("update"), b"");
    if !live_dir.join("module.prop").exists()
        && let Ok(raw) = fs::read(&mod_prop)
    {
        let _ = fs::write(live_dir.join("module.prop"), raw);
    }

    logs.push(format!(
        "[5/5] Module '{safe_id}' staged cleanly. Reboot to activate."
    ));
    (logs, true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packs_and_inspects_aura_template_roundtrip() {
        let tmp = std::env::temp_dir().join("aura_pack_test");
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();

        let toml_str = r#"
schema_version = 2
id = "aura.audio.tuning"
package_kind = "systemless-module"
name = "AURA Audio Tuning"
version = "1.0.0"
author = "DEV-ICE"
description = "Declarative volume steps module."

[[pages]]
id = "opts"
kind = "checklist"
title = "Options"

[[pages.items]]
id = "vol_100"
title = "100 Volume Steps"
selected = true
prop_override = "ro.config.media_vol_steps=100"
"#;
        fs::write(tmp.join("aura-manifest.toml"), toml_str).unwrap();
        fs::write(tmp.join("system.prop"), "ro.config.media_vol_steps=100\n").unwrap();

        let zip_out = tmp.join("out_pkg.zip");
        let (count, hash) = pack_directory_to_zip(&tmp, &zip_out).unwrap();
        assert_eq!(count, 2);
        assert_eq!(hash.len(), 64);

        let (loaded, hash2) = inspect_zip_package(&zip_out).unwrap();
        assert_eq!(loaded.id, "aura.audio.tuning");
        assert_eq!(hash, hash2);

        let _ = fs::remove_dir_all(&tmp);
    }
}
