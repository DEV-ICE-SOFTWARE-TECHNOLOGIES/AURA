//! Thin CLI wrapper for `aura dios merge-offline` delegating to `aura_pkg::merge_offline_dios_bundle`.

use std::path::PathBuf;

use aura_pkg::{MergeOfflineOptions, merge_offline_dios_bundle};

pub fn cmd_dios(args: &[String]) -> Result<(), String> {
    match args.first().map(String::as_str) {
        Some("merge-offline") => cmd_merge_offline(&args[1..]),
        _ => Err(
            "usage: aura dios merge-offline --dios <dios.zip> --gapps <gapps.zip> --out <out.zip> [--profile <id>] [--modules <a,b>] [--pubkey <hex>] [--json]"
                .into(),
        ),
    }
}

fn parse_merge_args(args: &[String]) -> Result<(MergeOfflineOptions, bool), String> {
    let mut dios_zip: Option<PathBuf> = None;
    let mut gapps_zip: Option<PathBuf> = None;
    let mut out_zip: Option<PathBuf> = None;
    let mut profile: Option<String> = None;
    let mut modules: Vec<String> = Vec::new();
    let mut pubkey_hex: Option<String> = None;
    let mut json = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--dios" => {
                i += 1;
                dios_zip = Some(PathBuf::from(
                    args.get(i).ok_or("--dios requires a ZIP path")?,
                ));
            }
            "--gapps" => {
                i += 1;
                gapps_zip = Some(PathBuf::from(
                    args.get(i).ok_or("--gapps requires a ZIP path")?,
                ));
            }
            "--out" | "-o" => {
                i += 1;
                out_zip = Some(PathBuf::from(
                    args.get(i).ok_or("--out requires a ZIP path")?,
                ));
            }
            "--profile" => {
                i += 1;
                profile = Some(
                    args.get(i)
                        .ok_or("--profile requires a profile id")?
                        .clone(),
                );
            }
            "--modules" => {
                i += 1;
                let raw = args
                    .get(i)
                    .ok_or("--modules requires comma-separated IDs")?;
                modules = raw
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .collect();
            }
            "--pubkey" => {
                i += 1;
                pubkey_hex = Some(args.get(i).ok_or("--pubkey requires 64-hex key")?.clone());
            }
            "--json" => json = true,
            other => return Err(format!("unknown flag '{other}'")),
        }
        i += 1;
    }

    Ok((
        MergeOfflineOptions {
            dios_zip: dios_zip.ok_or("missing --dios <dios.zip>")?,
            gapps_zip: gapps_zip.ok_or("missing --gapps <gapps.zip>")?,
            out_zip: out_zip.ok_or("missing --out <out.zip>")?,
            profile,
            modules,
            pubkey_hex,
        },
        json,
    ))
}

fn cmd_merge_offline(args: &[String]) -> Result<(), String> {
    let (opts, json) = parse_merge_args(args)?;
    let report = merge_offline_dios_bundle(&opts).map_err(|e| e.to_string())?;
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
        );
    } else {
        println!(
            "Merged 1-Pass Offline DIOS bundle -> {} (devices={}, chunks={}, gapps_bytes={}, sha256={})",
            report.output_path,
            report.allowed_devices.join(","),
            report.gapps_chunks_embedded,
            report.total_gapps_bytes,
            report.output_sha256
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_merge_offline_flags_cleanly() {
        let args: Vec<String> = [
            "--dios",
            "dios.zip",
            "--gapps",
            "gapps.zip",
            "--out",
            "out.zip",
            "--profile",
            "profile_dios_snapdragon",
            "--modules",
            "core_gms, pixel_gemini",
            "--json",
        ]
        .into_iter()
        .map(String::from)
        .collect();
        let (opts, json) = parse_merge_args(&args).unwrap();
        assert!(json);
        assert_eq!(opts.profile.as_deref(), Some("profile_dios_snapdragon"));
        assert_eq!(opts.modules, vec!["core_gms", "pixel_gemini"]);
    }
}
