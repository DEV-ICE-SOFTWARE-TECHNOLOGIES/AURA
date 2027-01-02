//! Thin CLI wiring for Universal AURA Recovery:
//! - `aura recovery inspect <image> [--in <image>]`
//! - `aura recovery convert <image> [--in <image>] [--out <path>] [--mode auto|stock|donor] [--split-stage] [--legacy-fallback|--no-legacy-fallback] [--avb-sign] [--avb-key <pem|der>] [--pubkey <hex>] [--codename <name>] [--aura-bin <path>] [--flash <block_dev>]`
//! - `aura recovery probe-dlkm --dry-run [--platform <soc>] [--brand <brand>] [--device <name>] [--modules-dir <dir>]`

use std::fs;
use std::path::{Path, PathBuf};

use aura_avb::{AvbKeyPair, SignedAvbFooterHook};
use aura_recovery::{
    HijackMode, HijackRequest, RecoveryQuirksDb, flash_recovery, hijack_recovery_image,
    inspect_recovery_image,
};
use aura_su::{
    AvbFooterStrategy, ProtectedOperation, RealSys, SEAMLESS_PRIVATE_KEY_PATH,
    SEAMLESS_PUBLIC_KEY_PATH, ZeroizingSecret, ensure_seamless_keypair,
};

pub fn cmd_recovery(args: &[String]) -> Result<(), String> {
    let sub = args.first().map(String::as_str).unwrap_or("inspect");
    let mut in_path: Option<PathBuf> = None;
    let mut out_path: Option<PathBuf> = None;
    let mut flash_path: Option<PathBuf> = None;
    let mut pubkey: Option<String> = None;
    let mut codename: Option<String> = None;
    let mut brand: Option<String> = None;
    let mut platform: Option<String> = None;
    let mut aura_bin_path: Option<PathBuf> = None;
    let mut modules_dir: Option<PathBuf> = None;
    let mut avb_key_path: Option<PathBuf> = None;
    let mut avb_sign = false;
    let mut mode = HijackMode::Auto;
    let mut force_split_stage = false;
    let mut preserve_legacy_fallback = true;
    let mut dry_run = false;

    let mut i = 1usize;
    while i < args.len() {
        match args[i].as_str() {
            "--in" => {
                i += 1;
                in_path = args.get(i).map(PathBuf::from);
            }
            "--out" => {
                i += 1;
                out_path = args.get(i).map(PathBuf::from);
            }
            "--flash" => {
                i += 1;
                flash_path = args.get(i).map(PathBuf::from);
            }
            "--pubkey" => {
                i += 1;
                pubkey = args.get(i).cloned();
            }
            "--codename" | "--device" => {
                i += 1;
                codename = args.get(i).cloned();
            }
            "--brand" => {
                i += 1;
                brand = args.get(i).cloned();
            }
            "--platform" => {
                i += 1;
                platform = args.get(i).cloned();
            }
            "--aura-bin" => {
                i += 1;
                aura_bin_path = args.get(i).map(PathBuf::from);
            }
            "--modules-dir" => {
                i += 1;
                modules_dir = args.get(i).map(PathBuf::from);
            }
            "--avb-key" => {
                i += 1;
                avb_key_path = args.get(i).map(PathBuf::from);
                avb_sign = true;
            }
            "--avb-sign" => avb_sign = true,
            "--split-stage" => force_split_stage = true,
            "--legacy-fallback" => preserve_legacy_fallback = true,
            "--no-legacy-fallback" => preserve_legacy_fallback = false,
            "--dry-run" => dry_run = true,
            "--confirm" => {}
            "--fs" | "--pin" => {
                i += 1;
            }
            "--mode" => {
                i += 1;
                let m = args.get(i).map(String::as_str).unwrap_or("auto");
                mode = match m.to_ascii_lowercase().as_str() {
                    "auto" => HijackMode::Auto,
                    "stock" => HijackMode::Stock,
                    "donor" => HijackMode::Donor,
                    other => {
                        return Err(format!(
                            "invalid --mode '{other}' (expected auto|stock|donor)"
                        ));
                    }
                };
            }
            flag if !flag.starts_with('-') && in_path.is_none() => {
                in_path = Some(PathBuf::from(flag));
            }
            other => return Err(format!("unknown `aura recovery` flag '{other}'")),
        }
        i += 1;
    }

    match sub {
        "inspect" => {
            let input =
                in_path.ok_or("`aura recovery inspect` requires <image> or --in <image>")?;
            let bytes = fs::read(&input).map_err(|e| format!("read {}: {e}", input.display()))?;
            let info = inspect_recovery_image(&bytes).map_err(|e| e.to_string())?;
            println!(
                "{}",
                serde_json::to_string_pretty(&info).map_err(|e| e.to_string())?
            );
            Ok(())
        }
        "convert" => {
            let input =
                in_path.ok_or("`aura recovery convert` requires <image> or --in <image>")?;
            let out = out_path.unwrap_or_else(|| PathBuf::from("aura-recovery.img"));
            let bytes = fs::read(&input).map_err(|e| format!("read {}: {e}", input.display()))?;
            let explicit_bin = if let Some(bin_path) = aura_bin_path {
                Some(fs::read(&bin_path).map_err(|e| format!("read {}: {e}", bin_path.display()))?)
            } else {
                #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
                {
                    fs::read("/data/adb/aura/bin/aura")
                        .ok()
                        .filter(|b| b.starts_with(b"\x7fELF"))
                }
                #[cfg(not(all(target_os = "linux", target_arch = "aarch64")))]
                {
                    None
                }
            };
            let pub_hex = match pubkey {
                Some(k) => k,
                None => ensure_seamless_keypair(
                    &RealSys,
                    Path::new(SEAMLESS_PRIVATE_KEY_PATH),
                    Path::new(SEAMLESS_PUBLIC_KEY_PATH),
                )
                .map_err(|e| e.to_string())?,
            };

            let loaded_key = if let Some(ref kp) = avb_key_path {
                let raw =
                    fs::read(kp).map_err(|e| format!("read AVB key {}: {e}", kp.display()))?;
                let secret = ZeroizingSecret::from_bytes(raw);
                let pair = AvbKeyPair::from_pkcs8_bytes(&secret)
                    .map_err(|e| format!("parse AVB key: {e}"))?;
                let algo = pair.default_algorithm();
                Some((pair, algo))
            } else {
                None
            };
            let signed_hook = loaded_key.as_ref().map(|(pair, algo)| SignedAvbFooterHook {
                key: pair,
                algo: *algo,
                rollback_index: 0,
                salt_override: None,
            });
            let avb_strategy = if let Some(ref hook) = signed_hook {
                AvbFooterStrategy::CustomHook(hook)
            } else if avb_sign {
                AvbFooterStrategy::UnsignedHashOnly
            } else {
                AvbFooterStrategy::PreservePayloadOnly
            };

            let report = hijack_recovery_image(
                &bytes,
                &HijackRequest {
                    mode,
                    seamless_pubkey_hex: pub_hex,
                    device_codename: codename,
                    aura_binary_bytes: explicit_bin,
                    partition_budget_bytes: None,
                    preserve_legacy_fallback,
                    force_split_stage,
                    avb_strategy,
                    avb_partition_name: None,
                },
            )
            .map_err(|e| e.to_string())?;

            if let Some(ref block_dev) = flash_path {
                let guard = crate::probe_live_bootloader_guard();
                let permit = guard
                    .issue_write_permit(ProtectedOperation::RecoveryPartitionFlash)
                    .map_err(|e| format!("blocked by LockedBootloaderGuard: {e}"))?;
                let written = flash_recovery(&RealSys, block_dev, &report.output_bytes, &permit)
                    .map_err(|e| e.to_string())?;
                println!(
                    "Flashed {written} bytes to {} (sha256={})",
                    block_dev.display(),
                    report.output_sha256
                );
                return Ok(());
            }

            fs::write(&out, &report.output_bytes)
                .map_err(|e| format!("write {}: {e}", out.display()))?;
            println!(
                "Converted -> {} (split_stage={}, legacy_fallback={}, stripped_loc={}, avb={}, sha256={})",
                out.display(),
                report.used_split_staging,
                report.legacy_fallback_preserved,
                report.stripped_localization_count,
                report.avb_footer_applied,
                report.output_sha256
            );
            Ok(())
        }
        "probe-dlkm" => {
            if !dry_run {
                return Err(
                    "`aura recovery probe-dlkm` requires --dry-run (safe read-only probe)".into(),
                );
            }
            let db = RecoveryQuirksDb::load_embedded()?;
            let dev = codename.as_deref().unwrap_or("");
            let plat = platform.as_deref().unwrap_or("");
            let br = brand.as_deref().unwrap_or("");
            let matched = db.match_profile(plat, br, dev);
            #[cfg(target_os = "linux")]
            {
                let report = aura_recovery::runtime::dlkm_touch::probe_dlkm_dry_run(
                    matched,
                    modules_dir.as_deref(),
                    Path::new(aura_recovery::DLKM_PROBE_STATE_PATH),
                );
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
                );
                Ok(())
            }
            #[cfg(not(target_os = "linux"))]
            {
                let _ = modules_dir;
                let summary = serde_json::json!({
                    "matched_quirk_id": matched.map(|q| q.id.as_str()),
                    "note": "DLKM sysfs probe is only available on Linux",
                });
                println!(
                    "{}",
                    serde_json::to_string_pretty(&summary).map_err(|e| e.to_string())?
                );
                Ok(())
            }
        }
        "clear-bcb" => {
            #[cfg(all(target_os = "linux", feature = "recovery"))]
            {
                let outcome = aura_recovery::clear_misc_bcb().map_err(|e| e.to_string())?;
                println!("misc BCB: {outcome:?}");
                Ok(())
            }
            #[cfg(not(all(target_os = "linux", feature = "recovery")))]
            {
                Err(
                    "`aura recovery clear-bcb` is only available in the Linux recovery build"
                        .into(),
                )
            }
        }
        "scan-zips" => {
            #[cfg(all(target_os = "linux", feature = "recovery"))]
            {
                let zips = aura_recovery::runtime::ops_linux::scan_flashable_zips();
                println!(
                    "{}",
                    serde_json::to_string_pretty(&zips).map_err(|e| e.to_string())?
                );
                Ok(())
            }
            #[cfg(not(all(target_os = "linux", feature = "recovery")))]
            {
                Err(
                    "`aura recovery scan-zips` is only available in the Linux recovery build"
                        .into(),
                )
            }
        }
        "wipe" => {
            let target_slug = args.get(1).map(String::as_str).unwrap_or("");
            let confirmed = args.iter().any(|a| a == "--confirm");
            let target = match target_slug {
                "cache" => aura_recovery::WipeTarget::Cache,
                "dalvik" => aura_recovery::WipeTarget::DalvikArtCache,
                "metadata" => aura_recovery::WipeTarget::Metadata,
                "factory_reset" | "factory-reset" => {
                    aura_recovery::WipeTarget::FactoryResetPreserveMedia
                }
                _ => {
                    return Err(
                        "usage: aura recovery wipe <cache|dalvik|metadata|factory-reset> [--confirm]"
                            .into(),
                    );
                }
            };
            let plan = aura_recovery::plan_wipe(target, confirmed)?;
            #[cfg(all(target_os = "linux", feature = "recovery"))]
            {
                let report = aura_recovery::runtime::ops_linux::execute_wipe(&plan);
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
                );
                if report.ok {
                    Ok(())
                } else {
                    Err(report.summary)
                }
            }
            #[cfg(not(all(target_os = "linux", feature = "recovery")))]
            {
                let _ = plan;
                Err("`aura recovery wipe` requires Linux recovery runtime".into())
            }
        }
        "format-data" => {
            let confirmed = args.iter().any(|a| a == "--confirm");
            let fs_kind = args
                .windows(2)
                .find(|w| w[0] == "--fs")
                .map(|w| match w[1].as_str() {
                    "f2fs" => aura_recovery::FormatDataFsKind::F2fs,
                    "ext4" => aura_recovery::FormatDataFsKind::Ext4,
                    _ => aura_recovery::FormatDataFsKind::Auto,
                })
                .unwrap_or_default();
            let plan = aura_recovery::plan_format_data(fs_kind, confirmed)?;
            #[cfg(all(target_os = "linux", feature = "recovery"))]
            {
                let report = aura_recovery::runtime::ops_linux::execute_format_data(&plan);
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
                );
                if report.ok {
                    Ok(())
                } else {
                    Err(report.summary)
                }
            }
            #[cfg(not(all(target_os = "linux", feature = "recovery")))]
            {
                let _ = plan;
                Err("`aura recovery format-data` requires Linux recovery runtime".into())
            }
        }
        "flash-zip" => {
            let zip_path = args
                .get(1)
                .ok_or("usage: aura recovery flash-zip <path-to.zip>")?;
            aura_recovery::validate_flashable_zip_path(zip_path)?;
            #[cfg(all(target_os = "linux", feature = "recovery"))]
            {
                let cand = aura_recovery::runtime::ops_linux::inspect_recovery_zip_file(
                    Path::new(zip_path),
                )?;
                let plan = aura_recovery::ZipFlashPlan {
                    zip_path: cand.path,
                    kind: cand.kind,
                    payload_bin_offset: cand.payload_bin_offset,
                    payload_bin_size: cand.payload_bin_size,
                };
                let report = aura_recovery::runtime::ops_linux::execute_flash_zip(&plan);
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
                );
                if report.ok {
                    Ok(())
                } else {
                    Err(report.summary)
                }
            }
            #[cfg(not(all(target_os = "linux", feature = "recovery")))]
            {
                Err("`aura recovery flash-zip` requires Linux recovery runtime".into())
            }
        }
        "decrypt" => {
            let pin = args
                .windows(2)
                .find(|w| w[0] == "--pin")
                .map(|w| w[1].clone())
                .ok_or("usage: aura recovery decrypt --pin <pin-or-password>")?;
            #[cfg(all(target_os = "linux", feature = "recovery"))]
            {
                let secret = aura_su::ZeroizingSecret::from_string(pin);
                let report = aura_recovery::runtime::ops_linux::execute_fbe_decrypt(None, &secret);
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
                );
                Ok(())
            }
            #[cfg(not(all(target_os = "linux", feature = "recovery")))]
            {
                let _ = pin;
                Err("`aura recovery decrypt` requires Linux recovery runtime".into())
            }
        }
        other => Err(format!(
            "unknown `aura recovery` action '{other}' (expected inspect|convert|probe-dlkm|clear-bcb|scan-zips|wipe|format-data|flash-zip|decrypt)"
        )),
    }
}
