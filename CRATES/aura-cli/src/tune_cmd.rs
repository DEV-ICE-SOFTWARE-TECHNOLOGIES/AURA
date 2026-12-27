//! Thin CLI entrypoint for `aura tune` (Stage 1 KMI-safe tuning & Stage 2 DTBO gate check).

use aura_su::{AURAD_SOCKET_PATH, IpcRequest, IpcResponse};
use aura_tune::{
    Stage1Profile, TuneProfileKind, apply_stage1_plan, build_stage1_plan, inspect_fdt_blob,
};

use crate::ipc_client::IpcClient;

fn flag_value(args: &[String], flag: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == flag).map(|w| w[1].clone())
}

fn print_ipc_resp(resp: IpcResponse) -> Result<(), String> {
    match resp {
        IpcResponse::Ok { data } => {
            println!(
                "{}",
                serde_json::to_string_pretty(&data).map_err(|e| e.to_string())?
            );
            Ok(())
        }
        IpcResponse::Err { code, message, .. } => Err(format!("{code}: {message}")),
    }
}

pub fn cmd_tune(args: &[String]) -> Result<(), String> {
    let Some(sub) = args.first().map(String::as_str) else {
        return Err(
            "usage: aura tune <presets|plan|apply|status|auto-switch|app-profile|dtbo-check> [--profile battery|balanced|performance|gaming] [--ram-mb <N>] [--dry-run] [--json]"
                .into(),
        );
    };
    let rest = &args[1..];
    let socket = flag_value(rest, "--socket").unwrap_or_else(|| AURAD_SOCKET_PATH.into());
    let as_json = rest.iter().any(|a| a == "--json");
    let ram_mb = match flag_value(rest, "--ram-mb") {
        Some(v) => v
            .parse::<u64>()
            .map_err(|_| format!("invalid --ram-mb '{v}'"))?,
        None => aura_tune::detect_total_ram_mb(),
    };
    let kind = match flag_value(rest, "--profile") {
        Some(p) => TuneProfileKind::from_slug(&p).ok_or_else(|| {
            format!("invalid --profile '{p}' (expected battery|balanced|performance|gaming)")
        })?,
        None => TuneProfileKind::Balanced,
    };

    match sub {
        "status" => {
            let client = IpcClient::new(socket);
            print_ipc_resp(client.send(IpcRequest::TuneGetStatus)?)
        }
        "auto-switch" => {
            let mode = rest
                .first()
                .ok_or("usage: aura tune auto-switch <on|off> [--socket <path>]")?;
            let enabled = match mode.trim().to_ascii_lowercase().as_str() {
                "on" | "true" | "1" | "enable" => true,
                "off" | "false" | "0" | "disable" => false,
                other => return Err(format!("invalid value '{other}' (use on|off)")),
            };
            let client = IpcClient::new(socket);
            print_ipc_resp(client.send(IpcRequest::TuneSetAutoSwitch { enabled })?)
        }
        "app-profile" => {
            let pkg = rest.first().ok_or(
                "usage: aura tune app-profile <pkg> <battery|balanced|performance|gaming|clear>",
            )?;
            let prof_raw = rest.get(1).ok_or(
                "usage: aura tune app-profile <pkg> <battery|balanced|performance|gaming|clear>",
            )?;
            let profile = if matches!(
                prof_raw.to_ascii_lowercase().as_str(),
                "clear" | "none" | "default"
            ) {
                None
            } else {
                let p = TuneProfileKind::from_slug(prof_raw).ok_or_else(|| {
                    format!("invalid profile '{prof_raw}' (use battery|balanced|performance|gaming|clear)")
                })?;
                Some(p.as_str().to_string())
            };
            let client = IpcClient::new(socket);
            print_ipc_resp(client.send(IpcRequest::TuneSetAppProfile {
                package_name: pkg.clone(),
                profile,
            })?)
        }
        "presets" => {
            let names: Vec<&str> = TuneProfileKind::ALL.iter().map(|k| k.as_str()).collect();
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&names).map_err(|e| e.to_string())?
                );
            } else {
                for n in names {
                    println!("{n}");
                }
            }
            Ok(())
        }
        "plan" => {
            let profile = Stage1Profile::preset(kind, ram_mb);
            let plan = build_stage1_plan(&profile).map_err(|e| e.to_string())?;
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&plan).map_err(|e| e.to_string())?
                );
            } else {
                println!(
                    "AURA Tune Stage 1 plan (profile={}, ram_mb={ram_mb}, actions={}):",
                    kind.as_str(),
                    plan.len()
                );
                for a in plan {
                    println!("  [{}] {} = {}", a.subsystem, a.node, a.value);
                }
            }
            Ok(())
        }
        "apply" => {
            let dry_run = rest.iter().any(|a| a == "--dry-run");
            let profile = Stage1Profile::preset(kind, ram_mb);
            let plan = build_stage1_plan(&profile).map_err(|e| e.to_string())?;
            let report = {
                #[cfg(target_os = "linux")]
                {
                    let mut sys = aura_tune::LinuxTuneSys;
                    apply_stage1_plan(&mut sys, &plan, dry_run).map_err(|e| e.to_string())?
                }
                #[cfg(not(target_os = "linux"))]
                {
                    let mut sys = aura_tune::MockTuneSys::with_standard_android_nodes();
                    let _ = dry_run;
                    apply_stage1_plan(&mut sys, &plan, true).map_err(|e| e.to_string())?
                }
            };
            println!(
                "{}",
                serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
            );
            Ok(())
        }
        "dtbo-check" => {
            let path = flag_value(rest, "--file")
                .ok_or("usage: aura tune dtbo-check --file <dtbo.img>")?;
            let bytes = std::fs::read(&path).map_err(|e| format!("read {path}: {e}"))?;
            let info = inspect_fdt_blob(&bytes).map_err(|e| e.to_string())?;
            println!(
                "{}",
                serde_json::to_string_pretty(&info).map_err(|e| e.to_string())?
            );
            Ok(())
        }
        "dtbo-rewrite" => {
            let input = flag_value(rest, "--input").ok_or(
                "usage: aura tune dtbo-rewrite --input <dtbo.img> --output <out.img> --codename <name> --soc <soc> --opps <mhz:lvl,...> [--trust-mode aura_full|aura_vault] [--dry-run]",
            )?;
            let output = flag_value(rest, "--output").ok_or("missing --output <out.img>")?;
            let codename = flag_value(rest, "--codename").ok_or("missing --codename <name>")?;
            let soc = flag_value(rest, "--soc").ok_or("missing --soc <soc>")?;
            let opps_raw = flag_value(rest, "--opps").ok_or("missing --opps <mhz:lvl,...>")?;
            let dry_run = rest.iter().any(|a| a == "--dry-run");
            let trust_mode = match flag_value(rest, "--trust-mode")
                .unwrap_or_else(|| "aura_full".into())
                .to_ascii_lowercase()
                .as_str()
            {
                "aura_vault" | "vault" => aura_su::TrustMode::AuraVault,
                "ghost_session" | "ghost" => aura_su::TrustMode::GhostSession,
                _ => aura_su::TrustMode::AuraFull,
            };
            let opps = opps_raw
                .split(',')
                .filter(|s| !s.trim().is_empty())
                .map(|pair| {
                    let (m, l) = pair
                        .split_once(':')
                        .ok_or_else(|| format!("invalid OPP '{pair}' (expected mhz:lvl)"))?;
                    Ok(aura_tune::DtboGpuOpp {
                        freq_mhz: m
                            .trim()
                            .parse::<u32>()
                            .map_err(|_| format!("bad mhz '{m}'"))?,
                        voltage_level: l
                            .trim()
                            .parse::<u32>()
                            .map_err(|_| format!("bad lvl '{l}'"))?,
                    })
                })
                .collect::<Result<Vec<_>, String>>()?;
            let bytes = std::fs::read(&input).map_err(|e| format!("read {input}: {e}"))?;
            #[cfg(target_os = "linux")]
            let guard = aura_su::LockedBootloaderGuard::probe(&aura_su::LinuxSessionProbeEnv);
            #[cfg(not(target_os = "linux"))]
            let guard = aura_su::LockedBootloaderGuard::probe(&aura_su::MockSessionEnv::default());
            let permit = guard
                .issue_write_permit(aura_su::ProtectedOperation::BootPartitionWrite)
                .map_err(|e| e.to_string())?;
            let quirks = include_str!("../../../REGISTRY/device-quirks.toml");
            let req = aura_tune::DtboGpuTuneRequest {
                device_codename: codename,
                soc_prefix: soc,
                trust_mode,
                opps,
                try_once_enabled: true,
                max_boot_failures: 3,
            };
            let (patched, report) =
                aura_tune::rewrite_adreno_dtbo_image(&bytes, &req, Some(&permit), quirks)
                    .map_err(|e| e.to_string())?;
            if !dry_run {
                aura_su::write_file_atomic(
                    &aura_su::RealSys,
                    std::path::Path::new(&output),
                    &patched,
                    0o644,
                )
                .map_err(|e| e.to_string())?;
            }
            println!(
                "{}",
                serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
            );
            Ok(())
        }
        other => Err(format!("unknown `aura tune` subcommand '{other}'")),
    }
}
