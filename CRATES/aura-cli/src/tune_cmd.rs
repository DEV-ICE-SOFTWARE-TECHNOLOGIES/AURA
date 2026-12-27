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
        other => Err(format!("unknown `aura tune` subcommand '{other}'")),
    }
}
