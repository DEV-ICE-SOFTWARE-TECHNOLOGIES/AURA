use std::env;
use std::fs;
use std::path::Path;
use std::process::ExitCode;

use aroma_core::{AromaApp, ThemeId, WizardManifest};
use aroma_pkg::{PackageArchive, sha256_hex, verify_ed25519, verify_sha256};
use aroma_platform::headless::save_pixmap_png;

fn print_usage() {
    println!(
        "AROMA {} — Android Rust OS Modification Architecture\n\
         Inspired by amarullz's AROMA Installer (MIT OR Apache-2.0)\n\n\
         USAGE:\n  \
         aroma render [--manifest <file>] --out <out.png> [--width 1440] [--height 3120] [--theme carbon-dark] [--page 0]\n  \
         aroma inspect <manifest.json|manifest.toml|package.zip>\n  \
         aroma verify <file> [--sha256 <hex>] [--pubkey <hex> --sig <hex>]\n  \
         aroma version",
        env!("CARGO_PKG_VERSION")
    );
}

fn load_manifest_from_path(path: &Path) -> Result<WizardManifest, String> {
    let ext = path
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    match ext.as_str() {
        "zip" => {
            let bytes = fs::read(path).map_err(|e| format!("read {}: {e}", path.display()))?;
            let pkg = PackageArchive::from_bytes(bytes).map_err(|e| e.to_string())?;
            pkg.load_manifest().map_err(|e| e.to_string())
        }
        "toml" => {
            let text =
                fs::read_to_string(path).map_err(|e| format!("read {}: {e}", path.display()))?;
            WizardManifest::from_toml(&text).map_err(|e| e.to_string())
        }
        _ => {
            let text =
                fs::read_to_string(path).map_err(|e| format!("read {}: {e}", path.display()))?;
            WizardManifest::from_json(&text).map_err(|e| e.to_string())
        }
    }
}

fn cmd_render(args: &[String]) -> Result<(), String> {
    let mut manifest_path: Option<String> = None;
    let mut out_path = String::from("aroma-preview.png");
    let mut width: u32 = 1080;
    let mut height: u32 = 2400;
    let mut theme_override: Option<ThemeId> = None;
    let mut page_index: usize = 0;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--manifest" | "-m" => {
                i += 1;
                manifest_path = args.get(i).cloned();
            }
            "--out" | "-o" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    out_path = v.clone();
                }
            }
            "--width" | "-w" => {
                i += 1;
                width = args
                    .get(i)
                    .ok_or("--width requires a value")?
                    .parse()
                    .map_err(|_| "invalid --width")?;
            }
            "--height" | "-h" => {
                i += 1;
                height = args
                    .get(i)
                    .ok_or("--height requires a value")?
                    .parse()
                    .map_err(|_| "invalid --height")?;
            }
            "--theme" | "-t" => {
                i += 1;
                let slug = args.get(i).ok_or("--theme requires a value")?;
                theme_override = Some(
                    ThemeId::from_slug(slug).ok_or_else(|| format!("unknown theme '{slug}'"))?,
                );
            }
            "--page" | "-p" => {
                i += 1;
                page_index = args
                    .get(i)
                    .ok_or("--page requires a value")?
                    .parse()
                    .map_err(|_| "invalid --page")?;
            }
            other => return Err(format!("unknown option '{other}'")),
        }
        i += 1;
    }

    let manifest = match manifest_path {
        Some(p) => load_manifest_from_path(Path::new(&p))?,
        None => WizardManifest::builtin_demo(),
    };

    let mut app = AromaApp::new(manifest, width, height);
    if let Some(t) = theme_override {
        app.theme = t;
    }
    app.page_index = page_index.min(app.manifest.pages.len().saturating_sub(1));
    app.install_phase = 2;
    app.install_progress = 0.62;

    let frame = app.render().ok_or("failed to allocate pixmap")?;
    save_pixmap_png(&frame, &out_path).map_err(|e| e.to_string())?;
    println!(
        "Rendered {} ({}x{}, theme={}, page={}) -> {}",
        app.manifest.name,
        width,
        height,
        app.theme.label(),
        app.page_index,
        out_path
    );
    Ok(())
}

fn cmd_inspect(args: &[String]) -> Result<(), String> {
    let target = args
        .first()
        .ok_or("inspect requires a manifest or .zip path")?;
    let manifest = load_manifest_from_path(Path::new(target))?;
    println!("ID:      {}", manifest.id);
    println!("Name:    {} v{}", manifest.name, manifest.version);
    println!("Author:  {}", manifest.author);
    println!("Theme:   {}", manifest.default_theme.label());
    println!("Pages:   {}", manifest.pages.len());
    for (i, page) in manifest.pages.iter().enumerate() {
        println!("  [{i}] {:?} — {}", page.kind, page.title);
    }
    Ok(())
}

fn cmd_verify(args: &[String]) -> Result<(), String> {
    let file = args.first().ok_or("verify requires a file path")?;
    let bytes = fs::read(file).map_err(|e| format!("read {file}: {e}"))?;
    let actual = sha256_hex(&bytes);
    println!("SHA-256: {actual}");

    let mut expected_sha: Option<String> = None;
    let mut pubkey: Option<String> = None;
    let mut sig: Option<String> = None;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--sha256" => {
                i += 1;
                expected_sha = args.get(i).cloned();
            }
            "--pubkey" => {
                i += 1;
                pubkey = args.get(i).cloned();
            }
            "--sig" => {
                i += 1;
                sig = args.get(i).cloned();
            }
            other => return Err(format!("unknown option '{other}'")),
        }
        i += 1;
    }

    if let Some(exp) = expected_sha {
        verify_sha256(&bytes, &exp).map_err(|e| e.to_string())?;
        println!("SHA-256: VERIFIED OK");
    }
    if let (Some(pk), Some(sg)) = (pubkey, sig) {
        verify_ed25519(&bytes, &pk, &sg).map_err(|e| e.to_string())?;
        println!("Ed25519: VERIFIED OK");
    }
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let Some(cmd) = args.first().map(String::as_str) else {
        print_usage();
        return ExitCode::SUCCESS;
    };

    let res = match cmd {
        "render" => cmd_render(&args[1..]),
        "inspect" => cmd_inspect(&args[1..]),
        "verify" => cmd_verify(&args[1..]),
        "version" | "--version" | "-V" => {
            println!("aroma {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        "help" | "--help" | "-h" => {
            print_usage();
            Ok(())
        }
        other => Err(format!("unknown subcommand '{other}' (try `aroma help`)")),
    };

    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}
