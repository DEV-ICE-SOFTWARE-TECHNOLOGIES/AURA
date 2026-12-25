//! Deterministic Visual-Regression Golden-Diff Suite (`aura render` / `aura_core::render_shell`).
//!
//! Renders 7 key screens × 2 IBM themes (`g100`, `white`) × 2 languages (`en`, `de`) = 28 frames
//! at `540x960` and checks SHA-256 + per-channel mean-RGBA tolerance against
//! `TESTS/golden/golden-hashes.json`.
//!
//! Set `AURA_UPDATE_GOLDENS=1` to regenerate `TESTS/golden/golden-hashes.json`.

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

use aura_core::{
    AuraApp, DeviceTelemetry, Language, NavTab, SplashState, ThemeId, WizardManifest, render_shell,
};
use aura_pkg::sha256_hex;
use aura_platform::screenshot::{encode_rgba_premultiplied_png, write_png_atomic};
use serde::{Deserialize, Serialize};

const GOLDEN_W: u32 = 540;
const GOLDEN_H: u32 = 960;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct GoldenEntry {
    sha256: String,
    width: u32,
    height: u32,
    mean_rgba: [f32; 4],
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct GoldenManifest {
    schema_version: u32,
    width: u32,
    height: u32,
    entries: BTreeMap<String, GoldenEntry>,
}

fn manifest_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("TESTS")
        .join("golden")
        .join("golden-hashes.json")
}

fn diff_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("target")
        .join("visual-diffs")
}

fn mean_rgba(rgba: &[u8]) -> [f32; 4] {
    let n = (rgba.len() / 4).max(1) as f64;
    let (mut r, mut g, mut b, mut a) = (0u64, 0u64, 0u64, 0u64);
    for px in rgba.as_chunks::<4>().0 {
        r += px[0] as u64;
        g += px[1] as u64;
        b += px[2] as u64;
        a += px[3] as u64;
    }
    [
        (r as f64 / n) as f32,
        (g as f64 / n) as f32,
        (b as f64 / n) as f32,
        (a as f64 / n) as f32,
    ]
}

fn render_deterministic_screen(
    screen: &str,
    theme: ThemeId,
    lang: Language,
) -> (Vec<u8>, u32, u32) {
    let mut app = AuraApp::new(WizardManifest::builtin_demo(), GOLDEN_W, GOLDEN_H)
        .with_telemetry(DeviceTelemetry::simulated());
    app.theme = theme;
    app.theme_from = theme.palette();
    app.language = lang;
    app.splash = SplashState::finished();
    app.kinetic.enabled = false;
    app.kinetic.time = 0.0;

    match screen {
        "overview" => app.switch_tab(NavTab::Overview),
        "sidenav_open" => {
            app.switch_tab(NavTab::Overview);
            app.sidenav.open_drawer(true);
        }
        "root" => app.switch_tab(NavTab::Root),
        "desk_instrument" => app.switch_tab(NavTab::DeskInstrument),
        "terminal" => app.switch_tab(NavTab::Terminal),
        "files" => app.switch_tab(NavTab::Files),
        "command_palette" => {
            app.switch_tab(NavTab::Overview);
            app.command_palette.open_palette();
            app.command_palette.anim.advance(1.0);
        }
        other => panic!("unknown golden screen: {other}"),
    }

    // Settle all active animations deterministically (zero wall-clock drift).
    app.view_transition.advance(1.0);
    app.nav_indicator.advance(1.0);
    app.storage_fill.advance(1.0);
    app.scale_anim.advance(1.0);
    app.scale_visual_kick.advance(1.0);
    app.rotation_anim.advance(1.0);
    app.shell_pulse.advance(1.0);
    while app.nav_transition.is_active() {
        app.nav_transition.tick(0.08);
    }

    let (pix, _, _) = render_shell(&app).expect("render_shell failed");
    (pix.data().to_vec(), pix.width(), pix.height())
}

#[test]
fn visual_regression_golden_suite() {
    let screens = [
        "overview",
        "sidenav_open",
        "root",
        "desk_instrument",
        "terminal",
        "files",
        "command_palette",
    ];
    let themes = [(ThemeId::Gray100, "g100"), (ThemeId::White, "white")];
    let langs = [(Language::En, "en"), (Language::De, "de")];

    let update = std::env::var("AURA_UPDATE_GOLDENS").ok().as_deref() == Some("1");
    let gpath = manifest_path();

    let mut actual_entries = BTreeMap::new();
    let mut rendered_pix = BTreeMap::new();

    for screen in screens {
        for (theme, tname) in themes {
            for (lang, lname) in langs {
                let key = format!("{screen}_{tname}_{lname}");
                let (data, w, h) = render_deterministic_screen(screen, theme, lang);
                assert_eq!(w, GOLDEN_W);
                assert_eq!(h, GOLDEN_H);
                let hash = sha256_hex(&data);
                let mean = mean_rgba(&data);
                actual_entries.insert(
                    key.clone(),
                    GoldenEntry {
                        sha256: hash,
                        width: w,
                        height: h,
                        mean_rgba: mean,
                    },
                );
                rendered_pix.insert(key, data);
            }
        }
    }

    if update {
        if let Some(parent) = gpath.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        let doc = GoldenManifest {
            schema_version: 1,
            width: GOLDEN_W,
            height: GOLDEN_H,
            entries: actual_entries,
        };
        fs::write(&gpath, serde_json::to_string_pretty(&doc).unwrap() + "\n").unwrap();
        return;
    }

    let raw = fs::read_to_string(&gpath).unwrap_or_else(|e| {
        panic!(
            "Missing golden manifest {}: {e}. Generate with AURA_UPDATE_GOLDENS=1",
            gpath.display()
        )
    });
    let expected: GoldenManifest = serde_json::from_str(&raw).expect("parse golden-hashes.json");
    assert_eq!(expected.width, GOLDEN_W);
    assert_eq!(expected.height, GOLDEN_H);

    let mut mismatches = Vec::new();
    for (key, actual) in &actual_entries {
        let Some(exp) = expected.entries.get(key) else {
            mismatches.push(format!("{key}: missing from golden manifest"));
            continue;
        };
        if actual.sha256 != exp.sha256 {
            let max_delta = (0..4)
                .map(|c| (actual.mean_rgba[c] - exp.mean_rgba[c]).abs())
                .fold(0.0f32, f32::max);
            // Save diff PNG artifact for CI debugging.
            let _ = fs::create_dir_all(diff_dir());
            if let Some(data) = rendered_pix.get(key)
                && let Ok(png) = encode_rgba_premultiplied_png(GOLDEN_W, GOLDEN_H, data)
            {
                let _ = write_png_atomic(&diff_dir().join(format!("{key}.png")), &png);
            }
            if max_delta > 1.5 {
                mismatches.push(format!(
                    "{key}: hash mismatch AND mean RGBA delta {max_delta:.2} > 1.5 (expected {}, got {})",
                    exp.sha256, actual.sha256
                ));
            } else {
                mismatches.push(format!(
                    "{key}: hash mismatch (mean delta {max_delta:.2}, expected {}, got {})",
                    exp.sha256, actual.sha256
                ));
            }
        }
    }

    assert!(
        mismatches.is_empty(),
        "Visual regression detected ({} screen(s)):\n{}",
        mismatches.len(),
        mismatches.join("\n")
    );
}
