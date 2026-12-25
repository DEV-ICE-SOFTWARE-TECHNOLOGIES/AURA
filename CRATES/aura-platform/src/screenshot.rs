//! Native Pure-Rust PNG screenshot pipeline for AURA (Android 120 Hz, Recovery DRM/KMS, Desktop).
//!
//! Encodes premultiplied RGBA8888 (`tiny_skia::Pixmap`) or DRM/KMS `ABGR8888` buffers directly
//! to standard straight-alpha PNG and writes atomically (`.tmp` + rename) to
//! `/sdcard/Pictures/AURA/AURA_YYYYMMDD_HHMMSS.png` (or `/tmp/aura_screenshots/` in Recovery).

use std::fs::{self, File};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use tiny_skia::Pixmap;

use crate::PlatformError;

pub const ANDROID_SCREENSHOT_DIR: &str = "/sdcard/Pictures/AURA";
pub const RECOVERY_SCREENSHOT_DIR: &str = "/tmp/aura_screenshots";

/// Formats a UTC `YYYYMMDD_HHMMSS` timestamp from Unix epoch seconds (pure Rust, zero external deps).
pub fn format_utc_timestamp(epoch_secs: u64) -> String {
    let secs_of_day = epoch_secs % 86_400;
    let hour = secs_of_day / 3600;
    let minute = (secs_of_day % 3600) / 60;
    let second = secs_of_day % 60;

    // Howard Hinnant's civil_from_days algorithm (exact proleptic Gregorian calendar).
    let z = (epoch_secs / 86_400) as i64 + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let day = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let month = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
    let year = y + if month <= 2 { 1 } else { 0 };

    format!("{year:04}{month:02}{day:02}_{hour:02}{minute:02}{second:02}")
}

/// Resolves the canonical output path for an AURA screenshot (`AURA_YYYYMMDD_HHMMSS.png`).
pub fn default_screenshot_path(in_recovery: bool, fbe_locked: bool, epoch_secs: u64) -> PathBuf {
    let dir = if in_recovery || fbe_locked {
        RECOVERY_SCREENSHOT_DIR
    } else {
        ANDROID_SCREENSHOT_DIR
    };
    let stamp = format_utc_timestamp(epoch_secs);
    PathBuf::from(dir).join(format!("AURA_{stamp}.png"))
}

/// Encodes a premultiplied RGBA8888 pixel slice (`width * height * 4`) to standard straight-alpha PNG bytes.
pub fn encode_rgba_premultiplied_png(
    width: u32,
    height: u32,
    rgba_premul: &[u8],
) -> Result<Vec<u8>, PlatformError> {
    let expected = (width as usize)
        .checked_mul(height as usize)
        .and_then(|n| n.checked_mul(4))
        .ok_or_else(|| PlatformError::Display("screenshot dimensions overflow".into()))?;
    if rgba_premul.len() != expected {
        return Err(PlatformError::Display(format!(
            "screenshot buffer length {} != expected {}",
            rgba_premul.len(),
            expected
        )));
    }

    let mut straight = Vec::with_capacity(expected);
    for px in rgba_premul.as_chunks::<4>().0 {
        let a = px[3];
        if a == 255 || a == 0 {
            straight.extend_from_slice(px);
        } else {
            let af = a as f32 / 255.0;
            straight.push(((px[0] as f32 / af).min(255.0)) as u8);
            straight.push(((px[1] as f32 / af).min(255.0)) as u8);
            straight.push(((px[2] as f32 / af).min(255.0)) as u8);
            straight.push(a);
        }
    }
    encode_straight_rgba_png(width, height, &straight)
}

/// Encodes a DRM/KMS `ABGR8888` little-endian framebuffer (`[R, G, B, A]` or `[A, B, G, R]` -> `RGBA`)
/// where each 32-bit pixel is packed as `0xAABBGGRR` (`[R, G, B, A]` in LE memory) or `BGRA` (`0xAARRGGBB` -> `[B, G, R, A]`).
pub fn encode_bgra8888_png(width: u32, height: u32, bgra: &[u8]) -> Result<Vec<u8>, PlatformError> {
    let expected = (width as usize)
        .checked_mul(height as usize)
        .and_then(|n| n.checked_mul(4))
        .ok_or_else(|| PlatformError::Display("screenshot dimensions overflow".into()))?;
    if bgra.len() != expected {
        return Err(PlatformError::Display(format!(
            "BGRA buffer length {} != expected {}",
            bgra.len(),
            expected
        )));
    }
    let mut rgba = Vec::with_capacity(expected);
    for px in bgra.as_chunks::<4>().0 {
        rgba.push(px[2]);
        rgba.push(px[1]);
        rgba.push(px[0]);
        rgba.push(255);
    }
    encode_straight_rgba_png(width, height, &rgba)
}

fn encode_straight_rgba_png(
    width: u32,
    height: u32,
    rgba: &[u8],
) -> Result<Vec<u8>, PlatformError> {
    let mut out = Vec::new();
    {
        let mut encoder = png::Encoder::new(&mut out, width, height);
        encoder.set_color(png::ColorType::Rgba);
        encoder.set_depth(png::BitDepth::Eight);
        let mut writer = encoder.write_header()?;
        writer.write_image_data(rgba)?;
    }
    Ok(out)
}

/// Atomically writes `png_bytes` to `path` via a sibling `.tmp` file + rename.
pub fn write_png_atomic(path: &Path, png_bytes: &[u8]) -> Result<(), PlatformError> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let file_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("aura_shot.png");
    let tmp_path = path.with_file_name(format!(".{file_name}.{}.tmp", std::process::id()));
    {
        let f = File::create(&tmp_path)?;
        let mut w = BufWriter::new(f);
        w.write_all(png_bytes)?;
        w.flush()?;
    }
    fs::rename(&tmp_path, path)?;
    Ok(())
}

/// Captures a `tiny_skia::Pixmap` atomically to `dest_path`.
pub fn save_pixmap_screenshot_atomic(
    frame: &Pixmap,
    dest_path: &Path,
) -> Result<(), PlatformError> {
    let png_bytes = encode_rgba_premultiplied_png(frame.width(), frame.height(), frame.data())?;
    write_png_atomic(dest_path, &png_bytes)
}

/// Captures `frame` into the canonical Android (`/sdcard/Pictures/AURA/`) or Recovery
/// (`/tmp/aura_screenshots/`) location with automatic fallback when `/sdcard` is locked/unavailable.
pub fn capture_runtime_screenshot(
    frame: &Pixmap,
    in_recovery: bool,
) -> Result<PathBuf, PlatformError> {
    let now_s = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let sdcard_writable = !in_recovery && Path::new("/sdcard").is_dir();
    let dest = default_screenshot_path(in_recovery, !sdcard_writable, now_s);
    match save_pixmap_screenshot_atomic(frame, &dest) {
        Ok(()) => Ok(dest),
        Err(_) if !in_recovery => {
            let fallback = default_screenshot_path(true, true, now_s);
            save_pixmap_screenshot_atomic(frame, &fallback)?;
            Ok(fallback)
        }
        Err(err) => Err(err),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_utc_timestamp_and_selects_android_vs_recovery_paths() {
        assert_eq!(format_utc_timestamp(0), "19700101_000000");
        assert_eq!(format_utc_timestamp(1_766_188_800), "20251220_000000");

        let android_p = default_screenshot_path(false, false, 1_766_188_800);
        assert_eq!(
            android_p.to_string_lossy().replace('\\', "/"),
            "/sdcard/Pictures/AURA/AURA_20251220_000000.png"
        );

        let rec_p = default_screenshot_path(true, false, 1_766_188_800);
        assert_eq!(
            rec_p.to_string_lossy().replace('\\', "/"),
            "/tmp/aura_screenshots/AURA_20251220_000000.png"
        );

        let fbe_p = default_screenshot_path(false, true, 1_766_188_800);
        assert_eq!(
            fbe_p.to_string_lossy().replace('\\', "/"),
            "/tmp/aura_screenshots/AURA_20251220_000000.png"
        );
    }

    #[test]
    fn encodes_rgba_and_bgra_png_and_writes_atomically() {
        let mut pix = Pixmap::new(16, 12).unwrap();
        for px in pix.data_mut().as_chunks_mut::<4>().0 {
            px[0] = 15;
            px[1] = 98;
            px[2] = 254;
            px[3] = 255;
        }
        let png = encode_rgba_premultiplied_png(16, 12, pix.data()).unwrap();
        assert!(png.starts_with(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]));

        let bgra = [254u8, 98, 15, 255].repeat(4 * 4);
        let bgra_png = encode_bgra8888_png(4, 4, &bgra).unwrap();
        assert!(bgra_png.starts_with(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]));

        let out = std::env::temp_dir().join(format!("aura_shot_test_{}.png", std::process::id()));
        let _ = fs::remove_file(&out);
        save_pixmap_screenshot_atomic(&pix, &out).unwrap();
        let disk = fs::read(&out).unwrap();
        assert_eq!(disk, png);
        let _ = fs::remove_file(&out);
    }
}
