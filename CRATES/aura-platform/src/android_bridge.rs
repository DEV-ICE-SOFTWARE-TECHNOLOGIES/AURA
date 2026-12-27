//! Android 10-17 live GPU-accelerated SurfaceControl display backend via embedded `AuraBridge.dex`.
//!
//! Primary path (`present_display_list`): streams a compact binary vector DisplayList (~3-10 KB/frame)
//! to `AuraBridge`, which executes it directly on Android's HWUI GPU pipeline (`Skia Vulkan / GLES`)
//! at full native refresh rate (e.g. 120 Hz on Pixel 7 Pro) with zero 18 MB framebuffer copies.

use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, BufWriter, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::io::AsRawFd;
use std::path::Path;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::ptr;

use aura_core::{
    DisplayList, FontFace, HapticPulse, Rotation, SoundCue, embedded_font_bytes,
    synthesize_cue_pcm16_le,
};
use tiny_skia::Pixmap;

use crate::rotation::{blit_rotated_rgba, logical_dimensions};
use crate::telemetry::detect_media_volume_steps;
use crate::{DisplayBackend, PlatformError};

include!(concat!(env!("OUT_DIR"), "/embedded_dex.rs"));

const BRIDGE_DEX_PATH: &str = "/data/local/tmp/aura_bridge.dex";
const BRIDGE_FB_PATH: &str = "/data/local/tmp/aura_fb.raw";
const BRIDGE_FONT_DIR: &str = "/data/local/tmp/aura_fonts";

/// Live Android SurfaceControl display with GPU DisplayList streaming & lazy mmap fallback.
pub struct AndroidBridgeDisplay {
    child: Child,
    stdin: BufWriter<ChildStdin>,
    stdout: BufReader<ChildStdout>,
    fb_ptr: *mut u8,
    fb_len: usize,
    phys_w: u32,
    phys_h: u32,
    refresh_hz: u32,
    vol_current: u32,
    vol_max: u32,
    rotation: Rotation,
}

impl AndroidBridgeDisplay {
    pub fn start(external_dex: Option<&Path>) -> Result<Self, PlatformError> {
        let dex_path = if let Some(p) = external_dex {
            p.to_string_lossy().to_string()
        } else if !AURA_BRIDGE_DEX.is_empty() {
            let _ = fs::remove_file(BRIDGE_DEX_PATH);
            fs::write(BRIDGE_DEX_PATH, AURA_BRIDGE_DEX)?;
            let _ = fs::set_permissions(BRIDGE_DEX_PATH, fs::Permissions::from_mode(0o444));
            BRIDGE_DEX_PATH.to_string()
        } else if let Some(fallback) = ["/data/adb/aura/AuraBridge.dex", BRIDGE_DEX_PATH]
            .into_iter()
            .find(|cand| {
                fs::metadata(cand)
                    .map(|m| m.is_file() && m.len() >= 1024)
                    .unwrap_or(false)
            })
        {
            fallback.to_string()
        } else {
            return Err(PlatformError::Display(
                "AuraBridge DEX not embedded in this build (pass --bridge-dex or use CI Android build)".into(),
            ));
        };

        // Stage the 4 embedded official IBM Plex TrueType fonts once so GPU Skia matches CPU typography 1:1.
        let _ = fs::create_dir_all(BRIDGE_FONT_DIR);
        let _ = fs::set_permissions(BRIDGE_FONT_DIR, fs::Permissions::from_mode(0o755));
        for face in FontFace::ALL {
            let fpath = format!("{BRIDGE_FONT_DIR}/{}", face.file_name());
            if fs::write(&fpath, embedded_font_bytes(face)).is_ok() {
                let _ = fs::set_permissions(&fpath, fs::Permissions::from_mode(0o644));
            }
        }

        let app_process = if Path::new("/system/bin/app_process64").exists() {
            "/system/bin/app_process64"
        } else {
            "/system/bin/app_process"
        };

        let mut child = Command::new(app_process)
            .env("CLASSPATH", &dex_path)
            .arg("/system/bin")
            .arg("--nice-name=aura_bridge")
            .arg("dev.ice.aura.AuraBridge")
            .arg(BRIDGE_FB_PATH)
            .arg(BRIDGE_FONT_DIR)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()?;

        let stdin_raw = child
            .stdin
            .take()
            .ok_or_else(|| PlatformError::Display("failed to open bridge stdin".into()))?;
        let stdout_raw = child
            .stdout
            .take()
            .ok_or_else(|| PlatformError::Display("failed to open bridge stdout".into()))?;
        let stdin = BufWriter::with_capacity(64 * 1024, stdin_raw);
        let mut stdout = BufReader::new(stdout_raw);

        let mut line = String::new();
        stdout.read_line(&mut line)?;
        let trimmed = line.trim();
        let Some(rest) = trimmed.strip_prefix("READY ") else {
            let _ = child.kill();
            return Err(PlatformError::Display(format!(
                "AuraBridge failed: {trimmed}"
            )));
        };
        let parts: Vec<&str> = rest.split_whitespace().collect();
        if parts.len() < 3 {
            let _ = child.kill();
            return Err(PlatformError::Display(format!(
                "malformed READY line: {trimmed}"
            )));
        }
        let phys_w: u32 = parts[0]
            .parse()
            .map_err(|_| PlatformError::Display("invalid bridge width".into()))?;
        let phys_h: u32 = parts[1]
            .parse()
            .map_err(|_| PlatformError::Display("invalid bridge height".into()))?;
        let refresh_hz: u32 = parts[2].parse().unwrap_or(60);
        let fallback_max = detect_media_volume_steps();
        let vol_max: u32 = parts
            .get(4)
            .and_then(|s| s.parse().ok())
            .filter(|&n| (1..=200).contains(&n))
            .unwrap_or(fallback_max);
        let vol_current: u32 = parts
            .get(3)
            .and_then(|s| s.parse().ok())
            .map(|c: u32| c.min(vol_max))
            .unwrap_or((vol_max * 2) / 3);

        let mut bridge = Self {
            child,
            stdin,
            stdout,
            fb_ptr: ptr::null_mut(),
            fb_len: (phys_w as usize) * (phys_h as usize) * 4,
            phys_w,
            phys_h,
            refresh_hz,
            vol_current,
            vol_max,
            rotation: Rotation::Deg0,
        };
        bridge.preload_ibm_sounds();
        Ok(bridge)
    }

    /// Synthesize and preload all IBM Sonic Brand 48 kHz PCM cues once into AuraBridge AudioTrack pool.
    fn preload_ibm_sounds(&mut self) {
        for cue in SoundCue::ALL {
            let pcm = synthesize_cue_pcm16_le(cue);
            let mut hdr = [0u8; 6];
            hdr[0] = b'A';
            hdr[1] = cue.id();
            hdr[2..6].copy_from_slice(&(pcm.len() as u32).to_le_bytes());
            if self.stdin.write_all(&hdr).is_err() || self.stdin.write_all(&pcm).is_err() {
                break;
            }
        }
        let _ = self.stdin.flush();
    }

    /// Fire-and-forget asynchronous playback of a preloaded IBM Sonic Brand cue (zero frame stall).
    pub fn play_sound(&mut self, cue: SoundCue) {
        let _ = self.stdin.write_all(&[b'P', cue.id()]);
        let _ = self.stdin.flush();
    }

    /// Fire-and-forget asynchronous hardware vibration pulse via Android `VibratorManager`.
    pub fn vibrate(&mut self, pulse: HapticPulse) {
        let dur_ms = (pulse.duration_ms.clamp(5, 120) as u16).to_le_bytes();
        let _ = self
            .stdin
            .write_all(&[b'H', dur_ms[0], dur_ms[1], pulse.amplitude.max(1)]);
        let _ = self.stdin.flush();
    }

    /// Current & maximum hardware media volume steps reported by Android `IAudioService` (e.g. 57/100 or 10/15).
    pub fn volume_state(&self) -> (u32, u32) {
        (self.vol_current, self.vol_max)
    }

    /// Set Android `STREAM_MUSIC` hardware volume to an exact step (`0..=vol_max`).
    pub fn set_volume(&mut self, vol: u32) {
        let clamped = vol.min(self.vol_max);
        self.vol_current = clamped;
        let bytes = (clamped as u16).to_le_bytes();
        let _ = self.stdin.write_all(&[b'V', bytes[0], bytes[1]]);
        let _ = self.stdin.flush();
    }

    pub fn physical_dimensions(&self) -> (u32, u32) {
        (self.phys_w, self.phys_h)
    }

    pub fn refresh_hz(&self) -> u32 {
        self.refresh_hz
    }

    pub fn set_rotation(&mut self, rot: Rotation) {
        self.rotation = rot;
    }

    /// Returns `true` while the child `app_process` (`AuraBridge`) is still running.
    pub fn is_alive(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(None))
    }

    pub fn poke_wake(&mut self) {
        let _ = self.stdin.write_all(b"W");
        let _ = self.stdin.flush();
    }

    /// Dispatch an IME control request (`0` = hide, `1` = show/toggle, `2` = commit UTF-8 text).
    pub fn request_ime(&mut self, sub: u8, text: &str) -> Result<(), PlatformError> {
        let raw = text.as_bytes();
        let len = raw.len().min(u16::MAX as usize) as u16;
        let mut hdr = [0u8; 4];
        hdr[0] = b'I';
        hdr[1] = sub;
        hdr[2..4].copy_from_slice(&len.to_le_bytes());
        self.stdin.write_all(&hdr)?;
        if len > 0 {
            self.stdin.write_all(&raw[..len as usize])?;
        }
        self.stdin.flush()?;
        let mut ack = [0u8; 1];
        self.stdout.read_exact(&mut ack)?;
        if ack[0] != b'K' {
            return Err(PlatformError::Display(format!(
                "AuraBridge IME unexpected ack: 0x{:02x}",
                ack[0]
            )));
        }
        Ok(())
    }

    /// Drains queued IME events (`IME_TEXT`, `IME_BS`, `IME_KEY`) without racing `'K'` acks.
    pub fn poll_ime_events(&mut self) -> Vec<String> {
        if self.stdin.write_all(b"E").is_err() || self.stdin.flush().is_err() {
            return Vec::new();
        }
        let mut hdr = [0u8; 3];
        if self.stdout.read_exact(&mut hdr).is_err() || hdr[0] != b'E' {
            return Vec::new();
        }
        let count = u16::from_le_bytes([hdr[1], hdr[2]]) as usize;
        let mut out = Vec::with_capacity(count.min(32));
        for _ in 0..count {
            let mut len_buf = [0u8; 2];
            if self.stdout.read_exact(&mut len_buf).is_err() {
                break;
            }
            let len = u16::from_le_bytes(len_buf) as usize;
            let mut buf = vec![0u8; len];
            if len > 0 && self.stdout.read_exact(&mut buf).is_err() {
                break;
            }
            if let Ok(s) = String::from_utf8(buf) {
                out.push(s);
            }
        }
        out
    }

    /// Capture an atomic PNG snapshot of the most recently presented DisplayList from `AuraBridge`.
    pub fn capture_bridge_png(&mut self) -> Result<Vec<u8>, PlatformError> {
        self.stdin.write_all(b"S")?;
        self.stdin.flush()?;
        let mut hdr = [0u8; 5];
        self.stdout.read_exact(&mut hdr)?;
        if hdr[0] != b'S' {
            return Err(PlatformError::Display(format!(
                "AuraBridge screenshot unexpected tag: 0x{:02x}",
                hdr[0]
            )));
        }
        let plen = u32::from_le_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
        if plen > 32 * 1024 * 1024 {
            return Err(PlatformError::Display(format!(
                "AuraBridge screenshot payload too large: {plen}"
            )));
        }
        let mut png = vec![0u8; plen];
        if plen > 0 {
            self.stdout.read_exact(&mut png)?;
        }
        Ok(png)
    }

    /// Stream a compact binary `DisplayList` (~3-10 KB) for 120 Hz GPU execution via Android HWUI.
    pub fn present_display_list(&mut self, dl: &DisplayList) -> Result<(), PlatformError> {
        let bytes = dl.as_bytes();
        let rot_idx: u8 = match self.rotation {
            Rotation::Deg0 => 0,
            Rotation::Deg90 => 1,
            Rotation::Deg180 => 2,
            Rotation::Deg270 => 3,
        };
        let mut hdr = [0u8; 6];
        hdr[0] = b'D';
        hdr[1] = rot_idx;
        hdr[2..6].copy_from_slice(&(bytes.len() as u32).to_le_bytes());
        self.stdin.write_all(&hdr)?;
        self.stdin.write_all(bytes)?;
        self.stdin.flush()?;
        let mut ack = [0u8; 1];
        self.stdout.read_exact(&mut ack)?;
        if ack[0] != b'K' {
            let mut rest = String::new();
            let _ = self.stdout.read_line(&mut rest);
            return Err(PlatformError::Display(format!(
                "AuraBridge error: {}{}",
                ack[0] as char,
                rest.trim()
            )));
        }
        Ok(())
    }

    fn ensure_mmap_fb(&mut self) -> Result<(), PlatformError> {
        if !self.fb_ptr.is_null() {
            return Ok(());
        }
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(BRIDGE_FB_PATH)?;
        file.set_len(self.fb_len as u64)?;
        let ptr = unsafe {
            libc::mmap(
                ptr::null_mut(),
                self.fb_len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                file.as_raw_fd(),
                0,
            )
        };
        if ptr == libc::MAP_FAILED {
            return Err(PlatformError::Io(std::io::Error::last_os_error()));
        }
        self.fb_ptr = ptr as *mut u8;
        Ok(())
    }
}

impl DisplayBackend for AndroidBridgeDisplay {
    fn dimensions(&self) -> (u32, u32) {
        logical_dimensions(self.phys_w, self.phys_h, self.rotation)
    }

    fn present(&mut self, frame: &Pixmap) -> Result<(), PlatformError> {
        self.ensure_mmap_fb()?;
        let dst = unsafe { std::slice::from_raw_parts_mut(self.fb_ptr, self.fb_len) };
        blit_rotated_rgba(
            frame.data(),
            frame.width(),
            frame.height(),
            dst,
            self.phys_w,
            self.phys_h,
            self.rotation,
        );
        self.stdin.write_all(b"F")?;
        self.stdin.flush()?;
        let mut ack = [0u8; 1];
        self.stdout.read_exact(&mut ack)?;
        Ok(())
    }
}

impl Drop for AndroidBridgeDisplay {
    fn drop(&mut self) {
        let _ = self.stdin.write_all(b"Q");
        let _ = self.stdin.flush();
        let deadline = std::time::Instant::now() + std::time::Duration::from_millis(400);
        loop {
            match self.child.try_wait() {
                Ok(Some(_)) => break,
                Ok(None) if std::time::Instant::now() < deadline => {
                    std::thread::sleep(std::time::Duration::from_millis(15));
                }
                _ => {
                    let _ = self.child.kill();
                    let _ = self.child.wait();
                    break;
                }
            }
        }
        if !self.fb_ptr.is_null() {
            unsafe {
                libc::munmap(self.fb_ptr as *mut libc::c_void, self.fb_len);
            }
            self.fb_ptr = ptr::null_mut();
        }
        let _ = fs::remove_file(BRIDGE_FB_PATH);
        let _ = fs::remove_file(BRIDGE_DEX_PATH);
        let _ = fs::remove_dir_all(BRIDGE_FONT_DIR);
    }
}
