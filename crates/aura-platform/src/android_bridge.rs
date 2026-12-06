//! Android 10-17 live SurfaceControl display backend via embedded `AuraBridge.dex`.

use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::io::AsRawFd;
use std::path::Path;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::ptr;

use aura_core::Rotation;
use tiny_skia::Pixmap;

use crate::rotation::{blit_rotated_rgba, logical_dimensions};
use crate::{DisplayBackend, PlatformError};

include!(concat!(env!("OUT_DIR"), "/embedded_dex.rs"));

const BRIDGE_DEX_PATH: &str = "/data/local/tmp/aura_bridge.dex";
const BRIDGE_FB_PATH: &str = "/data/local/tmp/aura_fb.raw";

/// Live Android SurfaceControl display backed by a shared `mmap` RGBA8888 framebuffer.
pub struct AndroidBridgeDisplay {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    fb_ptr: *mut u8,
    fb_len: usize,
    phys_w: u32,
    phys_h: u32,
    refresh_hz: u32,
    rotation: Rotation,
}

impl AndroidBridgeDisplay {
    pub fn start(external_dex: Option<&Path>) -> Result<Self, PlatformError> {
        let dex_path = if let Some(p) = external_dex {
            p.to_string_lossy().to_string()
        } else {
            if AURA_BRIDGE_DEX.is_empty() {
                return Err(PlatformError::Display(
                    "AuraBridge DEX not embedded in this build (pass --bridge-dex or use CI Android build)".into(),
                ));
            }
            fs::write(BRIDGE_DEX_PATH, AURA_BRIDGE_DEX)?;
            let _ = fs::set_permissions(BRIDGE_DEX_PATH, fs::Permissions::from_mode(0o644));
            BRIDGE_DEX_PATH.to_string()
        };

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
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()?;

        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| PlatformError::Display("failed to open bridge stdin".into()))?;
        let stdout_raw = child
            .stdout
            .take()
            .ok_or_else(|| PlatformError::Display("failed to open bridge stdout".into()))?;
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

        let fb_len = (phys_w as usize) * (phys_h as usize) * 4;
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(BRIDGE_FB_PATH)?;
        let ptr = unsafe {
            libc::mmap(
                ptr::null_mut(),
                fb_len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                file.as_raw_fd(),
                0,
            )
        };
        if ptr == libc::MAP_FAILED {
            let _ = child.kill();
            return Err(PlatformError::Io(std::io::Error::last_os_error()));
        }

        Ok(Self {
            child,
            stdin,
            stdout,
            fb_ptr: ptr as *mut u8,
            fb_len,
            phys_w,
            phys_h,
            refresh_hz,
            rotation: Rotation::Deg0,
        })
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

    pub fn poke_wake(&mut self) {
        let _ = self.stdin.write_all(b"W");
        let _ = self.stdin.flush();
    }
}

impl DisplayBackend for AndroidBridgeDisplay {
    fn dimensions(&self) -> (u32, u32) {
        logical_dimensions(self.phys_w, self.phys_h, self.rotation)
    }

    fn present(&mut self, frame: &Pixmap) -> Result<(), PlatformError> {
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
        let _ = self.child.wait();
        if !self.fb_ptr.is_null() {
            unsafe {
                libc::munmap(self.fb_ptr as *mut libc::c_void, self.fb_len);
            }
            self.fb_ptr = ptr::null_mut();
        }
        let _ = fs::remove_file(BRIDGE_FB_PATH);
        let _ = fs::remove_file(BRIDGE_DEX_PATH);
    }
}
