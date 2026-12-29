//! AURA Platform Abstraction — Clean trait boundaries for Recovery, Android 10-17, Desktop, and WASM.

#[cfg(target_os = "linux")]
pub mod aera_audio;
#[cfg(target_os = "linux")]
pub mod android_bridge;
pub mod desk_daemon;
pub mod device_quirks;
pub mod dios_hw;
pub mod doctor;
pub mod ghost_probe;
pub mod headless;
pub mod key_arbitrator;
#[cfg(target_os = "linux")]
pub mod linux_alsa;
#[cfg(target_os = "linux")]
pub mod linux_drm;
#[cfg(target_os = "linux")]
pub mod linux_evdev;
#[cfg(target_os = "linux")]
pub mod linux_haptics;
#[cfg(target_os = "linux")]
pub mod linux_recovery;
pub mod render_simd;
pub mod rescue_stream;
pub mod rotation;
pub mod screenshot;
pub mod seamless;
pub mod sentinel_hw;
pub mod telemetry;

use aura_core::InputEvent;
use thiserror::Error;
use tiny_skia::Pixmap;

#[derive(Debug, Error)]
pub enum PlatformError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("PNG encoding error: {0}")]
    Png(#[from] png::EncodingError),
    #[error("display backend error: {0}")]
    Display(String),
}

/// Abstract display surface that presents rendered RGBA8888 frames.
pub trait DisplayBackend {
    fn dimensions(&self) -> (u32, u32);
    fn present(&mut self, frame: &Pixmap) -> Result<(), PlatformError>;
}

/// Abstract input stream (evdev, Android SurfaceView, SDL/winit, WASM pointer, or remote FIFO).
pub trait InputBackend {
    fn poll_event(&mut self) -> Option<InputEvent>;
}

/// Runtime execution context detected on target hardware.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuntimeMode {
    Headless,
    AndroidRecovery,
    AndroidBootedRoot,
    DesktopSimulator,
    WebAssembly,
}
