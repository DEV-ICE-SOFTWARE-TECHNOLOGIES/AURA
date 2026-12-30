//! Linux / Android Recovery environment probing and remote input FIFO hooks.
//!
//! Hardware framebuffer (`/dev/graphics/fb0`, DRM/KMS) and `evdev` backends plug in here
//! for `aarch64-unknown-linux-musl` and `armv7-unknown-linux-musleabihf` builds.

use std::path::Path;

use crate::RuntimeMode;

/// Detect whether the binary is running inside Custom Recovery or booted Android OS.
pub fn detect_runtime_mode() -> RuntimeMode {
    if Path::new("/sbin/recovery").exists()
        || Path::new("/system/bin/recovery").exists()
        || Path::new("/system/bin/aura_recovery").exists()
    {
        RuntimeMode::AndroidRecovery
    } else if Path::new("/system/bin/app_process64").exists()
        || Path::new("/system/bin/app_process").exists()
    {
        RuntimeMode::AndroidBootedRoot
    } else {
        RuntimeMode::Headless
    }
}

/// Default remote touch FIFO path (`T x y`, `S x0 y0 x1 y1 ms`, `K code`).
pub fn remote_fifo_path() -> &'static str {
    if Path::new("/data/local/tmp").exists() {
        "/data/local/tmp/aura_remote_input"
    } else {
        "/tmp/aura_remote_input"
    }
}
