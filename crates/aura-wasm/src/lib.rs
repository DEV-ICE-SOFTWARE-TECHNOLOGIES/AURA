//! Pure-Rust WebAssembly backend exposing AURA's live RGBA8888 framebuffer directly to JS Canvas2D.

use std::collections::VecDeque;
use std::sync::{Mutex, OnceLock};

use aura_core::{AuraApp, FrameOutcome, InputEvent, KeyCode, ThemeId, WizardManifest};

struct WasmState {
    app: AuraApp,
    rgba_buf: Vec<u8>,
    sound_queue: VecDeque<u8>,
    last_err: String,
}

static STATE: OnceLock<Mutex<WasmState>> = OnceLock::new();

fn with_state<R>(f: impl FnOnce(&mut WasmState) -> R) -> R {
    let mutex = STATE.get_or_init(|| {
        let mut app = AuraApp::new(WizardManifest::builtin_demo(), 720, 1560);
        app.start_splash();
        let mut st = WasmState {
            app,
            rgba_buf: Vec::new(),
            sound_queue: VecDeque::new(),
            last_err: String::new(),
        };
        st.drain_sounds();
        st.redraw();
        Mutex::new(st)
    });
    let mut guard = mutex.lock().expect("wasm state lock");
    f(&mut guard)
}

impl WasmState {
    fn drain_sounds(&mut self) {
        for cue in self.app.take_pending_sounds() {
            if self.sound_queue.len() >= 16 {
                self.sound_queue.pop_front();
            }
            self.sound_queue.push_back(cue.id());
        }
    }

    fn redraw(&mut self) {
        self.drain_sounds();
        if let Some(pix) = self.app.render_into_cached() {
            self.rgba_buf.clear();
            self.rgba_buf.extend_from_slice(pix.data());
        }
    }
}

/// Allocate `len` bytes in WASM linear memory for passing UTF-8 manifests from JS.
#[unsafe(no_mangle)]
pub extern "C" fn aura_wasm_alloc(len: usize) -> *mut u8 {
    let mut buf = Vec::<u8>::with_capacity(len.max(1));
    let ptr = buf.as_mut_ptr();
    std::mem::forget(buf);
    ptr
}

/// Free a buffer previously returned by `aura_wasm_alloc`.
///
/// # Safety
/// `ptr` must have been allocated by `aura_wasm_alloc(len)` and not freed previously.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn aura_wasm_dealloc(ptr: *mut u8, len: usize) {
    if !ptr.is_null() && len > 0 {
        // SAFETY: Caller guarantees `ptr` came from `aura_wasm_alloc(len)`.
        unsafe {
            let _ = Vec::from_raw_parts(ptr, 0, len.max(1));
        }
    }
}

/// Initialize or resize the live WASM framebuffer.
#[unsafe(no_mangle)]
pub extern "C" fn aura_wasm_init(width: u32, height: u32) {
    with_state(|st| {
        st.app.installer = None;
        st.app.resize(width, height);
        st.app.start_splash();
        st.redraw();
    });
}

/// Parse a UTF-8 `aura-manifest.toml` or `aura-manifest.json` buffer and open it in the 4-Step Wizard.
/// Returns `0` on success, `-1` on validation/parse error (read `aura_wasm_last_err_*`).
///
/// # Safety
/// `ptr` must point to `len` valid UTF-8/byte elements in WASM linear memory.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn aura_wasm_load_manifest(ptr: *const u8, len: usize) -> i32 {
    if ptr.is_null() || len == 0 {
        with_state(|st| st.last_err = "Empty manifest input".into());
        return -1;
    }
    // SAFETY: Caller guarantees `ptr..ptr+len` is valid inside WASM linear memory.
    let slice = unsafe { std::slice::from_raw_parts(ptr, len) };
    let Ok(text) = std::str::from_utf8(slice) else {
        with_state(|st| st.last_err = "Manifest must be valid UTF-8".into());
        return -1;
    };
    let trimmed = text.trim_start();
    let parsed = if trimmed.starts_with('{') {
        WizardManifest::from_json(text)
    } else {
        WizardManifest::from_toml(text)
    };
    match parsed {
        Ok(manifest) => {
            with_state(|st| {
                st.last_err.clear();
                st.app.splash = aura_core::SplashState::finished();
                st.app.screensaver_active = false;
                st.app.kinetic.showcase_fullscreen = false;
                st.app.set_theme_animated(manifest.default_theme);
                st.app.open_installer_session(manifest, None, None);
                st.redraw();
            });
            0
        }
        Err(e) => {
            with_state(|st| st.last_err = e.to_string());
            -1
        }
    }
}

/// Pointer to the UTF-8 error string from the last failed `aura_wasm_load_manifest`.
#[unsafe(no_mangle)]
pub extern "C" fn aura_wasm_last_err_ptr() -> *const u8 {
    with_state(|st| st.last_err.as_ptr())
}

/// Byte length of the UTF-8 error string from the last failed `aura_wasm_load_manifest`.
#[unsafe(no_mangle)]
pub extern "C" fn aura_wasm_last_err_len() -> usize {
    with_state(|st| st.last_err.len())
}

/// Inject a pointer event (`kind`: 1 = down, 2 = move, 0 = up); returns 1 if a redraw occurred.
#[unsafe(no_mangle)]
pub extern "C" fn aura_wasm_pointer(x: i32, y: i32, kind: u32) -> u32 {
    with_state(|st| {
        let ev = match kind {
            1 => InputEvent::TouchDown { x, y },
            2 => InputEvent::TouchMove { x, y },
            _ => InputEvent::TouchUp { x, y },
        };
        let outcome = st.app.handle_event(ev);
        st.drain_sounds();
        if outcome != FrameOutcome::Idle {
            st.redraw();
            1
        } else {
            0
        }
    })
}

/// Inject a pointer tap `(x, y)` in canvas pixel coordinates; returns 1 if a redraw occurred.
#[unsafe(no_mangle)]
pub extern "C" fn aura_wasm_tap(x: i32, y: i32) -> u32 {
    aura_wasm_pointer(x, y, 0)
}

/// Scroll the active view vertically by `dy` pixels (positive drags content down); returns 1 if redrawn.
#[unsafe(no_mangle)]
pub extern "C" fn aura_wasm_scroll(dy: i32) -> u32 {
    with_state(|st| {
        if st.app.splash.active || st.app.exit_confirm_open || st.app.screensaver_active {
            return 0;
        }
        st.app.idle_seconds = 0.0;
        st.app.scroll.drag_by(dy as f32);
        st.redraw();
        1
    })
}

/// Inject a Linux hardware keycode (`116` Power, `115` Vol+, `114` Vol-, `158` Back).
#[unsafe(no_mangle)]
pub extern "C" fn aura_wasm_key(linux_code: u32) -> u32 {
    with_state(|st| {
        let key = match linux_code {
            116 => KeyCode::Power,
            115 => KeyCode::VolumeUp,
            114 => KeyCode::VolumeDown,
            158 | 14 => KeyCode::Back,
            _ => return 0,
        };
        let outcome = st.app.handle_event(InputEvent::KeyPress(key));
        st.drain_sounds();
        if outcome != FrameOutcome::Idle {
            st.redraw();
            1
        } else {
            0
        }
    })
}

/// Switch official IBM Carbon theme (`0` Gray100, `1` Gray90, `2` Gray10, `3` White).
#[unsafe(no_mangle)]
pub extern "C" fn aura_wasm_set_theme(idx: u32) {
    with_state(|st| {
        let theme = ThemeId::ALL[(idx as usize) % ThemeId::ALL.len()];
        st.app.set_theme_animated(theme);
        st.redraw();
    });
}

/// Open one of AURA's built-in 4-step Installer Wizard templates (`0` Module, `1` Mod, `2` ROM).
#[unsafe(no_mangle)]
pub extern "C" fn aura_wasm_open_template(kind: u32) {
    with_state(|st| {
        let manifest = match kind {
            1 => WizardManifest::template_system_mod(),
            2 => WizardManifest::template_custom_rom(),
            _ => WizardManifest::template_systemless_module(),
        };
        st.app.splash = aura_core::SplashState::finished();
        st.app.screensaver_active = false;
        st.app.kinetic.showcase_fullscreen = false;
        st.app.open_installer_session(manifest, None, None);
        st.redraw();
    });
}

/// Replay the playful IBM 8-Bar + AURA launch splashscreen.
#[unsafe(no_mangle)]
pub extern "C" fn aura_wasm_replay_splash() {
    with_state(|st| {
        st.app.start_splash();
        st.redraw();
    });
}

/// Pop the next queued IBM Sonic Brand `SoundCue` ID (`0..=9`), or `-1` when the queue is empty.
#[unsafe(no_mangle)]
pub extern "C" fn aura_wasm_pop_sound() -> i32 {
    with_state(|st| {
        st.drain_sounds();
        st.sound_queue.pop_front().map_or(-1, i32::from)
    })
}

/// Advance IBM animations & kinetic scroll by `dt_ms`; returns 1 if a redraw occurred.
#[unsafe(no_mangle)]
pub extern "C" fn aura_wasm_tick(dt_ms: u32) -> u32 {
    with_state(|st| {
        let changed = st.app.tick(dt_ms as f32 / 1000.0);
        st.drain_sounds();
        if changed {
            st.redraw();
            1
        } else {
            0
        }
    })
}

/// Pointer to the premultiplied RGBA8888 framebuffer in WASM linear memory.
#[unsafe(no_mangle)]
pub extern "C" fn aura_wasm_frame_ptr() -> *const u8 {
    with_state(|st| st.rgba_buf.as_ptr())
}

/// Byte length of the RGBA8888 framebuffer (`width * height * 4`).
#[unsafe(no_mangle)]
pub extern "C" fn aura_wasm_frame_len() -> usize {
    with_state(|st| st.rgba_buf.len())
}

#[unsafe(no_mangle)]
pub extern "C" fn aura_wasm_width() -> u32 {
    with_state(|st| st.app.metrics.width)
}

#[unsafe(no_mangle)]
pub extern "C" fn aura_wasm_height() -> u32 {
    with_state(|st| st.app.metrics.height)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wasm_exports_render_frame_and_load_manifest() {
        aura_wasm_init(540, 1170);
        assert_eq!(aura_wasm_width(), 540);
        assert_eq!(aura_wasm_height(), 1170);
        assert_eq!(aura_wasm_frame_len(), 540 * 1170 * 4);
        assert_ne!(aura_wasm_pop_sound(), -1);

        let toml = br#"
schema_version = 2
id = "dev.ice.aura.test"
name = "Test Module"
version = "1.0.0"
default_theme = "g90"

[[pages]]
id = "opts"
kind = "checklist"
title = "Options"
"#;
        // SAFETY: `toml` points to a valid byte slice of length `toml.len()`.
        let rc = unsafe { aura_wasm_load_manifest(toml.as_ptr(), toml.len()) };
        assert_eq!(rc, 0);
        assert_eq!(aura_wasm_scroll(-120), 1);

        let bad = b"not valid toml = =";
        // SAFETY: `bad` points to a valid byte slice of length `bad.len()`.
        assert_eq!(
            unsafe { aura_wasm_load_manifest(bad.as_ptr(), bad.len()) },
            -1
        );
        assert!(aura_wasm_last_err_len() > 0);
    }
}
