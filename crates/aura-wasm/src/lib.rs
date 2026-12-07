//! Pure-Rust WebAssembly backend exposing AURA's live RGBA8888 framebuffer directly to JS Canvas2D.

use std::sync::{Mutex, OnceLock};

use aura_core::{AuraApp, FrameOutcome, InputEvent, KeyCode, PackageKind, ThemeId, WizardManifest};

struct WasmState {
    app: AuraApp,
    rgba_buf: Vec<u8>,
}

static STATE: OnceLock<Mutex<WasmState>> = OnceLock::new();

fn with_state<R>(f: impl FnOnce(&mut WasmState) -> R) -> R {
    let mutex = STATE.get_or_init(|| {
        let mut app = AuraApp::new(WizardManifest::builtin_demo(), 720, 1560);
        app.start_splash();
        let mut st = WasmState {
            app,
            rgba_buf: Vec::new(),
        };
        st.redraw();
        Mutex::new(st)
    });
    let mut guard = mutex.lock().expect("wasm state lock");
    f(&mut guard)
}

impl WasmState {
    fn redraw(&mut self) {
        if let Some(pix) = self.app.render_into_cached() {
            self.rgba_buf.clear();
            self.rgba_buf.extend_from_slice(pix.data());
        }
    }
}

/// Initialize or resize the live WASM framebuffer.
#[unsafe(no_mangle)]
pub extern "C" fn aura_wasm_init(width: u32, height: u32) {
    with_state(|st| {
        st.app.resize(width, height);
        st.app.start_splash();
        st.redraw();
    });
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
        let _ = PackageKind::SystemlessModule;
        st.app.splash = aura_core::SplashState::finished();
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

/// Advance IBM animations & kinetic scroll by `dt_ms`; returns 1 if a redraw occurred.
#[unsafe(no_mangle)]
pub extern "C" fn aura_wasm_tick(dt_ms: u32) -> u32 {
    with_state(|st| {
        if st.app.tick(dt_ms as f32 / 1000.0) {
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
    fn wasm_exports_render_frame() {
        aura_wasm_init(540, 1170);
        assert_eq!(aura_wasm_width(), 540);
        assert_eq!(aura_wasm_height(), 1170);
        assert_eq!(aura_wasm_frame_len(), 540 * 1170 * 4);
    }
}
