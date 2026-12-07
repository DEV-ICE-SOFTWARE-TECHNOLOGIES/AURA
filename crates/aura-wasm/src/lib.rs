//! Pure-Rust WebAssembly backend exposing AURA's live RGBA8888 framebuffer directly to JS Canvas2D.

use std::sync::{Mutex, OnceLock};

use aura_core::{AuraApp, FrameOutcome, InputEvent, WizardManifest};

struct WasmState {
    app: AuraApp,
    rgba_buf: Vec<u8>,
}

static STATE: OnceLock<Mutex<WasmState>> = OnceLock::new();

fn with_state<R>(f: impl FnOnce(&mut WasmState) -> R) -> R {
    let mutex = STATE.get_or_init(|| {
        let app = AuraApp::new(WizardManifest::builtin_demo(), 720, 1560);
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
        st.redraw();
    });
}

/// Inject a pointer tap `(x, y)` in canvas pixel coordinates; returns 1 if a redraw occurred.
#[unsafe(no_mangle)]
pub extern "C" fn aura_wasm_tap(x: i32, y: i32) -> u32 {
    with_state(|st| {
        let outcome = st.app.handle_event(InputEvent::TouchUp { x, y });
        if outcome != FrameOutcome::Idle {
            st.redraw();
            1
        } else {
            0
        }
    })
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
