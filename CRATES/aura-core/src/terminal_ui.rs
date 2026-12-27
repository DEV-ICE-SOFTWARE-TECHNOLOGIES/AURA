//! OS-free IBM Carbon UI state model for AURA Terminal (`OP_DRAW_TERMINAL_GRID` `0x0C`).
//!
//! Strictly `#![forbid(unsafe_code)]` and `wasm32-unknown-unknown`-compatible.
//! Initialized empty on native Linux/Android — never shows fake commands or hardcoded output.

#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};

/// Single run-length-encoded text span inside a terminal row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TermSpanUi {
    pub col_start: u16,
    pub fg_rgb: [u8; 3],
    pub bg_rgb: [u8; 3],
    pub bold: bool,
    pub underline: bool,
    pub text: String,
}

/// Snapshot of one visible terminal row received from `aurad`'s live VT100 grid.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TermRowUi {
    pub row: u16,
    pub spans: Vec<TermSpanUi>,
}

/// Live terminal view state stored in `AuraApp`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TerminalUiState {
    pub session_id: String,
    pub active: bool,
    pub alive: bool,
    pub cols: u16,
    pub rows: u16,
    pub profile_label: String,
    pub grid_rows: Vec<TermRowUi>,
    pub cursor_col: u16,
    pub cursor_row: u16,
    pub ctrl_latched: bool,
    pub alt_latched: bool,
    pub ime_open: bool,
    pub last_error: Option<String>,
    pub auto_spawn_requested: bool,
}

impl Default for TerminalUiState {
    fn default() -> Self {
        Self {
            session_id: "main".into(),
            active: false,
            alive: false,
            cols: 60,
            rows: 16,
            profile_label: "RECOVERY / CONTAINER SHELL".into(),
            grid_rows: Vec::new(),
            cursor_col: 0,
            cursor_row: 0,
            ctrl_latched: false,
            alt_latched: false,
            ime_open: false,
            last_error: None,
            auto_spawn_requested: false,
        }
    }
}

impl TerminalUiState {
    /// Applies one-shot `CTRL` / `ALT` latch modifiers to raw bytes sent to the PTY.
    pub fn apply_modifiers(&mut self, raw: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(raw.len() * 2);
        if self.alt_latched {
            out.push(0x1b);
            self.alt_latched = false;
        }
        if self.ctrl_latched && !raw.is_empty() {
            for &b in raw {
                if b.is_ascii_alphabetic() {
                    out.push(b.to_ascii_lowercase() - b'a' + 1);
                } else {
                    out.push(b);
                }
            }
            self.ctrl_latched = false;
        } else {
            out.extend_from_slice(raw);
        }
        out
    }

    /// Demo rows strictly for WASM browser simulator & unit tests.
    #[cfg(any(test, target_arch = "wasm32"))]
    pub fn wasm_demo() -> Self {
        Self {
            session_id: "main".into(),
            active: true,
            alive: true,
            cols: 60,
            rows: 16,
            profile_label: "WASM SIMULATOR · MOCK PTY".into(),
            grid_rows: vec![
                TermRowUi {
                    row: 0,
                    spans: vec![
                        TermSpanUi {
                            col_start: 0,
                            fg_rgb: [51, 177, 255],
                            bg_rgb: [22, 22, 22],
                            bold: true,
                            underline: false,
                            text: "aura@wasm:~$ ".into(),
                        },
                        TermSpanUi {
                            col_start: 13,
                            fg_rgb: [66, 190, 101],
                            bg_rgb: [22, 22, 22],
                            bold: false,
                            underline: false,
                            text: "id".into(),
                        },
                    ],
                },
                TermRowUi {
                    row: 1,
                    spans: vec![TermSpanUi {
                        col_start: 0,
                        fg_rgb: [198, 198, 198],
                        bg_rgb: [22, 22, 22],
                        bold: false,
                        underline: false,
                        text: "uid=0(root) gid=0(root) [mock simulator]".into(),
                    }],
                },
            ],
            cursor_col: 0,
            cursor_row: 2,
            ctrl_latched: false,
            alt_latched: false,
            ime_open: false,
            last_error: None,
            auto_spawn_requested: true,
        }
    }
}

/// Maps an extra-key button label to its ANSI/VT byte sequence.
pub fn extra_key_bytes(label: &str) -> &'static [u8] {
    match label {
        "ESC" => b"\x1b",
        "TAB" => b"\t",
        "←" => b"\x1b[D",
        "↓" => b"\x1b[B",
        "↑" => b"\x1b[A",
        "→" => b"\x1b[C",
        "|" => b"|",
        "/" => b"/",
        "↵" => b"\r",
        _ => b"",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_terminal_is_empty_and_modifiers_work() {
        let mut st = TerminalUiState::default();
        assert!(!st.active);
        assert!(st.grid_rows.is_empty());

        st.ctrl_latched = true;
        assert_eq!(st.apply_modifiers(b"c"), vec![3u8]);
        assert!(!st.ctrl_latched);

        st.alt_latched = true;
        assert_eq!(st.apply_modifiers(b"x"), vec![0x1bu8, b'x']);
        assert!(!st.alt_latched);
        assert_eq!(extra_key_bytes("↑"), b"\x1b[A");
    }
}
