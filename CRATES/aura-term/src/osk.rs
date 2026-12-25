//! Pure-Rust IBM Carbon On-Screen Keyboard (QWERTY / QWERTZ / Programmer) & Extra-Keys strip.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OskLayout {
    Qwerty,
    #[default]
    Qwertz,
    Programmer,
}

pub const EXTRA_KEYS: &[&str] = &["ESC", "TAB", "CTRL", "ALT", "←", "↓", "↑", "→", "|", "/"];

impl OskLayout {
    pub fn rows(self) -> &'static [&'static [&'static str]] {
        match self {
            Self::Qwerty => &[
                &["q", "w", "e", "r", "t", "y", "u", "i", "o", "p"],
                &["a", "s", "d", "f", "g", "h", "j", "k", "l"],
                &["z", "x", "c", "v", "b", "n", "m", "BS"],
            ],
            Self::Qwertz => &[
                &["q", "w", "e", "r", "t", "z", "u", "i", "o", "p"],
                &["a", "s", "d", "f", "g", "h", "j", "k", "l"],
                &["y", "x", "c", "v", "b", "n", "m", "BS"],
            ],
            Self::Programmer => &[
                &["~", "`", "!", "@", "#", "$", "%", "^", "&", "*"],
                &["(", ")", "{", "}", "[", "]", "<", ">", "=", "+"],
                &["-", "_", "\\", "|", "/", ":", ";", "\"", "'", "BS"],
            ],
        }
    }
}
