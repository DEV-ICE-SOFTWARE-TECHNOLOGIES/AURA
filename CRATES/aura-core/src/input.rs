/// Normalized hardware key events across Linux evdev, desktop SDL/winit, and WASM.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyCode {
    Up,
    Down,
    Select,
    Back,
    Power,
    VolumeUp,
    VolumeDown,
}

/// Platform-agnostic input event stream consumed by [`crate::AuraApp`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InputEvent {
    TouchDown {
        x: i32,
        y: i32,
    },
    TouchMove {
        x: i32,
        y: i32,
    },
    TouchUp {
        x: i32,
        y: i32,
    },
    KeyPress(KeyCode),
    /// Short `Power + Vol-` chord (< 600 ms): capture native PNG screenshot.
    CaptureScreenshot,
    /// Long `Power + Vol-` hold (>= 5000 ms): hardware kill-switch abort.
    HardwareKillSwitch,
    /// Conscious `Vol+ + Vol-` 1.5s hold (or auto-fallback on touchless Recovery).
    SetKeyNavMode(bool),
    /// Move focused SideNav route while `key_nav_active` is enabled.
    KeyNavMove(i32),
    /// Confirm focused SideNav route while `key_nav_active` is enabled.
    KeyNavConfirm,
    /// Toggle the global IBM Carbon Command Palette (`⌘K` / long-press `AURA`).
    ToggleCommandPalette,
    /// Append a character to the Command Palette query string.
    PaletteChar(char),
    /// Remove the last character from the Command Palette query string.
    PaletteBackspace,
    /// Move Command Palette selection cursor up/down.
    PaletteMove(i32),
    /// Execute the currently selected Command Palette item.
    PaletteConfirm,
}

/// Structured command parsed from the remote input FIFO (`/data/local/tmp/aura_remote_input`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemoteCommand {
    Tap {
        x: i32,
        y: i32,
    },
    Swipe {
        x0: i32,
        y0: i32,
        x1: i32,
        y1: i32,
        duration_ms: u32,
    },
    Key(KeyCode),
}

impl RemoteCommand {
    /// Parse a single ASCII command line:
    /// - `T <x> <y>`
    /// - `S <x0> <y0> <x1> <y1> [duration_ms]`
    /// - `K <linux_keycode>`
    pub fn parse_line(line: &str) -> Option<Self> {
        let mut parts = line.split_whitespace();
        let tag = parts.next()?;
        match tag {
            "T" => {
                let x = parts.next()?.parse().ok()?;
                let y = parts.next()?.parse().ok()?;
                Some(Self::Tap { x, y })
            }
            "S" => {
                let x0 = parts.next()?.parse().ok()?;
                let y0 = parts.next()?.parse().ok()?;
                let x1 = parts.next()?.parse().ok()?;
                let y1 = parts.next()?.parse().ok()?;
                let duration_ms = parts
                    .next()
                    .and_then(|s| s.parse::<u32>().ok())
                    .unwrap_or(160)
                    .clamp(50, 1000);
                Some(Self::Swipe {
                    x0,
                    y0,
                    x1,
                    y1,
                    duration_ms,
                })
            }
            "K" => {
                let code: u16 = parts.next()?.parse().ok()?;
                let key = match code {
                    115 => KeyCode::VolumeUp,
                    114 => KeyCode::VolumeDown,
                    116 => KeyCode::Power,
                    158 | 14 => KeyCode::Back,
                    28 | 102 => KeyCode::Select,
                    _ => return None,
                };
                Some(Self::Key(key))
            }
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_remote_fifo_protocol() {
        assert_eq!(
            RemoteCommand::parse_line("T 720 1560"),
            Some(RemoteCommand::Tap { x: 720, y: 1560 })
        );
        assert_eq!(
            RemoteCommand::parse_line("S 720 2000 720 800 180"),
            Some(RemoteCommand::Swipe {
                x0: 720,
                y0: 2000,
                x1: 720,
                y1: 800,
                duration_ms: 180,
            })
        );
        assert_eq!(
            RemoteCommand::parse_line("K 158"),
            Some(RemoteCommand::Key(KeyCode::Back))
        );
        assert_eq!(RemoteCommand::parse_line("INVALID"), None);
    }
}
