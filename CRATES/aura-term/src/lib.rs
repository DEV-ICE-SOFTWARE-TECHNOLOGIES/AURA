//! AURA Terminal — OS-free Pure-Rust VT emulator, RLE dirty-row encoder,
//! Zero-Trust privilege profiles, Rich-Blocks, Carbon OSK, and mockable PTY backend.

pub mod layout;
#[cfg(target_os = "linux")]
pub mod linux_pty;
pub mod osk;
pub mod profile;
pub mod pty;
pub mod vt;

pub use layout::{RichBlock, SplitLayout, try_parse_rich_block};
#[cfg(target_os = "linux")]
pub use linux_pty::LinuxPtyBackend;
pub use osk::{EXTRA_KEYS, OskLayout};
pub use profile::{PrivilegeProfile, USB_OTG_TOOLS, build_setns_command};
#[cfg(any(test, target_arch = "wasm32"))]
pub use pty::MockPtyBackend;
pub use pty::{PtyBackend, PtySessionInfo};
pub use vt::{
    DirtyRowDelta, RleRowSpan, TermAttr, TermCell, TermColor, TerminalGrid, xterm_256_to_rgb,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vt_parses_truecolor_ansi_scrollback_and_dirty_rle() {
        let mut g = TerminalGrid::new(32, 3, 10);
        g.feed_str("\x1b[38;2;69;137;255mAURA\x1b[0m\r\n");
        g.feed_str("https://example.com /data/adb\r\n");
        g.feed_str("row3\r\nrow4");
        assert_eq!(g.scrollback_len(), 1);
        assert!(g.row_text(0).contains("example.com"));
        let links = g.detect_links_in_row(0);
        assert_eq!(links, vec!["https://example.com", "/data/adb"]);

        let dirty = g.take_dirty_rle_rows();
        assert!(!dirty.is_empty());
        // Second call has zero dirty rows.
        assert!(g.take_dirty_rle_rows().is_empty());
    }

    #[test]
    fn privilege_profile_setns_and_osk_work() {
        let cmd = build_setns_command(4242, "/system/bin/sh", &["-c", "id"]);
        assert_eq!(
            cmd,
            vec![
                "nsenter",
                "-t",
                "4242",
                "-m",
                "--",
                "/system/bin/sh",
                "-c",
                "id"
            ]
        );
        assert_eq!(OskLayout::Qwertz.rows()[0][5], "z");
        assert_eq!(OskLayout::Qwerty.rows()[0][5], "y");
        assert!(EXTRA_KEYS.contains(&"CTRL"));
    }

    #[test]
    fn rich_block_and_mock_pty_lifecycle() {
        let block = try_parse_rich_block("status", r#"{"active":true,"slot":"_a"}"#).unwrap();
        assert_eq!(block.badge, "JSON BLOCK");
        let mut pty = MockPtyBackend::default();
        pty.spawn("s1", PrivilegeProfile::ContainerUser, 80, 24)
            .unwrap();
        pty.write_input("s1", b"ls\n").unwrap();
        let out = String::from_utf8(pty.read_output("s1").unwrap()).unwrap();
        assert!(out.contains("aura-term"));
        assert_eq!(pty.list().len(), 1);
        pty.kill("s1").unwrap();
        assert!(pty.list().is_empty());
    }
}
