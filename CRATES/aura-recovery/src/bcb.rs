//! Bootloader Control Block (BCB) inspection and safe auto-clearing for `/dev/block/by-name/misc`.
//!
//! Only the first 2048-byte `bootloader_message` header is cleared, and only when
//! `command[0..32]` starts with `boot-recovery`, `boot-fastboot`, or `bootonce-bootloader`.
//! All bytes at offset >= 2048 are preserved untouched.

#![forbid(unsafe_code)]

use std::fs::OpenOptions;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::Path;

/// Standard Android `bootloader_message` header length in bytes.
pub const BCB_HEADER_SIZE: usize = 2048;

/// Length of the `command` field at offset 0 of `bootloader_message`.
pub const BCB_COMMAND_SIZE: usize = 32;

/// Well-known Android `misc` block device paths.
pub const MISC_PARTITION_CANDIDATES: &[&str] = &[
    "/dev/block/by-name/misc",
    "/dev/block/bootdevice/by-name/misc",
];

const CLEARABLE_COMMANDS: &[&str] = &["boot-recovery", "boot-fastboot", "bootonce-bootloader"];

/// Result of attempting to clear the BCB header on a `misc` partition or file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BcbClearOutcome {
    Cleared { command: String },
    Unchanged,
    NotFound,
}

/// Checks whether `header[0..32]` (up to the first NUL byte) begins with a clearable
/// bootloader command (`boot-recovery`, `boot-fastboot`, or `bootonce-bootloader`).
pub fn detect_clearable_bcb_command(header: &[u8]) -> Option<String> {
    let end = header.len().min(BCB_COMMAND_SIZE);
    let field = &header[..end];
    let nul_pos = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    let cmd = std::str::from_utf8(&field[..nul_pos]).ok()?.trim();
    if CLEARABLE_COMMANDS.iter().any(|p| cmd.starts_with(p)) {
        Some(cmd.to_string())
    } else {
        None
    }
}

/// Safely zeroes the first 2048 bytes of `path` (with `sync_all`) if and only if
/// its `bootloader_message.command` matches a clearable recovery/fastboot/bootonce flag.
/// Bytes at offset >= 2048 are never modified.
pub fn clear_bcb_in_file(path: &Path) -> io::Result<BcbClearOutcome> {
    let mut file = OpenOptions::new().read(true).write(true).open(path)?;
    let mut header = [0u8; BCB_HEADER_SIZE];
    let mut read_total = 0usize;
    while read_total < BCB_HEADER_SIZE {
        let n = file.read(&mut header[read_total..])?;
        if n == 0 {
            break;
        }
        read_total += n;
    }
    let Some(command) = detect_clearable_bcb_command(&header[..read_total]) else {
        return Ok(BcbClearOutcome::Unchanged);
    };

    let zeroes = [0u8; BCB_HEADER_SIZE];
    file.seek(SeekFrom::Start(0))?;
    file.write_all(&zeroes)?;
    file.sync_all()?;
    Ok(BcbClearOutcome::Cleared { command })
}

/// Clears a pending recovery/fastboot/bootonce BCB command from the first existing
/// partition in [`MISC_PARTITION_CANDIDATES`].
pub fn clear_misc_bcb() -> io::Result<BcbClearOutcome> {
    for candidate in MISC_PARTITION_CANDIDATES {
        let path = Path::new(candidate);
        if path.exists() {
            return clear_bcb_in_file(path);
        }
    }
    Ok(BcbClearOutcome::NotFound)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn make_temp_misc(label: &str, cmd: &[u8]) -> (std::path::PathBuf, Vec<u8>) {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "aura_bcb_test_{label}_{}_{nanos}.bin",
            std::process::id()
        ));
        let mut data = vec![0xA5u8; 4096];
        data[..BCB_HEADER_SIZE].fill(0);
        let n = cmd.len().min(BCB_COMMAND_SIZE);
        data[..n].copy_from_slice(&cmd[..n]);
        // Non-zero recovery args inside the 2048-byte BCB header should also be cleared.
        data[64..80].copy_from_slice(b"--wipe_cache_xxx");
        // Distinct sentinel bytes at offset >= 2048 MUST remain bit-identical.
        for (i, b) in data[BCB_HEADER_SIZE..].iter_mut().enumerate() {
            *b = ((i * 37 + 11) & 0xFF) as u8;
        }
        fs::write(&path, &data).unwrap();
        (path, data)
    }

    #[test]
    fn clears_recovery_fastboot_and_bootonce_while_preserving_tail() {
        for (label, cmd, expected) in [
            ("rec", b"boot-recovery\0".as_slice(), "boot-recovery"),
            ("fb", b"boot-fastboot\0".as_slice(), "boot-fastboot"),
            (
                "once",
                b"bootonce-bootloader\0".as_slice(),
                "bootonce-bootloader",
            ),
        ] {
            let (path, original) = make_temp_misc(label, cmd);
            let outcome = clear_bcb_in_file(&path).expect("clear bcb");
            assert_eq!(
                outcome,
                BcbClearOutcome::Cleared {
                    command: expected.to_string()
                }
            );
            let after = fs::read(&path).unwrap();
            assert_eq!(after.len(), original.len());
            assert!(
                after[..BCB_HEADER_SIZE].iter().all(|&b| b == 0),
                "first 2048 bytes must be zeroed for {label}"
            );
            assert_eq!(
                &after[BCB_HEADER_SIZE..],
                &original[BCB_HEADER_SIZE..],
                "bytes >= 2048 must remain bit-identical for {label}"
            );
            let _ = fs::remove_file(&path);
        }
    }

    #[test]
    fn leaves_empty_and_unrelated_commands_untouched() {
        for (label, cmd) in [
            ("empty", b"".as_slice()),
            ("custom", b"custom-vendor-flag\0".as_slice()),
        ] {
            let (path, original) = make_temp_misc(label, cmd);
            let outcome = clear_bcb_in_file(&path).expect("inspect bcb");
            assert_eq!(outcome, BcbClearOutcome::Unchanged);
            let after = fs::read(&path).unwrap();
            assert_eq!(after, original);
            let _ = fs::remove_file(&path);
        }
    }
}
