//! Linux Recovery runtime executor for Wipe, Format Data, Flash ZIP, and FBE Decrypt.
//!
//! Strictly `#![forbid(unsafe_code)]`; delegates low-level mount/pipe primitives to `runtime::sys`.

#![forbid(unsafe_code)]

use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use aura_su::ZeroizingSecret;

use crate::model::{FbeHydrationReport, QuirkProfile};
use crate::ops::{
    ALLOWED_RECOVERY_ZIP_DIRS, FormatDataFsKind, FormatDataPlan, RecoveryOpReport,
    RecoveryZipCandidate, UpdateBinaryEvent, WipePlan, WipeTarget, ZipFlashKind, ZipFlashPlan,
    classify_zip_entries, compute_local_entry_data_offset, filter_factory_reset_entries,
    parse_update_binary_line, parse_zip_central_directory_from_slice, validate_flashable_zip_path,
};
use crate::runtime::sys;
use crate::runtime::vendor_fbe::run_live_vendor_fbe_borrow;

const USERDATA_BLOCK_CANDIDATES: &[&str] = &[
    "/dev/block/bootdevice/by-name/userdata",
    "/dev/block/by-name/userdata",
    "/dev/block/mapper/userdata",
];

const FBE_METADATA_KEY_DIRS: &[&str] = &[
    "/metadata/vold/metadata_encryption/key",
    "/metadata/vold/metadata_encryption",
];

/// Inspects a single `.zip` file on disk using a bounded tail read (never loads multi-GB OTAs into RAM).
pub fn inspect_recovery_zip_file(path: &Path) -> Result<RecoveryZipCandidate, String> {
    let path_str = path.to_string_lossy().into_owned();
    validate_flashable_zip_path(&path_str)?;
    let meta = fs::metadata(path).map_err(|e| format!("stat {}: {e}", path.display()))?;
    let size_bytes = meta.len();
    let filename = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("archive.zip")
        .to_string();

    let mut file = File::open(path).map_err(|e| format!("open {}: {e}", path.display()))?;
    let tail_len = size_bytes.min(512 * 1024) as usize;
    let tail_start = size_bytes - tail_len as u64;
    file.seek(SeekFrom::Start(tail_start))
        .map_err(|e| format!("seek {}: {e}", path.display()))?;
    let mut tail = vec![0u8; tail_len];
    file.read_exact(&mut tail)
        .map_err(|e| format!("read tail {}: {e}", path.display()))?;

    // Locate EOCD in tail to get exact Central Directory offset/size (works even for >4 GiB / large OTAs).
    let entries = parse_zip_central_directory_from_file(&mut file, size_bytes, &tail, tail_start)?;
    let kind = classify_zip_entries(&entries);

    let (payload_bin_offset, payload_bin_size) = if let Some(p_ent) =
        entries.iter().find(|e| e.name == "payload.bin")
    {
        let mut lh = [0u8; 30];
        if file
            .seek(SeekFrom::Start(p_ent.local_header_offset))
            .is_ok()
            && file.read_exact(&mut lh).is_ok()
            && let Ok(data_off) = compute_local_entry_data_offset(p_ent.local_header_offset, &lh)
        {
            (Some(data_off), Some(p_ent.uncompressed_size))
        } else {
            (None, Some(p_ent.uncompressed_size))
        }
    } else {
        (None, None)
    };

    let size_mib = size_bytes as f64 / (1024.0 * 1024.0);
    let summary = format!(
        "{} · {:.1} MiB ({} entries)",
        kind.badge(),
        size_mib,
        entries.len()
    );

    Ok(RecoveryZipCandidate {
        path: path_str,
        filename,
        size_bytes,
        kind,
        payload_bin_offset,
        payload_bin_size,
        summary,
    })
}

fn parse_zip_central_directory_from_file(
    file: &mut File,
    file_size: u64,
    tail: &[u8],
    tail_start: u64,
) -> Result<Vec<crate::ops::ZipCentralEntry>, String> {
    if tail_start == 0 {
        return parse_zip_central_directory_from_slice(tail);
    }
    const EOCD_SIG: [u8; 4] = [0x50, 0x4b, 0x05, 0x06];
    if tail.len() < 22 {
        return Err("ZIP tail too small".into());
    }
    let min_pos = tail.len().saturating_sub(65_557);
    let mut eocd = None;
    for pos in (min_pos..=tail.len() - 22).rev() {
        if tail[pos..pos + 4] == EOCD_SIG {
            eocd = Some(pos);
            break;
        }
    }
    let eocd = eocd.ok_or_else(|| "ZIP EOCD not found".to_string())?;
    let cd_size = u32::from_le_bytes([
        tail[eocd + 12],
        tail[eocd + 13],
        tail[eocd + 14],
        tail[eocd + 15],
    ]) as u64;
    let cd_offset = u32::from_le_bytes([
        tail[eocd + 16],
        tail[eocd + 17],
        tail[eocd + 18],
        tail[eocd + 19],
    ]) as u64;

    if cd_size > 16 * 1024 * 1024 || cd_offset.saturating_add(cd_size) > file_size {
        return Err("ZIP central directory size out of bounds".into());
    }
    let mut synth = vec![0u8; cd_size as usize + 22];
    file.seek(SeekFrom::Start(cd_offset))
        .map_err(|e| format!("seek CD: {e}"))?;
    file.read_exact(&mut synth[..cd_size as usize])
        .map_err(|e| format!("read CD: {e}"))?;
    synth[cd_size as usize..].copy_from_slice(&tail[eocd..eocd + 22]);
    // Rewrite synthetic EOCD cd_offset to 0 so slice parser parses directly.
    synth[cd_size as usize + 16..cd_size as usize + 20].copy_from_slice(&0u32.to_le_bytes());
    parse_zip_central_directory_from_slice(&synth)
}

/// Scans standard Recovery storage directories for flashable `.zip` archives.
pub fn scan_flashable_zips() -> Vec<RecoveryZipCandidate> {
    let mut out = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for dir in ALLOWED_RECOVERY_ZIP_DIRS {
        let Ok(rd) = fs::read_dir(dir) else {
            continue;
        };
        for ent in rd.filter_map(Result::ok) {
            let p = ent.path();
            if !p.is_file() {
                continue;
            }
            let is_zip = p
                .extension()
                .and_then(|s| s.to_str())
                .is_some_and(|ext| ext.eq_ignore_ascii_case("zip"));
            if !is_zip {
                continue;
            }
            let key = p.to_string_lossy().into_owned();
            if !seen.insert(key) {
                continue;
            }
            if let Ok(cand) = inspect_recovery_zip_file(&p)
                && cand.kind != ZipFlashKind::Unknown
            {
                out.push(cand);
            }
        }
    }
    out.sort_by(|a, b| a.filename.cmp(&b.filename));
    out
}

fn remove_dir_contents_preserving(
    root: &Path,
    preserve: &[String],
    log: &mut Vec<String>,
) -> Result<usize, String> {
    if !root.exists() {
        log.push(format!("skip missing {}", root.display()));
        return Ok(0);
    }
    let mut removed = 0usize;
    let rd = fs::read_dir(root).map_err(|e| format!("read_dir {}: {e}", root.display()))?;
    for ent in rd.filter_map(Result::ok) {
        let p = ent.path();
        let p_str = p.to_string_lossy();
        if preserve.iter().any(|keep| p_str.as_ref() == keep.as_str()) {
            log.push(format!("preserve {}", p.display()));
            continue;
        }
        let res = if p.is_dir() && !p.is_symlink() {
            fs::remove_dir_all(&p)
        } else {
            fs::remove_file(&p)
        };
        match res {
            Ok(()) => removed += 1,
            Err(e) => log.push(format!("warn remove {}: {e}", p.display())),
        }
    }
    Ok(removed)
}

/// Executes a validated WipePlan (Cache, Dalvik/ART, Metadata, or TWRP Factory Reset).
pub fn execute_wipe(plan: &WipePlan) -> RecoveryOpReport {
    let mut log = Vec::new();
    let mut total_removed = 0usize;

    if plan.target == WipeTarget::FactoryResetPreserveMedia && !plan.confirmed {
        return RecoveryOpReport {
            operation: format!("wipe:{}", plan.target.slug()),
            ok: false,
            summary: "Factory Reset aborted: confirmation missing.".into(),
            log_lines: log,
        };
    }

    for root_str in &plan.roots {
        let root = Path::new(root_str);
        if plan.target == WipeTarget::FactoryResetPreserveMedia && root_str == "/data" {
            if let Ok(rd) = fs::read_dir(root) {
                let names: Vec<String> = rd
                    .filter_map(Result::ok)
                    .map(|e| e.file_name().to_string_lossy().into_owned())
                    .collect();
                let refs: Vec<&str> = names.iter().map(String::as_str).collect();
                for name in filter_factory_reset_entries(&refs) {
                    let target = root.join(name);
                    let res = if target.is_dir() && !target.is_symlink() {
                        fs::remove_dir_all(&target)
                    } else {
                        fs::remove_file(&target)
                    };
                    match res {
                        Ok(()) => total_removed += 1,
                        Err(e) => log.push(format!("warn {}: {e}", target.display())),
                    }
                }
                log.push("preserved /data/media (internal user storage intact)".into());
            } else {
                log.push("skip /data (not mounted or unreadable)".into());
            }
            continue;
        }

        match remove_dir_contents_preserving(root, &plan.preserve_paths, &mut log) {
            Ok(n) => {
                total_removed += n;
                log.push(format!("wiped {} entries in {}", n, root.display()));
            }
            Err(e) => {
                log.push(format!("error {}: {e}", root.display()));
                return RecoveryOpReport {
                    operation: format!("wipe:{}", plan.target.slug()),
                    ok: false,
                    summary: format!("Wipe {} failed: {e}", plan.target.slug()),
                    log_lines: log,
                };
            }
        }
    }

    RecoveryOpReport {
        operation: format!("wipe:{}", plan.target.slug()),
        ok: true,
        summary: format!(
            "Wipe {} completed ({total_removed} entries removed).",
            plan.target.slug()
        ),
        log_lines: log,
    }
}

/// Executes full Format Data (unmounts `/data`, clears FBE metadata keys, runs `make_f2fs`/`mke2fs`).
pub fn execute_format_data(plan: &FormatDataPlan) -> RecoveryOpReport {
    let mut log = Vec::new();
    if !plan.confirmed {
        return RecoveryOpReport {
            operation: "format_data".into(),
            ok: false,
            summary: "Format Data aborted: double confirmation required.".into(),
            log_lines: log,
        };
    }

    let _ = sys::umount_detach(Path::new("/data"));
    log.push("detached /data mount".into());

    if plan.erase_fbe_metadata_keys {
        for dir in FBE_METADATA_KEY_DIRS {
            let p = Path::new(dir);
            if p.exists() {
                match remove_dir_contents_preserving(p, &[], &mut log) {
                    Ok(n) => log.push(format!("cleared {n} FBE metadata entries in {dir}")),
                    Err(e) => log.push(format!("warn FBE metadata clear {dir}: {e}")),
                }
            }
        }
    }

    let Some(block_dev) = USERDATA_BLOCK_CANDIDATES
        .iter()
        .find(|p| Path::new(p).exists())
        .copied()
    else {
        return RecoveryOpReport {
            operation: "format_data".into(),
            ok: false,
            summary: "Format Data failed: userdata block device not found.".into(),
            log_lines: log,
        };
    };

    let (tool, args): (&str, Vec<&str>) = match plan.fs_kind {
        FormatDataFsKind::F2fs => (
            find_first_bin(&["/system/bin/make_f2fs", "/sbin/make_f2fs", "make_f2fs"])
                .unwrap_or("make_f2fs"),
            vec![
                "-f",
                "-O",
                "extra_attr,inode_checksum,sb_checksum,compression",
                block_dev,
            ],
        ),
        FormatDataFsKind::Ext4 => (
            find_first_bin(&["/system/bin/mke2fs", "/sbin/mke2fs", "mke2fs"]).unwrap_or("mke2fs"),
            vec!["-t", "ext4", "-F", block_dev],
        ),
        FormatDataFsKind::Auto => {
            if let Some(f2fs) =
                find_first_bin(&["/system/bin/make_f2fs", "/sbin/make_f2fs", "make_f2fs"])
            {
                (
                    f2fs,
                    vec![
                        "-f",
                        "-O",
                        "extra_attr,inode_checksum,sb_checksum",
                        block_dev,
                    ],
                )
            } else {
                (
                    find_first_bin(&["/system/bin/mke2fs", "/sbin/mke2fs", "mke2fs"])
                        .unwrap_or("mke2fs"),
                    vec!["-t", "ext4", "-F", block_dev],
                )
            }
        }
    };

    log.push(format!("exec: {tool} {}", args.join(" ")));
    match Command::new(tool).args(&args).output() {
        Ok(out) if out.status.success() => {
            log.push(String::from_utf8_lossy(&out.stdout).trim().to_string());
            RecoveryOpReport {
                operation: "format_data".into(),
                ok: true,
                summary: format!("Formatted {block_dev} cleanly with {tool}."),
                log_lines: log,
            }
        }
        Ok(out) => {
            let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
            log.push(err.clone());
            RecoveryOpReport {
                operation: "format_data".into(),
                ok: false,
                summary: format!("{tool} exited with {:?}: {err}", out.status.code()),
                log_lines: log,
            }
        }
        Err(e) => RecoveryOpReport {
            operation: "format_data".into(),
            ok: false,
            summary: format!("failed to launch {tool}: {e}"),
            log_lines: log,
        },
    }
}

fn find_first_bin(candidates: &[&'static str]) -> Option<&'static str> {
    candidates.iter().copied().find(|p| Path::new(p).is_file())
}

/// Executes a flashable ZIP (A/B OTA via `update_engine_sideload`, Legacy `update-binary`, or AURA package).
pub fn execute_flash_zip(plan: &ZipFlashPlan) -> RecoveryOpReport {
    let mut log = Vec::new();
    if let Err(e) = validate_flashable_zip_path(&plan.zip_path) {
        return RecoveryOpReport {
            operation: "flash_zip".into(),
            ok: false,
            summary: format!("Rejected unsafe ZIP path: {e}"),
            log_lines: log,
        };
    }

    match plan.kind {
        ZipFlashKind::AndroidAbPayload | ZipFlashKind::DiosOtaPackage => {
            flash_ab_payload_zip(plan, &mut log)
        }
        ZipFlashKind::LegacyUpdateBinary => flash_legacy_update_binary_zip(plan, &mut log),
        ZipFlashKind::AuraPackage => {
            let exe = std::env::current_exe()
                .unwrap_or_else(|_| PathBuf::from("/system/bin/aura_recovery"));
            log.push(format!(
                "delegating AURA package flash to {}",
                exe.display()
            ));
            match Command::new(&exe)
                .args(["install", &plan.zip_path])
                .output()
            {
                Ok(out) if out.status.success() => {
                    log.push(String::from_utf8_lossy(&out.stdout).trim().to_string());
                    RecoveryOpReport {
                        operation: "flash_zip".into(),
                        ok: true,
                        summary: format!("Flashed AURA package {}.", plan.zip_path),
                        log_lines: log,
                    }
                }
                Ok(out) => {
                    let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
                    log.push(err.clone());
                    RecoveryOpReport {
                        operation: "flash_zip".into(),
                        ok: false,
                        summary: format!("AURA package install failed: {err}"),
                        log_lines: log,
                    }
                }
                Err(e) => RecoveryOpReport {
                    operation: "flash_zip".into(),
                    ok: false,
                    summary: format!("failed to run AURA installer: {e}"),
                    log_lines: log,
                },
            }
        }
        ZipFlashKind::Unknown => RecoveryOpReport {
            operation: "flash_zip".into(),
            ok: false,
            summary: "Unsupported ZIP format (no payload.bin, aura.toml, or update-binary).".into(),
            log_lines: log,
        },
    }
}

fn flash_ab_payload_zip(plan: &ZipFlashPlan, log: &mut Vec<String>) -> RecoveryOpReport {
    let Some(sideload_bin) = find_first_bin(&[
        "/system/bin/update_engine_sideload",
        "/sbin/update_engine_sideload",
    ]) else {
        return RecoveryOpReport {
            operation: "flash_zip".into(),
            ok: false,
            summary: "update_engine_sideload not present in recovery ramdisk.".into(),
            log_lines: log.clone(),
        };
    };
    let Some(offset) = plan.payload_bin_offset else {
        return RecoveryOpReport {
            operation: "flash_zip".into(),
            ok: false,
            summary: "payload.bin offset unavailable (ZIP must store payload.bin uncompressed)."
                .into(),
            log_lines: log.clone(),
        };
    };

    let props =
        extract_stored_zip_entry_string(Path::new(&plan.zip_path), "payload_properties.txt")
            .unwrap_or_default();
    let mut cmd = Command::new(sideload_bin);
    cmd.arg(format!("--payload=file://{}", plan.zip_path));
    cmd.arg(format!("--offset={offset}"));
    if !props.trim().is_empty() {
        cmd.arg(format!("--headers={}", props.trim()));
    }
    log.push(format!(
        "exec: {sideload_bin} --payload=file://{} --offset={offset}",
        plan.zip_path
    ));
    match cmd.output() {
        Ok(out) if out.status.success() => {
            log.push(String::from_utf8_lossy(&out.stdout).trim().to_string());
            RecoveryOpReport {
                operation: "flash_zip".into(),
                ok: true,
                summary: format!("A/B OTA flashed cleanly from {}.", plan.zip_path),
                log_lines: log.clone(),
            }
        }
        Ok(out) => {
            let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
            log.push(err.clone());
            RecoveryOpReport {
                operation: "flash_zip".into(),
                ok: false,
                summary: format!("update_engine_sideload failed: {err}"),
                log_lines: log.clone(),
            }
        }
        Err(e) => RecoveryOpReport {
            operation: "flash_zip".into(),
            ok: false,
            summary: format!("failed to launch update_engine_sideload: {e}"),
            log_lines: log.clone(),
        },
    }
}

fn flash_legacy_update_binary_zip(plan: &ZipFlashPlan, log: &mut Vec<String>) -> RecoveryOpReport {
    let tmp_dir = Path::new("/tmp/aura_flash");
    let _ = fs::create_dir_all(tmp_dir);
    let bin_path = tmp_dir.join("update-binary");

    let bytes = match extract_zip_entry_bytes(
        Path::new(&plan.zip_path),
        "META-INF/com/google/android/update-binary",
    ) {
        Ok(b) => b,
        Err(e) => {
            return RecoveryOpReport {
                operation: "flash_zip".into(),
                ok: false,
                summary: format!("Failed extracting update-binary: {e}"),
                log_lines: log.clone(),
            };
        }
    };
    if let Err(e) = fs::write(&bin_path, &bytes) {
        return RecoveryOpReport {
            operation: "flash_zip".into(),
            ok: false,
            summary: format!("Failed writing update-binary: {e}"),
            log_lines: log.clone(),
        };
    }
    let _ = fs::set_permissions(&bin_path, fs::Permissions::from_mode(0o755));

    let Ok((pipe_r, pipe_w)) = sys::create_cloexec_pipe() else {
        return RecoveryOpReport {
            operation: "flash_zip".into(),
            ok: false,
            summary: "Failed creating OUTFD pipe for update-binary.".into(),
            log_lines: log.clone(),
        };
    };

    // Pass OUTFD as stdout (fd 1) via standard child stdio inheritance so no unsafe pre_exec is needed.
    let mut cmd = Command::new(&bin_path);
    cmd.args(["3", "1", &plan.zip_path]);
    cmd.stdout(std::process::Stdio::from(pipe_w));
    let Ok(mut child) = cmd.spawn() else {
        return RecoveryOpReport {
            operation: "flash_zip".into(),
            ok: false,
            summary: "Failed spawning update-binary.".into(),
            log_lines: log.clone(),
        };
    };
    let reader = BufReader::new(File::from(pipe_r));
    for line in reader.lines().map_while(Result::ok) {
        match parse_update_binary_line(&line) {
            UpdateBinaryEvent::UiPrint(msg) => log.push(msg),
            UpdateBinaryEvent::SetProgress(p) => log.push(format!("progress: {:.0}%", p * 100.0)),
            UpdateBinaryEvent::Progress { fraction, .. } => {
                log.push(format!("progress: {:.0}%", fraction * 100.0))
            }
            UpdateBinaryEvent::Other(other) if !other.is_empty() => log.push(other),
            _ => {}
        }
    }
    let status = child.wait();
    let _ = fs::remove_file(&bin_path);
    match status {
        Ok(st) if st.success() => RecoveryOpReport {
            operation: "flash_zip".into(),
            ok: true,
            summary: format!("Flashed ZIP {} cleanly.", plan.zip_path),
            log_lines: log.clone(),
        },
        Ok(st) => RecoveryOpReport {
            operation: "flash_zip".into(),
            ok: false,
            summary: format!("update-binary exited with code {:?}", st.code()),
            log_lines: log.clone(),
        },
        Err(e) => RecoveryOpReport {
            operation: "flash_zip".into(),
            ok: false,
            summary: format!("wait update-binary failed: {e}"),
            log_lines: log.clone(),
        },
    }
}

fn extract_stored_zip_entry_string(zip_path: &Path, entry_name: &str) -> Result<String, String> {
    let bytes = extract_zip_entry_bytes(zip_path, entry_name)?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

fn extract_zip_entry_bytes(zip_path: &Path, entry_name: &str) -> Result<Vec<u8>, String> {
    let mut file = File::open(zip_path).map_err(|e| format!("open zip: {e}"))?;
    let size_bytes = file.metadata().map_err(|e| format!("stat zip: {e}"))?.len();
    let tail_len = size_bytes.min(512 * 1024) as usize;
    let tail_start = size_bytes - tail_len as u64;
    file.seek(SeekFrom::Start(tail_start))
        .map_err(|e| format!("seek zip: {e}"))?;
    let mut tail = vec![0u8; tail_len];
    file.read_exact(&mut tail)
        .map_err(|e| format!("read tail: {e}"))?;
    let entries = parse_zip_central_directory_from_file(&mut file, size_bytes, &tail, tail_start)?;
    let ent = entries
        .into_iter()
        .find(|e| e.name == entry_name)
        .ok_or_else(|| format!("entry '{entry_name}' not found in ZIP"))?;
    if ent.uncompressed_size > 16 * 1024 * 1024 {
        return Err(format!(
            "entry '{entry_name}' exceeds 16 MiB extraction safety limit"
        ));
    }
    let mut lh = [0u8; 30];
    file.seek(SeekFrom::Start(ent.local_header_offset))
        .map_err(|e| format!("seek local header: {e}"))?;
    file.read_exact(&mut lh)
        .map_err(|e| format!("read local header: {e}"))?;
    let data_off = compute_local_entry_data_offset(ent.local_header_offset, &lh)?;
    file.seek(SeekFrom::Start(data_off))
        .map_err(|e| format!("seek data: {e}"))?;
    let mut raw = vec![0u8; ent.compressed_size as usize];
    file.read_exact(&mut raw)
        .map_err(|e| format!("read entry data: {e}"))?;

    match ent.compression_method {
        0 => Ok(raw),
        8 => {
            let mut dec = flate2::read::DeflateDecoder::new(&raw[..]);
            let mut out = Vec::with_capacity(ent.uncompressed_size as usize);
            dec.read_to_end(&mut out)
                .map_err(|e| format!("deflate decode '{entry_name}': {e}"))?;
            Ok(out)
        }
        other => Err(format!(
            "unsupported ZIP compression method {other} for '{entry_name}'"
        )),
    }
}

/// Attempts Live-Vendor FBE decryption using a user-provided PIN/password inside `ZeroizingSecret`.
pub fn execute_fbe_decrypt(
    quirk: Option<&QuirkProfile>,
    credential: &ZeroizingSecret,
) -> FbeHydrationReport {
    run_live_vendor_fbe_borrow(quirk, Some(credential))
}
