//! OS-free Pure-Rust AURA GApps Anti-Bootloop Gates (`#![forbid(unsafe_code)]`, `wasm32`-ready).
//!
//! Validates extracted/staged APKs, native AArch64 libraries, `uses-library` declarations,
//! and slices `privapp-permissions` XML files to prevent `SystemConfig` / linker bootloops
//! before deploying GApps or MicroG packages.

#![forbid(unsafe_code)]

const ZIP_LOCAL_SIG: &[u8; 4] = b"PK\x03\x04";
const ZIP_CD_SIG: &[u8; 4] = b"PK\x01\x02";
const ELF_MAGIC: &[u8; 4] = b"\x7fELF";
const ELFCLASS64: u8 = 2;
const ELFDATA2LSB: u8 = 1;
const EM_AARCH64: u16 = 183;
const PT_DYNAMIC: u32 = 2;
const PT_LOAD: u32 = 1;
const DT_NULL: u64 = 0;
const DT_NEEDED: u64 = 1;
const DT_STRTAB: u64 = 5;

/// Verifies that an APK (ZIP) contains at least one `classes*.dex` entry (rejecting broken
/// odex-only or stripped APKs before flashing).
pub fn verify_apk_has_classes_dex(apk_bytes: &[u8]) -> Result<bool, String> {
    if apk_bytes.len() < 30 {
        return Err("APK buffer too small".into());
    }
    if !apk_bytes.starts_with(ZIP_LOCAL_SIG) {
        return Err("APK does not start with ZIP local header magic".into());
    }
    let mut pos = 0usize;
    while pos + 46 <= apk_bytes.len() {
        if &apk_bytes[pos..pos + 4] == ZIP_CD_SIG {
            let name_len = u16::from_le_bytes([apk_bytes[pos + 28], apk_bytes[pos + 29]]) as usize;
            let extra_len = u16::from_le_bytes([apk_bytes[pos + 30], apk_bytes[pos + 31]]) as usize;
            let comment_len =
                u16::from_le_bytes([apk_bytes[pos + 32], apk_bytes[pos + 33]]) as usize;
            let start = pos + 46;
            let Some(end) = start.checked_add(name_len) else {
                break;
            };
            if end > apk_bytes.len() {
                break;
            }
            let name = String::from_utf8_lossy(&apk_bytes[start..end]);
            if is_classes_dex_name(&name) {
                return Ok(true);
            }
            pos = end.saturating_add(extra_len).saturating_add(comment_len);
        } else {
            pos += 1;
        }
    }
    // Fallback scan across local file headers in case CD was trimmed in partial range preview.
    let mut lpos = 0usize;
    while lpos + 30 <= apk_bytes.len() {
        if &apk_bytes[lpos..lpos + 4] == ZIP_LOCAL_SIG {
            let name_len =
                u16::from_le_bytes([apk_bytes[lpos + 26], apk_bytes[lpos + 27]]) as usize;
            let extra_len =
                u16::from_le_bytes([apk_bytes[lpos + 28], apk_bytes[lpos + 29]]) as usize;
            let comp_size =
                u32::from_le_bytes(apk_bytes[lpos + 18..lpos + 22].try_into().unwrap_or([0; 4]))
                    as usize;
            let start = lpos + 30;
            let Some(end) = start.checked_add(name_len) else {
                break;
            };
            if end > apk_bytes.len() {
                break;
            }
            let name = String::from_utf8_lossy(&apk_bytes[start..end]);
            if is_classes_dex_name(&name) {
                return Ok(true);
            }
            lpos = end
                .saturating_add(extra_len)
                .saturating_add(comp_size)
                .max(lpos + 4);
        } else {
            lpos += 1;
        }
    }
    Ok(false)
}

fn is_classes_dex_name(name: &str) -> bool {
    name == "classes.dex"
        || (name.starts_with("classes")
            && name.ends_with(".dex")
            && name["classes".len()..name.len() - ".dex".len()]
                .bytes()
                .all(|b| b.is_ascii_digit()))
}

fn read_u16(b: &[u8], off: usize) -> Option<u16> {
    let s = b.get(off..off + 2)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}

fn read_u32(b: &[u8], off: usize) -> Option<u32> {
    let s = b.get(off..off + 4)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn read_u64(b: &[u8], off: usize) -> Option<u64> {
    let s = b.get(off..off + 8)?;
    Some(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

/// Validates an ELF64 little-endian AArch64 shared library and returns any `DT_NEEDED` library
/// names missing from `available_libs`.
pub fn verify_elf64_dt_needed(
    elf_bytes: &[u8],
    available_libs: &[&str],
) -> Result<Vec<String>, String> {
    if elf_bytes.len() < 64 || &elf_bytes[..4] != ELF_MAGIC {
        return Err("invalid ELF magic or truncated header".into());
    }
    if elf_bytes[4] != ELFCLASS64 || elf_bytes[5] != ELFDATA2LSB {
        return Err("expected ELF64 little-endian shared object".into());
    }
    let machine = read_u16(elf_bytes, 18).ok_or("truncated e_machine")?;
    if machine != EM_AARCH64 {
        return Err(format!("expected EM_AARCH64 (183), got {machine}"));
    }
    let phoff = read_u64(elf_bytes, 32).ok_or("truncated e_phoff")? as usize;
    let phentsize = read_u16(elf_bytes, 54).ok_or("truncated e_phentsize")? as usize;
    let phnum = read_u16(elf_bytes, 56).ok_or("truncated e_phnum")? as usize;
    if phentsize < 56 {
        return Err("invalid ELF64 program header entry size".into());
    }

    let mut dyn_off = None;
    let mut dyn_size = 0usize;
    let mut load_segs: Vec<(u64, u64, u64)> = Vec::new(); // (vaddr, offset, filesz)

    for i in 0..phnum {
        let off = phoff
            .checked_add(i.checked_mul(phentsize).ok_or("phoff overflow")?)
            .ok_or("phoff overflow")?;
        if off + 56 > elf_bytes.len() {
            return Err("truncated ELF64 program header table".into());
        }
        let p_type = read_u32(elf_bytes, off).unwrap();
        let p_offset = read_u64(elf_bytes, off + 8).unwrap();
        let p_vaddr = read_u64(elf_bytes, off + 16).unwrap();
        let p_filesz = read_u64(elf_bytes, off + 32).unwrap();
        if p_type == PT_LOAD {
            load_segs.push((p_vaddr, p_offset, p_filesz));
        } else if p_type == PT_DYNAMIC {
            dyn_off = Some(p_offset as usize);
            dyn_size = p_filesz as usize;
        }
    }

    let Some(doff) = dyn_off else {
        return Ok(Vec::new());
    };
    let dend = doff
        .checked_add(dyn_size)
        .filter(|&e| e <= elf_bytes.len())
        .ok_or("PT_DYNAMIC exceeds ELF bounds")?;

    let mut strtab_vaddr: Option<u64> = None;
    let mut needed_offsets: Vec<u64> = Vec::new();
    let mut pos = doff;
    while pos + 16 <= dend {
        let tag = read_u64(elf_bytes, pos).unwrap();
        let val = read_u64(elf_bytes, pos + 8).unwrap();
        if tag == DT_NULL {
            break;
        } else if tag == DT_STRTAB {
            strtab_vaddr = Some(val);
        } else if tag == DT_NEEDED {
            needed_offsets.push(val);
        }
        pos += 16;
    }

    let Some(sva) = strtab_vaddr else {
        return Ok(Vec::new());
    };
    let strtab_file_off = load_segs
        .iter()
        .find_map(|&(va, fo, fsz)| {
            if sva >= va && sva < va.saturating_add(fsz) {
                Some((fo + (sva - va)) as usize)
            } else {
                None
            }
        })
        .unwrap_or(sva as usize);

    let mut missing = Vec::new();
    for noff in needed_offsets {
        let Some(start) = strtab_file_off.checked_add(noff as usize) else {
            continue;
        };
        if start >= elf_bytes.len() {
            continue;
        }
        let end = elf_bytes[start..]
            .iter()
            .position(|&b| b == 0)
            .map(|rel| start + rel)
            .unwrap_or(elf_bytes.len());
        let lib = String::from_utf8_lossy(&elf_bytes[start..end]).into_owned();
        if !available_libs.contains(&lib.as_str()) {
            missing.push(lib);
        }
    }
    Ok(missing)
}

/// Checks every declared `<uses-library>` dependency against available framework JAR names.
/// Returns `Err(missing)` when any required JAR would be absent on the target ROM.
pub fn verify_uses_library_deps(
    declared: &[&str],
    available_jars: &[&str],
) -> Result<(), Vec<String>> {
    let missing: Vec<String> = declared
        .iter()
        .filter(|dep| !available_jars.contains(dep))
        .map(|s| (*s).to_string())
        .collect();
    if missing.is_empty() {
        Ok(())
    } else {
        Err(missing)
    }
}

/// Deterministically slices a `privapp-permissions` XML file, preserving only
/// `<privapp-permissions package="...">` blocks for packages in `allowed_packages`.
pub fn slice_privapp_permissions_xml(xml: &str, allowed_packages: &[&str]) -> String {
    let mut out = String::from("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<permissions>\n");
    let mut rest = xml;
    while let Some(open_idx) = rest.find("<privapp-permissions") {
        let after_open = &rest[open_idx..];
        let Some(close_tag_end) = after_open.find("</privapp-permissions>") else {
            break;
        };
        let block_len = close_tag_end + "</privapp-permissions>".len();
        let block = &after_open[..block_len];
        let header_end = block.find('>').unwrap_or(block.len());
        let header = &block[..header_end];
        if let Some(pkg) = extract_xml_attr(header, "package")
            && allowed_packages.contains(&pkg)
        {
            out.push_str("    ");
            out.push_str(block.trim());
            out.push('\n');
        }
        rest = &after_open[block_len..];
    }
    out.push_str("</permissions>\n");
    out
}

fn extract_xml_attr<'a>(header: &'a str, attr: &str) -> Option<&'a str> {
    let needle = format!("{attr}=\"");
    let start = header.find(&needle)? + needle.len();
    let end = header[start..].find('"')?;
    Some(&header[start..start + end])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn minimal_zip_with_entry(name: &str) -> Vec<u8> {
        let nb = name.as_bytes();
        let mut out = Vec::new();
        // Local file header
        out.extend_from_slice(ZIP_LOCAL_SIG);
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&[0u8; 14]);
        out.extend_from_slice(&0u32.to_le_bytes()); // comp size
        out.extend_from_slice(&0u32.to_le_bytes()); // uncomp size
        out.extend_from_slice(&(nb.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(nb);
        // Central directory header
        out.extend_from_slice(ZIP_CD_SIG);
        out.extend_from_slice(&[0u8; 24]);
        out.extend_from_slice(&(nb.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&[0u8; 12]);
        out.extend_from_slice(nb);
        out
    }

    fn synthetic_elf64_aarch64_with_needed(libs: &[&str]) -> Vec<u8> {
        let mut strtab = vec![0u8];
        let mut offs = Vec::new();
        for l in libs {
            offs.push(strtab.len() as u64);
            strtab.extend_from_slice(l.as_bytes());
            strtab.push(0);
        }
        let phoff = 64usize;
        let dyn_off = 64 + 2 * 56;
        let dyn_size = (offs.len() + 2) * 16;
        let str_off = dyn_off + dyn_size;
        let mut elf = vec![0u8; str_off + strtab.len()];
        elf[..4].copy_from_slice(ELF_MAGIC);
        elf[4] = ELFCLASS64;
        elf[5] = ELFDATA2LSB;
        elf[18..20].copy_from_slice(&EM_AARCH64.to_le_bytes());
        elf[32..40].copy_from_slice(&(phoff as u64).to_le_bytes());
        elf[54..56].copy_from_slice(&56u16.to_le_bytes());
        elf[56..58].copy_from_slice(&2u16.to_le_bytes());

        // PT_LOAD covering entire file at vaddr 0
        let total_len = elf.len() as u64;
        let p0 = phoff;
        elf[p0..p0 + 4].copy_from_slice(&PT_LOAD.to_le_bytes());
        elf[p0 + 8..p0 + 16].copy_from_slice(&0u64.to_le_bytes());
        elf[p0 + 16..p0 + 24].copy_from_slice(&0u64.to_le_bytes());
        elf[p0 + 32..p0 + 40].copy_from_slice(&total_len.to_le_bytes());

        // PT_DYNAMIC
        let p1 = phoff + 56;
        elf[p1..p1 + 4].copy_from_slice(&PT_DYNAMIC.to_le_bytes());
        elf[p1 + 8..p1 + 16].copy_from_slice(&(dyn_off as u64).to_le_bytes());
        elf[p1 + 32..p1 + 40].copy_from_slice(&(dyn_size as u64).to_le_bytes());

        let mut dpos = dyn_off;
        elf[dpos..dpos + 8].copy_from_slice(&DT_STRTAB.to_le_bytes());
        elf[dpos + 8..dpos + 16].copy_from_slice(&(str_off as u64).to_le_bytes());
        dpos += 16;
        for o in offs {
            elf[dpos..dpos + 8].copy_from_slice(&DT_NEEDED.to_le_bytes());
            elf[dpos + 8..dpos + 16].copy_from_slice(&o.to_le_bytes());
            dpos += 16;
        }
        elf[dpos..dpos + 8].copy_from_slice(&DT_NULL.to_le_bytes());
        elf[str_off..str_off + strtab.len()].copy_from_slice(&strtab);
        elf
    }

    #[test]
    fn classes_dex_gate_accepts_dex_and_rejects_odex_only() {
        assert!(verify_apk_has_classes_dex(&minimal_zip_with_entry("classes.dex")).unwrap());
        assert!(verify_apk_has_classes_dex(&minimal_zip_with_entry("classes2.dex")).unwrap());
        assert!(
            !verify_apk_has_classes_dex(&minimal_zip_with_entry("AndroidManifest.xml")).unwrap()
        );
        assert!(verify_apk_has_classes_dex(b"not-a-zip").is_err());
    }

    #[test]
    fn elf64_dt_needed_gate_reports_missing_libs() {
        let elf = synthetic_elf64_aarch64_with_needed(&["libc.so", "libhwinfo_missing.so"]);
        let missing = verify_elf64_dt_needed(&elf, &["libc.so", "libm.so"]).unwrap();
        assert_eq!(missing, vec!["libhwinfo_missing.so"]);
        assert!(
            verify_elf64_dt_needed(&elf, &["libc.so", "libhwinfo_missing.so"])
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn uses_library_and_privapp_xml_slicer_prevent_bootloops() {
        assert!(
            verify_uses_library_deps(
                &["com.google.android.maps"],
                &["com.google.android.maps", "org.apache.http.legacy"]
            )
            .is_ok()
        );
        assert_eq!(
            verify_uses_library_deps(&["com.google.android.missing"], &[]),
            Err(vec!["com.google.android.missing".to_string()])
        );

        let xml = r#"<permissions>
<privapp-permissions package="com.google.android.gms">
    <permission name="android.permission.FAKE_PACKAGE_SIGNATURE"/>
</privapp-permissions>
<privapp-permissions package="com.google.android.unwanted">
    <permission name="android.permission.WRITE_SECURE_SETTINGS"/>
</privapp-permissions>
</permissions>"#;
        let sliced = slice_privapp_permissions_xml(xml, &["com.google.android.gms"]);
        assert!(sliced.contains("com.google.android.gms"));
        assert!(!sliced.contains("com.google.android.unwanted"));
    }
}
