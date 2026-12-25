#![cfg(feature = "full")]

use std::io::{Cursor, Write};
use std::path::{Path, PathBuf};

use aura_core::{ExecutionContext, RootFamily, RootVariant};
use aura_su::{
    APATCH_SUPERKEY_PATH, AURA_MODULE_DIR, AURA_SU_PAYLOAD_DIR, BootPatchArtifacts,
    BootPatchRequest, CommandOutput, DEFAULT_ORS_PATH, FlashDisposition, FsOps,
    LEGACY_AURA_MODULE_DIR, LockedBootloaderGuard, MockSessionEnv, MockSys, PartitionKind,
    ProtectedOperation, RECOVERY_AURA_SU_PAYLOAD_DIR, RootError, assert_apatch_boot_only,
    assert_staging_not_dev_tmp, discover_aura_su_artifacts, inspect_boot_target, patch_boot_image,
    resolve_partition_block,
};

fn unlocked_guard() -> LockedBootloaderGuard {
    LockedBootloaderGuard::probe(
        &MockSessionEnv::new()
            .with_cmdline("androidboot.flash.locked=0 androidboot.verifiedbootstate=orange"),
    )
}

fn patch_with_unlocked_permit(
    sys: &MockSys,
    req: &BootPatchRequest,
) -> aura_su::RootResult<aura_su::BootPatchReport> {
    if !req.flash_to_block {
        return patch_boot_image(sys, req, None);
    }
    let guard = unlocked_guard();
    let op = match inspect_boot_target(sys, req.method, req.target_slot.as_deref())
        .map(|t| t.partition_kind)
    {
        Ok(PartitionKind::InitBoot) => ProtectedOperation::InitBootPartitionWrite,
        _ => ProtectedOperation::BootPartitionWrite,
    };
    let permit = guard.issue_write_permit(op).unwrap();
    patch_boot_image(sys, req, Some(&permit))
}
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

fn build_aarch64_elf(size: usize) -> Vec<u8> {
    let mut buf = vec![0u8; size];
    buf[0..4].copy_from_slice(b"\x7fELF");
    buf[4] = 2; // ELFCLASS64
    buf[5] = 1; // ELFDATA2LSB
    buf[18..20].copy_from_slice(&183u16.to_le_bytes()); // EM_AARCH64
    buf
}

fn build_x86_64_elf(size: usize) -> Vec<u8> {
    let mut buf = vec![0u8; size];
    buf[0..4].copy_from_slice(b"\x7fELF");
    buf[4] = 2;
    buf[5] = 1;
    buf[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
    buf
}

fn build_test_magisk_apk() -> Vec<u8> {
    let mut cursor = Cursor::new(Vec::new());
    {
        let mut writer = ZipWriter::new(&mut cursor);
        let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
        writer.start_file("AndroidManifest.xml", opts).unwrap();
        writer.write_all(b"manifest").unwrap();
        writer
            .start_file("META-INF/com/google/android/update-binary", opts)
            .unwrap();
        writer.write_all(b"#!/sbin/sh\n").unwrap();
        writer.start_file("classes.dex", opts).unwrap();
        writer.write_all(&vec![0xAAu8; 110 * 1024]).unwrap();
        writer.finish().unwrap();
    }
    cursor.into_inner()
}

fn seed_aura_module_source(sys: MockSys) -> MockSys {
    sys.with_file(
        "/data/adb/modules/aura/module.prop",
        "id=dev.ice.aura\nname=AURA\n",
    )
    .with_file("/data/adb/modules/aura/system/bin/aura", b"AURA_BIN")
    .with_file("/data/adb/modules/aura/service.sh", b"#!/system/bin/sh\n")
    .with_file(
        "/data/adb/modules/aura/post-fs-data.sh",
        b"#!/system/bin/sh\n",
    )
    .with_file("/data/adb/modules/aura/action.sh", b"#!/system/bin/sh\n")
    .with_file(
        "/data/adb/modules/aura/system/app/AuraTrigger/AuraTrigger.apk",
        b"APK_STUB",
    )
}

fn mock_magiskboot_handler(sys: &MockSys, prog: &str, args: &[&str]) -> Option<CommandOutput> {
    if !prog.ends_with("magiskboot") {
        return None;
    }
    match args {
        ["unpack", stock] => {
            let stock_path = Path::new(stock);
            let parent = stock_path.parent().unwrap();
            let data = sys.read_bytes(stock_path).unwrap();
            let _ = sys.write_bytes(&parent.join("kernel"), &data);
            Some(CommandOutput::ok("Unpacked boot image\n"))
        }
        ["repack", _stock, out] => {
            let out_path = Path::new(out);
            let parent = out_path.parent().unwrap();
            let kernel = sys
                .read_bytes(&parent.join("kernel"))
                .unwrap_or_else(|_| b"MAGISK_REPACKED".to_vec());
            let mut repacked = b"PATCHED_BOOT:".to_vec();
            repacked.extend_from_slice(&kernel[..kernel.len().min(64)]);
            let _ = sys.write_bytes(out_path, &repacked);
            Some(CommandOutput::ok("Repacked boot image\n"))
        }
        _ => None,
    }
}

#[test]
fn magisk_patches_init_boot_and_falls_back_to_boot_never_using_dev_tmp() {
    let mut stock_init_boot = vec![0x11u8; 4096];
    stock_init_boot[..16].copy_from_slice(b"STOCK_INIT_BOOT_");

    let sys = seed_aura_module_source(MockSys::new())
        .with_command(
            "getprop",
            &["ro.boot.slot_suffix"],
            CommandOutput::ok("_a\n"),
        )
        .with_command("uname", &["-m"], CommandOutput::ok("aarch64\n"))
        .with_file("/dev/block/by-name/init_boot_a", stock_init_boot)
        .with_file("/dev/block/by-name/boot_a", vec![0x22u8; 4096])
        .with_file("/tmp/Magisk-v28.1.apk", build_test_magisk_apk())
        .with_file("/data/adb/magisk/stub.apk", b"OLD_STUB")
        .with_dir(LEGACY_AURA_MODULE_DIR)
        .with_command_handler(mock_magiskboot_handler);

    let mut req = BootPatchRequest::new(
        RootFamily::Magisk,
        RootVariant::MagiskOfficial,
        ExecutionContext::BootedAndroid,
    );
    req.artifacts.magisk_apk = Some(PathBuf::from("/tmp/Magisk-v28.1.apk"));
    req.pid = 4242;

    let report = patch_with_unlocked_permit(&sys, &req).unwrap();
    assert_eq!(report.target.partition_kind, PartitionKind::InitBoot);
    assert_eq!(report.target.partition_name, "init_boot_a");
    assert!(!report.staging_dir.starts_with("/dev/tmp"));
    assert!(report.staging_dir.starts_with("/data/adb/aura/work"));
    assert!(report.magisk_stub_blocked);
    assert!(!sys.exists(Path::new("/data/adb/magisk/stub.apk")));
    assert!(sys.exists(Path::new("/data/adb/aura/magisk_stub_guard")));
    assert!(report.aura_bootstrap_embedded);
    assert!(!sys.exists(Path::new(LEGACY_AURA_MODULE_DIR)));
    assert!(
        sys.read_to_string(&Path::new(AURA_MODULE_DIR).join("module.prop"))
            .unwrap()
            .contains("id=aura")
    );
    assert!(matches!(
        report.disposition,
        FlashDisposition::DirectBlockWrite { .. }
    ));

    // When init_boot is absent, Magisk cleanly falls back to boot_a
    let sys_no_init_boot = seed_aura_module_source(MockSys::new())
        .with_command(
            "getprop",
            &["ro.boot.slot_suffix"],
            CommandOutput::ok("_a\n"),
        )
        .with_command("uname", &["-m"], CommandOutput::ok("aarch64\n"))
        .with_file(
            "/dev/block/platform/soc/1d84000.ufshc/by-name/boot_a",
            vec![0x33u8; 4096],
        )
        .with_command_handler(mock_magiskboot_handler);

    let info = inspect_boot_target(&sys_no_init_boot, RootFamily::Magisk, None).unwrap();
    assert_eq!(info.partition_kind, PartitionKind::Boot);
    assert_eq!(info.partition_name, "boot_a");
    assert_eq!(
        info.block_device,
        PathBuf::from("/dev/block/platform/soc/1d84000.ufshc/by-name/boot_a")
    );
}

#[test]
fn kernelsu_lkm_extracts_authoritative_kmi_from_boot_and_patches_init_boot() {
    let mut boot_a = vec![0u8; 8192];
    let banner = b"Linux version 6.1.124-android14-11-g1a2b3c4d (root@build) #1 SMP PREEMPT\0";
    boot_a[128..128 + banner.len()].copy_from_slice(banner);

    let stock_init_boot = b"INIT_BOOT_NO_KERNEL_BANNER_AT_ALL_0000".repeat(128);

    let sys = seed_aura_module_source(MockSys::new())
        .with_command(
            "getprop",
            &["ro.boot.slot_suffix"],
            CommandOutput::ok("_a\n"),
        )
        .with_command("uname", &["-m"], CommandOutput::ok("aarch64\n"))
        .with_file("/dev/block/by-name/boot_a", boot_a.clone())
        .with_file("/dev/block/by-name/init_boot_a", stock_init_boot)
        .with_file("/data/adb/ksu/bin/ksud", build_aarch64_elf(8192))
        .with_file(
            "/data/adb/aura/lkm/aarch64_android14-6.1_kernelsu.ko",
            build_aarch64_elf(8192),
        )
        .with_command(
            "/data/adb/ksu/bin/ksud",
            &["boot-patch", "--help"],
            CommandOutput::ok("Usage: ksud boot-patch --magiskboot --out-name\n"),
        )
        .with_command_handler(|sys, prog, args| {
            if prog.ends_with("ksud") && args.first() == Some(&"boot-patch") {
                let mut out_dir = None;
                let mut out_name = "kernelsu_patched.img";
                let mut idx = 0;
                while idx < args.len() {
                    if args[idx] == "-o" {
                        out_dir = args.get(idx + 1).copied();
                    } else if args[idx] == "--out-name" {
                        out_name = args.get(idx + 1).copied().unwrap_or("patched.img");
                    }
                    idx += 1;
                }
                let out_path = Path::new(out_dir.unwrap()).join(out_name);
                let _ = sys.write_bytes(&out_path, b"KSU_LKM_PATCHED_INIT_BOOT");
                return Some(CommandOutput::ok("patched\n"));
            }
            None
        });

    let req = BootPatchRequest::new(
        RootFamily::KernelSu,
        RootVariant::SukiSuUltra,
        ExecutionContext::BootedAndroid,
    );
    let report = patch_with_unlocked_permit(&sys, &req).unwrap();

    assert_eq!(report.target.partition_kind, PartitionKind::InitBoot);
    assert_eq!(report.target.partition_name, "init_boot_a");
    assert_eq!(report.kmi.as_deref(), Some("android14-6.1"));
    assert!(report.aura_bootstrap_embedded);
    // `boot_a` must remain completely untouched while `init_boot_a` receives the patch
    assert_eq!(
        sys.read_bytes(Path::new("/dev/block/by-name/boot_a"))
            .unwrap(),
        boot_a
    );
    assert_eq!(
        sys.read_bytes(Path::new("/dev/block/by-name/init_boot_a"))
            .unwrap(),
        b"KSU_LKM_PATCHED_INIT_BOOT"
    );
}

#[test]
fn kernelsu_lkm_aborts_before_any_write_on_missing_lkm_or_non_gki_or_non_arm64() {
    let mut boot_a = vec![0u8; 4096];
    let banner = b"Linux version 6.1.124-android14-11-g1a2b3c4d\0";
    boot_a[64..64 + banner.len()].copy_from_slice(banner);
    let init_boot_orig = vec![0x55u8; 4096];

    // 1. Missing matching .ko -> hard abort, no write
    let sys_missing_ko = MockSys::new()
        .with_command("getprop", &["ro.boot.slot_suffix"], CommandOutput::ok("_a"))
        .with_command("uname", &["-m"], CommandOutput::ok("aarch64"))
        .with_file("/dev/block/by-name/boot_a", boot_a.clone())
        .with_file("/dev/block/by-name/init_boot_a", init_boot_orig.clone())
        .with_file("/data/adb/ksu/bin/ksud", build_aarch64_elf(8192));

    let req = BootPatchRequest::new(
        RootFamily::KernelSu,
        RootVariant::KernelSuOfficial,
        ExecutionContext::BootedAndroid,
    );
    let err = patch_with_unlocked_permit(&sys_missing_ko, &req).unwrap_err();
    assert!(matches!(err, RootError::NotFound(_)));
    assert_eq!(
        sys_missing_ko
            .read_bytes(Path::new("/dev/block/by-name/init_boot_a"))
            .unwrap(),
        init_boot_orig
    );

    // 2. Non-GKI 2.0 (android11-5.4) -> InvalidKmi, no write
    let mut non_gki_boot = vec![0u8; 4096];
    let old_banner = b"Linux version 5.4.210-android11-2-g9999\0";
    non_gki_boot[64..64 + old_banner.len()].copy_from_slice(old_banner);
    let sys_non_gki = MockSys::new()
        .with_command("getprop", &["ro.boot.slot_suffix"], CommandOutput::ok("_a"))
        .with_command("uname", &["-m"], CommandOutput::ok("aarch64"))
        .with_file("/dev/block/by-name/boot_a", non_gki_boot)
        .with_file("/dev/block/by-name/init_boot_a", init_boot_orig.clone());

    let err = patch_with_unlocked_permit(&sys_non_gki, &req).unwrap_err();
    assert!(matches!(err, RootError::InvalidKmi(_)));
    assert_eq!(
        sys_non_gki
            .read_bytes(Path::new("/dev/block/by-name/init_boot_a"))
            .unwrap(),
        init_boot_orig
    );

    // 3. Non-ARM64 host (x86_64) -> hard abort, no write
    let sys_x86 = MockSys::new()
        .with_command("getprop", &["ro.boot.slot_suffix"], CommandOutput::ok("_a"))
        .with_command("uname", &["-m"], CommandOutput::ok("x86_64"))
        .with_file("/dev/block/by-name/boot_a", boot_a)
        .with_file("/dev/block/by-name/init_boot_a", init_boot_orig.clone())
        .with_file(
            "/data/adb/aura/lkm/aarch64_android14-6.1_kernelsu.ko",
            build_aarch64_elf(8192),
        );
    let err = patch_with_unlocked_permit(&sys_x86, &req).unwrap_err();
    assert!(matches!(err, RootError::Backend(_)));
    assert_eq!(
        sys_x86
            .read_bytes(Path::new("/dev/block/by-name/init_boot_a"))
            .unwrap(),
        init_boot_orig
    );

    // 4. Non-AArch64 ELF .ko -> ArtifactVerificationFailed
    let sys_bad_elf = MockSys::new()
        .with_command("getprop", &["ro.boot.slot_suffix"], CommandOutput::ok("_a"))
        .with_command("uname", &["-m"], CommandOutput::ok("aarch64"))
        .with_file("/dev/block/by-name/boot_a", vec![0u8; 4096])
        .with_command("uname", &["-r"], CommandOutput::ok("6.1.124-android14-11"))
        .with_file("/dev/block/by-name/init_boot_a", init_boot_orig)
        .with_file(
            "/data/adb/aura/lkm/aarch64_android14-6.1_kernelsu.ko",
            build_x86_64_elf(8192),
        );
    let err = patch_with_unlocked_permit(&sys_bad_elf, &req).unwrap_err();
    assert!(matches!(err, RootError::ArtifactVerificationFailed(_)));
}

#[test]
fn apatch_patches_boot_only_verifies_kallsyms_and_masks_superkey() {
    let mut boot_a = vec![0u8; 8192];
    let banner = b"Linux version 6.1.124-android14-11-g1234\0";
    boot_a[32..32 + banner.len()].copy_from_slice(banner);

    let sys = seed_aura_module_source(MockSys::new())
        .with_command("getprop", &["ro.boot.slot_suffix"], CommandOutput::ok("_a"))
        .with_command("uname", &["-m"], CommandOutput::ok("aarch64"))
        .with_file("/dev/block/by-name/boot_a", boot_a)
        // Even if init_boot_a exists, APatch MUST target boot_a ONLY!
        .with_file("/dev/block/by-name/init_boot_a", vec![0x99u8; 4096])
        .with_file("/data/adb/ap/bin/kptools", build_aarch64_elf(8192))
        .with_file("/data/adb/ap/kpimg", b"KPIMG_ANDROID_BLOB")
        .with_command_handler(|sys, prog, args| {
            if let Some(res) = mock_magiskboot_handler(sys, prog, args) {
                return Some(res);
            }
            if prog.ends_with("kptools") {
                if args.first() == Some(&"-f") {
                    return Some(CommandOutput::ok("CONFIG_KALLSYMS=y\n"));
                }
                if args.first() == Some(&"-p") {
                    let out_idx = args.iter().position(|a| *a == "--out").unwrap() + 1;
                    let _ = sys.write_bytes(Path::new(args[out_idx]), b"KP_PATCHED_KERNEL");
                    return Some(CommandOutput::ok("patched ok\n"));
                }
            }
            None
        });

    let mut req = BootPatchRequest::new(
        RootFamily::APatch,
        RootVariant::APatch,
        ExecutionContext::BootedAndroid,
    );
    req.superkey = Some("AbCdEf12349K".into());
    req.kpm_paths = vec![PathBuf::from("/data/adb/aura/kpm/stealth.kpm")];

    let report = patch_with_unlocked_permit(&sys, &req).unwrap();
    assert_eq!(report.target.partition_kind, PartitionKind::Boot);
    assert_eq!(report.target.partition_name, "boot_a");
    assert_eq!(report.superkey_masked.as_deref(), Some("Ab****9K"));

    let report_json = serde_json::to_string(&report).unwrap();
    assert!(
        !report_json.contains("AbCdEf12349K"),
        "SuperKey plaintext must never leak into BootPatchReport"
    );
    assert_eq!(
        sys.get_permissions_mode(Path::new(APATCH_SUPERKEY_PATH))
            .unwrap(),
        0o600
    );
    assert_eq!(
        sys.read_bytes(Path::new("/dev/block/by-name/init_boot_a"))
            .unwrap(),
        vec![0x99u8; 4096]
    );
    assert!(
        sys.was_invoked(
            "/data/adb/ap/bin/kptools",
            &[
                "-p",
                "--image",
                "/data/adb/aura/work/apatch-1/kernel",
                "--skey",
                "AbCdEf12349K",
                "--kpimg",
                "/data/adb/ap/kpimg",
                "--out",
                "/data/adb/aura/work/apatch-1/kernel.patched",
                "-M",
                "/data/adb/aura/kpm/stealth.kpm",
            ]
        ) || sys
            .invocations()
            .iter()
            .any(|(p, a)| p.ends_with("kptools") && a.contains(&"-M".to_string()))
    );
}

#[test]
fn apatch_rejects_init_boot_target_and_input_with_hard_error() {
    assert!(matches!(
        assert_apatch_boot_only(Path::new("/dev/block/by-name/init_boot_a")),
        Err(RootError::ApatchBootOnlyViolation(_))
    ));
    assert!(matches!(
        assert_apatch_boot_only(Path::new("/sdcard/Download/init_boot.img")),
        Err(RootError::ApatchBootOnlyViolation(_))
    ));
    assert!(assert_apatch_boot_only(Path::new("/dev/block/by-name/boot_a")).is_ok());

    let sys = MockSys::new()
        .with_command("getprop", &["ro.boot.slot_suffix"], CommandOutput::ok("_a"))
        .with_command("uname", &["-m"], CommandOutput::ok("aarch64"))
        .with_file("/dev/block/by-name/boot_a", vec![0xAAu8; 4096])
        .with_file("/tmp/init_boot_stock.img", vec![0xBBu8; 4096]);

    let mut req = BootPatchRequest::new(
        RootFamily::APatch,
        RootVariant::APatch,
        ExecutionContext::BootedAndroid,
    );
    req.input_image = Some(PathBuf::from("/tmp/init_boot_stock.img"));
    req.superkey = Some("ValidKey99".into());

    let err = patch_with_unlocked_permit(&sys, &req).unwrap_err();
    assert!(matches!(err, RootError::ApatchBootOnlyViolation(_)));
}

#[test]
fn apatch_aborts_before_repack_and_flash_on_kptools_nonzero_or_empty_output() {
    let orig_boot = vec![0x77u8; 4096];

    // Case 1: kptools -p exits non-zero
    let sys_fail = MockSys::new()
        .with_command("getprop", &["ro.boot.slot_suffix"], CommandOutput::ok("_a"))
        .with_command("uname", &["-m"], CommandOutput::ok("aarch64"))
        .with_file("/dev/block/by-name/boot_a", orig_boot.clone())
        .with_file("/data/adb/ap/bin/kptools", build_aarch64_elf(8192))
        .with_file("/data/adb/ap/kpimg", b"KPIMG")
        .with_command_handler(|sys, prog, args| {
            if let Some(res) = mock_magiskboot_handler(sys, prog, args) {
                return Some(res);
            }
            if prog.ends_with("kptools") {
                if args.first() == Some(&"-f") {
                    return Some(CommandOutput::ok("CONFIG_KALLSYMS=y\n"));
                }
                if args.first() == Some(&"-p") {
                    return Some(CommandOutput::err(2, "kptools patch failed"));
                }
            }
            None
        });

    let mut req = BootPatchRequest::new(
        RootFamily::APatch,
        RootVariant::APatch,
        ExecutionContext::BootedAndroid,
    );
    req.superkey = Some("ValidKey99".into());
    let err = patch_with_unlocked_permit(&sys_fail, &req).unwrap_err();
    assert!(matches!(err, RootError::CommandFailed { status: 2, .. }));
    assert!(
        !sys_fail
            .invocations()
            .iter()
            .any(|(p, a)| p.ends_with("magiskboot")
                && a.first().map(String::as_str) == Some("repack")),
        "magiskboot repack must NEVER run when kptools exits non-zero"
    );
    assert_eq!(
        sys_fail
            .read_bytes(Path::new("/dev/block/by-name/boot_a"))
            .unwrap(),
        orig_boot
    );

    // Case 2: kptools -p exits 0 but produces 0-byte kernel.patched
    let sys_empty = MockSys::new()
        .with_command("getprop", &["ro.boot.slot_suffix"], CommandOutput::ok("_a"))
        .with_command("uname", &["-m"], CommandOutput::ok("aarch64"))
        .with_file("/dev/block/by-name/boot_a", orig_boot.clone())
        .with_file("/data/adb/ap/bin/kptools", build_aarch64_elf(8192))
        .with_file("/data/adb/ap/kpimg", b"KPIMG")
        .with_command_handler(|sys, prog, args| {
            if let Some(res) = mock_magiskboot_handler(sys, prog, args) {
                return Some(res);
            }
            if prog.ends_with("kptools") {
                if args.first() == Some(&"-f") {
                    return Some(CommandOutput::ok("CONFIG_KALLSYMS=y\n"));
                }
                if args.first() == Some(&"-p") {
                    let out_idx = args.iter().position(|a| *a == "--out").unwrap() + 1;
                    let _ = sys.write_bytes(Path::new(args[out_idx]), b"");
                    return Some(CommandOutput::ok(""));
                }
            }
            None
        });

    let err = patch_with_unlocked_permit(&sys_empty, &req).unwrap_err();
    assert!(matches!(err, RootError::Backend(_)));
    assert!(
        !sys_empty
            .invocations()
            .iter()
            .any(|(p, a)| p.ends_with("magiskboot")
                && a.first().map(String::as_str) == Some("repack"))
    );
    assert_eq!(
        sys_empty
            .read_bytes(Path::new("/dev/block/by-name/boot_a"))
            .unwrap(),
        orig_boot
    );
}

#[test]
fn ab_inactive_slot_patches_other_slot_without_touching_active_slot() {
    let slot_a_orig = vec![0xAAu8; 4096];
    let slot_b_orig = vec![0xBBu8; 4096];

    let sys = seed_aura_module_source(MockSys::new())
        .with_command(
            "getprop",
            &["ro.boot.slot_suffix"],
            CommandOutput::ok("_a\n"),
        )
        .with_command("uname", &["-m"], CommandOutput::ok("aarch64"))
        .with_file("/dev/block/by-name/init_boot_a", slot_a_orig.clone())
        .with_file("/dev/block/by-name/init_boot_b", slot_b_orig)
        .with_command_handler(mock_magiskboot_handler);

    let mut req = BootPatchRequest::new(
        RootFamily::Magisk,
        RootVariant::MagiskOfficial,
        ExecutionContext::BootedAndroid,
    );
    req.target_slot = Some("inactive".into());

    let report = patch_with_unlocked_permit(&sys, &req).unwrap();
    assert_eq!(report.target.active_slot, "_a");
    assert_eq!(report.target.target_slot, "_b");
    assert!(report.target.is_inactive_slot);
    assert_eq!(report.target.partition_name, "init_boot_b");
    assert_eq!(
        sys.read_bytes(Path::new("/dev/block/by-name/init_boot_a"))
            .unwrap(),
        slot_a_orig
    );
    assert!(
        sys.read_bytes(Path::new("/dev/block/by-name/init_boot_b"))
            .unwrap()
            .starts_with(b"PATCHED_BOOT:")
    );

    // A-Only device must reject `"inactive"` slot request
    let sys_a_only = MockSys::new()
        .with_command(
            "getprop",
            &["ro.boot.slot_suffix"],
            CommandOutput::ok("normal\n"),
        )
        .with_file("/dev/block/by-name/boot", vec![0x11u8; 4096]);
    assert!(inspect_boot_target(&sys_a_only, RootFamily::Magisk, Some("inactive")).is_err());
}

#[test]
fn ors_handover_generates_deterministic_script_when_live_write_blocked() {
    let boot_a_orig = vec![0x33u8; 4096];
    let sys = seed_aura_module_source(MockSys::new())
        .with_command("getprop", &["ro.boot.slot_suffix"], CommandOutput::ok("_a"))
        .with_command("uname", &["-m"], CommandOutput::ok("aarch64"))
        .with_file("/dev/block/by-name/boot_a", boot_a_orig.clone())
        .with_command_handler(|sys, prog, args| {
            if let Some(res) = mock_magiskboot_handler(sys, prog, args) {
                return Some(res);
            }
            if prog == "dd" {
                let is_write = args.iter().any(|a| a.starts_with("of=/dev/block/"));
                if is_write {
                    return Some(CommandOutput::err(
                        1,
                        "Permission denied (SELinux RO block)",
                    ));
                }
            }
            None
        });

    let mut req = BootPatchRequest::new(
        RootFamily::Magisk,
        RootVariant::KitsuneMask,
        ExecutionContext::BootedAndroid,
    );
    req.allow_ors_handover = true;

    let report = patch_with_unlocked_permit(&sys, &req).unwrap();
    match &report.disposition {
        FlashDisposition::OpenRecoveryScriptHandover {
            script_path,
            patched_image,
            partition_name,
            script_content,
        } => {
            assert_eq!(script_path, Path::new(DEFAULT_ORS_PATH));
            assert_eq!(partition_name, "boot_a");
            assert!(script_content.contains(&format!("flash boot_a {}", patched_image.display())));
            assert!(script_content.contains(&format!("# sha256={}", report.patched_sha256)));
            assert_eq!(sys.read_to_string(script_path).unwrap(), *script_content);
        }
        other => panic!("expected OpenRecoveryScriptHandover, got {other:?}"),
    }
    assert_eq!(
        sys.read_bytes(Path::new("/dev/block/by-name/boot_a"))
            .unwrap(),
        boot_a_orig
    );

    // Without allow_ors_handover, blocked block write must error and write no ORS
    let sys_no_ors = MockSys::new()
        .with_command("getprop", &["ro.boot.slot_suffix"], CommandOutput::ok("_a"))
        .with_command("uname", &["-m"], CommandOutput::ok("aarch64"))
        .with_file("/dev/block/by-name/boot_a", boot_a_orig)
        .with_command_handler(|sys, prog, args| {
            if let Some(res) = mock_magiskboot_handler(sys, prog, args) {
                return Some(res);
            }
            if prog == "dd" && args.iter().any(|a| a.starts_with("of=/dev/block/")) {
                return Some(CommandOutput::err(1, "Read-only file system"));
            }
            None
        });
    req.allow_ors_handover = false;
    let err = patch_with_unlocked_permit(&sys_no_ors, &req).unwrap_err();
    assert!(matches!(err, RootError::PermissionDenied(_)));
    assert!(!sys_no_ors.exists(Path::new(DEFAULT_ORS_PATH)));
}

#[test]
fn patched_image_exceeding_partition_size_aborts_before_write() {
    let tiny_part = vec![0x44u8; 32];
    let sys = MockSys::new()
        .with_command("getprop", &["ro.boot.slot_suffix"], CommandOutput::ok("_a"))
        .with_command("uname", &["-m"], CommandOutput::ok("aarch64"))
        .with_file("/dev/block/by-name/boot_a", tiny_part.clone())
        .with_command_handler(|sys, prog, args| {
            if prog.ends_with("magiskboot") && args.first() == Some(&"unpack") {
                let p = Path::new(args[1]).parent().unwrap().join("kernel");
                let _ = sys.write_bytes(&p, b"K");
                return Some(CommandOutput::ok("ok"));
            }
            if prog.ends_with("magiskboot") && args.first() == Some(&"repack") {
                let _ = sys.write_bytes(Path::new(args[2]), &[0xEEu8; 128]);
                return Some(CommandOutput::ok("ok"));
            }
            None
        });

    let req = BootPatchRequest::new(
        RootFamily::Magisk,
        RootVariant::MagiskOfficial,
        ExecutionContext::BootedAndroid,
    );
    let err = patch_with_unlocked_permit(&sys, &req).unwrap_err();
    assert!(matches!(err, RootError::Backend(_)));
    assert_eq!(
        sys.read_bytes(Path::new("/dev/block/by-name/boot_a"))
            .unwrap(),
        tiny_part
    );
}

#[test]
fn staging_dir_guard_rejects_dev_tmp_and_recovery_parity_matches_android() {
    assert!(assert_staging_not_dev_tmp(Path::new("/dev/tmp")).is_err());
    assert!(assert_staging_not_dev_tmp(Path::new("/dev/tmp/aura-work")).is_err());
    assert!(assert_staging_not_dev_tmp(Path::new("/data/adb/aura/work/magisk-1")).is_ok());
    assert!(assert_staging_not_dev_tmp(Path::new("/tmp/aura-work/magisk-1")).is_ok());

    // Explicit platform/*/*/by-name lookup works too
    let sys_platform = MockSys::new().with_file(
        "/dev/block/platform/soc/1d84000.ufshc/by-name/boot_b",
        vec![0x10u8; 256],
    );
    assert_eq!(
        resolve_partition_block(&sys_platform, "boot_b").unwrap(),
        PathBuf::from("/dev/block/platform/soc/1d84000.ufshc/by-name/boot_b")
    );

    // CustomRecovery parity: identical inspect + patch pipeline, staged under /tmp/aura-work
    let sys_rec = seed_aura_module_source(MockSys::new())
        .with_file("/proc/cmdline", "androidboot.slot_suffix=_b")
        .with_command("uname", &["-m"], CommandOutput::ok("aarch64"))
        .with_file(
            "/dev/block/bootdevice/by-name/init_boot_b",
            vec![0x55u8; 4096],
        )
        .with_file("/dev/block/bootdevice/by-name/boot_b", vec![0x66u8; 4096])
        .with_command_handler(mock_magiskboot_handler);

    let mut req_rec = BootPatchRequest::new(
        RootFamily::Magisk,
        RootVariant::MagiskOfficial,
        ExecutionContext::CustomRecovery,
    );
    req_rec.pid = 77;
    let report = patch_with_unlocked_permit(&sys_rec, &req_rec).unwrap();
    assert_eq!(report.context, ExecutionContext::CustomRecovery);
    assert!(report.staging_dir.starts_with("/tmp/aura-work"));
    assert_eq!(report.target.partition_name, "init_boot_b");
    assert!(report.aura_bootstrap_embedded);
    assert!(matches!(
        report.disposition,
        FlashDisposition::DirectBlockWrite { .. }
    ));
}

#[test]
fn aura_su_payload_auto_discovery_and_explicit_override_precedence() {
    let sys = MockSys::new()
        .with_file(
            format!("{AURA_SU_PAYLOAD_DIR}/magisk/Magisk-v28.1.apk"),
            build_test_magisk_apk(),
        )
        .with_file(
            format!("{AURA_SU_PAYLOAD_DIR}/sukisu/ksud-aarch64-linux-android"),
            build_aarch64_elf(8192),
        )
        .with_file(
            format!("{AURA_SU_PAYLOAD_DIR}/sukisu/aarch64-android14-6.1_kernelsu.ko"),
            build_aarch64_elf(8192),
        )
        .with_file(
            format!("{AURA_SU_PAYLOAD_DIR}/apatch/kptools-android"),
            build_aarch64_elf(8192),
        )
        .with_file(
            format!("{AURA_SU_PAYLOAD_DIR}/apatch/kpimg-android"),
            b"KPIMG",
        )
        .with_file(
            "/data/adb/aura/su/tools/magiskboot",
            build_aarch64_elf(8192),
        )
        .with_file(
            format!("{RECOVERY_AURA_SU_PAYLOAD_DIR}/apatch/kptools-android"),
            build_aarch64_elf(8192),
        )
        .with_file("/tmp/aura-su/tools/magiskboot", build_aarch64_elf(8192));

    // 1. Magisk auto-discovery in BootedAndroid
    let magisk = discover_aura_su_artifacts(
        &sys,
        RootFamily::Magisk,
        RootVariant::MagiskOfficial,
        ExecutionContext::BootedAndroid,
        &BootPatchArtifacts::default(),
    );
    assert_eq!(
        magisk.magisk_apk,
        Some(PathBuf::from(format!(
            "{AURA_SU_PAYLOAD_DIR}/magisk/Magisk-v28.1.apk"
        )))
    );
    assert_eq!(
        magisk.magiskboot_bin,
        Some(PathBuf::from("/data/adb/aura/su/tools/magiskboot"))
    );

    // 2. SukiSU-Ultra LKM auto-discovery
    let sukisu = discover_aura_su_artifacts(
        &sys,
        RootFamily::KernelSu,
        RootVariant::SukiSuUltra,
        ExecutionContext::BootedAndroid,
        &BootPatchArtifacts::default(),
    );
    assert_eq!(
        sukisu.ksud_bin,
        Some(PathBuf::from(format!(
            "{AURA_SU_PAYLOAD_DIR}/sukisu/ksud-aarch64-linux-android"
        )))
    );
    assert_eq!(
        sukisu.lkm_dir,
        Some(PathBuf::from(format!("{AURA_SU_PAYLOAD_DIR}/sukisu")))
    );

    // 3. CustomRecovery prefers RECOVERY_AURA_SU_PAYLOAD_DIR + sibling /tmp/aura-su/tools/magiskboot
    // while explicit caller fields take strict precedence.
    let explicit = BootPatchArtifacts {
        kpimg_path: Some(PathBuf::from("/custom/my-kpimg")),
        ..BootPatchArtifacts::default()
    };
    let apatch_rec = discover_aura_su_artifacts(
        &sys,
        RootFamily::APatch,
        RootVariant::APatch,
        ExecutionContext::CustomRecovery,
        &explicit,
    );
    assert_eq!(
        apatch_rec.kptools_bin,
        Some(PathBuf::from(format!(
            "{RECOVERY_AURA_SU_PAYLOAD_DIR}/apatch/kptools-android"
        )))
    );
    assert_eq!(
        apatch_rec.kpimg_path,
        Some(PathBuf::from("/custom/my-kpimg"))
    );
    assert_eq!(
        apatch_rec.magiskboot_bin,
        Some(PathBuf::from("/tmp/aura-su/tools/magiskboot"))
    );
}

#[test]
fn locked_bootloader_blocks_boot_flash_but_allows_output_file_only() {
    let mut stock_init_boot = vec![0x11u8; 4096];
    stock_init_boot[..16].copy_from_slice(b"STOCK_INIT_BOOT_");

    let sys = seed_aura_module_source(MockSys::new())
        .with_command(
            "getprop",
            &["ro.boot.slot_suffix"],
            CommandOutput::ok("_a\n"),
        )
        .with_command("uname", &["-m"], CommandOutput::ok("aarch64\n"))
        .with_file("/dev/block/by-name/init_boot_a", stock_init_boot)
        .with_file("/dev/block/by-name/boot_a", vec![0x22u8; 4096])
        .with_file("/tmp/Magisk-v28.1.apk", build_test_magisk_apk())
        .with_command_handler(mock_magiskboot_handler);

    let mut req = BootPatchRequest::new(
        RootFamily::Magisk,
        RootVariant::MagiskOfficial,
        ExecutionContext::BootedAndroid,
    );
    req.artifacts.magisk_apk = Some(PathBuf::from("/tmp/Magisk-v28.1.apk"));
    req.pid = 4343;
    req.flash_to_block = true;

    // Missing permit (fail-closed / locked BL) MUST reject flash_to_block = true
    let err = patch_boot_image(&sys, &req, None).unwrap_err();
    assert!(matches!(err, RootError::LockedBootloader(_)));

    // BuildOnly / OutputFileOnly MUST remain allowed with write_permit = None
    req.flash_to_block = false;
    let report = patch_boot_image(&sys, &req, None).unwrap();
    assert!(matches!(
        report.disposition,
        FlashDisposition::OutputFileOnly { .. }
    ));
}
