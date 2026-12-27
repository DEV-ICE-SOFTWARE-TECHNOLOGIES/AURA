#![cfg(feature = "full")]

use std::path::Path;

use aura_core::{
    ExecutionContext, RootFamily, RootVariant, SettingAvailability, SettingControl, SettingValue,
};
use aura_su::{
    APATCH_SUPERKEY_PATH, CommandOutput, FsOps, MockSys, RootError, detect_active_slot,
    probe_backend,
};

fn schema_item<'a>(
    schema: &'a aura_core::SettingSchema,
    key: &str,
) -> Option<&'a aura_core::SettingItem> {
    schema
        .groups
        .iter()
        .flat_map(|g| g.items.iter())
        .find(|i| i.key == key)
}

#[test]
fn probes_magisk_official_and_gates_kitsune_sulist() {
    let sys = MockSys::new()
        .with_command(
            "getprop",
            &["ro.boot.slot_suffix"],
            CommandOutput::ok("_a\n"),
        )
        .with_command(
            "uname",
            &["-r"],
            CommandOutput::ok("6.1.124-android14-11-g1234\n"),
        )
        .with_command("magisk", &["-v"], CommandOutput::ok("28.1:MAGISK\n"))
        .with_command("magisk", &["-V"], CommandOutput::ok("28100\n"))
        .with_command(
            "magisk",
            &["--sqlite", "SELECT value FROM settings WHERE key='zygisk'"],
            CommandOutput::ok("value=1\n"),
        )
        .with_command(
            "magisk",
            &[
                "--sqlite",
                "REPLACE INTO settings (key,value) VALUES('zygisk',0)",
            ],
            CommandOutput::ok(""),
        )
        .with_file("/data/adb/magisk/.backup/.sha1", "deadbeef1234\n")
        .with_file(
            "/data/system/packages.list",
            "com.example.bank 10123 0 /data/user/0/com.example.bank\n",
        );

    let backend = probe_backend(&sys, ExecutionContext::BootedAndroid);
    let caps = backend.capabilities();
    assert_eq!(caps.family, Some(RootFamily::Magisk));
    assert_eq!(caps.variant, Some(RootVariant::MagiskOfficial));
    assert!(!caps.supports_sulist_magiskhide);
    assert_eq!(caps.kmi_string.as_deref(), Some("android14-6.1"));
    assert!(caps.is_gki2);

    let schema = backend
        .settings_schema(&sys, ExecutionContext::BootedAndroid)
        .unwrap();
    assert!(schema_item(&schema, "magisk.zygisk").is_some());
    assert!(schema_item(&schema, "magisk.sulist").is_none());
    assert!(schema_item(&schema, "magisk.magiskhide").is_none());

    // Applying Kitsune-only setting on Official Magisk must fail
    let err = backend
        .apply_setting(
            &sys,
            ExecutionContext::BootedAndroid,
            "magisk.sulist",
            SettingValue::Bool(true),
        )
        .unwrap_err();
    assert!(matches!(err, RootError::UnsupportedCapability { .. }));

    // Toggling Zygisk succeeds and requires reboot
    let res = backend
        .apply_setting(
            &sys,
            ExecutionContext::BootedAndroid,
            "magisk.zygisk",
            SettingValue::Bool(false),
        )
        .unwrap();
    assert!(res.applied);
    assert!(res.requires_reboot);
}

#[test]
fn probes_kitsune_mask_and_exposes_sulist_and_magiskhide() {
    let sys = MockSys::new()
        .with_command("magisk", &["-v"], CommandOutput::ok("27.2-kitsune\n"))
        .with_command("magisk", &["-V"], CommandOutput::ok("27200\n"))
        .with_command(
            "magisk",
            &["--sqlite", "SELECT value FROM settings WHERE key='sulist'"],
            CommandOutput::ok("value=1\n"),
        )
        .with_command(
            "magisk",
            &[
                "--sqlite",
                "REPLACE INTO settings (key,value) VALUES('sulist',1)",
            ],
            CommandOutput::ok(""),
        )
        .with_command("magiskhide", &["ls"], CommandOutput::ok("com.bank.app\n"))
        .with_command(
            "magiskhide",
            &["add", "com.game.app"],
            CommandOutput::ok(""),
        );

    let backend = probe_backend(&sys, ExecutionContext::BootedAndroid);
    assert_eq!(
        backend.capabilities().variant,
        Some(RootVariant::KitsuneMask)
    );
    assert!(backend.capabilities().supports_sulist_magiskhide);

    let schema = backend
        .settings_schema(&sys, ExecutionContext::BootedAndroid)
        .unwrap();
    assert!(schema_item(&schema, "magisk.sulist").is_some());
    assert!(schema_item(&schema, "magisk.magiskhide").is_some());

    let res = backend
        .apply_setting(
            &sys,
            ExecutionContext::BootedAndroid,
            "magisk.magiskhide",
            SettingValue::AppToggle {
                package_name: "com.game.app".into(),
                enabled: true,
            },
        )
        .unwrap();
    assert!(res.applied);
}

#[test]
fn probes_kernelsu_variants_and_gates_susfs_strictly() {
    // 1. Official KernelSU WITHOUT SUSFS
    let sys_no_susfs =
        MockSys::new().with_command("ksud", &["-V"], CommandOutput::ok("ksud 1.0.3\n"));
    let backend_no = probe_backend(&sys_no_susfs, ExecutionContext::BootedAndroid);
    assert_eq!(backend_no.capabilities().family, Some(RootFamily::KernelSu));
    assert_eq!(
        backend_no.capabilities().variant,
        Some(RootVariant::KernelSuOfficial)
    );
    assert!(!backend_no.capabilities().susfs_detected);

    let schema_no = backend_no
        .settings_schema(&sys_no_susfs, ExecutionContext::BootedAndroid)
        .unwrap();
    assert!(schema_no.groups.iter().all(|g| g.id != "root.susfs"));
    let err = backend_no
        .apply_setting(
            &sys_no_susfs,
            ExecutionContext::BootedAndroid,
            "ksu.susfs.hide_mounts",
            SettingValue::Bool(true),
        )
        .unwrap_err();
    assert!(matches!(err, RootError::UnsupportedCapability { .. }));

    // 2. SukiSU Ultra WITH active SUSFS probe
    let sys_susfs = MockSys::new()
        .with_command("ksud", &["-V"], CommandOutput::ok("SukiSU-Ultra 1.2.0\n"))
        .with_command("ksud", &["susfs", "version"], CommandOutput::ok("1.5.5\n"))
        .with_command(
            "ksud",
            &["susfs", "hide_mounts", "1"],
            CommandOutput::ok(""),
        );

    let backend_yes = probe_backend(&sys_susfs, ExecutionContext::BootedAndroid);
    assert_eq!(
        backend_yes.capabilities().variant,
        Some(RootVariant::SukiSuUltra)
    );
    assert!(backend_yes.capabilities().susfs_detected);
    assert_eq!(
        backend_yes.capabilities().susfs_version.as_deref(),
        Some("1.5.5")
    );

    let schema_yes = backend_yes
        .settings_schema(&sys_susfs, ExecutionContext::BootedAndroid)
        .unwrap();
    assert!(schema_yes.groups.iter().any(|g| g.id == "root.susfs"));
    let res = backend_yes
        .apply_setting(
            &sys_susfs,
            ExecutionContext::BootedAndroid,
            "ksu.susfs.hide_mounts",
            SettingValue::Bool(true),
        )
        .unwrap();
    assert!(res.applied);
}

#[test]
fn probes_apatch_rotates_superkey_safely_and_never_exposes_plaintext() {
    let sys = MockSys::new()
        .with_command("apd", &["-V"], CommandOutput::ok("apd 11022\n"))
        .with_command(
            "kpatch",
            &["OldKey123", "superkey", "NewStrongKey99"],
            CommandOutput::ok("ok\n"),
        )
        .with_command(
            "kpatch",
            &["NewStrongKey99", "kpm", "load", "/data/adb/aura/hide.kpm"],
            CommandOutput::ok("loaded\n"),
        )
        .with_file(APATCH_SUPERKEY_PATH, "OldKey123");

    let backend = probe_backend(&sys, ExecutionContext::BootedAndroid);
    assert_eq!(backend.capabilities().family, Some(RootFamily::APatch));
    assert!(backend.capabilities().supports_superkey);

    // Reject placeholder SuperKey
    let bad = backend
        .apply_setting(
            &sys,
            ExecutionContext::BootedAndroid,
            "apatch.superkey",
            SettingValue::SecretRotate {
                new_secret: "changeme1".into(),
            },
        )
        .unwrap_err();
    assert!(matches!(bad, RootError::InvalidSuperKey(_)));

    // Rotate to strong SuperKey
    let res = backend
        .apply_setting(
            &sys,
            ExecutionContext::BootedAndroid,
            "apatch.superkey",
            SettingValue::SecretRotate {
                new_secret: "NewStrongKey99".into(),
            },
        )
        .unwrap();
    assert!(res.applied);
    assert!(!res.message.contains("NewStrongKey99"));
    assert_eq!(
        sys.get_permissions_mode(Path::new(APATCH_SUPERKEY_PATH))
            .unwrap(),
        0o600
    );

    let updated = res.updated_schema.unwrap();
    let item = schema_item(&updated, "apatch.superkey").unwrap();
    match &item.control {
        SettingControl::Secret {
            configured,
            masked_preview,
            ..
        } => {
            assert!(*configured);
            assert!(!masked_preview.contains("NewStrongKey99"));
            assert!(masked_preview.contains("Ne****99"));
        }
        other => panic!("unexpected control: {other:?}"),
    }

    // Load .kpm via kpatch
    let kpm_res = backend
        .apply_setting(
            &sys,
            ExecutionContext::BootedAndroid,
            "apatch.kpm.manage",
            SettingValue::KpmAction {
                action: "load".into(),
                path_or_name: "/data/adb/aura/hide.kpm".into(),
            },
        )
        .unwrap();
    assert!(kpm_res.applied);
}

#[test]
fn recovery_context_marks_bootmode_only_and_rejects_live_toggles() {
    let sys = MockSys::new()
        .with_file("/data/adb/magisk.db", b"sqlite")
        .with_file(
            "/proc/cmdline",
            "console=ttyMSM0 androidboot.slot_suffix=_b androidboot.hardware=cheetah",
        )
        .with_command(
            "uname",
            &["-r"],
            CommandOutput::ok("6.1.124-android14-11-g1111\n"),
        );

    assert_eq!(detect_active_slot(&sys), "_b");

    let backend = probe_backend(&sys, ExecutionContext::CustomRecovery);
    assert_eq!(
        backend.capabilities().variant,
        Some(RootVariant::RecoveryOffline)
    );
    let schema = backend
        .settings_schema(&sys, ExecutionContext::CustomRecovery)
        .unwrap();

    let zygisk = schema_item(&schema, "magisk.zygisk").unwrap();
    assert_eq!(zygisk.availability, SettingAvailability::BootmodeOnly);
    assert!(
        !zygisk
            .availability
            .is_interactive_in(ExecutionContext::CustomRecovery)
    );

    let boot_patch = schema_item(&schema, "root.boot_patch.launch").unwrap();
    assert_eq!(boot_patch.availability, SettingAvailability::Available);
    assert!(
        boot_patch
            .availability
            .is_interactive_in(ExecutionContext::CustomRecovery)
    );

    // BootmodeOnly setting rejected in CustomRecovery
    let err = backend
        .apply_setting(
            &sys,
            ExecutionContext::CustomRecovery,
            "magisk.zygisk",
            SettingValue::Bool(true),
        )
        .unwrap_err();
    assert!(matches!(err, RootError::UnsupportedInContext { .. }));

    // Available boot patch trigger succeeds in CustomRecovery
    let ok = backend
        .apply_setting(
            &sys,
            ExecutionContext::CustomRecovery,
            "root.boot_patch.launch",
            SettingValue::Trigger,
        )
        .unwrap();
    assert!(ok.applied);

    // Root installation and manager replacement controls exist with proper context gating & confirmation
    let root_install = schema_item(&schema, "root.install.execute").unwrap();
    assert_eq!(root_install.availability, SettingAvailability::Available);
    assert!(matches!(
        root_install.control,
        SettingControl::Action {
            confirm_prompt: Some(_),
            ..
        }
    ));

    let replace_mgrs = schema_item(&schema, "aura.takeover.replace_managers").unwrap();
    assert_eq!(replace_mgrs.availability, SettingAvailability::BootmodeOnly);
    assert!(
        !replace_mgrs
            .availability
            .is_interactive_in(ExecutionContext::CustomRecovery)
    );
    assert!(matches!(
        replace_mgrs.control,
        SettingControl::Action {
            confirm_prompt: Some(_),
            ..
        }
    ));
}

#[test]
fn native_aura_su_detected_live_and_offline_in_recovery() {
    let uapi_json = r#"{
        "abi_version": 1,
        "kmi": "android14-6.1",
        "boot_mode": "early_boot",
        "trust_mode": "aura_full",
        "frp_guard_active": false,
        "active_vfs_rules": 2,
        "active_uid_grants": 1,
        "authenticated": true
    }"#;
    let sys_live = MockSys::new()
        .with_dir("/sys/module/aura_su")
        .with_file("/data/adb/aura/uapi_live.json", uapi_json)
        .with_file("/data/adb/aura/version", "V261250\n")
        .with_file(
            "/data/adb/aura/trigger.json",
            r#"{"package_name":"com.sutvuebg.msdnrt","cert_sha256":"00","socket_name":"abc","label":"AURA","self_heal":true,"system_app":false}"#,
        )
        .with_file("/proc/bootconfig", "androidboot.slot_suffix = \"_b\"\n");

    let live_backend = probe_backend(&sys_live, ExecutionContext::BootedAndroid);
    let live_caps = live_backend.capabilities();
    assert_eq!(live_caps.family, Some(RootFamily::AuraSu));
    assert_eq!(live_caps.variant, Some(RootVariant::AuraSuNative));
    assert_eq!(live_caps.display_root_method(), "AURA-SU");
    assert_eq!(live_caps.kmi_string.as_deref(), Some("android14-6.1"));
    assert_eq!(live_caps.version_name, "AURA-SU V261250");

    let schema = live_backend
        .settings_schema(&sys_live, ExecutionContext::BootedAndroid)
        .unwrap();
    let lkm = schema_item(&schema, "aura_su.lkm.status").unwrap();
    assert!(matches!(
        &lkm.control,
        SettingControl::ReadOnlyBadge { value, .. } if value.contains("Loaded")
    ));
    let uapi = schema_item(&schema, "aura_su.uapi.status").unwrap();
    assert!(matches!(
        &uapi.control,
        SettingControl::ReadOnlyBadge { value, .. } if value.contains("Authenticated") && value.contains("aura_full")
    ));
    let takeover_status = schema_item(&schema, "aura.takeover.status").unwrap();
    assert!(matches!(
        &takeover_status.control,
        SettingControl::ReadOnlyBadge { value, tone }
            if value == "AURA-SU Native Sole Manager Active (Launcher Icon Ready)"
                && *tone == aura_core::BadgeTone::Success
    ));
    assert!(schema_item(&schema, "aura.takeover.replace_managers").is_none());

    let sys_rec = MockSys::new()
        .with_file("/data/adb/aura/su.key", "00")
        .with_file("/proc/bootconfig", "androidboot.slot_suffix = \"_b\"\n");
    let rec_backend = probe_backend(&sys_rec, ExecutionContext::CustomRecovery);
    assert_eq!(rec_backend.capabilities().family, Some(RootFamily::AuraSu));
    assert_eq!(
        rec_backend.capabilities().variant,
        Some(RootVariant::RecoveryOffline)
    );
    assert!(rec_backend.capabilities().version_name.contains("AURA-SU"));
}
