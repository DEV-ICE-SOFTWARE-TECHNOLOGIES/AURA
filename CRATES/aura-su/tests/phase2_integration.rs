#![cfg(feature = "full")]

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use aura_core::{ExecutionContext, RootFamily, RootVariant};
use aura_pkg::sha256_hex;
use aura_su::{
    AURA_MODULE_DIR, AURAD_STATE_PATH, CommandOutput, FsOps, LEGACY_AURA_MODULE_DIR, MockSys,
    RootError, SysEnv, TRIGGER_CERT_PIN_PATH, TakeoverConfig, TakeoverDaemonControl,
    TriggerAuthConfig, build_test_v2_signed_apk, run_takeover,
};

struct StubDaemonControl {
    restart_ok: bool,
    ping_euid: Result<u32, String>,
    socket_auth_ok: bool,
    restarted: AtomicBool,
}

impl Default for StubDaemonControl {
    fn default() -> Self {
        Self {
            restart_ok: true,
            ping_euid: Ok(0),
            socket_auth_ok: true,
            restarted: AtomicBool::new(false),
        }
    }
}

impl TakeoverDaemonControl for StubDaemonControl {
    fn restart_and_wait_daemon(
        &self,
        _sys: &dyn SysEnv,
        _binary_path: &Path,
    ) -> aura_su::RootResult<()> {
        self.restarted.store(true, Ordering::SeqCst);
        if self.restart_ok {
            Ok(())
        } else {
            Err(RootError::Takeover("daemon failed to bind socket".into()))
        }
    }

    fn ping_daemon_euid(&self, _sys: &dyn SysEnv) -> aura_su::RootResult<u32> {
        self.ping_euid.clone().map_err(RootError::Ipc)
    }

    fn verify_socket_auth(
        &self,
        _sys: &dyn SysEnv,
        _auth: &TriggerAuthConfig,
    ) -> aura_su::RootResult<()> {
        if self.socket_auth_ok {
            Ok(())
        } else {
            Err(RootError::PermissionDenied(
                "socket auth probe failed".into(),
            ))
        }
    }
}

fn build_magisk_takeover_fixture(include_legacy_aura: bool) -> (MockSys, String) {
    let cert_der = b"\x30\x82\x01\x00PHASE2_TRIGGER_CERT";
    let cert_pin = sha256_hex(cert_der);
    let apk_bytes = build_test_v2_signed_apk(cert_der);

    let sys = MockSys::new()
        .with_dir("/data/adb/modules")
        // Unrelated module that MUST remain untouched
        .with_file(
            "/data/adb/modules/playintegrity/module.prop",
            "id=playintegrity\nname=PIF\nversion=v1\nauthor=dev\ndescription=PIF\n",
        )
        .with_file("/data/adb/magisk.db", b"magisk-db-original")
        .with_file("/data/adb/magisk/stub.apk", b"old-magisk-stub-apk")
        // Source bundle to install
        .with_file(
            "/tmp/aura-src/module.prop",
            "id=dev.ice.aura\nname=AURA\nversion=v0.1.0\nversionCode=100\nauthor=DEV-ICE\ndescription=AURA\n",
        )
        .with_file("/tmp/aura-src/system/bin/aura", b"\x7fELF_AURA_ARM64_BIN")
        .with_file("/tmp/aura-src/system/app/AuraTrigger/AuraTrigger.apk", &apk_bytes)
        .with_file("/tmp/aura-src/service.sh", "#!/system/bin/sh\nexit 0\n")
        .with_file("/tmp/aura-src/post-fs-data.sh", "#!/system/bin/sh\nexit 0\n")
        .with_file("/tmp/aura-src/action.sh", "#!/system/bin/sh\nexit 0\n")
        // Backend & environment probes
        .with_command("magisk", &["-v"], CommandOutput::ok("28.1:MAGISK"))
        .with_command("magisk", &["-V"], CommandOutput::ok("28100"))
        .with_command("magisk", &["--sqlite", "SELECT value FROM settings WHERE key='zygisk'"], CommandOutput::ok("value=1\n"))
        .with_command("magisk", &["--sqlite", "SELECT value FROM settings WHERE key='denylist'"], CommandOutput::ok("value=1\n"))
        .with_command("magisk", &["--sqlite", "SELECT value FROM settings WHERE key='mnt_ns'"], CommandOutput::ok("value=0\n"))
        .with_command("magisk", &["--sqlite", "SELECT value FROM settings WHERE key='multiuser_mode'"], CommandOutput::ok("value=0\n"))
        .with_command("magisk", &["--denylist", "ls"], CommandOutput::ok("com.example.bank\n"))
        .with_command("magisk", &["--sqlite", "DELETE FROM strings WHERE key='requester'"], CommandOutput::ok(""))
        .with_command("getprop", &["ro.boot.slot_suffix"], CommandOutput::ok("_a"))
        .with_file("/proc/version", "Linux version 6.1.75-android14-11-g123")
        // Legacy managers + hidden stub
        .with_command("pm", &["list", "users"], CommandOutput::ok("Users:\n\tUserInfo{0:Owner:4c13} running\n"))
        .with_command(
            "pm",
            &["list", "packages", "--user", "0"],
            CommandOutput::ok("package:dev.ice.aura.trigger\npackage:com.topjohnwu.magisk\npackage:com.hidden.stub99\npackage:me.bmax.apatch\n"),
        )
        .with_command("magisk", &["--sqlite", "SELECT value FROM strings WHERE key='requester'"], CommandOutput::ok("value=com.hidden.stub99\n"))
        .with_command("pm", &["uninstall", "--user", "0", "com.topjohnwu.magisk"], CommandOutput::ok("Success\n"))
        .with_command("pm", &["uninstall", "--user", "0", "com.hidden.stub99"], CommandOutput::ok("Success\n"))
        .with_command("pm", &["uninstall", "--user", "0", "me.bmax.apatch"], CommandOutput::ok("Success\n"))
        .with_command("pm", &["install", "-r", "/data/local/tmp/aura_trigger_install.apk"], CommandOutput::ok("Success\n"))
        // Gate 2 `sh -n` checks
        .with_command("sh", &["-n", "/data/adb/modules/aura/service.sh"], CommandOutput::ok(""))
        .with_command("sh", &["-n", "/data/adb/modules/aura/post-fs-data.sh"], CommandOutput::ok(""))
        .with_command("sh", &["-n", "/data/adb/modules/aura/action.sh"], CommandOutput::ok(""));

    let sys = if include_legacy_aura {
        sys.with_file(
            "/data/adb/modules/dev.ice.aura/module.prop",
            "id=dev.ice.aura\nname=AURA Legacy\nversion=0.0.9\n",
        )
        .with_file("/data/adb/modules/dev.ice.aura/system/bin/aura", b"old-bin")
    } else {
        sys
    };

    (sys, cert_pin)
}

fn default_cfg(cert_pin: String) -> TakeoverConfig {
    TakeoverConfig {
        dry_run: false,
        source_dir: PathBuf::from("/tmp/aura-src"),
        current_euid: 0,
        pid: 4242,
        now_epoch_s: 1_765_000_000,
        version: env!("CARGO_PKG_VERSION").into(),
        pinned_trigger_cert_sha256: Some(cert_pin),
        context: ExecutionContext::BootedAndroid,
        remove_legacy_managers: false,
        write_guard_active: false,
    }
}

#[test]
fn takeover_happy_path_migrates_legacy_aura_passes_4_gates_and_cleans_legacy_managers() {
    let (sys, cert_pin) = build_magisk_takeover_fixture(true);
    let ctrl = StubDaemonControl::default();
    let mut cfg = default_cfg(cert_pin.clone());
    cfg.remove_legacy_managers = true;

    let report = run_takeover(&sys, &cfg, &ctrl).unwrap();
    assert!(report.succeeded);
    assert!(!report.rolled_back);
    assert!(report.migrated_from_legacy_aura);
    assert_eq!(report.backend_family, Some(RootFamily::Magisk));
    assert_eq!(report.backend_variant, Some(RootVariant::MagiskOfficial));
    assert!(report.magisk_stub_suppressed);
    assert!(ctrl.restarted.load(Ordering::SeqCst));

    let st = report.self_test.as_ref().unwrap();
    assert!(st.passed);
    assert_eq!(st.gates.len(), 4);
    assert!(st.gates.iter().all(|g| g.passed));

    // Canonical module staged with normalized id=aura and strict permissions
    let prop = sys
        .read_to_string(Path::new("/data/adb/modules/aura/module.prop"))
        .unwrap();
    assert!(prop.lines().any(|l| l == "id=aura"));
    assert_eq!(
        sys.get_permissions_mode(Path::new("/data/adb/modules/aura/system/bin/aura"))
            .unwrap(),
        0o755
    );
    assert_eq!(
        sys.get_permissions_mode(Path::new(
            "/data/adb/modules/aura/system/app/AuraTrigger/AuraTrigger.apk"
        ))
        .unwrap(),
        0o644
    );
    assert!(sys.is_file(Path::new("/data/adb/modules/aura/aura.sha256")));

    // Legacy AURA directory migrated & removed; unrelated module untouched
    assert!(!sys.exists(Path::new(LEGACY_AURA_MODULE_DIR)));
    assert!(sys.is_file(Path::new("/data/adb/modules/playintegrity/module.prop")));

    // Cert pin & takeover receipt persisted with 0600
    assert_eq!(
        sys.read_to_string(Path::new(TRIGGER_CERT_PIN_PATH))
            .unwrap()
            .trim(),
        cert_pin
    );
    assert_eq!(
        sys.get_permissions_mode(Path::new(TRIGGER_CERT_PIN_PATH))
            .unwrap(),
        0o600
    );
    assert!(sys.is_file(Path::new(AURAD_STATE_PATH)));
    assert_eq!(
        sys.get_permissions_mode(Path::new(AURAD_STATE_PATH))
            .unwrap(),
        0o600
    );

    // Legacy managers uninstalled, AuraTrigger Launcher Icon installed, & Magisk stub suppressed
    assert!(sys.is_file(Path::new(
        "/data/adb/modules/aura/aura-assets/AuraTrigger/AuraTrigger.apk"
    )));
    assert!(sys.was_invoked(
        "pm",
        &["install", "-r", "/data/local/tmp/aura_trigger_install.apk"]
    ));
    assert_eq!(
        report.removed_legacy_managers,
        vec![
            "com.hidden.stub99".to_string(),
            "com.topjohnwu.magisk".to_string(),
            "me.bmax.apatch".to_string(),
        ]
    );
    assert!(!sys.exists(Path::new("/data/adb/magisk/stub.apk")));
    assert!(sys.was_invoked(
        "magisk",
        &["--sqlite", "DELETE FROM strings WHERE key='requester'"]
    ));
}

#[test]
fn takeover_dry_run_and_non_root_preflight() {
    let (sys, cert_pin) = build_magisk_takeover_fixture(true);
    let ctrl = StubDaemonControl::default();

    let mut dry_cfg = default_cfg(cert_pin.clone());
    dry_cfg.dry_run = true;
    let dry_report = run_takeover(&sys, &dry_cfg, &ctrl).unwrap();
    assert!(dry_report.dry_run);
    assert!(dry_report.succeeded);
    assert!(dry_report.migrated_from_legacy_aura);
    assert!(!sys.exists(Path::new(AURA_MODULE_DIR)));
    assert!(sys.exists(Path::new(LEGACY_AURA_MODULE_DIR)));
    assert!(!ctrl.restarted.load(Ordering::SeqCst));

    let mut non_root_cfg = default_cfg(cert_pin);
    non_root_cfg.current_euid = 2000;
    assert!(matches!(
        run_takeover(&sys, &non_root_cfg, &ctrl),
        Err(RootError::PermissionDenied(_))
    ));
}

fn assert_rolled_back_cleanly(sys: &MockSys, expect_legacy_aura_restored: bool) {
    if expect_legacy_aura_restored {
        assert!(sys.is_file(Path::new("/data/adb/modules/dev.ice.aura/module.prop")));
    }
    assert!(!sys.exists(Path::new(AURA_MODULE_DIR)));
    assert!(!sys.exists(Path::new(AURAD_STATE_PATH)));
    assert!(sys.exists(Path::new("/data/adb/magisk/stub.apk")));
    assert!(!sys.was_invoked("pm", &["uninstall", "--user", "0", "com.topjohnwu.magisk"]));
    assert!(!sys.was_invoked("pm", &["uninstall", "--user", "0", "com.hidden.stub99"]));
    assert!(!sys.was_invoked("pm", &["uninstall", "--user", "0", "me.bmax.apatch"]));
}

#[test]
fn rollback_triggered_when_gate_1_daemon_uid_fails() {
    let (sys, cert_pin) = build_magisk_takeover_fixture(true);
    let ctrl = StubDaemonControl {
        ping_euid: Ok(2000),
        ..StubDaemonControl::default()
    };
    let report = run_takeover(&sys, &default_cfg(cert_pin), &ctrl).unwrap();
    assert!(!report.succeeded);
    assert!(report.rolled_back);
    assert!(report.removed_legacy_managers.is_empty());
    let st = report.self_test.unwrap();
    assert!(!st.gates[0].passed);
    assert_rolled_back_cleanly(&sys, true);
}

#[test]
fn rollback_triggered_when_gate_2_boot_persistence_fails() {
    let (sys, cert_pin) = build_magisk_takeover_fixture(false);
    // Inject syntax error into sh -n check for service.sh
    sys.set_command(
        "sh",
        &["-n", "/data/adb/modules/aura/service.sh"],
        CommandOutput::err(2, "syntax error: unexpected EOF"),
    );
    let ctrl = StubDaemonControl::default();
    let report = run_takeover(&sys, &default_cfg(cert_pin), &ctrl).unwrap();
    assert!(!report.succeeded);
    assert!(report.rolled_back);
    let st = report.self_test.unwrap();
    assert!(st.gates[0].passed);
    assert!(!st.gates[1].passed);
    assert_rolled_back_cleanly(&sys, false);
}

#[test]
fn rollback_triggered_when_gate_3_socket_auth_fails() {
    let (sys, cert_pin) = build_magisk_takeover_fixture(true);
    let ctrl = StubDaemonControl {
        socket_auth_ok: false,
        ..StubDaemonControl::default()
    };
    let report = run_takeover(&sys, &default_cfg(cert_pin), &ctrl).unwrap();
    assert!(!report.succeeded);
    assert!(report.rolled_back);
    let st = report.self_test.unwrap();
    assert!(st.gates[0].passed);
    assert!(st.gates[1].passed);
    assert!(!st.gates[2].passed);
    assert_rolled_back_cleanly(&sys, true);
}

#[test]
fn rollback_triggered_when_gate_4_backend_rw_fails() {
    struct Gate4BreakDaemonControl {
        drop_magisk_probe: bool,
    }

    impl TakeoverDaemonControl for Gate4BreakDaemonControl {
        fn restart_and_wait_daemon(
            &self,
            sys: &dyn SysEnv,
            _binary_path: &Path,
        ) -> aura_su::RootResult<()> {
            if self.drop_magisk_probe {
                // Simulate daemon-side module disable / missing state after restart
                sys.write_bytes(Path::new("/data/adb/modules/aura/disable"), b"")?;
            }
            Ok(())
        }

        fn ping_daemon_euid(&self, _sys: &dyn SysEnv) -> aura_su::RootResult<u32> {
            Ok(0)
        }

        fn verify_socket_auth(
            &self,
            _sys: &dyn SysEnv,
            _auth: &TriggerAuthConfig,
        ) -> aura_su::RootResult<()> {
            Ok(())
        }
    }

    let (sys, cert_pin) = build_magisk_takeover_fixture(true);
    let ctrl = Gate4BreakDaemonControl {
        drop_magisk_probe: true,
    };
    let report = run_takeover(&sys, &default_cfg(cert_pin), &ctrl).unwrap();
    assert!(!report.succeeded);
    assert!(report.rolled_back);
    let st = report.self_test.unwrap();
    assert!(st.gates[0].passed);
    assert!(st.gates[1].passed);
    assert!(st.gates[2].passed);
    assert!(!st.gates[3].passed);
    assert_rolled_back_cleanly(&sys, true);
}

#[test]
fn rollback_triggered_when_phase_4_daemon_restart_fails() {
    let (sys, cert_pin) = build_magisk_takeover_fixture(true);
    let ctrl = StubDaemonControl {
        restart_ok: false,
        ..StubDaemonControl::default()
    };
    let report = run_takeover(&sys, &default_cfg(cert_pin), &ctrl).unwrap();
    assert!(!report.succeeded);
    assert!(report.rolled_back);
    assert!(report.self_test.is_none());
    assert_rolled_back_cleanly(&sys, true);
}

#[test]
fn takeover_default_preserves_legacy_managers_unless_opted_in() {
    let (sys, cert_pin) = build_magisk_takeover_fixture(true);
    let ctrl = StubDaemonControl::default();
    let cfg = default_cfg(cert_pin);
    assert!(!cfg.remove_legacy_managers);

    let report = run_takeover(&sys, &cfg, &ctrl).unwrap();
    assert!(report.succeeded);
    assert!(!report.rolled_back);
    assert!(
        report.removed_legacy_managers.is_empty(),
        "default takeover must preserve existing root managers unless opted in"
    );
    assert!(!report.magisk_stub_suppressed);
    assert!(
        !sys.exists(Path::new(
            "/data/adb/modules/aura/system/app/AuraTrigger/AuraTrigger.apk"
        )),
        "companion takeover must not stage AuraTrigger into system/app overlay"
    );
    assert!(
        sys.is_file(Path::new(
            "/data/adb/modules/aura/aura-assets/AuraTrigger/AuraTrigger.apk"
        )),
        "companion takeover must keep AuraTrigger staged under aura-assets"
    );
    assert!(
        !sys.was_invoked(
            "pm",
            &["install", "-r", "/data/local/tmp/aura_trigger_install.apk"]
        ),
        "companion takeover must not install AuraTrigger launcher APK"
    );

    let state_json = sys.read_to_string(Path::new(AURAD_STATE_PATH)).unwrap();
    let state: aura_su::TakeoverState = serde_json::from_str(&state_json).unwrap();
    assert!(!state.sole_manager);
}

#[test]
fn takeover_supports_aura_assets_source_layout_for_companion_and_sole_manager() {
    let cert_der = b"\x30\x82\x01\x00ASSETS_LAYOUT_CERT";
    let cert_pin = sha256_hex(cert_der);
    let apk_bytes = build_test_v2_signed_apk(cert_der);

    let build_sys = || {
        MockSys::new()
            .with_dir("/data/adb/modules")
            .with_file(
                "/tmp/aura-assets-src/module.prop",
                "id=aura\nname=AURA\nversion=v0.1.0\n",
            )
            .with_file("/tmp/aura-assets-src/system/bin/aura", b"\x7fELF_AURA_BIN")
            .with_file(
                "/tmp/aura-assets-src/aura-assets/AuraTrigger/AuraTrigger.apk",
                &apk_bytes,
            )
            .with_file(
                "/tmp/aura-assets-src/aura-assets/AuraTrigger/trigger.cert.sha256",
                format!("{cert_pin}\n"),
            )
            .with_file(
                "/tmp/aura-assets-src/sepolicy.rule",
                "allow untrusted_app_all su unix_stream_socket { connectto read write getattr getopt }\n",
            )
            .with_file("/tmp/aura-assets-src/service.sh", "#!/system/bin/sh\nexit 0\n")
            .with_file(
                "/tmp/aura-assets-src/post-fs-data.sh",
                "#!/system/bin/sh\nexit 0\n",
            )
            .with_file("/tmp/aura-assets-src/action.sh", "#!/system/bin/sh\nexit 0\n")
            .with_command("ksud", &["-V"], CommandOutput::ok("ksud 1.0.5-next\n"))
            .with_command("getprop", &["ro.boot.slot_suffix"], CommandOutput::ok("_a"))
            .with_file("/proc/version", "Linux version 6.1.75-android14-11-g123")
            .with_command(
                "pm",
                &["list", "users"],
                CommandOutput::ok("Users:\n\tUserInfo{0:Owner:4c13} running\n"),
            )
            .with_command(
                "pm",
                &["list", "packages", "--user", "0"],
                CommandOutput::ok("package:com.rifsxd.ksunext\n"),
            )
            .with_command(
                "pm",
                &["uninstall", "--user", "0", "com.rifsxd.ksunext"],
                CommandOutput::ok("Success\n"),
            )
            .with_command(
                "pm",
                &["install", "-r", "/data/local/tmp/aura_trigger_install.apk"],
                CommandOutput::ok("Success\n"),
            )
            .with_command("sh", &["-n", "/data/adb/modules/aura/service.sh"], CommandOutput::ok(""))
            .with_command("sh", &["-n", "/data/adb/modules/aura/post-fs-data.sh"], CommandOutput::ok(""))
            .with_command("sh", &["-n", "/data/adb/modules/aura/action.sh"], CommandOutput::ok(""))
    };

    let ctrl = StubDaemonControl::default();

    // 1. Companion mode preserves KernelSU-Next and does not install AuraTrigger
    let sys_companion = build_sys();
    let mut cfg = default_cfg(cert_pin.clone());
    cfg.source_dir = PathBuf::from("/tmp/aura-assets-src");
    cfg.remove_legacy_managers = false;
    let rep_companion = run_takeover(&sys_companion, &cfg, &ctrl).unwrap();
    assert!(rep_companion.succeeded);
    assert!(rep_companion.removed_legacy_managers.is_empty());
    assert!(sys_companion.is_file(Path::new("/data/adb/modules/aura/sepolicy.rule")));
    assert!(!sys_companion.exists(Path::new(
        "/data/adb/modules/aura/system/app/AuraTrigger/AuraTrigger.apk"
    )));
    assert!(!sys_companion.was_invoked(
        "pm",
        &["install", "-r", "/data/local/tmp/aura_trigger_install.apk"]
    ));

    // 2. Explicit sole-manager takeover installs AuraTrigger & removes KernelSU-Next
    let sys_sole = build_sys();
    cfg.remove_legacy_managers = true;
    let rep_sole = run_takeover(&sys_sole, &cfg, &ctrl).unwrap();
    assert!(rep_sole.succeeded);
    assert_eq!(
        rep_sole.removed_legacy_managers,
        vec!["com.rifsxd.ksunext".to_string()]
    );
    assert!(sys_sole.is_file(Path::new(
        "/data/adb/modules/aura/system/app/AuraTrigger/AuraTrigger.apk"
    )));
    assert!(sys_sole.is_file(Path::new(
        "/data/adb/modules/aura/aura-assets/AuraTrigger/AuraTrigger.apk"
    )));
    assert!(sys_sole.was_invoked(
        "pm",
        &["install", "-r", "/data/local/tmp/aura_trigger_install.apk"]
    ));
    let state: aura_su::TakeoverState = serde_json::from_str(
        &sys_sole
            .read_to_string(Path::new(AURAD_STATE_PATH))
            .unwrap(),
    )
    .unwrap();
    assert!(state.sole_manager);
}
