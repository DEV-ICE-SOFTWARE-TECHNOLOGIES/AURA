#![cfg(feature = "full")]

use aura_core::{
    AuraApp, ExecutionContext, FrameOutcome, InputEvent, NavTab, Rect, RuntimeControlState,
    SettingAvailability, SettingSchema, SettingValue, ThemeId, UiAction, WizardManifest,
};
use aura_su::{APATCH_SUPERKEY_PATH, CommandOutput, MockSys, probe_backend};

fn build_magisk_schema() -> SettingSchema {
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
        .with_file("/data/adb/magisk/.backup/.sha1", "deadbeef1234\n")
        .with_file(
            "/data/system/packages.list",
            "com.example.bank 10123 0 /data/user/0/com.example.bank\n",
        );
    let backend = probe_backend(&sys, ExecutionContext::BootedAndroid);
    backend
        .settings_schema(&sys, ExecutionContext::BootedAndroid)
        .unwrap()
}

fn build_kitsune_schema() -> SettingSchema {
    let sys = MockSys::new()
        .with_command("magisk", &["-v"], CommandOutput::ok("27.2-kitsune\n"))
        .with_command("magisk", &["-V"], CommandOutput::ok("27200\n"))
        .with_command(
            "magisk",
            &["--sqlite", "SELECT value FROM settings WHERE key='sulist'"],
            CommandOutput::ok("value=1\n"),
        )
        .with_command("magiskhide", &["ls"], CommandOutput::ok("com.bank.app\n"))
        .with_file(
            "/data/system/packages.list",
            "com.bank.app 10123 0 /data/user/0/com.bank.app\ncom.game.app 10124 0 /data/user/0/com.game.app\n",
        );
    let backend = probe_backend(&sys, ExecutionContext::BootedAndroid);
    backend
        .settings_schema(&sys, ExecutionContext::BootedAndroid)
        .unwrap()
}

fn build_ksu_susfs_schema() -> SettingSchema {
    let sys = MockSys::new()
        .with_command("ksud", &["-V"], CommandOutput::ok("SukiSU-Ultra 1.2.0\n"))
        .with_command("ksud", &["susfs", "version"], CommandOutput::ok("1.5.5\n"))
        .with_command(
            "uname",
            &["-r"],
            CommandOutput::ok("6.1.99-android14-4-g5678\n"),
        )
        .with_file(
            "/data/system/packages.list",
            "com.termux 10241 0 /data/user/0/com.termux\n",
        );
    let backend = probe_backend(&sys, ExecutionContext::BootedAndroid);
    backend
        .settings_schema(&sys, ExecutionContext::BootedAndroid)
        .unwrap()
}

fn build_apatch_schema() -> SettingSchema {
    let sys = MockSys::new()
        .with_command("apd", &["-V"], CommandOutput::ok("apd 11022\n"))
        .with_file(APATCH_SUPERKEY_PATH, "StrongKey123")
        .with_file(
            "/data/system/packages.list",
            "com.example.app 10190 0 /data/user/0/com.example.app\n",
        );
    let backend = probe_backend(&sys, ExecutionContext::BootedAndroid);
    backend
        .settings_schema(&sys, ExecutionContext::BootedAndroid)
        .unwrap()
}

fn build_recovery_schema() -> SettingSchema {
    let sys = MockSys::new()
        .with_file("/data/adb/magisk.db", b"sqlite")
        .with_file(
            "/proc/cmdline",
            "console=ttyMSM0 androidboot.slot_suffix=_b",
        )
        .with_command(
            "uname",
            &["-r"],
            CommandOutput::ok("6.1.124-android14-11-g1111\n"),
        );
    let backend = probe_backend(&sys, ExecutionContext::CustomRecovery);
    backend
        .settings_schema(&sys, ExecutionContext::CustomRecovery)
        .unwrap()
}

fn find_hit_scrolling(app: &mut AuraApp, predicate: impl Fn(&UiAction) -> bool) -> Option<Rect> {
    app.scroll.offset = 0.0;
    let _ = app.render_display_list();
    let max_off = app.scroll.max_offset;
    let mut off = 0.0f32;
    loop {
        app.scroll.offset = off;
        let _ = app.render_display_list();
        if let Some((rect, _)) = app.hit_regions.iter().find(|(_, a)| predicate(a)) {
            return Some(*rect);
        }
        if off >= max_off {
            return None;
        }
        off = (off + 450.0).min(max_off);
    }
}

fn tap_rect(app: &mut AuraApp, rect: Rect) -> FrameOutcome {
    let x = (rect.x + rect.w * 0.5) as i32;
    let y = (rect.y + rect.h * 0.5) as i32;
    let _ = app.handle_event(InputEvent::TouchDown { x, y });
    app.handle_event(InputEvent::TouchUp { x, y })
}

fn settle_animations(app: &mut AuraApp) {
    for _ in 0..12 {
        app.tick(0.05);
    }
}

#[test]
fn headless_renders_all_five_tabs_across_all_themes_and_schemas() {
    let schemas = [
        ("magisk", build_magisk_schema()),
        ("kitsune", build_kitsune_schema()),
        ("ksu_susfs", build_ksu_susfs_schema()),
        ("apatch", build_apatch_schema()),
        ("recovery", build_recovery_schema()),
    ];

    for (name, schema) in schemas {
        for theme in ThemeId::ALL {
            let mut app = AuraApp::new(WizardManifest::builtin_demo(), 1080, 2340);
            app.set_theme_animated(theme);
            app.theme_from = theme.palette();
            app.set_root_schema(schema.clone());
            app.set_runtime_state(RuntimeControlState::simulated());

            for tab in NavTab::ALL {
                app.switch_tab(tab);
                settle_animations(&mut app);
                let dl_empty = app.render_display_list().is_empty();
                assert!(!dl_empty, "empty display list for {name}/{theme:?}/{tab:?}");
                let pix = app
                    .render_into_cached()
                    .expect("pixmap render should succeed");
                assert_eq!(pix.width(), 1080);
                assert_eq!(pix.height(), 2340);
            }
        }
    }
}

#[test]
fn recovery_context_disables_bootmode_only_controls_and_webui() {
    let schema = build_recovery_schema();
    let bootmode_keys: Vec<String> = schema
        .groups
        .iter()
        .flat_map(|g| g.items.iter())
        .filter(|i| i.availability == SettingAvailability::BootmodeOnly)
        .map(|i| i.key.clone())
        .collect();
    assert!(!bootmode_keys.is_empty());

    let mut app = AuraApp::new(WizardManifest::builtin_demo(), 1440, 3120);
    app.set_root_schema(schema);
    app.switch_tab(NavTab::Root);
    settle_animations(&mut app);

    // Scroll through Root tab and verify no interactive ApplySetting hit regions exist for BootmodeOnly items.
    for offset in [0.0f32, 600.0, 1200.0] {
        app.scroll.offset = offset;
        let _ = app.render_display_list();
        for (_, action) in &app.hit_regions {
            if let UiAction::ApplySetting { key, .. } = action {
                assert!(
                    !bootmode_keys.contains(key),
                    "BootmodeOnly key {key} must not have interactive hit region in CustomRecovery"
                );
            }
        }
    }

    // Even if dispatched directly, ApplySetting on a BootmodeOnly key in Recovery must be rejected.
    app.hit_regions.push((
        Rect::new(100.0, 400.0, 200.0, 60.0),
        UiAction::ApplySetting {
            key: bootmode_keys[0].clone(),
            value: SettingValue::Bool(false),
        },
    ));
    let outcome = app.handle_event(InputEvent::TouchUp { x: 150, y: 420 });
    assert_eq!(outcome, FrameOutcome::Redraw);
    assert!(
        app.status_banner
            .as_deref()
            .is_some_and(|b| b.contains("BOOTMODE ONLY"))
    );

    // WebUI controls in System tab are also blocked in CustomRecovery.
    app.switch_tab(NavTab::System);
    settle_animations(&mut app);
    app.scroll.offset = 1400.0;
    let _ = app.render_display_list();
    assert!(
        !app.hit_regions
            .iter()
            .any(|(_, a)| matches!(a, UiAction::ToggleWebUi | UiAction::RotateWebUiToken)),
        "WebUI controls must not be interactive in CustomRecovery"
    );
}

#[test]
fn interactive_root_controls_and_system_runtime_controls_emit_outcomes() {
    let mut app = AuraApp::new(WizardManifest::builtin_demo(), 1440, 3120);
    app.set_root_schema(build_ksu_susfs_schema());
    app.switch_tab(NavTab::Root);
    settle_animations(&mut app);
    let _ = app.render_display_list();

    // 1. Toggle control (`ksu.default_unmount`)
    let toggle_rect = app
        .hit_regions
        .iter()
        .find_map(|(r, a)| match a {
            UiAction::ApplySetting {
                key,
                value: SettingValue::Bool(_),
            } if key == "ksu.default_unmount" => Some(*r),
            _ => None,
        })
        .expect("ksu.default_unmount toggle hit region");
    assert!(matches!(
        tap_rect(&mut app, toggle_rect),
        FrameOutcome::ApplyRootSetting {
            key,
            value: SettingValue::Bool(false)
        } if key == "ksu.default_unmount"
    ));

    // 2. Select control (`ksu.mount_mode`)
    let _ = app.render_display_list();
    let select_rect = app
        .hit_regions
        .iter()
        .find_map(|(r, a)| match a {
            UiAction::ApplySetting {
                key,
                value: SettingValue::String(v),
            } if key == "ksu.mount_mode" && v == "magic_mount" => Some(*r),
            _ => None,
        })
        .expect("ksu.mount_mode select option hit region");
    assert!(matches!(
        tap_rect(&mut app, select_rect),
        FrameOutcome::ApplyRootSetting {
            key,
            value: SettingValue::String(v)
        } if key == "ksu.mount_mode" && v == "magic_mount"
    ));
    // `ksu.mount_mode` has RebootRequirement::Recommended -> pending_reboot banner must activate.
    assert!(app.root_schema.pending_reboot);

    // 3. AppList expand + AppToggle
    let _ = app.render_display_list();
    let expand_rect = app
        .hit_regions
        .iter()
        .find_map(|(r, a)| match a {
            UiAction::ToggleAppListExpanded(k) if k == "ksu.app_profiles" => Some(*r),
            _ => None,
        })
        .expect("ksu.app_profiles expand hit region");
    assert_eq!(tap_rect(&mut app, expand_rect), FrameOutcome::Redraw);
    assert_eq!(app.expanded_app_list.as_deref(), Some("ksu.app_profiles"));

    let _ = app.render_display_list();
    let app_row_rect = app
        .hit_regions
        .iter()
        .find_map(|(r, a)| match a {
            UiAction::ApplySetting {
                key,
                value: SettingValue::AppToggle { package_name, .. },
            } if key == "ksu.app_profiles" && package_name == "com.termux" => Some(*r),
            _ => None,
        })
        .expect("expanded app row hit region");
    assert!(matches!(
        tap_rect(&mut app, app_row_rect),
        FrameOutcome::ApplyRootSetting {
            key,
            value: SettingValue::AppToggle { package_name, .. }
        } if key == "ksu.app_profiles" && package_name == "com.termux"
    ));

    // 4. Action without confirm_prompt emits Trigger directly
    let direct_action_rect = find_hit_scrolling(&mut app, |a| {
        matches!(
            a,
            UiAction::ApplySetting {
                key,
                value: SettingValue::Trigger
            } if key == "root.boot_patch.launch"
        )
    })
    .expect("root.boot_patch.launch direct action hit region");
    assert_eq!(
        tap_rect(&mut app, direct_action_rect),
        FrameOutcome::ApplyRootSetting {
            key: "root.boot_patch.launch".into(),
            value: SettingValue::Trigger,
        }
    );

    // 4b. Action with confirm_prompt (simulated_demo) opens modal, blocks background hits, and Confirm emits Trigger
    app.set_root_schema(SettingSchema::simulated_demo());
    let modal_action_rect = find_hit_scrolling(&mut app, |a| {
        matches!(
            a,
            UiAction::RequestConfirmSettingAction { key, .. } if key == "root.boot_patch.launch"
        )
    })
    .expect("simulated_demo confirm action hit region");
    assert_eq!(tap_rect(&mut app, modal_action_rect), FrameOutcome::Redraw);
    assert!(app.pending_confirm_action.is_some());

    settle_animations(&mut app);
    let _ = app.render_display_list();
    assert!(
        app.hit_regions.iter().all(|(_, a)| matches!(
            a,
            UiAction::CancelConfirmSettingAction | UiAction::ConfirmSettingAction
        )),
        "confirm modal must block background hits"
    );
    let confirm_rect = app
        .hit_regions
        .iter()
        .find_map(|(r, a)| (*a == UiAction::ConfirmSettingAction).then_some(*r))
        .expect("modal confirm hit region");
    assert_eq!(
        tap_rect(&mut app, confirm_rect),
        FrameOutcome::ApplyRootSetting {
            key: "root.boot_patch.launch".into(),
            value: SettingValue::Trigger,
        }
    );
    assert!(app.pending_confirm_action.is_none());

    // 5. System tab universal runtime controls (Phase 4 WebUI controls live + snapshot restore active)
    app.switch_tab(NavTab::System);
    settle_animations(&mut app);

    let webui_toggle_rect = find_hit_scrolling(&mut app, |a| matches!(a, UiAction::ToggleWebUi))
        .expect("Localhost WebUI toggle hit region must be visible in System tab");
    assert_eq!(
        tap_rect(&mut app, webui_toggle_rect),
        FrameOutcome::WebUiControl {
            action: "start".into(),
            port: Some(8484),
        }
    );
    assert!(app.runtime_state.webui_enabled);

    let webui_rotate_rect =
        find_hit_scrolling(&mut app, |a| matches!(a, UiAction::RotateWebUiToken))
            .expect("Localhost WebUI rotate-token hit region must be visible in System tab");
    assert_eq!(
        tap_rect(&mut app, webui_rotate_rect),
        FrameOutcome::WebUiControl {
            action: "rotate_token".into(),
            port: Some(8484),
        }
    );

    let restore_rect = find_hit_scrolling(&mut app, |a| {
        matches!(
            a,
            UiAction::RequestConfirmSettingAction { key, .. } if key == "aura.rollback.restore"
        )
    })
    .expect("Rollback restore hit region");
    assert_eq!(tap_rect(&mut app, restore_rect), FrameOutcome::Redraw);
    settle_animations(&mut app);
    let _ = app.render_display_list();
    let confirm_restore_rect = app
        .hit_regions
        .iter()
        .find_map(|(r, a)| (*a == UiAction::ConfirmSettingAction).then_some(*r))
        .expect("Rollback confirm hit region");
    assert_eq!(
        tap_rect(&mut app, confirm_restore_rect),
        FrameOutcome::RestoreSnapshot {
            snapshot_id: "snap-20261214-01".into(),
        }
    );
}
