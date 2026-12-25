//! Pure-Rust OS-free Schema v2 dependency, conflict, net-delta storage, and strategy resolver.
//!
//! Re-exports `aura_core::resolver` and verifies all AURA GApps resolution invariants.

#![forbid(unsafe_code)]

pub use aura_core::resolver::{
    DeviceStorageState, InstallStrategy, PartitionBudget, PartitionFsKind, ResolutionReport,
    apply_selection_change, detect_dependency_cycles, resolve_plan,
};

#[cfg(test)]
mod tests {
    use super::*;
    use aura_core::schema::{InstallTarget, PartitionSpaceGuard, WizardItem, WizardManifest};

    fn make_gapps_items() -> Vec<WizardItem> {
        vec![
            WizardItem {
                id: "tier_core".into(),
                title: "Google Core (GMS)".into(),
                radio_group: Some("core".into()),
                selected: true,
                size_mb: 180,
                download_kb: Some(80_000),
                conflicts: vec!["tier_microg".into()],
                ..Default::default()
            },
            WizardItem {
                id: "tier_microg".into(),
                title: "MicroG FOSS Core".into(),
                radio_group: Some("core".into()),
                selected: false,
                size_mb: 45,
                download_kb: Some(22_000),
                conflicts: vec!["tier_core".into()],
                requires_signature_spoofing: true,
                ..Default::default()
            },
            WizardItem {
                id: "pixel_launcher".into(),
                title: "Pixel Launcher".into(),
                selected: true,
                depends: vec!["tier_core".into()],
                replaces_aosp: vec!["/product/priv-app/Launcher3QuickStep".into()],
                requires_gms: Some(true),
                size_mb: 40,
                ..Default::default()
            },
            WizardItem {
                id: "pixel_wallpapers".into(),
                title: "Pixel Wallpapers & Themes".into(),
                selected: true,
                requires_gms: Some(false),
                replaces_aosp: vec!["/product/priv-app/ThemePicker".into()],
                size_mb: 60,
                ..Default::default()
            },
            WizardItem {
                id: "pixel_asi".into(),
                title: "Pixel Intelligence".into(),
                selected: false,
                depends: vec!["pixel_launcher".into()],
                requires_gms: Some(true),
                partition: Some("system_ext".into()),
                size_mb: 55,
                ..Default::default()
            },
            WizardItem {
                id: "google_photos".into(),
                title: "Google Photos".into(),
                selected: true,
                install_target: InstallTarget::DataPreferred,
                replaces_aosp: vec!["/product/app/Gallery2".into()],
                size_mb: 120,
                ..Default::default()
            },
        ]
    }

    fn base_manifest() -> WizardManifest {
        let mut m = WizardManifest::builtin_demo();
        m.compat.partition_space_guard = Some(PartitionSpaceGuard {
            product_min_mb: 50,
            system_ext_min_mb: 20,
            data_min_mb: 256,
        });
        m.compat.check_first_boot_gms = true;
        m.compat.check_signature_spoofing = true;
        m
    }

    #[test]
    fn transitive_depends_auto_enable_and_cascade_disable() {
        let mut items = make_gapps_items();
        // Disable pixel_launcher first
        let _ = apply_selection_change(&mut items, 2);
        assert!(!items[2].selected);
        // Enable pixel_asi (depends on pixel_launcher -> tier_core)
        let notes = apply_selection_change(&mut items, 4);
        assert!(items[4].selected);
        assert!(items[2].selected, "pixel_launcher should auto-enable");
        assert!(items[0].selected, "tier_core should stay enabled");
        assert!(notes.iter().any(|n| n.contains("pixel_launcher")));

        // Disable pixel_launcher -> pixel_asi must cascade-disable
        let notes2 = apply_selection_change(&mut items, 2);
        assert!(!items[2].selected);
        assert!(!items[4].selected, "pixel_asi should cascade-disable");
        assert!(notes2.iter().any(|n| n.contains("pixel_asi")));
    }

    #[test]
    fn detects_direct_and_three_node_dependency_cycles() {
        let two_cycle = vec![
            WizardItem {
                id: "a".into(),
                depends: vec!["b".into()],
                ..Default::default()
            },
            WizardItem {
                id: "b".into(),
                depends: vec!["a".into()],
                ..Default::default()
            },
        ];
        let err = detect_dependency_cycles(&two_cycle).unwrap_err();
        assert!(err.len() >= 3);

        let three_cycle = vec![
            WizardItem {
                id: "a".into(),
                depends: vec!["b".into()],
                ..Default::default()
            },
            WizardItem {
                id: "b".into(),
                depends: vec!["c".into()],
                ..Default::default()
            },
            WizardItem {
                id: "c".into(),
                depends: vec!["a".into()],
                ..Default::default()
            },
        ];
        assert!(detect_dependency_cycles(&three_cycle).is_err());

        let dag = make_gapps_items();
        assert!(detect_dependency_cycles(&dag).is_ok());
    }

    #[test]
    fn microg_blocks_gms_only_but_allows_pixel_wallpapers() {
        let mut items = make_gapps_items();
        // Switch core radio to tier_microg (index 1)
        let _ = apply_selection_change(&mut items, 1);
        assert!(items[1].selected, "tier_microg selected");
        assert!(!items[0].selected, "tier_core deselected");
        assert!(
            !items[2].selected,
            "pixel_launcher (requires_gms=true) must be disabled"
        );
        assert!(
            items[3].selected,
            "pixel_wallpapers (requires_gms=false) must stay enabled with MicroG"
        );

        let report = resolve_plan(
            &base_manifest(),
            &items,
            &DeviceStorageState::simulated(),
            None,
        );
        assert!(report.requires_signature_spoofing);
        assert!(
            report
                .disabled_by_conflict
                .contains(&"pixel_launcher".to_string())
        );
    }

    #[test]
    fn net_delta_subtracts_deduplicated_existing_aosp_sizes() {
        let mut items = make_gapps_items();
        // Duplicate the same replaces_aosp path across two selected items to verify dedup
        items[3]
            .replaces_aosp
            .push("/product/priv-app/Launcher3QuickStep".into());

        let mut storage = DeviceStorageState::simulated();
        storage.product_free_mb = 500;
        storage
            .existing_aosp_sizes_mb
            .insert("/product/priv-app/Launcher3QuickStep".into(), 20);
        storage
            .existing_aosp_sizes_mb
            .insert("/product/priv-app/ThemePicker".into(), 30);
        storage
            .existing_aosp_sizes_mb
            .insert("/product/app/Gallery2".into(), 10);

        let report = resolve_plan(&base_manifest(), &items, &storage, None);
        // Gross on /product: 180 (core) + 40 (launcher) + 60 (wallpapers) + 120 (photos) = 400
        assert_eq!(report.product.gross_required_mb, 400);
        // Reclaimed (deduplicated): 20 + 30 + 10 = 60
        assert_eq!(report.product.reclaimed_aosp_mb, 60);
        assert_eq!(report.product.net_delta_mb, 340);
        assert_eq!(report.product.remaining_after_mb, 160);
        assert!(report.product.fits);
        assert_eq!(
            report.recommended_strategy,
            InstallStrategy::NativePartition
        );
    }

    #[test]
    fn recommends_all_four_strategies_accurately() {
        let items = make_gapps_items();
        let manifest = base_manifest();

        // 1. NativePartition when plenty of space on EXT4-RW
        let mut st = DeviceStorageState::simulated();
        st.product_free_mb = 600;
        let r1 = resolve_plan(&manifest, &items, &st, None);
        assert_eq!(r1.recommended_strategy, InstallStrategy::NativePartition);

        // 2. SmartDataSplit when /product is tight but offloading data_preferred (120 MB Photos) makes it fit
        st.product_free_mb = 300;
        let r2 = resolve_plan(&manifest, &items, &st, None);
        assert_eq!(r2.recommended_strategy, InstallStrategy::SmartDataSplit);
        assert!(
            r2.smart_split_offloaded_ids
                .contains(&"google_photos".to_string())
        );
        assert!(r2.product.fits);

        // 3. SystemlessOverlay when /product is too small even after Smart-Split, with /data/adb available
        st.product_free_mb = 100;
        st.has_root_modules_dir = true;
        let r3 = resolve_plan(&manifest, &items, &st, None);
        assert_eq!(r3.recommended_strategy, InstallStrategy::SystemlessOverlay);

        // 4. SuperResizeRequired when EROFS or full and no root modules dir
        st.product_fs = PartitionFsKind::ErofsRo;
        st.has_root_modules_dir = false;
        let r4 = resolve_plan(&manifest, &items, &st, None);
        assert_eq!(
            r4.recommended_strategy,
            InstallStrategy::SuperResizeRequired
        );

        // User override takes effect cleanly
        let r_ov = resolve_plan(
            &manifest,
            &items,
            &st,
            Some(InstallStrategy::SmartDataSplit),
        );
        assert_eq!(r_ov.effective_strategy, InstallStrategy::SmartDataSplit);
    }
}
