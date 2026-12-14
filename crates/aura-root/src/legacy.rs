use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use aura_core::RootVariant;
use serde::{Deserialize, Serialize};

use crate::error::{RootError, RootResult};
use crate::sys::SysEnv;

pub const LEGACY_MANAGER_PACKAGES: &[(&str, RootVariant)] = &[
    ("com.topjohnwu.magisk", RootVariant::MagiskOfficial),
    ("io.github.huskydg.magisk", RootVariant::KitsuneMask),
    ("io.github.vvb2060.magisk", RootVariant::MagiskAlpha),
    ("me.weishu.kernelsu", RootVariant::KernelSuOfficial),
    ("com.rifsxd.ksunext", RootVariant::KernelSuNext),
    ("com.sukisu.ultra", RootVariant::SukiSuUltra),
    ("me.garfieldhan.sukisu", RootVariant::SukiSuUltra),
    ("com.shirkneko.sukisu", RootVariant::SukiSuUltra),
    ("me.bmax.apatch", RootVariant::APatch),
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LegacyManagerEntry {
    pub package_name: String,
    pub variant: RootVariant,
    pub is_hidden_stub: bool,
    pub users: Vec<u32>,
}

fn is_aura_protected_package(pkg: &str) -> bool {
    pkg == "dev.ice.aura" || pkg.starts_with("dev.ice.aura.")
}

fn known_variant_for_package(pkg: &str) -> Option<RootVariant> {
    LEGACY_MANAGER_PACKAGES
        .iter()
        .find(|(known, _)| *known == pkg)
        .map(|(_, variant)| *variant)
}

fn discover_android_users(sys: &dyn SysEnv) -> Vec<u32> {
    let mut users = BTreeSet::new();
    users.insert(0u32);
    if let Ok(out) = sys.run("pm", &["list", "users"])
        && out.success()
    {
        for line in out.stdout.lines() {
            if let Some(after_brace) = line.split("UserInfo{").nth(1)
                && let Some(uid_str) = after_brace.split(':').next()
                && let Ok(uid) = uid_str.trim().parse::<u32>()
            {
                users.insert(uid);
            }
        }
    }
    users.into_iter().collect()
}

fn installed_packages_for_user(sys: &dyn SysEnv, uid: u32) -> BTreeSet<String> {
    let mut pkgs = BTreeSet::new();
    let uid_str = uid.to_string();
    if let Ok(out) = sys.run("pm", &["list", "packages", "--user", &uid_str])
        && out.success()
    {
        for line in out.stdout.lines() {
            let trimmed = line.trim();
            if let Some(pkg) = trimmed.strip_prefix("package:")
                && !pkg.is_empty()
            {
                pkgs.insert(pkg.to_string());
            }
        }
        return pkgs;
    }

    if let Ok(out) = sys.run("pm", &["list", "packages"])
        && out.success()
    {
        for line in out.stdout.lines() {
            let trimmed = line.trim();
            if let Some(pkg) = trimmed.strip_prefix("package:")
                && !pkg.is_empty()
            {
                pkgs.insert(pkg.to_string());
            }
        }
        return pkgs;
    }

    if let Ok(raw) = sys.read_to_string(Path::new("/data/system/packages.list")) {
        for line in raw.lines() {
            if let Some(pkg) = line.split_whitespace().next()
                && !pkg.is_empty()
            {
                pkgs.insert(pkg.to_string());
            }
        }
    }

    pkgs
}

fn detect_magisk_hidden_requester(sys: &dyn SysEnv) -> Option<String> {
    let out = sys
        .run(
            "magisk",
            &[
                "--sqlite",
                "SELECT value FROM strings WHERE key='requester'",
            ],
        )
        .ok()?;
    if !out.success() {
        return None;
    }
    for line in out.stdout.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let val = trimmed.strip_prefix("value=").unwrap_or(trimmed).trim();
        if !val.is_empty() && !is_aura_protected_package(val) {
            return Some(val.to_string());
        }
    }
    None
}

/// Detects all installed legacy root manager APKs (including hidden/renamed Magisk stubs)
/// across all Android user profiles, excluding AURA's own `dev.ice.aura*` packages.
pub fn detect_legacy_managers(sys: &dyn SysEnv) -> Vec<LegacyManagerEntry> {
    let users = discover_android_users(sys);
    let mut found: BTreeMap<String, LegacyManagerEntry> = BTreeMap::new();

    for uid in &users {
        let installed = installed_packages_for_user(sys, *uid);
        for pkg in installed {
            if is_aura_protected_package(&pkg) {
                continue;
            }
            if let Some(variant) = known_variant_for_package(&pkg) {
                found
                    .entry(pkg.clone())
                    .and_modify(|e| {
                        if !e.users.contains(uid) {
                            e.users.push(*uid);
                        }
                    })
                    .or_insert(LegacyManagerEntry {
                        package_name: pkg,
                        variant,
                        is_hidden_stub: false,
                        users: vec![*uid],
                    });
            }
        }
    }

    if let Some(requester) = detect_magisk_hidden_requester(sys)
        && !is_aura_protected_package(&requester)
    {
        let known = known_variant_for_package(&requester);
        let mut requester_users = Vec::new();
        for uid in &users {
            if installed_packages_for_user(sys, *uid).contains(&requester) {
                requester_users.push(*uid);
            }
        }
        if requester_users.is_empty() {
            requester_users.push(0);
        }

        found
            .entry(requester.clone())
            .and_modify(|e| {
                if known.is_none() {
                    e.is_hidden_stub = true;
                }
            })
            .or_insert(LegacyManagerEntry {
                package_name: requester,
                variant: known.unwrap_or(RootVariant::MagiskOfficial),
                is_hidden_stub: known.is_none(),
                users: requester_users,
            });
    }

    found.into_values().collect()
}

/// Uninstalls a legacy manager APK across all Android user profiles where it is present.
/// Strictly refuses to uninstall any `dev.ice.aura*` package.
pub fn uninstall_legacy_manager(sys: &dyn SysEnv, entry: &LegacyManagerEntry) -> RootResult<()> {
    if is_aura_protected_package(&entry.package_name) {
        return Err(RootError::PermissionDenied(format!(
            "refusing to uninstall AURA package {}",
            entry.package_name
        )));
    }

    let targets = if entry.users.is_empty() {
        vec![0u32]
    } else {
        entry.users.clone()
    };

    for uid in targets {
        let uid_str = uid.to_string();
        let out = sys.run(
            "pm",
            &["uninstall", "--user", &uid_str, &entry.package_name],
        )?;
        if !out.success() {
            let fallback = sys.run("pm", &["uninstall", &entry.package_name])?;
            if !fallback.success() {
                return Err(RootError::CommandFailed {
                    cmd: format!("pm uninstall --user {uid_str} {}", entry.package_name),
                    status: out.status,
                    stderr: out.stderr,
                });
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::{CommandOutput, MockSys};

    #[test]
    fn detects_known_managers_and_hidden_magisk_stub_excluding_aura() {
        let sys = MockSys::new()
            .with_command(
                "pm",
                &["list", "users"],
                CommandOutput::ok(
                    "Users:\n\tUserInfo{0:Owner:4c13} running\n\tUserInfo{10:Work:1030} running\n",
                ),
            )
            .with_command(
                "pm",
                &["list", "packages", "--user", "0"],
                CommandOutput::ok(
                    "package:dev.ice.aura.trigger\npackage:com.topjohnwu.magisk\npackage:com.hidden.stub99\npackage:me.bmax.apatch\n",
                ),
            )
            .with_command(
                "pm",
                &["list", "packages", "--user", "10"],
                CommandOutput::ok("package:com.sukisu.ultra\n"),
            )
            .with_command(
                "magisk",
                &["--sqlite", "SELECT value FROM strings WHERE key='requester'"],
                CommandOutput::ok("value=com.hidden.stub99\n"),
            );

        let detected = detect_legacy_managers(&sys);
        let names: Vec<&str> = detected.iter().map(|e| e.package_name.as_str()).collect();
        assert_eq!(
            names,
            vec![
                "com.hidden.stub99",
                "com.sukisu.ultra",
                "com.topjohnwu.magisk",
                "me.bmax.apatch",
            ]
        );
        let stub = detected
            .iter()
            .find(|e| e.package_name == "com.hidden.stub99")
            .unwrap();
        assert!(stub.is_hidden_stub);
        assert_eq!(stub.users, vec![0]);

        let sukisu = detected
            .iter()
            .find(|e| e.package_name == "com.sukisu.ultra")
            .unwrap();
        assert_eq!(sukisu.users, vec![10]);
        assert_eq!(sukisu.variant, RootVariant::SukiSuUltra);
    }

    #[test]
    fn refuses_to_uninstall_aura_trigger_and_uninstalls_legacy() {
        let sys = MockSys::new().with_command(
            "pm",
            &["uninstall", "--user", "0", "com.rifsxd.ksunext"],
            CommandOutput::ok("Success\n"),
        );

        let aura_entry = LegacyManagerEntry {
            package_name: "dev.ice.aura.trigger".into(),
            variant: RootVariant::MagiskOfficial,
            is_hidden_stub: false,
            users: vec![0],
        };
        assert!(matches!(
            uninstall_legacy_manager(&sys, &aura_entry),
            Err(RootError::PermissionDenied(_))
        ));

        let ksu_entry = LegacyManagerEntry {
            package_name: "com.rifsxd.ksunext".into(),
            variant: RootVariant::KernelSuNext,
            is_hidden_stub: false,
            users: vec![0],
        };
        uninstall_legacy_manager(&sys, &ksu_entry).unwrap();
        assert!(sys.was_invoked("pm", &["uninstall", "--user", "0", "com.rifsxd.ksunext"]));
    }
}
