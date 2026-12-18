//! P26.3 cross-platform verification: read-only Linux metadata permission
//! diagnostics and CLI UX evidence on isolated synthetic metadata roots.
#![cfg(target_os = "linux")]
#![allow(clippy::expect_used, clippy::unwrap_used)]

mod common;

use std::os::unix::fs::PermissionsExt;

fn mode_of(path: &std::path::Path) -> u32 {
    std::fs::symlink_metadata(path)
        .expect("metadata")
        .permissions()
        .mode()
        & 0o7777
}

#[test]
fn permissions_cli_reports_private_and_missing_directories_read_only() {
    let sandbox = common::Sandbox::new();
    let missing = sandbox.run(&["quarantine", "permissions", "--json"]);
    assert!(
        missing.status.success(),
        "missing diagnostic failed: {}",
        common::stderr(&missing)
    );
    let report: serde_json::Value =
        serde_json::from_slice(&missing.stdout).expect("permission json");
    assert_eq!(report["data"]["read_only"], true);
    assert_eq!(
        report["data"]["blocking_issues"].as_array().map(Vec::len),
        Some(0)
    );
    assert_eq!(report["data"]["warnings"].as_array().map(Vec::len), Some(0));
    assert!(
        report["data"]["checks"]
            .as_array()
            .expect("checks")
            .iter()
            .all(|check| check["exists"] == false)
    );
    assert!(
        !sandbox.data_root().exists(),
        "read-only permission diagnostic created metadata root"
    );

    let root = sandbox.data_root();
    let quarantine = root.join("quarantine");
    std::fs::create_dir_all(&quarantine).expect("dirs");
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).expect("chmod root");
    std::fs::set_permissions(&quarantine, std::fs::Permissions::from_mode(0o700))
        .expect("chmod quarantine");
    let private = sandbox.run(&["quarantine", "permissions", "--json"]);
    assert!(private.status.success(), "{}", common::stderr(&private));
    let report: serde_json::Value = serde_json::from_slice(&private.stdout).expect("private json");
    assert_eq!(
        report["data"]["blocking_issues"].as_array().map(Vec::len),
        Some(0)
    );
    assert_eq!(report["data"]["warnings"].as_array().map(Vec::len), Some(0));
    let check = report["data"]["checks"]
        .as_array()
        .expect("checks")
        .iter()
        .find(|check| check["target"] == "quarantine_directory")
        .expect("quarantine check");
    assert_eq!(check["status"], "ok");
    assert_eq!(check["mode"], "0700");
    assert_eq!(check["mutation_blocked"], false);
    assert_eq!(mode_of(&quarantine), 0o700);
    assert!(!quarantine.join(".lock").exists());
    assert!(!quarantine.join("reservations.json").exists());
}

#[test]
fn permissions_cli_warns_group_world_access_without_mutating_mode() {
    let sandbox = common::Sandbox::new();
    let root = sandbox.data_root();
    let quarantine = root.join("quarantine");
    std::fs::create_dir_all(&quarantine).expect("dirs");
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).expect("chmod root");
    std::fs::set_permissions(&quarantine, std::fs::Permissions::from_mode(0o775))
        .expect("chmod warn");

    let output = sandbox.run(&["quarantine", "permissions", "--json"]);
    assert!(output.status.success(), "{}", common::stderr(&output));
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).expect("warning json");
    assert_eq!(report["data"]["read_only"], true);
    assert_eq!(
        report["data"]["blocking_issues"].as_array().map(Vec::len),
        Some(0)
    );
    let warning = report["data"]["warnings"]
        .as_array()
        .expect("warnings")
        .iter()
        .find(|warning| {
            warning
                .as_str()
                .is_some_and(|text| text.contains("group/other"))
        })
        .expect("group/other warning");
    let warning = warning.as_str().expect("text");
    assert!(warning.contains("warning only"), "{warning}");
    assert!(warning.contains("does not"), "{warning}");
    let check = report["data"]["checks"]
        .as_array()
        .expect("checks")
        .iter()
        .find(|check| check["target"] == "quarantine_directory")
        .expect("quarantine check");
    assert_eq!(check["status"], "warning");
    assert_eq!(check["mutation_blocked"], false);
    assert_eq!(check["mode"], "0775");
    assert!(
        check["remediation"]
            .as_str()
            .is_some_and(|text| text.contains("chmod 700") && text.contains("will not change"))
    );
    assert!(
        report["data"]["security_boundary"]
            .as_str()
            .is_some_and(|text| text.contains("same OS user"))
    );
    assert_eq!(mode_of(&quarantine), 0o775, "diagnostic must not chmod");
    assert!(!quarantine.join(".lock").exists());

    let text = sandbox.run(&["quarantine", "permissions"]);
    assert!(text.status.success());
    let text = common::stdout(&text);
    assert!(text.contains("READ-ONLY"), "{text}");
    assert!(text.contains("warning only"), "{text}");
    assert!(
        text.contains("will not change permissions automatically"),
        "{text}"
    );
}

#[test]
fn permissions_cli_reports_symlinked_unreadable_and_blocks_without_following() {
    let sandbox = common::Sandbox::new();
    let root = sandbox.data_root();
    std::fs::create_dir_all(&root).expect("root");
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).expect("chmod root");
    let target = root.join("real-target");
    std::fs::create_dir_all(&target).expect("target");
    std::os::unix::fs::symlink(&target, root.join("quarantine")).expect("symlink quarantine");
    let output = sandbox.run(&["quarantine", "permissions", "--json"]);
    assert!(output.status.success(), "{}", common::stderr(&output));
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).expect("symlink json");
    assert!(
        report["data"]["blocking_issues"]
            .as_array()
            .is_some_and(|issues| issues.iter().any(|issue| issue
                .as_str()
                .is_some_and(|text| text.contains("quarantine_directory")))),
        "{report}"
    );
    assert!(
        report["data"]["mutation_safety_summary"]
            .as_str()
            .is_some_and(|text| text.contains("blocked"))
    );
    let check = report["data"]["checks"]
        .as_array()
        .expect("checks")
        .iter()
        .find(|check| check["target"] == "quarantine_directory")
        .expect("quarantine check");
    assert_eq!(check["status"], "blocked");
    assert_eq!(check["mutation_blocked"], true);
    assert_eq!(check["file_type"], "symlink_or_reparse_point");
    assert!(
        check["reason"]
            .as_str()
            .is_some_and(|text| text.contains("symlink"))
    );
    assert!(
        std::fs::read_dir(&target)
            .expect("target readable")
            .next()
            .is_none()
    );
    std::fs::remove_file(root.join("quarantine")).expect("remove symlink");
    std::fs::remove_dir(&target).expect("remove target");

    let quarantine = root.join("quarantine");
    std::fs::create_dir_all(&quarantine).expect("quarantine");
    std::fs::set_permissions(&quarantine, std::fs::Permissions::from_mode(0o000))
        .expect("chmod unreadable");
    let unreadable = sandbox.run(&["quarantine", "permissions", "--json"]);
    let report: serde_json::Value =
        serde_json::from_slice(&unreadable.stdout).expect("unreadable json");
    assert!(
        report["data"]["blocking_issues"]
            .as_array()
            .is_some_and(|issues| issues.iter().any(|issue| issue
                .as_str()
                .is_some_and(|text| text.contains("quarantine_directory")))),
        "{report}"
    );
    let check = report["data"]["checks"]
        .as_array()
        .expect("checks")
        .iter()
        .find(|check| check["target"] == "quarantine_directory")
        .expect("quarantine check");
    assert_eq!(check["status"], "blocked");
    assert!(check["mutation_blocked"].as_bool().expect("blocked"));
    std::fs::set_permissions(&quarantine, std::fs::Permissions::from_mode(0o700))
        .expect("restore mode");
}
