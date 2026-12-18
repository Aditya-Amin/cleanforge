//! End-to-end tests for `plan`, `execute`, `restore`, `quarantine`, `recover`
//! and `history`.
//!
//! Each test runs the real binary in an isolated home directory and metadata
//! root. Only temporary fixtures are ever quarantined.

#![cfg(target_os = "linux")]
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::path::{Path, PathBuf};
use std::process::Output;

use cleanforge::metadata::METADATA_TOTAL_MAX;
use common::{Sandbox, stderr, stdout, walk_files};

fn home(sandbox: &Sandbox) -> PathBuf {
    sandbox.base().join("home")
}

/// A fixture with verified npm and pip caches and one review-only project.
fn fixture(home: &Path) {
    let write = |relative: &str, bytes: usize| {
        let path = home.join(relative);
        std::fs::create_dir_all(path.parent().expect("parent")).expect("dirs");
        std::fs::write(&path, vec![b'x'; bytes]).expect("write");
    };
    write(".npm/_cacache/content-v2/entry", 1_000);
    write(".cache/pip/http-v2/entry", 500);
    write("project/package.json", 10);
    write("project/node_modules/pkg/index.js", 400);
}

fn command(sandbox: &Sandbox, args: &[&str]) -> Output {
    let home = home(sandbox);
    let mut command = sandbox.command();
    command
        .env("NPM_CONFIG_CACHE", home.join(".npm"))
        .env("PIP_CACHE_DIR", home.join(".cache").join("pip"))
        .args(args);
    command.output().expect("run cleanforge")
}

fn run_json(sandbox: &Sandbox, args: &[&str]) -> (Output, serde_json::Value) {
    let output = command(sandbox, args);
    let document = serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
        panic!(
            "stdout is not JSON: {error}\nstdout: {}\nstderr: {}",
            stdout(&output),
            stderr(&output)
        )
    });
    (output, document)
}

fn make_plan(sandbox: &Sandbox) -> String {
    let home = home(sandbox);
    let (output, document) = run_json(
        sandbox,
        &["plan", "--path", home.to_str().expect("utf-8"), "--json"],
    );
    assert!(output.status.success(), "plan failed: {}", stderr(&output));
    let plan_id = document["data"]["plan_id"]
        .as_str()
        .expect("plan id")
        .to_owned();
    assert!(document["data"]["persisted"].as_bool().expect("persisted"));
    plan_id
}

#[test]
fn plan_lists_only_eligible_candidates() {
    let sandbox = Sandbox::new();
    fixture(&home(&sandbox));

    let (output, document) = run_json(
        &sandbox,
        &[
            "plan",
            "--path",
            home(&sandbox).to_str().expect("utf-8"),
            "--json",
        ],
    );
    assert!(output.status.success());

    let data = &document["data"];
    let categories: Vec<&str> = data["candidates"]
        .as_array()
        .expect("candidates")
        .iter()
        .map(|candidate| candidate["category"].as_str().expect("category"))
        .collect();
    assert!(categories.contains(&"npm_cache"), "{categories:?}");
    assert!(categories.contains(&"pip_cache"), "{categories:?}");
    assert!(!categories.contains(&"node_modules"));

    let applications: Vec<&str> = data["candidates"]
        .as_array()
        .expect("candidates")
        .iter()
        .map(|candidate| candidate["application"].as_str().expect("application"))
        .collect();
    assert!(applications.contains(&"npm"), "{applications:?}");
    assert!(applications.contains(&"pip"), "{applications:?}");

    let excluded: Vec<&str> = data["excluded"]
        .as_array()
        .expect("excluded")
        .iter()
        .map(|entry| entry["reason"].as_str().expect("reason"))
        .collect();
    assert!(excluded.contains(&"not_planning_eligible"), "{excluded:?}");
}

#[test]
fn execute_without_approval_is_refused() {
    let sandbox = Sandbox::new();
    fixture(&home(&sandbox));
    let plan_id = make_plan(&sandbox);

    // stdin is a pipe in tests, so no interactive approval is possible.
    let output = command(&sandbox, &["execute", &plan_id, "--json"]);
    assert_eq!(output.status.code(), Some(2));

    let document: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("error document");
    assert_eq!(document["error"]["kind"], "usage");

    // Nothing moved.
    assert!(
        home(&sandbox)
            .join(".npm/_cacache/content-v2/entry")
            .is_file()
    );
}

#[test]
fn execute_yes_quarantines_and_reports_no_recovery() {
    let sandbox = Sandbox::new();
    fixture(&home(&sandbox));
    let plan_id = make_plan(&sandbox);

    let (output, document) = run_json(&sandbox, &["execute", &plan_id, "--yes", "--json"]);
    assert!(output.status.success(), "{}", stderr(&output));

    let data = &document["data"];
    assert_eq!(data["ok"], true);
    assert_eq!(data["quarantined"], 2);
    assert_eq!(data["failed"], 0);
    assert_eq!(data["quarantined_apparent_bytes"], 1_500);
    assert_eq!(
        data["quarantined_primary_bytes"],
        data["quarantined_allocated_bytes"]
    );
    assert_eq!(data["size_basis"], "allocated");
    assert!(
        data["quarantined_allocated_bytes"]
            .as_u64()
            .expect("allocated bytes")
            > 0
    );

    let (list_output, list) = run_json(&sandbox, &["quarantine", "list", "--json"]);
    assert!(list_output.status.success());
    for operation in list["data"]["operations"].as_array().expect("operations") {
        let allocated = operation["actual_allocated_bytes"]
            .as_u64()
            .expect("measured allocated bytes");
        assert!(allocated > 0);
        assert_eq!(operation["primary_bytes"], allocated);
        assert_eq!(operation["size_basis"], "allocated");
    }

    // Sources are gone; payloads exist.
    assert!(!home(&sandbox).join(".npm").exists());
    assert!(!home(&sandbox).join(".cache/pip").exists());

    let quarantine = sandbox.base().join("data/cleanforge/quarantine/payloads");
    let payloads = walk_files(&quarantine);
    assert_eq!(payloads.len(), 2);
    assert!(payloads.iter().all(
        |(relative, _)| relative.ends_with("item/_cacache/content-v2/entry")
            || relative.ends_with("item/http-v2/entry")
    ));
}

#[test]
fn history_records_quarantine_without_claiming_recovery() {
    let sandbox = Sandbox::new();
    fixture(&home(&sandbox));
    let plan_id = make_plan(&sandbox);
    assert!(
        command(&sandbox, &["execute", &plan_id, "--yes"])
            .status
            .success()
    );

    let (output, document) = run_json(&sandbox, &["history", "--json"]);
    assert!(output.status.success());

    let entries = document["data"]["entries"].as_array().expect("entries");
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0]["source"], "quarantine");
    assert_eq!(entries[0]["items"], 2);
    assert_eq!(entries[0]["bytes_quarantined"], 1_500);
    assert!(
        entries[0]["bytes_quarantined_allocated"]
            .as_u64()
            .expect("allocated history bytes")
            > 0
    );
    assert_eq!(entries[0]["bytes_deleted"], 0);
    assert_eq!(
        entries[0]["bytes_recovered"], 0,
        "quarantined bytes are not recovered bytes"
    );
}

#[test]
fn corrupt_history_is_preserved_and_never_blocks_quarantine() {
    let sandbox = Sandbox::new();
    fixture(&home(&sandbox));
    let plan_id = make_plan(&sandbox);
    sandbox.write_metadata(
        "history.jsonl",
        "{broken history
",
    );

    let output = command(&sandbox, &["execute", &plan_id, "--yes"]);
    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(
        sandbox.read_metadata("history.jsonl").as_deref(),
        Some(
            "{broken history
"
        ),
        "corrupt history is evidence and must not be overwritten"
    );
}

#[cfg(unix)]
#[test]
fn metadata_write_failure_before_reserve_moves_nothing() {
    use std::os::unix::fs::PermissionsExt;

    let sandbox = Sandbox::new();
    fixture(&home(&sandbox));
    let plan_id = make_plan(&sandbox);
    let quarantine = sandbox.data_root().join("quarantine");
    std::fs::create_dir_all(quarantine.join("payloads")).expect("quarantine");
    std::fs::write(quarantine.join(".lock"), b"").expect("lock file");
    std::fs::set_permissions(&quarantine, std::fs::Permissions::from_mode(0o500))
        .expect("make quarantine read-only");

    let output = command(&sandbox, &["execute", &plan_id, "--yes"]);
    let _restored = std::fs::set_permissions(&quarantine, std::fs::Permissions::from_mode(0o700));

    assert!(!output.status.success(), "execution must fail closed");
    assert!(home(&sandbox).join(".npm").exists());
    assert!(home(&sandbox).join(".cache/pip").exists());
    assert!(
        walk_files(&quarantine.join("payloads")).is_empty(),
        "no payload may move when intent cannot be persisted"
    );
}

#[test]
fn corrupt_plan_store_blocks_planning_and_is_preserved() {
    let sandbox = Sandbox::new();
    fixture(&home(&sandbox));
    sandbox.write_metadata(
        "plans.json",
        "{broken plans
",
    );

    let output = command(
        &sandbox,
        &["plan", "--path", home(&sandbox).to_str().expect("utf-8")],
    );
    assert!(!output.status.success());
    assert_eq!(
        sandbox.read_metadata("plans.json").as_deref(),
        Some(
            "{broken plans
"
        )
    );
}

#[test]
fn quarantine_list_and_inspect_expose_the_manifest() {
    let sandbox = Sandbox::new();
    fixture(&home(&sandbox));
    let plan_id = make_plan(&sandbox);
    assert!(
        command(&sandbox, &["execute", &plan_id, "--yes"])
            .status
            .success()
    );

    let (output, document) = run_json(&sandbox, &["quarantine", "list", "--json"]);
    assert!(output.status.success());
    let operations = document["data"]["operations"].as_array().expect("ops");
    assert_eq!(operations.len(), 2);
    assert!(
        operations
            .iter()
            .all(|operation| operation["state"] == "quarantined")
    );

    let operation_id = operations[0]["operation_id"].as_str().expect("id");
    let (output, document) = run_json(&sandbox, &["quarantine", "inspect", operation_id, "--json"]);
    assert!(output.status.success());
    assert_eq!(document["data"]["operation_id"], operation_id);
    assert!(
        document["data"]["payload_path"]
            .as_str()
            .expect("payload")
            .contains("quarantine/payloads")
    );
}

#[test]
fn restore_returns_the_payload_and_updates_state() {
    let sandbox = Sandbox::new();
    fixture(&home(&sandbox));
    let plan_id = make_plan(&sandbox);
    assert!(
        command(&sandbox, &["execute", &plan_id, "--yes"])
            .status
            .success()
    );

    let (_, document) = run_json(&sandbox, &["quarantine", "list", "--json"]);
    let operation_id = document["data"]["operations"][0]["operation_id"]
        .as_str()
        .expect("id")
        .to_owned();

    let output = command(&sandbox, &["restore", &operation_id]);
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(stdout(&output).contains("restored to"));

    let (_, document) = run_json(&sandbox, &["quarantine", "list", "--json"]);
    let states: Vec<&str> = document["data"]["operations"]
        .as_array()
        .expect("ops")
        .iter()
        .map(|operation| operation["state"].as_str().expect("state"))
        .collect();
    assert!(states.contains(&"restored"));

    let (_, history) = run_json(&sandbox, &["history", "--json"]);
    assert!(
        history["data"]["entries"]
            .as_array()
            .expect("entries")
            .iter()
            .any(|entry| entry["source"] == "restore" && entry["restores"] == 1)
    );
}

#[test]
fn restore_conflict_is_an_error_and_keeps_the_payload() {
    let sandbox = Sandbox::new();
    fixture(&home(&sandbox));
    let plan_id = make_plan(&sandbox);
    assert!(
        command(&sandbox, &["execute", &plan_id, "--yes"])
            .status
            .success()
    );

    let (_, document) = run_json(&sandbox, &["quarantine", "list", "--json"]);
    let operation_id = document["data"]["operations"][0]["operation_id"]
        .as_str()
        .expect("id")
        .to_owned();
    let original = document["data"]["operations"][0]["original_path"]
        .as_str()
        .expect("path")
        .to_owned();

    std::fs::create_dir_all(&original).expect("occupy");
    std::fs::write(Path::new(&original).join("occupied"), b"x").expect("write");

    let output = command(&sandbox, &["restore", &operation_id]);
    assert_eq!(output.status.code(), Some(1));
    assert!(stderr(&output).contains("conflict"));
    assert!(Path::new(&original).join("occupied").is_file());
}

#[test]
fn recover_exits_nonzero_when_manual_inspection_remains() {
    let sandbox = Sandbox::new();
    let home = home(&sandbox);
    fixture(&home);
    let payload = sandbox
        .data_root()
        .join("quarantine/payloads/op-unresolved/item");
    std::fs::create_dir_all(payload.parent().expect("parent")).expect("payload dir");
    let manifest = serde_json::json!({
        "schema_version": 1,
        "operations": [{
            "operation_id": "op-unresolved",
            "candidate_id": "cf-unresolved",
            "plan_id": null,
            "plan_root": home.to_str().expect("utf-8"),
            "original_path": home.join("missing/cache"),
            "payload_path": payload,
            "device": 1,
            "inode": 2,
            "source_kind": "directory",
            "expected_bytes": 1,
            "actual_bytes": null,
            "actual_files": null,
            "actual_directories": null,
            "created_at_unix_ms": 1,
            "updated_at_unix_ms": 1,
            "state": "recovery_required",
            "message": "needs a human"
        }]
    });
    sandbox.write_metadata(
        "quarantine/manifest.json",
        &serde_json::to_string(&manifest).expect("encode"),
    );

    let output = command(&sandbox, &["recover", "--json"]);
    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    let document: serde_json::Value = serde_json::from_slice(&output.stdout).expect("json");
    assert_eq!(document["ok"], false);
    assert_eq!(
        document["data"]["unresolved"]
            .as_array()
            .expect("unresolved")
            .len(),
        1
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn recover_explicit_approval_is_read_only_until_snapshot_matches() {
    let sandbox = Sandbox::new();
    let home = home(&sandbox);
    fixture(&home);
    let payload = sandbox
        .data_root()
        .join("quarantine/payloads/op-absent/item");
    std::fs::create_dir_all(sandbox.data_root().join("quarantine/payloads/op-absent"))
        .expect("empty operation dir");
    let manifest = serde_json::json!({
        "schema_version": 1,
        "operations": [{
            "operation_id": "op-absent",
            "candidate_id": "cf-absent",
            "plan_id": null,
            "plan_root": home.to_str().expect("utf-8"),
            "original_path": home.join("missing/cache"),
            "payload_path": payload,
            "device": 1,
            "inode": 2,
            "source_kind": "directory",
            "expected_bytes": 1,
            "actual_bytes": null,
            "actual_files": null,
            "actual_directories": null,
            "created_at_unix_ms": 1,
            "updated_at_unix_ms": 1,
            "state": "recovery_required",
            "message": "permanent removal in progress",
            "recovery_from": "quarantined",
            "purge_started": true
        }]
    });
    let manifest_text = serde_json::to_string_pretty(&manifest).expect("encode");
    sandbox.write_metadata("quarantine/manifest.json", &manifest_text);

    let (output, document) = run_json(&sandbox, &["recover", "--json"]);
    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    assert_eq!(document["data"]["changed"], false);
    let entry = &document["data"]["unresolved"][0];
    assert_eq!(entry["operation_id"], "op-absent");
    assert_eq!(entry["explicit_reconciliation_available"], true);
    assert_eq!(entry["potentially_recoverable"], false);
    let fingerprint = entry["snapshot_fingerprint"]
        .as_str()
        .expect("fingerprint")
        .to_owned();
    assert!(
        sandbox
            .data_root()
            .join("quarantine/manifest.json")
            .exists()
    );
    let after_inspection =
        std::fs::read_to_string(sandbox.data_root().join("quarantine/manifest.json"))
            .expect("manifest");
    assert_eq!(after_inspection, manifest_text, "inspection is read-only");

    let wrong = command(
        &sandbox,
        &[
            "recover",
            "--approve",
            "op-absent",
            "--snapshot",
            "wrong",
            "--json",
        ],
    );
    assert_eq!(wrong.status.code(), Some(1));
    let wrong_text = String::from_utf8_lossy(&wrong.stdout);
    assert!(wrong_text.contains("approval snapshot"), "{wrong_text}");
    assert_eq!(
        std::fs::read_to_string(sandbox.data_root().join("quarantine/manifest.json"),)
            .expect("manifest"),
        manifest_text,
        "wrong approval changes nothing"
    );

    let (approved, approved_doc) = run_json(
        &sandbox,
        &[
            "recover",
            "--approve",
            "op-absent",
            "--snapshot",
            &fingerprint,
            "--json",
        ],
    );
    assert!(approved.status.success(), "{}", stderr(&approved));
    assert_eq!(approved_doc["data"]["changed"], true);
    assert_eq!(approved_doc["data"]["purged"][0], "op-absent");
    let final_manifest: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(sandbox.data_root().join("quarantine/manifest.json"))
            .expect("manifest"),
    )
    .expect("json");
    assert_eq!(
        final_manifest["operations"]
            .as_array()
            .expect("operations")
            .len(),
        0
    );
}

#[test]
fn recover_is_clean_after_a_successful_run() {
    let sandbox = Sandbox::new();
    fixture(&home(&sandbox));
    let plan_id = make_plan(&sandbox);
    assert!(
        command(&sandbox, &["execute", &plan_id, "--yes"])
            .status
            .success()
    );

    let (output, document) = run_json(&sandbox, &["recover", "--json"]);
    assert!(output.status.success());
    assert_eq!(document["data"]["changed"], false);
    assert_eq!(
        document["data"]["reconciled"]
            .as_array()
            .expect("reconciled")
            .len(),
        0
    );
}

#[test]
fn executing_an_unknown_or_reused_plan_fails_safely() {
    let sandbox = Sandbox::new();
    fixture(&home(&sandbox));

    let output = command(&sandbox, &["execute", "plan-does-not-exist", "--yes"]);
    assert_eq!(output.status.code(), Some(2));

    let plan_id = make_plan(&sandbox);
    assert!(
        command(&sandbox, &["execute", &plan_id, "--yes"])
            .status
            .success()
    );
    let output = command(&sandbox, &["execute", &plan_id, "--yes"]);
    assert_eq!(output.status.code(), Some(2), "plans are single-use");
}

#[test]
fn a_review_only_candidate_cannot_be_planned_or_forced() {
    let sandbox = Sandbox::new();
    // Only a node_modules tree: review-required, never planning-eligible.
    let write = |relative: &str, bytes: usize| {
        let path = home(&sandbox).join(relative);
        std::fs::create_dir_all(path.parent().expect("parent")).expect("dirs");
        std::fs::write(&path, vec![b'x'; bytes]).expect("write");
    };
    write("project/package.json", 10);
    write("project/node_modules/pkg/index.js", 400);

    let (_, discovery) = run_json(
        &sandbox,
        &[
            "discover",
            "--path",
            home(&sandbox).to_str().expect("utf-8"),
            "--json",
        ],
    );
    let candidate_id = discovery["data"]["candidates"]
        .as_array()
        .expect("candidates")
        .iter()
        .find(|candidate| candidate["category"] == "node_modules")
        .expect("node_modules candidate")["id"]
        .as_str()
        .expect("id")
        .to_owned();

    let (output, document) = run_json(
        &sandbox,
        &[
            "plan",
            "--path",
            home(&sandbox).to_str().expect("utf-8"),
            "--candidate",
            &candidate_id,
            "--json",
        ],
    );
    assert_eq!(output.status.code(), Some(2));
    assert!(document["data"]["plan_id"].is_null());
    assert_eq!(
        document["data"]["excluded"][0]["reason"],
        "not_planning_eligible"
    );

    // There is no plan id to execute, so --yes has nothing to approve.
    assert!(
        home(&sandbox)
            .join("project/node_modules/pkg/index.js")
            .is_file()
    );
}

#[test]
fn npm_unknown_top_level_content_is_not_plannable() {
    let sandbox = Sandbox::new();
    fixture(&home(&sandbox));
    std::fs::write(home(&sandbox).join(".npm/notes.txt"), b"user notes").expect("write");

    let (output, document) = run_json(
        &sandbox,
        &[
            "plan",
            "--path",
            home(&sandbox).to_str().expect("utf-8"),
            "--json",
        ],
    );
    assert!(output.status.success(), "{}", stderr(&output));

    let data = &document["data"];
    let categories: Vec<&str> = data["candidates"]
        .as_array()
        .expect("candidates")
        .iter()
        .map(|candidate| candidate["category"].as_str().expect("category"))
        .collect();
    assert!(!categories.contains(&"npm_cache"), "{categories:?}");
    assert!(categories.contains(&"pip_cache"), "{categories:?}");

    let excluded = data["excluded"].as_array().expect("excluded");
    assert!(
        excluded.iter().any(|entry| {
            entry["path"].as_str().is_some_and(|path| {
                std::path::Path::new(path)
                    .file_name()
                    .is_some_and(|name| name == ".npm")
            }) && entry["reason"] == "not_planning_eligible"
        }),
        "{excluded:?}"
    );
    assert!(home(&sandbox).join(".npm/notes.txt").is_file());
}

#[test]
fn pip_unknown_top_level_content_is_not_plannable() {
    let sandbox = Sandbox::new();
    fixture(&home(&sandbox));
    std::fs::write(home(&sandbox).join(".cache/pip/notes.txt"), b"user notes").expect("write");

    let (output, document) = run_json(
        &sandbox,
        &[
            "plan",
            "--path",
            home(&sandbox).to_str().expect("utf-8"),
            "--json",
        ],
    );
    assert!(output.status.success(), "{}", stderr(&output));

    let data = &document["data"];
    let categories: Vec<&str> = data["candidates"]
        .as_array()
        .expect("candidates")
        .iter()
        .map(|candidate| candidate["category"].as_str().expect("category"))
        .collect();
    assert!(!categories.contains(&"pip_cache"), "{categories:?}");
    assert!(categories.contains(&"npm_cache"), "{categories:?}");

    let excluded = data["excluded"].as_array().expect("excluded");
    assert!(
        excluded.iter().any(|entry| {
            entry["path"].as_str().is_some_and(|path| {
                std::path::Path::new(path)
                    .file_name()
                    .is_some_and(|name| name == "pip")
            }) && entry["reason"] == "not_planning_eligible"
        }),
        "{excluded:?}"
    );
    assert!(home(&sandbox).join(".cache/pip/notes.txt").is_file());
}

#[test]
fn node_build_output_with_strong_context_is_planned_and_quarantined() {
    let sandbox = Sandbox::new();
    let home = home(&sandbox);
    let project = home.join("project");
    std::fs::create_dir_all(project.join("dist/assets")).expect("dirs");
    std::fs::write(
        project.join("package.json"),
        br#"{"name":"app","scripts":{"build":"vite build"},"devDependencies":{"vite":"^5"}}"#,
    )
    .expect("write");
    std::fs::write(project.join("dist/index.html"), b"<html></html>").expect("write");
    std::fs::write(project.join("dist/assets/app.js"), b"console.log(1)").expect("write");

    let (output, document) = run_json(
        &sandbox,
        &["plan", "--path", home.to_str().expect("utf-8"), "--json"],
    );
    assert!(output.status.success(), "{}", stderr(&output));

    let data = &document["data"];
    let candidate = data["candidates"]
        .as_array()
        .expect("candidates")
        .iter()
        .find(|candidate| candidate["category"] == "node_build")
        .expect("node_build candidate");
    assert_eq!(candidate["application"], "nodejs");
    let plan_id = data["plan_id"].as_str().expect("plan id").to_owned();

    let (output, document) = run_json(&sandbox, &["execute", &plan_id, "--yes", "--json"]);
    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(document["data"]["quarantined"], 1);
    assert!(!project.join("dist").exists());

    let operation_id = document["data"]["operations"][0]["operation_id"]
        .as_str()
        .expect("operation id")
        .to_owned();
    let output = command(&sandbox, &["restore", &operation_id]);
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(project.join("dist/assets/app.js").is_file());
}

#[test]
fn node_build_output_without_project_context_is_not_plannable() {
    let sandbox = Sandbox::new();
    let home = home(&sandbox);
    std::fs::create_dir_all(home.join("dist")).expect("dirs");
    std::fs::write(home.join("dist/app.js"), b"console.log(1)").expect("write");

    let (output, document) = run_json(
        &sandbox,
        &["plan", "--path", home.to_str().expect("utf-8"), "--json"],
    );
    assert!(output.status.success(), "{}", stderr(&output));

    let data = &document["data"];
    assert!(
        !data["candidates"]
            .as_array()
            .expect("candidates")
            .iter()
            .any(|candidate| candidate["category"] == "node_build")
    );
    let excluded = data["excluded"].as_array().expect("excluded");
    assert!(
        excluded.iter().any(|entry| {
            entry["path"]
                .as_str()
                .is_some_and(|path| path.ends_with("/dist"))
                && entry["reason"] == "not_planning_eligible"
        }),
        "{excluded:?}"
    );
    assert!(home.join("dist/app.js").is_file());
}

fn opencode_fixture(sandbox: &Sandbox) -> (PathBuf, PathBuf) {
    let base = sandbox.base().to_path_buf();
    let home = home(sandbox);
    let write = |path: &Path, bytes: &[u8]| {
        std::fs::create_dir_all(path.parent().expect("parent")).expect("dirs");
        std::fs::write(path, bytes).expect("write");
    };

    let cache = home.join(".cache/opencode");
    write(&cache.join("models.json"), br#"{"models":[]}"#);
    write(&cache.join("bin/rg"), b"rg");
    write(
        &cache.join("bin/opencode-pty/0.6.0-3a781ac5ff8bc189/opencode-pty"),
        b"helper",
    );
    write(&base.join("data/opencode/opencode.db"), b"db");
    write(&base.join("data/opencode/opencode.db-wal"), b"wal");
    write(&base.join("data/opencode/auth.json"), b"{}");
    write(
        &home.join(".local/state/opencode/prompt-history.jsonl"),
        b"{}\n",
    );
    write(&home.join(".config/opencode/opencode.jsonc"), b"{}");
    (base, cache)
}

#[test]
fn opencode_cache_is_planned_and_application_data_is_excluded() {
    let sandbox = Sandbox::new();
    let (base, cache) = opencode_fixture(&sandbox);

    let (output, document) = run_json(
        &sandbox,
        &[
            "plan",
            "--path",
            base.to_str().expect("utf-8"),
            "--category",
            "opencode",
            "--json",
        ],
    );
    assert!(output.status.success(), "{}", stderr(&output));

    let data = &document["data"];
    let candidates = data["candidates"].as_array().expect("candidates");
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0]["category"], "opencode_cache");
    assert_eq!(candidates[0]["application"], "opencode");
    assert!(
        data["excluded"]
            .as_array()
            .expect("excluded")
            .iter()
            .filter(|entry| entry["reason"] == "not_planning_eligible")
            .count()
            >= 3,
        "data, state and config roots must be excluded: {:?}",
        data["excluded"]
    );

    let plan_id = data["plan_id"].as_str().expect("plan id").to_owned();
    let (output, document) = run_json(&sandbox, &["execute", &plan_id, "--yes", "--json"]);
    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(document["data"]["quarantined"], 1);
    assert!(!cache.exists());
    assert!(base.join("data/opencode/opencode.db").is_file());
    assert!(base.join("data/opencode/opencode.db-wal").is_file());

    let operation_id = document["data"]["operations"][0]["operation_id"]
        .as_str()
        .expect("operation id")
        .to_owned();
    let output = command(&sandbox, &["restore", &operation_id]);
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(cache.join("models.json").is_file());
}

#[test]
fn opencode_application_data_alone_is_not_plannable() {
    let sandbox = Sandbox::new();
    let base = sandbox.base().to_path_buf();
    let data = base.join("data/opencode");
    std::fs::create_dir_all(&data).expect("dirs");
    std::fs::write(data.join("opencode.db"), b"db").expect("write");
    std::fs::write(data.join("opencode.db-wal"), b"wal").expect("write");
    std::fs::write(data.join("auth.json"), b"{}").expect("write");

    let (output, document) = run_json(
        &sandbox,
        &[
            "plan",
            "--path",
            base.to_str().expect("utf-8"),
            "--category",
            "opencode",
            "--json",
        ],
    );
    assert!(output.status.success(), "{}", stderr(&output));
    let plan = &document["data"];
    assert!(plan["plan_id"].is_null());
    assert_eq!(plan["candidates"].as_array().expect("candidates").len(), 0);
    assert!(
        plan["excluded"]
            .as_array()
            .expect("excluded")
            .iter()
            .any(|entry| entry["reason"] == "not_planning_eligible")
    );
    assert!(data.join("opencode.db").is_file());
    assert!(data.join("auth.json").is_file());
}

#[test]
fn opencode_cache_change_after_planning_is_not_executed_with_yes() {
    let sandbox = Sandbox::new();
    let (base, cache) = opencode_fixture(&sandbox);

    let (output, document) = run_json(
        &sandbox,
        &[
            "plan",
            "--path",
            base.to_str().expect("utf-8"),
            "--category",
            "opencode",
            "--json",
        ],
    );
    assert!(output.status.success(), "{}", stderr(&output));
    let plan_id = document["data"]["plan_id"]
        .as_str()
        .expect("plan id")
        .to_owned();

    // Same byte count and entry counts: only the metadata fingerprint changes.
    let version = cache.join("bin/opencode-pty/0.6.0-3a781ac5ff8bc189");
    let helper = version.join("opencode-pty");
    let bytes = std::fs::read(&helper).expect("read helper");
    std::fs::remove_file(&helper).expect("remove helper");
    std::fs::write(version.join("auth.json"), &bytes).expect("write auth");

    let (output, document) = run_json(&sandbox, &["execute", &plan_id, "--yes", "--json"]);
    assert!(
        !output.status.success(),
        "a skipped operation must not report success"
    );
    let data = &document["data"];
    assert_eq!(data["ok"], false);
    assert_eq!(data["quarantined"], 0);
    assert_eq!(data["skipped"], 1);
    assert_eq!(data["failed"], 0);
    assert!(version.join("auth.json").is_file());
    assert!(base.join("data/opencode/opencode.db").is_file());
}

fn claude_fixture(sandbox: &Sandbox) -> (PathBuf, PathBuf) {
    let base = sandbox.base().to_path_buf();
    let home = home(sandbox);
    let write = |path: &Path, bytes: &[u8]| {
        std::fs::create_dir_all(path.parent().expect("parent")).expect("dirs");
        std::fs::write(path, bytes).expect("write");
    };

    let cache = home.join(".claude/cache");
    write(
        &cache.join("changelog.md"),
        b"# Changelog\n\n## 2.1.319\n- Fixed Claude Code sessions\n",
    );
    write(
        &cache.join("model-catalog/catalog-cc.json"),
        br#"{"version":2,"catalog":{"surface":"cc","config":{"models":[{"id":"claude-opus-5-5"}]}}}"#,
    );
    write(
        &home.join(".claude/projects/project/session.jsonl"),
        b"{}\n",
    );
    write(&home.join(".claude/.credentials.json"), b"{}");
    write(&home.join(".claude/settings.json"), b"{}");
    write(&home.join(".claude/file-history/session/file@v1"), b"x");
    write(&base.join("data/claude/versions/2.1.319"), b"binary");
    write(&home.join(".local/state/claude/locks/lock"), b"{}");
    (base, cache)
}

#[test]
fn claude_cache_is_planned_and_application_data_is_excluded() {
    let sandbox = Sandbox::new();
    let (base, cache) = claude_fixture(&sandbox);

    let (output, document) = run_json(
        &sandbox,
        &[
            "plan",
            "--path",
            base.to_str().expect("utf-8"),
            "--category",
            "claude",
            "--json",
        ],
    );
    assert!(output.status.success(), "{}", stderr(&output));

    let data = &document["data"];
    let candidates = data["candidates"].as_array().expect("candidates");
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0]["category"], "claude_code_cache");
    assert_eq!(candidates[0]["application"], "claude_code");
    assert!(
        data["excluded"]
            .as_array()
            .expect("excluded")
            .iter()
            .filter(|entry| entry["reason"] == "not_planning_eligible")
            .count()
            >= 3,
        "root, versions and state must be excluded: {:?}",
        data["excluded"]
    );

    let plan_id = data["plan_id"].as_str().expect("plan id").to_owned();
    let (output, document) = run_json(&sandbox, &["execute", &plan_id, "--yes", "--json"]);
    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(document["data"]["quarantined"], 1);
    assert!(!cache.exists());
    assert!(home(&sandbox).join(".claude/projects").is_dir());
    assert!(home(&sandbox).join(".claude/.credentials.json").is_file());

    let operation_id = document["data"]["operations"][0]["operation_id"]
        .as_str()
        .expect("operation id")
        .to_owned();
    let output = command(&sandbox, &["restore", &operation_id]);
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(cache.join("changelog.md").is_file());
}

#[test]
fn claude_application_data_alone_is_not_plannable() {
    let sandbox = Sandbox::new();
    let base = sandbox.base().to_path_buf();
    let home = home(&sandbox);
    std::fs::create_dir_all(home.join(".claude/projects")).expect("dirs");
    std::fs::write(home.join(".claude/projects/session.jsonl"), b"{}\n").expect("write");
    std::fs::write(home.join(".claude/.credentials.json"), b"{}").expect("write");

    let (output, document) = run_json(
        &sandbox,
        &[
            "plan",
            "--path",
            base.to_str().expect("utf-8"),
            "--category",
            "claude",
            "--json",
        ],
    );
    assert!(output.status.success(), "{}", stderr(&output));
    let plan = &document["data"];
    assert!(plan["plan_id"].is_null());
    assert_eq!(plan["candidates"].as_array().expect("candidates").len(), 0);
    assert!(
        plan["excluded"]
            .as_array()
            .expect("excluded")
            .iter()
            .any(|entry| entry["reason"] == "not_planning_eligible")
    );
    assert!(home.join(".claude/projects/session.jsonl").is_file());
    assert!(home.join(".claude/.credentials.json").is_file());
}

#[test]
fn claude_cache_change_after_planning_is_not_executed_with_yes() {
    let sandbox = Sandbox::new();
    let (base, cache) = claude_fixture(&sandbox);

    let (output, document) = run_json(
        &sandbox,
        &[
            "plan",
            "--path",
            base.to_str().expect("utf-8"),
            "--category",
            "claude",
            "--json",
        ],
    );
    assert!(output.status.success(), "{}", stderr(&output));
    let plan_id = document["data"]["plan_id"]
        .as_str()
        .expect("plan id")
        .to_owned();

    // Same byte count and entry counts: only the metadata fingerprint changes.
    let catalog = cache.join("model-catalog/catalog-cc.json");
    let bytes = std::fs::read(&catalog).expect("read catalog");
    std::fs::remove_file(&catalog).expect("remove catalog");
    std::fs::write(cache.join("model-catalog/.credentials.json"), &bytes)
        .expect("write credentials");

    let (output, document) = run_json(&sandbox, &["execute", &plan_id, "--yes", "--json"]);
    assert!(
        !output.status.success(),
        "a skipped operation must not report success"
    );
    let data = &document["data"];
    assert_eq!(data["ok"], false);
    assert_eq!(data["quarantined"], 0);
    assert_eq!(data["skipped"], 1);
    assert_eq!(data["failed"], 0);
    assert!(cache.join("model-catalog/.credentials.json").is_file());
    assert!(home(&sandbox).join(".claude/.credentials.json").is_file());
}

#[test]
fn cleanup_metadata_stays_within_the_budget() {
    let sandbox = Sandbox::new();
    fixture(&home(&sandbox));
    let plan_id = make_plan(&sandbox);
    assert!(
        command(&sandbox, &["execute", &plan_id, "--yes"])
            .status
            .success()
    );

    let files = walk_files(&sandbox.data_root());
    let allowed = [
        "config.toml",
        "state.json",
        "history.jsonl",
        "plans.json",
        "quarantine/manifest.json",
        "quarantine/.lock",
        ".metadata.lock",
        "sqlite-operations.json",
    ];
    let mut total = 0_u64;
    for (relative, size) in &files {
        // Quarantine payloads are excluded from the metadata budget by design.
        if relative.starts_with("quarantine/payloads/") {
            continue;
        }
        assert!(
            allowed.contains(&relative.as_str()),
            "unexpected metadata file: {relative}"
        );
        total += size;
    }
    assert!(
        total <= METADATA_TOTAL_MAX,
        "metadata budget exceeded: {total} bytes"
    );

    let state = sandbox.read_metadata("state.json").expect("state");
    let document: serde_json::Value = serde_json::from_str(&state).expect("json");
    assert_eq!(document["last_run"]["command"], "execute");
}
