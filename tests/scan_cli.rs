//! End-to-end tests for `cleanforge scan`.
//!
//! Each test runs the real binary in an isolated sandbox against a fixture
//! directory it owns, so the assertions are about the contract rather than
//! about whatever happens to be on the developer's disk.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::path::{Path, PathBuf};

use cleanforge::metadata::METADATA_TOTAL_MAX;
use common::{Sandbox, stderr, stdout, walk_files};

/// Build a fixture tree with known sizes.
fn fixture(root: &Path) {
    let write = |relative: &str, bytes: usize| {
        let path = root.join(relative);
        std::fs::create_dir_all(path.parent().expect("parent")).expect("create dir");
        std::fs::write(&path, vec![0_u8; bytes]).expect("write fixture");
    };

    write("alpha/a.bin", 100);
    write("alpha/beta/b.bin", 200);
    write("gamma/c.bin", 300);
    write("top.bin", 50);
}

fn scan_json(sandbox: &Sandbox, args: &[&str]) -> serde_json::Value {
    let output = sandbox.run(args);
    assert!(
        output.status.success(),
        "scan failed: {}\nstdout: {}",
        stderr(&output),
        stdout(&output)
    );
    serde_json::from_slice(&output.stdout).expect("stdout must be a single JSON document")
}

#[test]
fn scan_text_reports_the_fixture_totals() {
    let sandbox = Sandbox::new();
    let root = sandbox.base().join("tree");
    fixture(&root);

    let path = root.to_str().expect("utf-8 path");
    let output = sandbox.run(&["scan", "--path", path, "--max-depth", "8"]);

    assert!(output.status.success(), "scan failed: {}", stderr(&output));
    let text = stdout(&output);
    assert!(text.contains("CleanForge scan"), "got: {text}");
    assert!(text.contains("on-disk size"), "got: {text}");
    assert!(text.contains("apparent size"), "got: {text}");
    assert!(text.contains("Largest directories"), "got: {text}");
    assert!(text.contains("alpha"), "got: {text}");
}

#[test]
fn scan_json_has_a_stable_envelope_and_totals() {
    let sandbox = Sandbox::new();
    let root = sandbox.base().join("tree");
    fixture(&root);

    let document = scan_json(
        &sandbox,
        &[
            "scan",
            "--path",
            root.to_str().expect("utf-8"),
            "--max-depth",
            "8",
            "--top",
            "5",
            "--json",
        ],
    );

    assert_eq!(document["schema_version"], 1);
    assert_eq!(document["command"], "scan");
    assert_eq!(document["ok"], true);

    let data = &document["data"];
    assert_eq!(data["root"], root.to_str().expect("utf-8"));
    assert_eq!(data["cancelled"], false);
    assert_eq!(data["totals"]["files"], 4);
    assert_eq!(data["totals"]["apparent_bytes"], 650);
    assert_eq!(
        data["totals"]["primary_bytes"],
        data["totals"]["allocated_bytes"]
    );
    assert_eq!(data["totals"]["size_basis"], "allocated");
    assert_eq!(data["totals"]["shared_apparent_bytes"], 0);
    assert_eq!(data["totals"]["sparse"], false);
    assert_eq!(data["totals"]["errors"], 0);
    assert_eq!(data["limits"]["max_depth"], 8);
    assert!(data["limits"]["concurrency"].as_u64().expect("concurrency") >= 1);
    let diagnostics = &data["diagnostics"];
    assert!(
        diagnostics["max_local_stack"].as_u64().expect("stack") <= 9,
        "stack must stay within the depth bound"
    );
    assert!(
        diagnostics["max_queue_len"].as_u64().expect("queue")
            <= diagnostics["queue_capacity"].as_u64().expect("capacity")
    );
    assert!(data["started_at"].is_string());
    assert!(data["finished_at"].is_string());
    assert!(data["duration_ms"].is_u64());

    let top = data["top_directories"].as_array().expect("top array");
    assert_ne!(top.len(), 0);
    assert_eq!(top[0]["path"], root.join("alpha").to_str().expect("utf-8"));
    assert_eq!(top[0]["apparent_bytes"], 300);

    // Volume information is always emitted, even when empty.
    assert!(data["volumes"].is_array());
    assert!(data["warnings"].is_array());
    assert_eq!(data["warnings_truncated"], false);
}

#[test]
fn scan_json_stdout_contains_exactly_one_document() {
    let sandbox = Sandbox::new();
    let root = sandbox.base().join("tree");
    fixture(&root);

    let output = sandbox.run(&[
        "scan",
        "--path",
        root.to_str().expect("utf-8"),
        "--json",
        "-v",
    ]);
    assert!(output.status.success());

    let text = stdout(&output);
    assert!(text.ends_with('\n'), "document should end with a newline");
    assert_eq!(text.matches('\n').count(), 1, "stdout must be one line");
    let _document: serde_json::Value =
        serde_json::from_str(&text).expect("exactly one JSON document");

    // Diagnostics belong on stderr only.
    assert!(!text.contains("configuration rejected"));
}

#[test]
fn scan_defaults_to_the_home_directory() {
    let sandbox = Sandbox::new();
    let home = sandbox.base().join("home");
    std::fs::create_dir_all(home.join("project")).expect("create home");
    std::fs::write(home.join("project/file.bin"), vec![0_u8; 64]).expect("write");

    let output = sandbox.run(&["scan", "--json"]);
    assert!(output.status.success(), "{}", stderr(&output));

    let document: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("json document");
    assert_eq!(
        document["data"]["root"],
        home.to_str().expect("utf-8"),
        "the default scope is the home directory, never every mount"
    );
    assert_eq!(document["data"]["totals"]["files"], 1);
}

#[test]
fn scan_honours_config_defaults() {
    let sandbox = Sandbox::new();
    let root = sandbox.base().join("tree");
    fixture(&root);
    sandbox.write_metadata(
        "config.toml",
        "[scan]\nmax_depth = 1\nconcurrency = 2\ntop_n = 2\n",
    );

    let document = scan_json(
        &sandbox,
        &["scan", "--path", root.to_str().expect("utf-8"), "--json"],
    );

    assert_eq!(document["data"]["limits"]["max_depth"], 1);
    assert_eq!(document["data"]["limits"]["concurrency"], 2);
    assert_eq!(
        document["data"]["top_directories"]
            .as_array()
            .expect("top")
            .len(),
        2
    );
}

#[test]
fn cli_flags_override_config() {
    let sandbox = Sandbox::new();
    let root = sandbox.base().join("tree");
    fixture(&root);
    sandbox.write_metadata("config.toml", "[scan]\ntop_n = 2\n");

    let document = scan_json(
        &sandbox,
        &[
            "scan",
            "--path",
            root.to_str().expect("utf-8"),
            "--max-depth",
            "0",
            "--top",
            "1",
            "--json",
        ],
    );

    assert_eq!(document["data"]["limits"]["max_depth"], 0);
    assert_eq!(document["data"]["totals"]["directories"], 1);
    assert_eq!(
        document["data"]["top_directories"]
            .as_array()
            .expect("top")
            .len(),
        0,
        "depth zero cannot rank child directories"
    );
}

#[test]
fn missing_path_is_a_usage_error_in_text_and_json() {
    let sandbox = Sandbox::new();
    let missing = sandbox.base().join("absent");

    let output = sandbox.run(&["scan", "--path", missing.to_str().expect("utf-8")]);
    assert_eq!(output.status.code(), Some(2));
    assert_eq!(stdout(&output), "");
    assert!(stderr(&output).contains("absent"));

    let json_output = sandbox.run(&["scan", "--path", missing.to_str().expect("utf-8"), "--json"]);
    assert_eq!(json_output.status.code(), Some(2));

    let document: serde_json::Value =
        serde_json::from_slice(&json_output.stdout).expect("error document is JSON");
    assert_eq!(document["schema_version"], 1);
    assert_eq!(document["ok"], false);
    assert_eq!(document["error"]["kind"], "scan_request");
}

#[test]
fn a_file_is_not_a_valid_scan_root() {
    let sandbox = Sandbox::new();
    let file = sandbox.base().join("file.bin");
    std::fs::write(&file, b"x").expect("write file");

    let output = sandbox.run(&["scan", "--path", file.to_str().expect("utf-8")]);
    assert_eq!(output.status.code(), Some(2));
    assert!(stderr(&output).contains("not a directory"));
}

#[test]
fn invalid_depth_and_top_are_usage_errors() {
    let sandbox = Sandbox::new();
    let root = sandbox.base().join("tree");
    fixture(&root);
    let path = root.to_str().expect("utf-8");

    let deep = sandbox.run(&["scan", "--path", path, "--max-depth", "65"]);
    assert_eq!(deep.status.code(), Some(2));
    assert!(stderr(&deep).contains("max depth"));

    let zero_top = sandbox.run(&["scan", "--path", path, "--top", "0"]);
    assert_eq!(zero_top.status.code(), Some(2));

    let huge_top = sandbox.run(&["scan", "--path", path, "--top", "1001"]);
    assert_eq!(huge_top.status.code(), Some(2));
}

#[cfg(unix)]
#[test]
fn a_symlinked_root_is_refused_by_default() {
    let sandbox = Sandbox::new();
    let real = sandbox.base().join("real");
    std::fs::create_dir_all(&real).expect("create real dir");
    let link = sandbox.base().join("link");
    std::os::unix::fs::symlink(&real, &link).expect("symlink");

    let output = sandbox.run(&["scan", "--path", link.to_str().expect("utf-8")]);
    assert_eq!(output.status.code(), Some(2));
    assert!(
        stderr(&output).contains("symlink"),
        "got: {}",
        stderr(&output)
    );
}

#[test]
fn scan_never_modifies_the_scanned_tree() {
    let sandbox = Sandbox::new();
    let root = sandbox.base().join("tree");
    fixture(&root);

    let before: Vec<(String, u64)> = walk_files(&root);
    let before_meta = std::fs::metadata(&root).expect("metadata").len();

    let output = sandbox.run(&["scan", "--path", root.to_str().expect("utf-8"), "--json"]);
    assert!(output.status.success());

    let after = walk_files(&root);
    assert_eq!(before, after, "scan must not add, remove or resize files");
    assert_eq!(
        std::fs::metadata(&root).expect("metadata").len(),
        before_meta
    );
}

#[test]
fn scan_writes_only_bounded_metadata() {
    let sandbox = Sandbox::new();
    let root = sandbox.base().join("tree");
    fixture(&root);

    let output = sandbox.run(&["scan", "--path", root.to_str().expect("utf-8")]);
    assert!(output.status.success());

    let metadata_root = sandbox.data_root();
    let files = walk_files(&metadata_root);
    let allowed = [
        "config.toml",
        "state.json",
        "history.jsonl",
        "quarantine/manifest.json",
        ".metadata.lock",
    ];
    let mut total = 0_u64;
    for (relative, size) in &files {
        assert!(
            allowed.contains(&relative.as_str()),
            "unexpected metadata file after scan: {relative}"
        );
        total += size;
    }
    assert!(total <= METADATA_TOTAL_MAX, "metadata budget exceeded");

    let state = sandbox.read_metadata("state.json").expect("state exists");
    let document: serde_json::Value = serde_json::from_str(&state).expect("state json");
    assert_eq!(document["last_run"]["command"], "scan");
    assert_eq!(
        sandbox.read_metadata("history.jsonl"),
        None,
        "a scan is not a cleanup and must not enter cleanup history"
    );
}

#[test]
fn scan_does_not_write_into_the_scanned_tree() {
    let sandbox = Sandbox::new();
    let root = sandbox.base().join("tree");
    fixture(&root);

    let before = walk_files(&root);
    assert!(
        sandbox
            .run(&["scan", "--path", root.to_str().expect("utf-8")])
            .status
            .success()
    );
    assert_eq!(before, walk_files(&root));
}

#[test]
fn relative_paths_resolve_against_the_working_directory() {
    let sandbox = Sandbox::new();
    let root = sandbox.base().join("tree");
    fixture(&root);

    let document = scan_json(&sandbox, &["scan", "--path", "tree", "--json"]);
    assert_eq!(
        document["data"]["root"],
        root.to_str().expect("utf-8"),
        "relative paths are resolved, not rejected"
    );
}

#[test]
fn scan_reports_volumes_from_the_host() {
    let sandbox = Sandbox::new();
    // The default scope is the home directory, so it must exist.
    std::fs::create_dir_all(sandbox.base().join("home")).expect("create home");

    let document = scan_json(&sandbox, &["scan", "--max-depth", "0", "--json"]);
    let volumes = document["data"]["volumes"].as_array().expect("volumes");

    for volume in volumes {
        let total = volume["total_bytes"].as_u64().expect("total");
        let used = volume["used_bytes"].as_u64().expect("used");
        let free = volume["free_bytes"].as_u64().expect("free");
        assert_eq!(
            used,
            total - free,
            "used must be derived from reported free"
        );
        assert!(volume["available_bytes"].as_u64().expect("available") <= free);
        assert!(volume["used_percent"].as_u64().expect("percent") <= 100);
    }
}

#[test]
fn json_output_is_never_mixed_with_progress() {
    let sandbox = Sandbox::new();
    let root = sandbox.base().join("tree");
    fixture(&root);

    let output = sandbox.run(&[
        "scan",
        "--path",
        root.to_str().expect("utf-8"),
        "--json",
        "-vv",
    ]);
    assert!(output.status.success());

    let text = stdout(&output);
    assert!(
        serde_json::from_str::<serde_json::Value>(&text)
            .expect("single document")
            .is_object()
    );
    assert!(text.trim_start().starts_with('{'));
}

#[test]
fn scanning_a_path_that_disappears_is_a_usage_error() {
    let sandbox = Sandbox::new();
    let root = sandbox.base().join("gone");
    std::fs::create_dir_all(&root).expect("create");
    // Remove before the process starts, so bootstrap succeeds but validation
    // sees a missing path.
    std::fs::remove_dir(&root).expect("remove");

    let output = sandbox.run(&["scan", "--path", root.to_str().expect("utf-8")]);
    assert_eq!(output.status.code(), Some(2));
    assert!(stderr(&output).contains("cannot inspect"));
}

#[test]
fn scan_root_path_is_reported_verbatim() {
    let sandbox = Sandbox::new();
    let root = sandbox.base().join("tree");
    fixture(&root);
    let canonical: PathBuf = root.clone();

    let document = scan_json(
        &sandbox,
        &["scan", "--path", root.to_str().expect("utf-8"), "--json"],
    );
    assert_eq!(
        document["data"]["root"],
        canonical.to_str().expect("utf-8"),
        "the reported root is the resolved request root"
    );
}

#[cfg(unix)]
#[test]
fn sparse_file_json_uses_allocated_as_primary_and_keeps_apparent() {
    use std::io::{Seek, SeekFrom, Write};

    let sandbox = Sandbox::new();
    let root = sandbox.base().join("sparse");
    std::fs::create_dir_all(root.join("nested/chain")).expect("dirs");
    let path = root.join("nested/chain/Docker.raw");
    let mut file = std::fs::File::create(&path).expect("create");
    let apparent = 2 * 1024 * 1024 * 1024_u64;
    file.set_len(apparent).expect("set_len");
    file.seek(SeekFrom::Start(apparent - 1)).expect("seek");
    file.write_all(b"x").expect("write");

    let document = scan_json(
        &sandbox,
        &["scan", "--path", root.to_str().expect("utf-8"), "--json"],
    );
    let totals = &document["data"]["totals"];
    let allocated = totals["allocated_bytes"].as_u64().expect("allocated");
    assert!(allocated < apparent);
    assert_eq!(totals["apparent_bytes"], apparent);
    assert_eq!(totals["primary_bytes"], allocated);
    assert_eq!(totals["size_basis"], "allocated");
    assert_eq!(totals["sparse"], true);

    let top = &document["data"]["top_directories"][0];
    assert_eq!(top["primary_bytes"], top["allocated_bytes"]);
    assert_eq!(top["sparse"], true);
}
