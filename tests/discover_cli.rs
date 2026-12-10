//! End-to-end tests for `cleanforge discover`.
//!
//! Each test runs the real binary against a synthetic workstation. Cache
//! overrides are injected so the result does not depend on the host's real
//! caches or on which platform runs the test.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::path::{Path, PathBuf};
use std::process::Output;

use cleanforge::metadata::METADATA_TOTAL_MAX;
use common::{Sandbox, stderr, stdout, walk_files};

/// Build a small workstation inside the sandbox home.
fn fixture(home: &Path) {
    let write = |relative: &str, bytes: usize| {
        let path = home.join(relative);
        std::fs::create_dir_all(path.parent().expect("parent")).expect("dirs");
        std::fs::write(&path, vec![b'x'; bytes]).expect("write");
    };

    write(".cache/pip/http-v2/entry", 100);
    write(".cache/unknown/data", 200);
    write(".npm/_cacache/content-v2/entry", 300);
    write("project/package.json", 10);
    write("project/node_modules/pkg/index.js", 400);
    write("project/__pycache__/module.pyc", 50);
    write("project/.venv/pyvenv.cfg", 30);
    write("project/dist/app.js", 60);
}

fn home(sandbox: &Sandbox) -> PathBuf {
    sandbox.base().join("home")
}

/// Run discovery with cache overrides that keep it inside the sandbox home.
fn discover(sandbox: &Sandbox, extra: &[&str]) -> Output {
    let home = home(sandbox);
    let mut command = sandbox.command();
    command
        .env("NPM_CONFIG_CACHE", home.join(".npm"))
        .env("PIP_CACHE_DIR", home.join(".cache").join("pip"))
        .arg("discover")
        .args(extra);
    command.output().expect("run discover")
}

fn discover_json(sandbox: &Sandbox, extra: &[&str]) -> serde_json::Value {
    let output = discover(sandbox, extra);
    assert!(
        output.status.success(),
        "discover failed: {}\n{}",
        stderr(&output),
        stdout(&output)
    );
    serde_json::from_slice(&output.stdout).expect("stdout must be one JSON document")
}

#[test]
fn discover_json_has_a_stable_envelope() {
    let sandbox = Sandbox::new();
    fixture(&home(&sandbox));
    let home = home(&sandbox);

    let document = discover_json(
        &sandbox,
        &["--path", home.to_str().expect("utf-8"), "--json"],
    );

    assert_eq!(document["schema_version"], 1);
    assert_eq!(document["command"], "discover");
    assert_eq!(document["ok"], true);

    let data = &document["data"];
    assert_eq!(data["root"], home.to_str().expect("utf-8"));
    assert_eq!(data["cancelled"], false);
    assert!(data["summary"]["candidates"].as_u64().expect("count") > 0);
    assert_eq!(data["summary"]["warnings"], 0);

    assert_eq!(
        data["summary"]["primary_unique_bytes"],
        data["summary"]["unique_allocated_bytes"]
    );
    assert_eq!(data["summary"]["size_basis"], "allocated");
    let unique = data["summary"]["unique_apparent_bytes"]
        .as_u64()
        .expect("unique bytes");
    let eligible = data["summary"]["eligible_apparent_bytes"]
        .as_u64()
        .expect("eligible bytes");
    assert!(eligible > 0, "fixture has planning-eligible candidates");
    assert!(eligible <= unique, "{eligible} > {unique}");

    let candidates = data["candidates"].as_array().expect("candidates");
    assert_ne!(candidates.len(), 0);
    for candidate in candidates {
        assert!(candidate["id"].as_str().expect("id").starts_with("cf-"));
        assert!(
            candidate["path"]
                .as_str()
                .expect("path")
                .starts_with(home.to_str().expect("utf-8"))
        );
        assert!(candidate["category"].is_string());
        assert!(candidate["source"].is_string());
        assert!(candidate["application"].is_null() || candidate["application"].is_string());
        assert!(candidate["risk"].is_string());
        assert!(candidate["confidence"].is_string());
        assert!(candidate["eligibility"].is_string());
        assert_ne!(candidate["evidence"].as_array().expect("evidence").len(), 0);
    }

    assert!(data["diagnostics"]["scans"].as_u64().expect("scans") >= 1);
    assert!(data["started_at"].is_string());
    assert!(data["finished_at"].is_string());
}

#[test]
fn discover_finds_verified_caches_and_artifacts() {
    let sandbox = Sandbox::new();
    fixture(&home(&sandbox));
    let home = home(&sandbox);

    let document = discover_json(
        &sandbox,
        &["--path", home.to_str().expect("utf-8"), "--json"],
    );
    let categories: Vec<&str> = document["data"]["candidates"]
        .as_array()
        .expect("candidates")
        .iter()
        .map(|candidate| candidate["category"].as_str().expect("category"))
        .collect();

    assert!(categories.contains(&"npm_cache"), "{categories:?}");
    assert!(categories.contains(&"pip_cache"), "{categories:?}");
    assert!(categories.contains(&"cache"), "{categories:?}");
    assert!(categories.contains(&"node_modules"), "{categories:?}");
    assert!(categories.contains(&"python_bytecode"), "{categories:?}");
    assert!(categories.contains(&"python_venv"), "{categories:?}");
    assert!(categories.contains(&"node_build"), "{categories:?}");
}

#[test]
fn json_reports_application_identity() {
    let sandbox = Sandbox::new();
    fixture(&home(&sandbox));
    let home = home(&sandbox);

    let document = discover_json(
        &sandbox,
        &["--path", home.to_str().expect("utf-8"), "--json"],
    );
    let candidates = document["data"]["candidates"]
        .as_array()
        .expect("candidates");

    let application = |category: &str| {
        candidates
            .iter()
            .find(|candidate| candidate["category"] == category)
            .map_or_else(
                || panic!("category {category} not found"),
                |candidate| candidate["application"].clone(),
            )
    };

    assert_eq!(application("npm_cache"), serde_json::json!("npm"));
    assert_eq!(application("pip_cache"), serde_json::json!("pip"));
    assert_eq!(application("node_modules"), serde_json::json!("nodejs"));
    assert_eq!(application("node_build"), serde_json::json!("nodejs"));
    assert_eq!(application("cache"), serde_json::Value::Null);
}

#[test]
fn opencode_category_reports_cache_and_protected_application_data() {
    let sandbox = Sandbox::new();
    let base = sandbox.base();
    let home = home(&sandbox);
    let write = |path: &Path, bytes: &[u8]| {
        std::fs::create_dir_all(path.parent().expect("parent")).expect("dirs");
        std::fs::write(path, bytes).expect("write");
    };

    write(
        &home.join(".cache/opencode/models.json"),
        br#"{"models":[]}"#,
    );
    write(&home.join(".cache/opencode/bin/rg"), b"rg");
    write(
        &home.join(".cache/opencode/bin/opencode-pty/0.6.0-3a781ac5ff8bc189/opencode-pty"),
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

    let output = sandbox
        .command()
        .args([
            "discover",
            "--path",
            base.to_str().expect("utf-8"),
            "--category",
            "opencode",
            "--json",
        ])
        .output()
        .expect("run discover");
    assert!(
        output.status.success(),
        "discover failed: {}",
        stderr(&output)
    );
    let document: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("json document");
    let data = &document["data"];
    let candidates = data["candidates"].as_array().expect("candidates");

    let cache = candidates
        .iter()
        .find(|candidate| candidate["category"] == "opencode_cache")
        .expect("opencode cache");
    assert_eq!(cache["application"], "opencode");
    assert_eq!(cache["eligibility"], "planning_eligible");

    let application_data: Vec<&serde_json::Value> = candidates
        .iter()
        .filter(|candidate| candidate["category"] == "opencode_data")
        .collect();
    assert_eq!(application_data.len(), 3, "data, state and config roots");
    assert!(application_data.iter().all(|candidate| {
        candidate["application"] == "opencode"
            && candidate["risk"] == "protected"
            && candidate["eligibility"] == "protected"
    }));
    assert!(application_data.iter().any(|candidate| {
        candidate["evidence"]
            .as_array()
            .expect("evidence")
            .iter()
            .any(|evidence| {
                evidence["detail"]
                    .as_str()
                    .is_some_and(|detail| detail.contains("SQLite"))
            })
    }));
    assert!(
        data["summary"]["eligible_apparent_bytes"]
            .as_u64()
            .expect("eligible")
            < data["summary"]["unique_apparent_bytes"]
                .as_u64()
                .expect("unique")
    );
    assert!(candidates.iter().all(|candidate| {
        candidate["category"]
            .as_str()
            .is_some_and(|category| category.starts_with("opencode_"))
    }));
}

#[test]
fn claude_category_reports_cache_and_protected_application_data() {
    let sandbox = Sandbox::new();
    let base = sandbox.base();
    let home = home(&sandbox);
    let write = |path: &Path, bytes: &[u8]| {
        std::fs::create_dir_all(path.parent().expect("parent")).expect("dirs");
        std::fs::write(path, bytes).expect("write");
    };

    write(
        &home.join(".claude/cache/changelog.md"),
        b"# Changelog\n\n## 2.1.319\n- Fixed Claude Code sessions\n",
    );
    write(
        &home.join(".claude/cache/model-catalog/catalog-cc.json"),
        br#"{"version":2,"catalog":{"surface":"cc","config":{"models":[{"id":"claude-opus-5-5"}]}}}"#,
    );
    write(
        &home.join(".claude/projects/project/session.jsonl"),
        b"{}\n",
    );
    write(&home.join(".claude/.credentials.json"), b"{}");
    write(&base.join("data/claude/versions/2.1.319"), b"binary");
    write(&home.join(".local/state/claude/locks/lock"), b"{}");

    let output = sandbox
        .command()
        .args([
            "discover",
            "--path",
            base.to_str().expect("utf-8"),
            "--category",
            "claude",
            "--json",
        ])
        .output()
        .expect("run discover");
    assert!(
        output.status.success(),
        "discover failed: {}",
        stderr(&output)
    );
    let document: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("json document");
    let data = &document["data"];
    let candidates = data["candidates"].as_array().expect("candidates");

    let cache = candidates
        .iter()
        .find(|candidate| candidate["category"] == "claude_code_cache")
        .expect("claude cache");
    assert_eq!(cache["application"], "claude_code");
    assert_eq!(cache["eligibility"], "planning_eligible");

    let application_data: Vec<&serde_json::Value> = candidates
        .iter()
        .filter(|candidate| candidate["category"] == "claude_code_data")
        .collect();
    assert_eq!(application_data.len(), 3, "root, versions and state");
    assert!(application_data.iter().all(|candidate| {
        candidate["application"] == "claude_code"
            && candidate["risk"] == "protected"
            && candidate["eligibility"] == "protected"
    }));
    assert!(application_data.iter().any(|candidate| {
        candidate["evidence"]
            .as_array()
            .expect("evidence")
            .iter()
            .any(|evidence| {
                evidence["detail"]
                    .as_str()
                    .is_some_and(|detail| detail.contains("credentials"))
            })
    }));
    assert!(
        data["summary"]["eligible_apparent_bytes"]
            .as_u64()
            .expect("eligible")
            < data["summary"]["unique_apparent_bytes"]
                .as_u64()
                .expect("unique")
    );
    assert!(candidates.iter().all(|candidate| {
        candidate["category"]
            .as_str()
            .is_some_and(|category| category.starts_with("claude_code_"))
    }));
}

#[test]
fn candidate_ids_are_stable_across_runs() {
    let sandbox = Sandbox::new();
    fixture(&home(&sandbox));
    let home = home(&sandbox);
    let path = home.to_str().expect("utf-8");

    let ids = |document: &serde_json::Value| {
        document["data"]["candidates"]
            .as_array()
            .expect("candidates")
            .iter()
            .map(|candidate| {
                (
                    candidate["id"].as_str().expect("id").to_owned(),
                    candidate["path"].as_str().expect("path").to_owned(),
                )
            })
            .collect::<Vec<_>>()
    };

    let first = discover_json(&sandbox, &["--path", path, "--json"]);
    let second = discover_json(&sandbox, &["--path", path, "--json"]);
    assert_eq!(ids(&first), ids(&second));
}

#[test]
fn category_filter_limits_the_result() {
    let sandbox = Sandbox::new();
    fixture(&home(&sandbox));
    let home = home(&sandbox);

    let document = discover_json(
        &sandbox,
        &[
            "--path",
            home.to_str().expect("utf-8"),
            "--category",
            "npm",
            "--json",
        ],
    );

    let candidates = document["data"]["candidates"]
        .as_array()
        .expect("candidates");
    assert_ne!(candidates.len(), 0);
    assert!(
        candidates
            .iter()
            .all(|candidate| candidate["category"] == "npm_cache")
    );
}

#[test]
fn python_category_excludes_node_artifacts() {
    let sandbox = Sandbox::new();
    fixture(&home(&sandbox));
    let home = home(&sandbox);

    let document = discover_json(
        &sandbox,
        &[
            "--path",
            home.to_str().expect("utf-8"),
            "--category",
            "python",
            "--json",
        ],
    );

    let candidates = document["data"]["candidates"]
        .as_array()
        .expect("candidates");
    assert_ne!(candidates.len(), 0);
    assert!(candidates.iter().all(|candidate| {
        matches!(
            candidate["category"].as_str().expect("category"),
            "python_bytecode" | "python_bytecode_file" | "python_venv"
        )
    }));
}

#[test]
fn min_size_filters_informational_large_directories() {
    let sandbox = Sandbox::new();
    fixture(&home(&sandbox));
    let home = home(&sandbox);

    let document = discover_json(
        &sandbox,
        &[
            "--path",
            home.to_str().expect("utf-8"),
            "--category",
            "large",
            "--min-size",
            "1GiB",
            "--json",
        ],
    );

    assert_eq!(
        document["data"]["candidates"]
            .as_array()
            .expect("candidates")
            .len(),
        0
    );
}

#[test]
fn unknown_category_is_a_usage_error() {
    let sandbox = Sandbox::new();
    let output = discover(&sandbox, &["--category", "nope", "--json"]);
    assert_eq!(output.status.code(), Some(2));

    let document: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("usage error is JSON");
    assert_eq!(document["ok"], false);
    assert_eq!(document["error"]["kind"], "usage");
    assert!(
        document["error"]["message"]
            .as_str()
            .expect("message")
            .contains("unknown category")
    );
}

#[test]
fn invalid_min_size_is_a_usage_error() {
    let sandbox = Sandbox::new();
    let output = discover(&sandbox, &["--min-size", "1.5GB"]);
    assert_eq!(output.status.code(), Some(2));
    assert!(stderr(&output).contains("invalid size"));
}

#[test]
fn missing_path_is_a_usage_error() {
    let sandbox = Sandbox::new();
    let missing = sandbox.base().join("absent");
    let output = discover(
        &sandbox,
        &["--path", missing.to_str().expect("utf-8"), "--json"],
    );
    assert_eq!(output.status.code(), Some(2));

    let document: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("error document");
    assert_eq!(document["error"]["kind"], "scan_request");
}

#[test]
fn invalid_depth_is_a_usage_error() {
    let sandbox = Sandbox::new();
    fixture(&home(&sandbox));
    let output = discover(
        &sandbox,
        &[
            "--path",
            home(&sandbox).to_str().expect("utf-8"),
            "--max-depth",
            "65",
        ],
    );
    assert_eq!(output.status.code(), Some(2));
}

#[test]
fn text_output_lists_candidates_and_the_read_only_notice() {
    let sandbox = Sandbox::new();
    fixture(&home(&sandbox));
    let output = discover(
        &sandbox,
        &["--path", home(&sandbox).to_str().expect("utf-8")],
    );

    assert!(output.status.success());
    let text = stdout(&output);
    assert!(text.contains("CleanForge discovery"), "{text}");
    assert!(text.contains("Candidates"), "{text}");
    assert!(text.contains("not reclaimable"), "{text}");
    assert!(text.contains("read-only"), "{text}");
}

#[test]
fn json_stdout_is_exactly_one_document() {
    let sandbox = Sandbox::new();
    fixture(&home(&sandbox));

    let output = discover(
        &sandbox,
        &[
            "--path",
            home(&sandbox).to_str().expect("utf-8"),
            "--json",
            "-vv",
        ],
    );
    assert!(output.status.success());

    let text = stdout(&output);
    assert_eq!(text.matches('\n').count(), 1);
    assert!(serde_json::from_str::<serde_json::Value>(&text).is_ok());
}

#[test]
fn default_scope_is_the_home_directory() {
    let sandbox = Sandbox::new();
    fixture(&home(&sandbox));

    let document = discover_json(&sandbox, &["--json"]);
    assert_eq!(
        document["data"]["root"],
        home(&sandbox).to_str().expect("utf-8")
    );
    assert!(
        document["data"]["candidates"]
            .as_array()
            .expect("candidates")
            .iter()
            .any(|candidate| candidate["category"] == "npm_cache")
    );
}

#[test]
fn discovery_does_not_modify_the_workstation() {
    let sandbox = Sandbox::new();
    fixture(&home(&sandbox));
    let before = walk_files(&home(&sandbox));

    let output = discover(
        &sandbox,
        &["--path", home(&sandbox).to_str().expect("utf-8")],
    );
    assert!(output.status.success());

    assert_eq!(before, walk_files(&home(&sandbox)));
}

#[test]
fn discovery_writes_only_bounded_metadata() {
    let sandbox = Sandbox::new();
    fixture(&home(&sandbox));

    let output = discover(
        &sandbox,
        &["--path", home(&sandbox).to_str().expect("utf-8")],
    );
    assert!(output.status.success());

    let files = walk_files(&sandbox.data_root());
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
            "unexpected metadata file after discovery: {relative}"
        );
        total += size;
    }
    assert!(total <= METADATA_TOTAL_MAX);

    let state = sandbox.read_metadata("state.json").expect("state");
    let document: serde_json::Value = serde_json::from_str(&state).expect("json");
    assert_eq!(document["last_run"]["command"], "discover");
    assert_eq!(
        sandbox.read_metadata("history.jsonl"),
        None,
        "discovery is not a cleanup and must not enter cleanup history"
    );
}

#[test]
fn scoped_discovery_excludes_workstation_wide_caches() {
    let sandbox = Sandbox::new();
    fixture(&home(&sandbox));
    let project = home(&sandbox).join("project");

    let document = discover_json(
        &sandbox,
        &["--path", project.to_str().expect("utf-8"), "--json"],
    );

    assert!(
        document["data"]["candidates"]
            .as_array()
            .expect("candidates")
            .iter()
            .all(|candidate| candidate["path"]
                .as_str()
                .expect("path")
                .starts_with(project.to_str().expect("utf-8")))
    );
    assert!(
        !document["data"]["candidates"]
            .as_array()
            .expect("candidates")
            .iter()
            .any(|candidate| candidate["category"] == "npm_cache")
    );
}

#[test]
fn protected_content_is_reported_but_never_planning_eligible() {
    let sandbox = Sandbox::new();
    fixture(&home(&sandbox));
    std::fs::write(home(&sandbox).join("project/state.sqlite"), b"x").expect("write");

    let document = discover_json(
        &sandbox,
        &["--path", home(&sandbox).to_str().expect("utf-8"), "--json"],
    );

    for candidate in document["data"]["candidates"]
        .as_array()
        .expect("candidates")
    {
        if candidate["risk"] == "protected" {
            assert_eq!(candidate["eligibility"], "protected");
        }
    }
}
