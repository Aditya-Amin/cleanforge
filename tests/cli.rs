//! End-to-end tests for the foundation CLI.
//!
//! These run the real binary in an isolated sandbox and assert both text and
//! JSON contracts, plus the metadata files left behind.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use cleanforge::metadata::METADATA_TOTAL_MAX;
use common::{Sandbox, stdout, walk_files};

fn current_platform_kind() -> &'static str {
    if cfg!(target_os = "windows") {
        "windows"
    } else {
        "linux"
    }
}

#[test]
fn version_flag_prints_package_version() {
    let sandbox = Sandbox::new();
    let output = sandbox.run(&["--version"]);

    assert!(output.status.success());
    assert_eq!(
        stdout(&output).trim(),
        format!("cleanforge {}", env!("CARGO_PKG_VERSION"))
    );
}

#[test]
fn no_command_without_a_terminal_explains_the_available_commands() {
    let sandbox = Sandbox::new();
    let output = sandbox.run(&[]);

    assert!(output.status.success());
    let text = stdout(&output);
    assert!(text.contains("cleanforge scan"), "unexpected text: {text}");
    assert!(text.contains("cleanforge doctor"));
    assert!(text.contains("read-only"));
}

#[test]
fn help_explains_the_quarantine_workflow() {
    let sandbox = Sandbox::new();
    let output = sandbox.run(&["--help"]);
    assert!(output.status.success());
    let text = stdout(&output);
    assert!(text.contains("Typical workflow"), "{text}");
    assert!(text.contains("cleanforge discover"), "{text}");
    assert!(text.contains("cleanforge restore"), "{text}");
    assert!(text.contains("Quarantine is not deletion"), "{text}");
    assert!(text.contains("never permanently deletes"), "{text}");
    assert!(text.contains("guided cleanup"), "{text}");
    assert!(text.contains("--advanced"), "{text}");
}

#[test]
fn advanced_flag_is_an_additive_dashboard_selector() {
    let sandbox = Sandbox::new();
    let output = sandbox.run(&["--advanced", "--version"]);
    assert!(output.status.success());
    assert!(stdout(&output).contains("cleanforge"));
}

#[test]
fn execute_help_explains_that_yes_only_replaces_the_prompt() {
    let sandbox = Sandbox::new();
    let output = sandbox.run(&["execute", "--help"]);
    assert!(output.status.success());
    let text = stdout(&output);
    assert!(text.contains("--yes"), "{text}");
    assert!(text.contains("never bypasses"), "{text}");
    assert!(text.contains("Quarantine an approved plan"), "{text}");
}

#[test]
fn unimplemented_commands_are_not_exposed() {
    let sandbox = Sandbox::new();
    // `scan` is implemented in P1; cleanup is not, and must stay unexposed.
    let output = sandbox.run(&["clean"]);

    assert_eq!(output.status.code(), Some(2));
    assert_eq!(stdout(&output), "");
    assert!(common::stderr(&output).contains("clean"));
}

#[test]
fn json_without_a_command_is_a_usage_error() {
    let sandbox = Sandbox::new();
    let output = sandbox.run(&["--json"]);

    assert_eq!(output.status.code(), Some(2));
    assert_eq!(stdout(&output), "");
    assert!(common::stderr(&output).contains("--json requires a command"));
}

#[test]
fn doctor_json_is_versioned_and_healthy() {
    let sandbox = Sandbox::new();
    let output = sandbox.run(&["doctor", "--json"]);
    assert!(
        output.status.success(),
        "doctor failed: {}",
        common::stderr(&output)
    );

    let document = sandbox.run_json(&["doctor", "--json"]);
    assert_eq!(document["schema_version"], 1);
    assert_eq!(document["command"], "doctor");
    assert_eq!(document["ok"], true);

    let data = &document["data"];
    assert_eq!(data["version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(data["platform"]["kind"], current_platform_kind());
    assert_eq!(data["configuration"]["source"], "defaults");
    assert_eq!(data["configuration"]["schema_version"], 1);
    assert_eq!(data["data_directory"]["writable"], true);
    assert_eq!(data["metadata"]["over_budget"], false);
    assert_eq!(data["metadata"]["total_cap"], METADATA_TOTAL_MAX);
    assert!(
        data["metadata"]["total_bytes"]
            .as_u64()
            .expect("total bytes")
            > 0,
        "state.json should have been written"
    );
}

#[test]
fn doctor_creates_only_bounded_metadata() {
    let sandbox = Sandbox::new();
    let output = sandbox.run(&["doctor"]);
    assert!(output.status.success());

    let root = sandbox.data_root();
    assert!(root.join("state.json").is_file());
    assert!(root.join("quarantine").is_dir());
    assert!(
        !root.join("config.toml").exists(),
        "doctor must not invent a config file"
    );

    let allowed = [
        "config.toml",
        "state.json",
        "history.jsonl",
        "quarantine/manifest.json",
        ".metadata.lock",
    ];
    let files = walk_files(&root);
    let mut total = 0_u64;
    for (relative, size) in &files {
        assert!(
            allowed.contains(&relative.as_str()),
            "unexpected metadata file: {relative}"
        );
        total += size;
    }
    assert!(total <= METADATA_TOTAL_MAX, "metadata budget exceeded");
    assert!(root.join("state.json").metadata().unwrap().len() < 16 * 1024);
}

#[test]
fn doctor_does_not_write_outside_its_metadata_root() {
    let sandbox = Sandbox::new();
    let output = sandbox.run(&["doctor"]);
    assert!(output.status.success());

    let leftovers: Vec<_> = std::fs::read_dir(sandbox.base())
        .unwrap()
        .filter_map(Result::ok)
        .map(|entry| entry.file_name())
        .filter(|name| name != "data" && name != "localappdata")
        .collect();
    assert!(
        leftovers.is_empty(),
        "unexpected files in sandbox: {leftovers:?}"
    );
}

#[test]
fn created_state_records_the_run() {
    let sandbox = Sandbox::new();
    assert!(sandbox.run(&["doctor"]).status.success());

    let state = sandbox.read_metadata("state.json").expect("state exists");
    let document: serde_json::Value = serde_json::from_str(&state).expect("state is JSON");
    assert_eq!(document["schema_version"], 1);
    assert_eq!(document["last_run"]["command"], "doctor");
    assert_eq!(document["last_run"]["version"], env!("CARGO_PKG_VERSION"));
}

#[test]
fn invalid_config_is_reported_and_exit_code_fails() {
    let sandbox = Sandbox::new();
    sandbox.write_metadata("config.toml", "[scan]\nmax_dpeth = 3\n");

    let output = sandbox.run(&["doctor", "--json"]);
    assert_eq!(output.status.code(), Some(1));

    let document = sandbox.run_json(&["doctor", "--json"]);
    assert_eq!(document["ok"], false);
    assert_eq!(document["data"]["configuration"]["source"], "defaults");
    assert!(
        document["data"]["configuration"]["error"]
            .as_str()
            .expect("error text")
            .contains("max_dpeth")
    );
    let failures: Vec<_> = document["data"]["checks"]
        .as_array()
        .expect("checks")
        .iter()
        .filter(|check| check["status"] == "fail")
        .map(|check| check["name"].as_str().unwrap_or_default().to_owned())
        .collect();
    assert!(failures.contains(&"configuration".to_owned()));
}

#[test]
fn valid_config_is_used() {
    let sandbox = Sandbox::new();
    sandbox.write_metadata(
        "config.toml",
        "[scan]\nmax_depth = 9\nconcurrency = 2\n\n[logging]\nlevel = \"debug\"\n",
    );

    let document = sandbox.run_json(&["doctor", "--json"]);
    assert_eq!(document["ok"], true);
    assert_eq!(document["data"]["configuration"]["source"], "file");
    assert_eq!(document["data"]["configuration"]["max_depth"], 9);
    assert_eq!(document["data"]["configuration"]["concurrency"], 2);
    assert_eq!(document["data"]["configuration"]["log_level"], "debug");
}

#[test]
fn corrupt_state_is_reported_and_never_overwritten() {
    let sandbox = Sandbox::new();
    let corrupt = "{\"schema_version\": 1, broken";
    sandbox.write_metadata("state.json", corrupt);

    let output = sandbox.run(&["doctor", "--json"]);
    assert_eq!(output.status.code(), Some(1));

    let document = sandbox.run_json(&["doctor", "--json"]);
    assert_eq!(document["ok"], false);
    assert_eq!(
        sandbox.read_metadata("state.json").as_deref(),
        Some(corrupt),
        "a corrupt state file must be preserved for inspection"
    );
}

#[test]
fn doctor_text_reports_a_result_line() {
    let sandbox = Sandbox::new();
    let output = sandbox.run(&["doctor"]);
    assert!(output.status.success());

    let text = stdout(&output);
    assert!(text.contains("CleanForge doctor"));
    assert!(text.contains("Data directory"));
    assert!(text.contains("Metadata"));
    assert!(text.contains("Result: PASS"));
}

#[test]
fn verbose_flag_does_not_change_json_shape() {
    let sandbox = Sandbox::new();
    let document = sandbox.run_json(&["doctor", "--json", "-v"]);
    assert_eq!(document["schema_version"], 1);
    assert_eq!(document["ok"], true);
}

#[test]
fn blocked_data_directory_is_reported_not_crashed() {
    let sandbox = Sandbox::new();
    // Occupy the parent of the metadata root with a regular file so the root
    // cannot be created.
    #[cfg(target_os = "linux")]
    let blocker = sandbox.base().join("data");
    #[cfg(target_os = "windows")]
    let blocker = sandbox.base().join("localappdata");
    std::fs::write(&blocker, b"not a directory").expect("create blocker");

    let output = sandbox.run(&["doctor", "--json"]);
    assert_eq!(output.status.code(), Some(1));

    let document = sandbox.run_json(&["doctor", "--json"]);
    assert_eq!(document["ok"], false);
    assert_eq!(
        document["data"]["data_directory"]["writable"],
        serde_json::Value::Null
    );
}

#[test]
fn oversized_config_is_rejected() {
    let sandbox = Sandbox::new();
    sandbox.write_metadata("config.toml", &"#".repeat(17 * 1024));

    let document = sandbox.run_json(&["doctor", "--json"]);
    assert_eq!(document["ok"], false);
    assert!(
        document["data"]["configuration"]["error"]
            .as_str()
            .expect("error")
            .contains("budget")
    );
}

#[cfg(unix)]
#[test]
fn missing_home_is_an_explicit_startup_error() {
    let sandbox = Sandbox::new();
    let output = sandbox
        .command()
        .env_remove("HOME")
        .env_remove("XDG_DATA_HOME")
        .args(["doctor", "--json"])
        .output()
        .expect("run cleanforge");

    assert_eq!(output.status.code(), Some(1));

    let document: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("error document is JSON");
    assert_eq!(document["schema_version"], 1);
    assert_eq!(document["ok"], false);
    assert_eq!(document["error"]["kind"], "platform");
    assert!(
        document["error"]["message"]
            .as_str()
            .expect("message")
            .contains("HOME")
    );
}

#[cfg(not(feature = "sqlite"))]
#[test]
fn sqlite_commands_explain_the_missing_feature() {
    let sandbox = Sandbox::new();
    let output = sandbox.run(&["sqlite", "inspect"]);

    assert_eq!(output.status.code(), Some(2));
    assert_eq!(stdout(&output), "");
    let stderr = common::stderr(&output);
    assert!(stderr.contains("not available in this build"), "{stderr}");
    assert!(stderr.contains("sqlite"), "{stderr}");
}

#[cfg(all(target_os = "linux", feature = "sqlite"))]
#[test]
fn sqlite_inspect_json_reports_the_supported_schema_read_only() {
    let sandbox = Sandbox::new();
    let database_dir = sandbox.base().join("data").join("opencode");
    std::fs::create_dir_all(&database_dir).expect("database dir");
    let database = database_dir.join("opencode.db");

    {
        use rusqlite::Connection;
        let connection = Connection::open(&database).expect("open fixture");
        connection
            .execute_batch(include_str!("fixtures/opencode_schema.sql"))
            .expect("schema");
        let mut statement = connection
            .prepare("INSERT INTO migration (id, time_completed) VALUES (?1, 1)")
            .expect("prepare migration");
        for migration in cleanforge::sqlite::schema::SUPPORTED_MIGRATIONS {
            statement.execute([migration]).expect("migration");
        }
        connection
            .execute(
                "INSERT INTO project (id, worktree, time_created, time_updated, sandboxes) \
                 VALUES ('p1', '/work', 1, 1, '[]')",
                [],
            )
            .expect("project");
        connection
            .execute(
                "INSERT INTO session_v2 (id, project_id, slug, directory, version, \
                 time_created, time_updated) VALUES ('s1', 'p1', 's1', '/work', '1.0', 1, 1)",
                [],
            )
            .expect("session");
    }

    let output = sandbox.run(&["sqlite", "inspect", "--json"]);
    assert!(output.status.success(), "{:?}", output.status);
    let document = sandbox.run_json(&["sqlite", "inspect", "--json"]);
    assert_eq!(document["schema_version"], 1);
    assert_eq!(document["command"], "sqlite inspect");
    assert_eq!(document["ok"], true);
    assert_eq!(document["data"]["application"], "opencode");
    assert_eq!(document["data"]["schema_supported"], true);
    assert_eq!(document["data"]["migration_count"], 64);
    assert_eq!(document["data"]["integrity_ok"], true);
    assert!(
        document["data"]["tables"]
            .as_array()
            .expect("tables")
            .iter()
            .any(|table| table["name"] == "session_v2" && table["rows"] == 1)
    );
}
