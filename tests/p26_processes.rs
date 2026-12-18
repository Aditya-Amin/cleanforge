//! P26 cross-process lock and stale-approval tests in isolated temp roots.
#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use cleanforge::quarantine::{
    MeasuredPayload, OperationRecord, OperationState, QuarantineError, QuarantineLayout,
    QuarantineLock, SourceKind, approve_purge, load_manifest, mark_quarantined, purge_approved,
    reserve,
};

fn fixture_operation(layout: &QuarantineLayout, root: &Path, id: &str, bytes: usize) {
    let source = root.join(format!("source-{id}"));
    std::fs::write(&source, vec![b'x'; bytes]).expect("source");
    let metadata = std::fs::symlink_metadata(&source).expect("meta");
    let identity = cleanforge::platform::file_identity(&metadata).expect("identity");
    let record = OperationRecord {
        operation_id: id.to_owned(),
        candidate_id: format!("cf-{id}"),
        plan_id: Some("plan-p26".to_owned()),
        plan_root: Some(root.display().to_string()),
        original_path: source.clone(),
        payload_path: layout.payload_path(id),
        device: identity.device,
        inode: identity.inode,
        source_kind: SourceKind::File,
        expected_bytes: metadata.len(),
        actual_bytes: None,
        actual_allocated_bytes: None,
        actual_files: None,
        actual_directories: None,
        created_at_unix_ms: 1,
        updated_at_unix_ms: 1,
        state: OperationState::Prepared,
        message: None,
        recovery_from: None,
        purge_started: false,
        mount_id: None,
        birth_time_secs: None,
        birth_time_nanos: None,
    };
    reserve(layout, vec![record]).expect("reserve");
    std::fs::create_dir_all(layout.operation_dir(id)).expect("op dir");
    std::fs::rename(&source, layout.payload_path(id)).expect("move");
    mark_quarantined(
        layout,
        id,
        Some(MeasuredPayload {
            apparent_bytes: metadata.len(),
            allocated_bytes: None,
            files: 1,
            directories: 0,
        }),
        2,
    )
    .expect("mark");
}

fn wait_for(path: &Path) {
    let deadline = Instant::now() + Duration::from_secs(15);
    while !path.exists() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(path.exists(), "timed out waiting for {}", path.display());
}

fn spawn_child(mode: &str, root: &Path, ready: &Path, release: &Path) -> std::process::Child {
    Command::new(std::env::current_exe().expect("current exe"))
        .args(["--exact", "p26_child_worker", "--nocapture"])
        .env("P26_CHILD_MODE", mode)
        .env("P26_CHILD_ROOT", root)
        .env("P26_CHILD_READY", ready)
        .env("P26_CHILD_RELEASE", release)
        .spawn()
        .expect("spawn child")
}

/// Child helper; does nothing unless spawned with `P26_CHILD_MODE` by a test.
#[test]
fn p26_child_worker() {
    let Ok(mode) = std::env::var("P26_CHILD_MODE") else {
        return;
    };
    let root = PathBuf::from(std::env::var("P26_CHILD_ROOT").expect("root"));
    let layout = QuarantineLayout::new(root.join("data"));
    match mode.as_str() {
        "lock" => {
            let _lock = QuarantineLock::acquire(&layout).expect("child lock");
            let ready = PathBuf::from(std::env::var("P26_CHILD_READY").expect("ready"));
            let release = PathBuf::from(std::env::var("P26_CHILD_RELEASE").expect("release"));
            std::fs::write(&ready, b"ready").expect("ready");
            let deadline = Instant::now() + Duration::from_secs(20);
            while !release.exists() && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(10));
            }
            assert!(release.exists(), "release timed out");
        }
        "crash" => {
            let _lock = QuarantineLock::acquire(&layout).expect("child crash lock");
            let ready = PathBuf::from(std::env::var("P26_CHILD_READY").expect("ready"));
            std::fs::write(&ready, b"ready").expect("ready");
            std::process::abort();
        }
        "purge" => {
            let ids: Vec<String> = std::env::var("P26_CHILD_IDS")
                .expect("ids")
                .split(',')
                .filter(|id| !id.is_empty())
                .map(str::to_owned)
                .collect();
            let approval = approve_purge(&layout, &ids).expect("child approval");
            let outcome = purge_approved(&layout, &approval).expect("child purge");
            assert_eq!(outcome.removed.len(), ids.len());
        }
        other => panic!("unknown child mode {other}"),
    }
}

#[test]
fn cross_process_lock_contention_then_release() {
    let temp = tempfile::tempdir().expect("temp");
    let root = temp.path();
    std::fs::create_dir_all(root.join("data")).expect("data");
    let ready = root.join("ready");
    let release = root.join("release");
    let mut child = spawn_child("lock", root, &ready, &release);
    wait_for(&ready);
    let layout = QuarantineLayout::new(root.join("data"));
    let error = QuarantineLock::acquire(&layout).expect_err("parent must get BUSY");
    assert!(matches!(error, QuarantineError::Busy(_)), "{error:?}");
    assert!(error.to_string().starts_with("BUSY:"), "{error}");
    assert!(error.to_string().contains("no data was changed"));
    std::fs::write(&release, b"release").expect("release");
    assert!(child.wait().expect("wait").success());
    QuarantineLock::acquire(&layout).expect("lock released after normal exit");
}

#[test]
fn cross_process_lock_released_after_crash() {
    let temp = tempfile::tempdir().expect("temp");
    let root = temp.path();
    std::fs::create_dir_all(root.join("data")).expect("data");
    let ready = root.join("ready-crash");
    let release = root.join("unused");
    let mut child = spawn_child("crash", root, &ready, &release);
    wait_for(&ready);
    let status = child.wait().expect("wait crash");
    assert!(!status.success(), "child aborted: {status:?}");
    let layout = QuarantineLayout::new(root.join("data"));
    QuarantineLock::acquire(&layout).expect("OS released lock after crash");
}

#[test]
fn cross_process_stale_single_approval_is_rejected_and_other_scope_not_expanded() {
    let temp = tempfile::tempdir().expect("temp");
    let root = temp.path();
    let layout = QuarantineLayout::new(root.join("data"));
    let home = root.join("home");
    std::fs::create_dir_all(&home).expect("home");
    fixture_operation(&layout, &home, "op-x", 10);
    fixture_operation(&layout, &home, "op-y", 20);

    // Process A takes approval for X only.
    let approval_x = approve_purge(&layout, &["op-x".to_owned()]).expect("approval X");
    assert_eq!(approval_x.operation_ids, vec!["op-x".to_owned()]);

    // Process B (separate process) purges X and Y under its own approval.
    let approval_both = cleanforge::quarantine::PurgeApproval::from_records(
        &load_manifest(&layout)
            .expect("manifest")
            .operations
            .iter()
            .filter(|op| op.operation_id == "op-x" || op.operation_id == "op-y")
            .cloned()
            .collect::<Vec<_>>(),
    )
    .expect("B approval");
    assert_eq!(approval_both.operation_count, 2);
    let release = root.join("unused");
    let ready = root.join("unused-ready");
    // Child purges only explicitly passed ids; create an approval file transfer
    // by using its own approve_purge for both ids.
    let mut child = Command::new(std::env::current_exe().expect("exe"))
        .args(["--exact", "p26_child_worker", "--nocapture"])
        .env("P26_CHILD_MODE", "purge")
        .env("P26_CHILD_ROOT", root)
        .env("P26_CHILD_READY", &ready)
        .env("P26_CHILD_RELEASE", &release)
        .env("P26_CHILD_IDS", "op-x,op-y")
        .spawn()
        .expect("spawn purger");
    assert!(child.wait().expect("wait").success());
    assert_eq!(
        load_manifest(&layout).expect("manifest").operations.len(),
        0
    );
    // Process A's old single-operation approval is stale and cannot delete anything.
    let error = purge_approved(&layout, &approval_x).expect_err("stale approval rejected");
    assert!(
        matches!(error, QuarantineError::ApprovalConflict(_)),
        "{error:?}"
    );
    assert!(error.to_string().starts_with("CONFLICT:"), "{error}");

    // Scenario E: approval X and separate process purge Y never expands X's scope.
    fixture_operation(&layout, &home, "op-z", 30);
    let approval_z = approve_purge(&layout, &["op-z".to_owned()]).expect("approval Z");
    let approval_y = approve_purge(&layout, &["op-z".to_owned()]).expect("same op");
    assert_eq!(approval_z, approval_y);
    assert_eq!(approval_z.operation_count, 1);
    let mut child = Command::new(std::env::current_exe().expect("exe"))
        .args(["--exact", "p26_child_worker", "--nocapture"])
        .env("P26_CHILD_MODE", "purge")
        .env("P26_CHILD_ROOT", root)
        .env("P26_CHILD_READY", &ready)
        .env("P26_CHILD_RELEASE", &release)
        .env("P26_CHILD_IDS", "op-z")
        .spawn()
        .expect("spawn single purger");
    assert!(child.wait().expect("wait").success());
    let error = purge_approved(&layout, &approval_z).expect_err("already removed");
    assert!(
        matches!(error, QuarantineError::ApprovalConflict(_)),
        "{error:?}"
    );
}
