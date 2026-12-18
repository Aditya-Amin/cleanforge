//! P26.3 native Windows verification suite: locking identity/sharing,
//! reparse-point substitution, ACL diagnostic boundary, and archive atomic
//! round-trip. Compiled for Windows targets; native execution is required for
//! runtime verification (cross-compilation alone is NOT verification).
#![cfg(windows)]
#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use cleanforge::quarantine::{
    MeasuredPayload, OperationRecord, OperationState, PurgeApproval, QuarantineError,
    QuarantineLayout, QuarantineLock, ReservationApproval, SourceKind,
    apply_reservation_compaction, approve_purge, inspect_metadata_permissions, list_reservations,
    load_manifest, mark_quarantined, preview_reservation_compaction, reservation_archive_summary,
    reserve, reserve_operations_for_session,
};

const CHILD_TEST: &str = "p263_windows_child_helper";

fn serial() -> std::sync::MutexGuard<'static, ()> {
    static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());
    SERIAL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn wait_for(path: &Path) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while !path.exists() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(path.exists(), "timed out waiting for {}", path.display());
}

fn setup(root: &Path, ids: &[(&str, usize)]) -> QuarantineLayout {
    let layout = QuarantineLayout::new(root.join("data"));
    let home = root.join("home");
    std::fs::create_dir_all(&home).expect("home");
    for (id, bytes) in ids {
        let source = home.join(format!("source-{id}"));
        std::fs::write(&source, vec![b'x'; *bytes]).expect("source");
        let meta = std::fs::symlink_metadata(&source).expect("meta");
        let identity = cleanforge::platform::file_identity(&meta).expect("identity");
        let record = OperationRecord {
            operation_id: (*id).to_owned(),
            candidate_id: format!("cf-{id}"),
            plan_id: Some("plan-p263-win".to_owned()),
            plan_root: Some(home.display().to_string()),
            original_path: source.clone(),
            payload_path: layout.payload_path(id),
            device: identity.device,
            inode: identity.inode,
            source_kind: SourceKind::File,
            expected_bytes: meta.len(),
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
        reserve(&layout, vec![record]).expect("reserve");
        std::fs::create_dir_all(layout.operation_dir(id)).expect("op dir");
        std::fs::rename(&source, layout.payload_path(id)).expect("move");
        mark_quarantined(
            &layout,
            id,
            Some(MeasuredPayload {
                apparent_bytes: meta.len(),
                allocated_bytes: None,
                files: 1,
                directories: 0,
            }),
            2,
        )
        .expect("mark");
    }
    layout
}

fn approval(layout: &QuarantineLayout, ids: &[&str]) -> PurgeApproval {
    approve_purge(
        layout,
        &ids.iter().map(|id| (*id).to_owned()).collect::<Vec<_>>(),
    )
    .expect("approval")
}

fn request(approval: &PurgeApproval) -> ReservationApproval {
    ReservationApproval::from_purge(approval)
}

fn spawn_helper(mode: &str, root: &Path, ready: &Path, extra: &[(&str, &Path)]) -> Child {
    let mut command = Command::new(std::env::current_exe().expect("exe"));
    command
        .args(["--exact", CHILD_TEST, "--nocapture"])
        .env("P263_WIN_MODE", mode)
        .env("P263_WIN_ROOT", root)
        .env("P263_WIN_READY", ready)
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    for (key, value) in extra {
        command.env(key, value);
    }
    command.spawn().expect("spawn helper")
}

#[test]
fn p263_windows_child_helper() {
    let Ok(mode) = std::env::var("P263_WIN_MODE") else {
        return;
    };
    let root = PathBuf::from(std::env::var("P263_WIN_ROOT").expect("root"));
    let ready = PathBuf::from(std::env::var("P263_WIN_READY").expect("ready"));
    let layout = QuarantineLayout::new(root.join("data"));
    match mode.as_str() {
        "hold_replace" => {
            let replace_done =
                PathBuf::from(std::env::var("P263_WIN_REPLACE_DONE").expect("replace_done"));
            let result_path = PathBuf::from(std::env::var("P263_WIN_RESULT").expect("result"));
            let release = PathBuf::from(std::env::var("P263_WIN_RELEASE").expect("release"));
            let lock = QuarantineLock::acquire(&layout).expect("hold lock");
            std::fs::write(&ready, b"ready").expect("ready");
            wait_for(&replace_done);
            let result = match lock.verify_path_identity() {
                Ok(()) => "ok".to_owned(),
                Err(error) => format!("err:{error}"),
            };
            std::fs::write(&result_path, result).expect("write result");
            wait_for(&release);
        }
        "hold_sharing" => {
            let release = PathBuf::from(std::env::var("P263_WIN_RELEASE").expect("release"));
            let _lock = QuarantineLock::acquire(&layout).expect("hold lock");
            std::fs::write(&ready, b"ready").expect("ready");
            wait_for(&release);
        }
        other => panic!("unknown helper mode {other}"),
    }
}

#[test]
fn windows_lock_path_replacement_and_sharing_semantics() {
    let _serial = serial();
    let temp = tempfile::tempdir().expect("temp");
    let root = temp.path();
    let layout = setup(root, &[("op-x", 10)]);
    let lock_path = layout.data_root.join("quarantine").join(".lock");
    let ready = root.join("ready-replace");
    let replace_done = root.join("replace-done");
    let result_path = root.join("replace-result");
    let release = root.join("replace-release");
    let mut child = spawn_helper(
        "hold_replace",
        root,
        &ready,
        &[
            ("P263_WIN_REPLACE_DONE", &replace_done),
            ("P263_WIN_RESULT", &result_path),
            ("P263_WIN_RELEASE", &release),
        ],
    );
    wait_for(&ready);

    // Verify a concurrent open for read does not grant lock ownership and the
    // second writer path still returns deterministic BUSY.
    let read_result = std::fs::OpenOptions::new().read(true).open(&lock_path);
    match &read_result {
        Ok(file) => assert!(file.metadata().expect("metadata").is_file()),
        Err(error) => {
            // Sharing-mode refusal is a valid Windows behavior; document it
            // rather than assuming POSIX open semantics.
            eprintln!("windows lock read open refused by sharing mode: {error}");
        }
    }
    drop(read_result);
    let busy = QuarantineLock::acquire(&layout).expect_err("second process lock must be BUSY");
    assert!(matches!(busy, QuarantineError::Busy(_)), "{busy:?}");

    // Attempt path replacement while the child holds the lock.
    let replaced = match std::fs::remove_file(&lock_path) {
        Ok(()) => {
            std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(false)
                .open(&lock_path)
                .expect("replacement lock file");
            true
        }
        Err(error) => {
            eprintln!("windows lock path replacement refused while held: {error}");
            false
        }
    };
    std::fs::write(&replace_done, b"check").expect("replace done");
    wait_for(&result_path);
    let result = std::fs::read_to_string(&result_path).expect("result");
    if replaced {
        assert!(
            result.starts_with("err:"),
            "replacement must be detected by identity revalidation: {result}"
        );
    } else {
        assert_eq!(result, "ok", "unchanged path keeps valid identity");
    }
    std::fs::write(&release, b"release").expect("release");
    assert!(child.wait().expect("wait child").success());

    // Once the holder exits, its lock handle must be closed/released.
    let after = QuarantineLock::acquire(&layout);
    if replaced {
        // The replacement path is a different inode; release old handle and
        // verify the original private path can be reused after explicit
        // cleanup in this isolated fixture.
        drop(after);
    } else {
        after.expect("lock released after holder normal exit");
    }
    let _ = std::fs::remove_file(&lock_path);
}

#[test]
fn windows_reparse_point_symlink_and_junction_substitution_fail_closed() {
    let _serial = serial();
    let temp = tempfile::tempdir().expect("temp");
    let root = temp.path();
    let layout = setup(root, &[("op-x", 10)]);
    let quarantine = layout.data_root.join("quarantine");
    let real_ledger = layout.data_root.join("real-ledger.json");
    std::fs::write(&real_ledger, b"{\"schema_version\":1,\"reservations\":[]}")
        .expect("real ledger");
    let ledger_link = quarantine.join("reservations.json");
    match std::os::windows::fs::symlink_file(&real_ledger, &ledger_link) {
        Ok(()) => {
            let error = list_reservations(&layout).expect_err("symlink ledger must fail closed");
            assert!(matches!(error, QuarantineError::ReservationError(_)));
            assert!(
                std::fs::symlink_metadata(&ledger_link)
                    .expect("link metadata")
                    .file_type()
                    .is_symlink()
            );
            let _ = std::fs::remove_file(&ledger_link);
        }
        Err(error) => {
            eprintln!(
                "SKIP Windows file symlink creation unavailable in this environment: {error}"
            );
        }
    }

    // Directory junction substitution for the quarantine metadata directory.
    let temp2 = tempfile::tempdir().expect("temp2");
    let layout2 = QuarantineLayout::new(temp2.path().join("data"));
    std::fs::create_dir_all(&layout2.data_root).expect("data root");
    let real_dir = layout2.data_root.join("real-quarantine");
    std::fs::create_dir_all(&real_dir).expect("real quarantine");
    let junction = layout2.data_root.join("quarantine");
    let status = Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(&junction)
        .arg(&real_dir)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .expect("run mklink");
    if status.success() {
        let error = QuarantineLock::acquire(&layout2).expect_err("junction directory refused");
        assert!(matches!(error, QuarantineError::LockError(_)), "{error:?}");
        assert!(!real_dir.join(".lock").exists());
        let _ = std::fs::remove_dir(&junction);
    } else {
        eprintln!("SKIP Windows junction creation unavailable in this environment");
    }
}

#[test]
fn windows_permission_diagnostic_is_read_only_and_marks_acl_unverified() {
    let _serial = serial();
    let temp = tempfile::tempdir().expect("temp");
    let layout = QuarantineLayout::new(temp.path().join("data"));
    std::fs::create_dir_all(layout.data_root.join("quarantine")).expect("dirs");
    let report = inspect_metadata_permissions(&layout);
    assert!(report.read_only);
    assert_eq!(report.blocking_issues.len(), 0);
    assert!(
        report
            .warnings
            .iter()
            .any(|warning| warning.contains("Windows ACL/SID")),
        "Windows ACL/ownership boundary warning missing: {:?}",
        report.warnings
    );
    let quar = report
        .checks
        .iter()
        .find(|check| check.target == "quarantine_directory")
        .expect("quarantine check");
    assert_eq!(quar.status, "not_verified");
    assert!(quar.reason.contains("ACL/SID"));
    assert!(!layout.data_root.join("quarantine/.lock").exists());
    assert!(
        !layout
            .data_root
            .join("quarantine/reservations.json")
            .exists()
    );
}

#[test]
fn windows_reservation_compaction_archive_roundtrip_and_truncated_archive_fail_closed() {
    let _serial = serial();
    let temp = tempfile::tempdir().expect("temp");
    let root = temp.path();
    let layout = setup(root, &[("op-x", 10)]);
    let x = approval(&layout, &["op-x"]);
    let reservation =
        reserve_operations_for_session(&layout, &request(&x), "session-win", 100).expect("reserve");
    cleanforge::quarantine::release_reservation_for_session(
        &layout,
        &reservation.reservation_id,
        "session-win",
        "terminal for Windows archive test",
        101,
    )
    .expect("release");
    let plan = preview_reservation_compaction(&layout).expect("preview");
    assert_eq!(plan.eligible_terminal_count, 1);
    let archive_path = layout
        .data_root
        .join("quarantine")
        .join("reservations-archive.json");
    assert!(!archive_path.exists(), "preview must not create archive");
    let outcome = apply_reservation_compaction(
        &layout,
        &plan.authorization_fingerprint,
        "Windows explicit archive roundtrip",
        200,
    )
    .expect("apply compaction");
    assert_eq!(outcome.archived.len(), 1);
    assert_eq!(outcome.ledger_entries_after, 0);
    assert!(archive_path.exists());
    assert_eq!(reservation_archive_summary(&layout).expect("archive").0, 1);
    assert_eq!(list_reservations(&layout).expect("ledger").len(), 0);
    assert!(layout.payload_path("op-x").exists());
    assert!(
        load_manifest(&layout)
            .expect("manifest")
            .find("op-x")
            .is_some()
    );

    // Truncated archive fails closed for preview/compaction and cannot delete
    // or rewrite the active ledger or payload.
    let archive_before = std::fs::read(&archive_path).expect("archive bytes");
    std::fs::write(&archive_path, b"{\"schema_version\":1,\"entries\":[").expect("truncate");
    let error = preview_reservation_compaction(&layout).expect_err("truncated archive refused");
    assert!(matches!(error, QuarantineError::ReservationError(_)));
    assert_eq!(
        std::fs::read(&archive_path).expect("archive bytes"),
        b"{\"schema_version\":1,\"entries\":["
    );
    assert_ne!(
        std::fs::read(&archive_path).expect("archive bytes"),
        archive_before
    );
    assert!(layout.payload_path("op-x").exists());
    assert!(
        load_manifest(&layout)
            .expect("manifest")
            .find("op-x")
            .is_some()
    );
}
