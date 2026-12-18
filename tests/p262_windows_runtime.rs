//! Native Windows process tests for P26.2 locking and reservations.
//!
//! These tests are compiled for the Windows target and are intended to run on
//! native Windows. Cross-compiling them is NOT runtime verification. The P26.2
//! report records native Windows execution as NOT VERIFIED until this suite is
//! run on a real Windows host. The controlled persistence-crash failpoint is a
//! `cfg(test)` unit test in `src/quarantine/reservation.rs` and runs with:
//! `cargo test --locked --lib quarantine::reservation::p261_crash_tests`.
#![cfg(windows)]
#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use cleanforge::quarantine::{
    MeasuredPayload, OperationRecord, OperationState, PurgeApproval, QuarantineError,
    QuarantineLayout, QuarantineLock, ReservationApproval, ReservationState, SourceKind,
    approve_purge, list_reservations, load_manifest, mark_quarantined, purge_approved, reserve,
    reserve_operations_for_session,
};

const CHILD_TEST: &str = "p262_child_helper";

/// Serialize process-spawning tests within this binary so a forked/created
/// child helper cannot briefly inherit another test thread's lock handle
/// before its handles are closed.
fn serial() -> std::sync::MutexGuard<'static, ()> {
    static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());
    SERIAL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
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
            plan_id: Some("plan-p262-win".to_owned()),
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

fn wait_for(path: &Path) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while !path.exists() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(path.exists(), "timed out waiting for {}", path.display());
}

fn spawn_helper(mode: &str, root: &Path, ready: &Path, extra: &[(&str, &Path)]) -> Child {
    let mut command = Command::new(std::env::current_exe().expect("exe"));
    let filter = format!("--exact {CHILD_TEST} --nocapture");
    command
        .args(filter.split_ascii_whitespace())
        .env("P262_WIN_MODE", mode)
        .env("P262_WIN_ROOT", root)
        .env("P262_WIN_READY", ready)
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    for (key, value) in extra {
        command.env(key, value);
    }
    command.spawn().expect("spawn child")
}

#[test]
#[allow(clippy::zombie_processes)] // intentionally outlives helper parent to test handle inheritance
fn p262_child_helper() {
    let Ok(mode) = std::env::var("P262_WIN_MODE") else {
        return;
    };
    let root = PathBuf::from(std::env::var("P262_WIN_ROOT").expect("root"));
    let ready = PathBuf::from(std::env::var("P262_WIN_READY").expect("ready"));
    let layout = QuarantineLayout::new(root.join("data"));
    match mode.as_str() {
        "hold_normal" => {
            let release = PathBuf::from(std::env::var("P262_WIN_RELEASE").expect("release"));
            let _lock = QuarantineLock::acquire(&layout).expect("child lock");
            std::fs::write(&ready, b"ready").expect("ready");
            wait_for(&release);
        }
        "hold_crash" => {
            let _lock = QuarantineLock::acquire(&layout).expect("child crash lock");
            std::fs::write(&ready, b"ready").expect("ready");
            std::thread::sleep(Duration::from_secs(60));
        }
        "inherit" => {
            let release = PathBuf::from(std::env::var("P262_WIN_RELEASE").expect("release"));
            let done = PathBuf::from(std::env::var("P262_WIN_DONE").expect("done"));
            let release_for_child = release.clone();
            let done_for_child = done.clone();
            let _lock = QuarantineLock::acquire(&layout).expect("child inherit lock");
            let mut sleeper = Command::new(std::env::current_exe().expect("exe"));
            let filter = format!("--exact {CHILD_TEST} --nocapture");
            sleeper
                .args(filter.split_ascii_whitespace())
                .env("P262_WIN_MODE", "sleeper")
                .env("P262_WIN_ROOT", &root)
                .env("P262_WIN_READY", &ready)
                .env("P262_WIN_RELEASE", &release_for_child)
                .env("P262_WIN_DONE", &done_for_child)
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            let _child = sleeper.spawn().expect("spawn sleeper");
            std::fs::write(&ready, b"ready").expect("ready");
            // Returning drops the lock while the sleeper stays alive. If the
            // handle were inherited, the sleeper would retain the lock.
        }
        "sleeper" => {
            let release = PathBuf::from(std::env::var("P262_WIN_RELEASE").expect("release"));
            let done = PathBuf::from(std::env::var("P262_WIN_DONE").expect("done"));
            wait_for(&release);
            std::fs::write(&done, b"done").expect("done");
        }
        "reserve_race" => {
            let start = PathBuf::from(std::env::var("P262_WIN_START").expect("start"));
            let output = PathBuf::from(std::env::var("P262_WIN_OUT").expect("out"));
            let x = approval(&layout, &["op-x"]);
            let req = request(&x);
            std::fs::write(&ready, b"ready").expect("ready");
            wait_for(&start);
            let text = match reserve_operations_for_session(&layout, &req, "win-child", 100) {
                Ok(reservation) => format!("ok:{}", reservation.reservation_id),
                Err(error) => format!("err:{error}"),
            };
            std::fs::write(&output, text).expect("output");
        }
        other => panic!("unknown helper mode {other}"),
    }
}

#[test]
fn windows_lock_contention_and_normal_exit_release() {
    let _serial = serial();
    let temp = tempfile::tempdir().expect("temp");
    let root = temp.path();
    let layout = setup(root, &[("op-x", 10)]);
    let ready = root.join("ready");
    let release = root.join("release");
    let mut child = spawn_helper(
        "hold_normal",
        root,
        &ready,
        &[("P262_WIN_RELEASE", &release)],
    );
    wait_for(&ready);
    let busy = QuarantineLock::acquire(&layout).expect_err("other process holds lock");
    assert!(matches!(busy, QuarantineError::Busy(_)), "{busy:?}");
    assert!(busy.to_string().starts_with("BUSY:"));
    std::fs::write(&release, b"release").expect("release");
    assert!(child.wait().expect("wait").success());
    QuarantineLock::acquire(&layout).expect("lock released after normal exit");
}

#[test]
fn windows_hard_termination_releases_lock_handle() {
    let _serial = serial();
    let temp = tempfile::tempdir().expect("temp");
    let root = temp.path();
    let layout = setup(root, &[("op-x", 10)]);
    let ready = root.join("ready-crash");
    let mut child = spawn_helper("hold_crash", root, &ready, &[]);
    wait_for(&ready);
    let busy = QuarantineLock::acquire(&layout).expect_err("crashed holder still owns lock");
    assert!(matches!(busy, QuarantineError::Busy(_)), "{busy:?}");
    child.kill().expect("terminate child");
    let _status = child.wait().expect("wait terminated");
    QuarantineLock::acquire(&layout).expect("OS released lock after process termination");
}

#[test]
fn windows_spawned_child_does_not_inherit_lock_handle() {
    let _serial = serial();
    let temp = tempfile::tempdir().expect("temp");
    let root = temp.path();
    let layout = setup(root, &[("op-x", 10)]);
    let ready = root.join("ready-inherit");
    let release = root.join("sleeper-release");
    let done = root.join("sleeper-done");
    let mut helper = spawn_helper(
        "inherit",
        root,
        &ready,
        &[("P262_WIN_RELEASE", &release), ("P262_WIN_DONE", &done)],
    );
    wait_for(&ready);
    assert!(helper.wait().expect("wait helper").success());
    // Helper has exited, but its spawned sleeper is still alive and waiting.
    assert!(!release.exists());
    let lock = QuarantineLock::acquire(&layout)
        .expect("child sleeper must not retain an inherited lock handle");
    drop(lock);
    std::fs::write(&release, b"release").expect("release sleeper");
    wait_for(&done);
}

#[test]
fn windows_concurrent_overlapping_reservation_has_one_winner() {
    let _serial = serial();
    let temp = tempfile::tempdir().expect("temp");
    let root = temp.path();
    let layout = setup(root, &[("op-x", 10)]);
    let start = root.join("start");
    let mut children = Vec::new();
    for (ready_name, out_name) in [("ready-1", "out-1"), ("ready-2", "out-2")] {
        let ready = root.join(ready_name);
        let output = root.join(out_name);
        children.push(spawn_helper(
            "reserve_race",
            root,
            &ready,
            &[("P262_WIN_START", &start), ("P262_WIN_OUT", &output)],
        ));
        wait_for(&ready);
    }
    std::fs::write(&start, b"go").expect("start barrier");
    let out_1 = read_nonempty(&root.join("out-1"));
    let out_2 = read_nonempty(&root.join("out-2"));
    for mut child in children {
        let _status = child.wait().expect("wait race child");
    }
    let winners = usize::from(out_1.starts_with("ok:")) + usize::from(out_2.starts_with("ok:"));
    assert_eq!(winners, 1, "exactly one winner: {out_1} | {out_2}");
    let loser = if out_1.starts_with("ok:") {
        &out_2
    } else {
        &out_1
    };
    assert!(
        loser.starts_with("err:BUSY:") || loser.starts_with("err:RESERVATION_CONFLICT:"),
        "unexpected loser: {loser}"
    );
    let ledger = list_reservations(&layout).expect("ledger");
    assert_eq!(ledger.len(), 1);
    assert_eq!(ledger[0].state, ReservationState::Pending);
    assert!(layout.payload_path("op-x").exists());
}

#[test]
fn windows_truncated_ledger_fails_closed_without_payload_or_manifest_change() {
    let _serial = serial();
    let temp = tempfile::tempdir().expect("temp");
    let root = temp.path();
    let layout = setup(root, &[("op-x", 10)]);
    let x = approval(&layout, &["op-x"]);
    let _ =
        reserve_operations_for_session(&layout, &request(&x), "session-a", 100).expect("reserve");
    let ledger = layout
        .data_root
        .join("quarantine")
        .join("reservations.json");
    std::fs::write(&ledger, b"{\"schema_version\":1,\"reservations\":[").expect("truncate");
    let error = purge_approved(&layout, &x).expect_err("truncated ledger fails closed");
    assert!(matches!(error, QuarantineError::ReservationError(_)));
    assert!(layout.payload_path("op-x").exists());
    assert!(
        load_manifest(&layout)
            .expect("manifest")
            .find("op-x")
            .is_some()
    );
    assert_eq!(
        std::fs::read(&ledger).expect("ledger"),
        b"{\"schema_version\":1,\"reservations\":["
    );
}

fn read_nonempty(path: &Path) -> String {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        if let Ok(text) = std::fs::read_to_string(path)
            && !text.is_empty()
        {
            return text;
        }
        assert!(
            Instant::now() < deadline,
            "timed out reading {}",
            path.display()
        );
        std::thread::sleep(Duration::from_millis(5));
    }
}
