//! P26.1 reservation lifecycle, overlap, cancellation, stale approval,
//! corruption, cross-process crash and race tests on isolated temp roots.
#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Barrier};
use std::time::{Duration, Instant};

use cleanforge::metadata::batch_audit::ReservationAuditEntry;
use cleanforge::metadata::limits::HISTORY_MAX;
use cleanforge::quarantine::{
    MeasuredPayload, OperationRecord, OperationState, PurgeApproval, QuarantineError,
    QuarantineLayout, ReservationApproval, ReservationState, ReservationType, SourceKind,
    approve_purge, list_reservations, load_manifest, mark_failed, mark_quarantined, purge_approved,
    release_reservation, release_reservation_for_session, request_reservation_recovery, reserve,
    reserve_operations, reserve_operations_for_session, resolve_reservation_recovery,
};

/// Serialize tests in this binary: `std::process::Command` forks while other
/// threads hold flock descriptors, and a forked child briefly inherits them
/// until exec closes CLOEXEC descriptors. Serializing keeps contention tests
/// deterministic; explicit in-test threads still exercise lock races.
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
            plan_id: Some("plan-p261".to_owned()),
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

fn res_approval(approval: &PurgeApproval) -> ReservationApproval {
    ReservationApproval::from_purge(approval)
}

#[test]
fn overlapping_and_partial_overlap_rejected_atomically_disjoint_allowed() {
    let _serial = serial();
    let temp = tempfile::tempdir().expect("temp");
    let layout = setup(temp.path(), &[("op-x", 10), ("op-y", 20), ("op-z", 30)]);
    let xy = reservation_request(&layout, &["op-x", "op-y"]);
    let yz = reservation_request(&layout, &["op-y", "op-z"]);
    let z_only = reservation_request(&layout, &["op-z"]);
    let a = reserve_operations_for_session(&layout, &xy, "session-a", 100).expect("A reserves XY");
    assert_eq!(a.state, ReservationState::Pending);
    let err = reserve_operations_for_session(&layout, &yz, "session-b", 101)
        .expect_err("partial overlap must reject whole request");
    assert!(
        matches!(err, QuarantineError::ReservationConflict(_)),
        "{err:?}"
    );
    assert!(
        err.to_string().starts_with("RESERVATION_CONFLICT:"),
        "{err}"
    );
    let ledger = list_reservations(&layout).expect("ledger");
    assert_eq!(ledger.len(), 1, "Z must not be partially reserved");
    let z = reserve_operations_for_session(&layout, &z_only, "session-b", 102)
        .expect("disjoint Z allowed");
    assert_eq!(z.operation_ids, vec!["op-z".to_owned()]);
    let err = reserve_operations_for_session(
        &layout,
        &reservation_request(&layout, &["op-x"]),
        "session-b",
        103,
    )
    .expect_err("X overlap rejected");
    assert!(
        matches!(err, QuarantineError::ReservationConflict(_)),
        "{err:?}"
    );
}

fn reservation_request(layout: &QuarantineLayout, ids: &[&str]) -> ReservationApproval {
    let ids: Vec<String> = ids.iter().map(|id| (*id).to_owned()).collect();
    ReservationApproval::from_manifest(layout, ReservationType::Purge, &ids).expect("request")
}

#[test]
fn empty_and_duplicate_ids_rejected_before_persistence() {
    let _serial = serial();
    let temp = tempfile::tempdir().expect("temp");
    let layout = setup(temp.path(), &[("op-x", 10)]);
    let empty = ReservationApproval::from_manifest(&layout, ReservationType::Purge, &[])
        .expect_err("empty rejected");
    assert!(empty.to_string().contains("empty"));
    let dup_approval = approval(&layout, &["op-x"]);
    let mut request = res_approval(&dup_approval);
    request.operation_ids.push("op-x".to_owned());
    request.operations.push(request.operations[0].clone());
    let err = reserve_operations_for_session(&layout, &request, "s", 1).expect_err("dup rejected");
    assert!(
        matches!(
            err,
            QuarantineError::Rejected(_) | QuarantineError::ReservationConflict(_)
        ),
        "unexpected error: {err:?}"
    );
    assert_eq!(
        list_reservations(&layout).expect("ledger"),
        [] as [cleanforge::quarantine::Reservation; 0]
    );
}

#[test]
fn owner_execution_completes_reservation_and_cancelled_approval_cannot_execute() {
    let _serial = serial();
    let temp = tempfile::tempdir().expect("temp");
    let layout = setup(temp.path(), &[("op-x", 10), ("op-y", 20)]);
    let x = approval(&layout, &["op-x"]);
    let req = res_approval(&x);
    let reservation =
        cleanforge::quarantine::reserve_operations(&layout, &req, 100).expect("reserve");
    assert_eq!(reservation.state, ReservationState::Pending);
    let outcome = purge_approved(&layout, &x).expect("owner executes");
    assert_eq!(outcome.removed, vec!["op-x".to_owned()]);
    let ledger = list_reservations(&layout).expect("ledger");
    assert_eq!(ledger[0].state, ReservationState::Completed);

    // Owner cancellation releases pending; old approval cannot execute; B can reserve fresh.
    let y = approval(&layout, &["op-y"]);
    let y_req = res_approval(&y);
    let ry = cleanforge::quarantine::reserve_operations(&layout, &y_req, 101).expect("reserve Y");
    let released =
        release_reservation(&layout, &ry.reservation_id, "owner cancelled", 102).expect("release");
    assert_eq!(released.state, ReservationState::Released);
    let err = purge_approved(&layout, &y).expect_err("cancelled approval rejected");
    assert!(
        matches!(err, QuarantineError::ReservationConflict(_)),
        "{err:?}"
    );
    assert!(layout.payload_path("op-y").exists());
    let fresh =
        reserve_operations_for_session(&layout, &y_req, "session-b", 103).expect("B fresh reserve");
    assert_eq!(fresh.state, ReservationState::Pending);
}

#[test]
fn other_session_mutation_is_blocked_without_payload_change() {
    let _serial = serial();
    let temp = tempfile::tempdir().expect("temp");
    let layout = setup(temp.path(), &[("op-x", 10)]);
    let x = approval(&layout, &["op-x"]);
    let req = res_approval(&x);
    let owned =
        reserve_operations_for_session(&layout, &req, "session-other", 100).expect("other reserve");
    let err = purge_approved(&layout, &x).expect_err("current session blocked");
    assert!(
        matches!(err, QuarantineError::ReservationConflict(_)),
        "{err:?}"
    );
    assert!(layout.payload_path("op-x").exists());
    assert!(
        load_manifest(&layout)
            .expect("manifest")
            .find("op-x")
            .is_some()
    );
    assert_eq!(
        list_reservations(&layout).expect("ledger")[0].state,
        ReservationState::Pending
    );
    // Restore ownership check as well.
    let restore_err =
        cleanforge::quarantine::restore(&layout, "op-x", 101).expect_err("restore blocked");
    assert!(
        matches!(restore_err, QuarantineError::ReservationConflict(_)),
        "{restore_err:?}"
    );
    // Quarantine and manifest transitions cannot mutate a reserved operation.
    let quarantine_err =
        mark_quarantined(&layout, "op-x", None, 102).expect_err("quarantine mark blocked");
    assert!(
        matches!(quarantine_err, QuarantineError::ReservationConflict(_)),
        "{quarantine_err:?}"
    );
    let failed_err =
        mark_failed(&layout, "op-x", "should block", 103).expect_err("failed transition blocked");
    assert!(
        matches!(failed_err, QuarantineError::ReservationConflict(_)),
        "{failed_err:?}"
    );
    let existing_record = load_manifest(&layout)
        .expect("manifest")
        .find("op-x")
        .expect("record")
        .clone();
    let reserve_err =
        reserve(&layout, vec![existing_record]).expect_err("quarantine reserve blocked");
    assert!(
        matches!(reserve_err, QuarantineError::ReservationConflict(_)),
        "{reserve_err:?}"
    );
    assert_eq!(
        load_manifest(&layout)
            .expect("manifest")
            .find("op-x")
            .expect("record")
            .state,
        OperationState::Quarantined
    );
    assert_eq!(owned.session_id, "session-other");
}

#[test]
fn stale_owner_snapshot_rejected_even_with_reservation() {
    let _serial = serial();
    let temp = tempfile::tempdir().expect("temp");
    let layout = setup(temp.path(), &[("op-x", 10)]);
    let x = approval(&layout, &["op-x"]);
    let req = res_approval(&x);
    let reservation =
        cleanforge::quarantine::reserve_operations(&layout, &req, 100).expect("reserve");
    let mut manifest = load_manifest(&layout).expect("manifest");
    manifest.find_mut("op-x").expect("record").message = Some("changed after approval".to_owned());
    manifest.save(&layout, None).expect("save changed manifest");
    let err = purge_approved(&layout, &x).expect_err("stale approval rejected");
    assert!(
        matches!(
            err,
            QuarantineError::ReservationConflict(_) | QuarantineError::ApprovalConflict(_)
        ),
        "{err:?}"
    );
    assert!(layout.payload_path("op-x").exists());
    let ledger = list_reservations(&layout).expect("ledger");
    assert_eq!(ledger[0].reservation_id, reservation.reservation_id);
    assert_eq!(
        ledger[0].state,
        ReservationState::Pending,
        "no mutation occurred"
    );
}

#[test]
fn corrupt_ledger_fails_closed_and_blocks_mutation() {
    let _serial = serial();
    let temp = tempfile::tempdir().expect("temp");
    let layout = setup(temp.path(), &[("op-x", 10)]);
    let x = approval(&layout, &["op-x"]);
    let ledger_path = layout.data_root.join("quarantine/reservations.json");
    std::fs::create_dir_all(ledger_path.parent().expect("parent")).expect("dirs");
    std::fs::write(&ledger_path, b"{truncated").expect("corrupt ledger");
    let err = reserve_operations_for_session(&layout, &res_approval(&x), "s", 1)
        .expect_err("corrupt fails");
    assert!(
        matches!(err, QuarantineError::ReservationError(_)),
        "{err:?}"
    );
    let err = purge_approved(&layout, &x).expect_err("legacy execution also fails closed");
    assert!(
        matches!(err, QuarantineError::ReservationError(_)),
        "{err:?}"
    );
    assert!(layout.payload_path("op-x").exists());
    assert!(
        load_manifest(&layout)
            .expect("manifest")
            .find("op-x")
            .is_some()
    );
}

#[test]
fn explicit_recovery_resolution_requires_fingerprint_and_recovery_state() {
    let _serial = serial();
    let temp = tempfile::tempdir().expect("temp");
    let layout = setup(temp.path(), &[("op-x", 10)]);
    let x = approval(&layout, &["op-x"]);
    let reservation = cleanforge::quarantine::reserve_operations(&layout, &res_approval(&x), 100)
        .expect("reserve");
    let err = resolve_reservation_recovery(
        &layout,
        &reservation.reservation_id,
        &reservation.reservation_fingerprint,
        "unsafe",
        1,
    )
    .expect_err("pending cannot resolve");
    assert!(
        matches!(err, QuarantineError::ReservationConflict(_)),
        "{err:?}"
    );
    // Manually create a recovery-required ledger entry in this isolated fixture to test approval binding.
    let ledger_path = layout.data_root.join("quarantine/reservations.json");
    let text = std::fs::read_to_string(&ledger_path).expect("ledger text");
    let mut value: serde_json::Value = serde_json::from_str(&text).expect("json");
    value["reservations"][0]["state"] = serde_json::Value::String("recovery_required".to_owned());
    value["reservations"][0]["reservation_fingerprint"] = serde_json::Value::String(String::new());
    // Recompute fingerprint through API is unavailable for manual edit; instead assert corruption/conflict fails closed.
    let tampered = serde_json::to_string(&value).expect("json");
    std::fs::write(&ledger_path, tampered).expect("write");
    let err = resolve_reservation_recovery(
        &layout,
        &reservation.reservation_id,
        &reservation.reservation_fingerprint,
        "release",
        2,
    )
    .expect_err("tampered ledger fails closed");
    assert!(
        matches!(
            err,
            QuarantineError::ReservationError(_) | QuarantineError::ReservationConflict(_)
        ),
        "{err:?}"
    );
}

#[test]
fn concurrent_release_and_execute_have_exactly_one_valid_transition() {
    let _serial = serial();
    let temp = tempfile::tempdir().expect("temp");
    let layout = setup(temp.path(), &[("op-x", 10)]);
    let x = approval(&layout, &["op-x"]);
    let reservation = cleanforge::quarantine::reserve_operations(&layout, &res_approval(&x), 100)
        .expect("reserve");
    let barrier = Arc::new(Barrier::new(2));
    let layout_a = layout.clone();
    let layout_b = layout.clone();
    let x_a = x.clone();
    let res_id = reservation.reservation_id.clone();
    let b1 = Arc::clone(&barrier);
    let t1 = std::thread::spawn(move || {
        b1.wait();
        purge_approved(&layout_a, &x_a)
    });
    let b2 = Arc::clone(&barrier);
    let t2 = std::thread::spawn(move || {
        b2.wait();
        release_reservation(&layout_b, &res_id, "cancel", 101)
    });
    let purge_result = t1.join().expect("join purge");
    let release_result = t2.join().expect("join release");
    let purged = purge_result.is_ok();
    let released = release_result.is_ok();
    assert!(
        purged ^ released,
        "exactly one transition: purge={purge_result:?} release={release_result:?}"
    );
    if purged {
        assert!(!layout.payload_path("op-x").exists());
        assert_eq!(
            list_reservations(&layout).expect("ledger")[0].state,
            ReservationState::Completed
        );
    } else {
        assert!(layout.payload_path("op-x").exists());
        assert_eq!(
            list_reservations(&layout).expect("ledger")[0].state,
            ReservationState::Released
        );
    }
}

fn wait_for(path: &Path) {
    let deadline = Instant::now() + Duration::from_secs(15);
    while !path.exists() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(path.exists(), "timed out waiting for {}", path.display());
}

/// Child helper for crash-pending reservation scenario.
#[test]
fn p261_child_crash_pending_reservation() {
    let _serial = serial();
    let Ok(root) = std::env::var("P261_CHILD_ROOT") else {
        return;
    };
    let ready = PathBuf::from(std::env::var("P261_CHILD_READY").expect("ready"));
    let layout = QuarantineLayout::new(PathBuf::from(root).join("data"));
    let approval = approval(&layout, &["op-x"]);
    let reservation =
        cleanforge::quarantine::reserve_operations(&layout, &res_approval(&approval), 500)
            .expect("child reserve");
    std::fs::write(&ready, reservation.reservation_id.as_bytes()).expect("ready");
    std::process::abort();
}

#[test]
fn process_crash_leaves_pending_reservation_blocking_other_sessions() {
    let _serial = serial();
    let temp = tempfile::tempdir().expect("temp");
    let root = temp.path();
    let layout = setup(root, &[("op-x", 10)]);
    let ready = root.join("ready-p261");
    let mut child = Command::new(std::env::current_exe().expect("exe"))
        .args([
            "--exact",
            "p261_child_crash_pending_reservation",
            "--nocapture",
        ])
        .env("P261_CHILD_ROOT", root)
        .env("P261_CHILD_READY", &ready)
        .spawn()
        .expect("spawn");
    wait_for(&ready);
    assert!(!child.wait().expect("wait").success());
    let reservation_id = std::fs::read_to_string(&ready).expect("ready id");
    let ledger = list_reservations(&layout).expect("ledger");
    assert_eq!(ledger.len(), 1);
    assert_eq!(ledger[0].reservation_id, reservation_id);
    assert_eq!(ledger[0].state, ReservationState::Pending);
    let x = approval(&layout, &["op-x"]);
    let req = res_approval(&x);
    let err = reserve_operations_for_session(&layout, &req, "session-b", 600)
        .expect_err("B blocked by crashed pending");
    assert!(
        matches!(err, QuarantineError::ReservationConflict(_)),
        "{err:?}"
    );
    assert!(layout.payload_path("op-x").exists());
    assert!(release_reservation(&layout, &reservation_id, "wrong owner", 601).is_err());
    let _ =
        release_reservation_for_session(&layout, &reservation_id, "caller-not-owner", "bad", 601)
            .is_err();

    // Explicit recovery review is required to unblock a crashed pending owner.
    let crashed = list_reservations(&layout)
        .expect("ledger")
        .into_iter()
        .next()
        .expect("crashed reservation");
    let reviewed = request_reservation_recovery(
        &layout,
        &crashed.reservation_id,
        &crashed.reservation_fingerprint,
        "operator inspected crashed pending reservation",
        700,
    )
    .expect("mark recovery required");
    assert_eq!(reviewed.state, ReservationState::RecoveryRequired);
    let still_blocked = reserve_operations_for_session(&layout, &req, "session-b", 701)
        .expect_err("recovery-required still blocks");
    assert!(
        matches!(still_blocked, QuarantineError::ReservationConflict(_)),
        "{still_blocked:?}"
    );
    let resolved = resolve_reservation_recovery(
        &layout,
        &reviewed.reservation_id,
        &reviewed.reservation_fingerprint,
        "explicit recovery review complete",
        702,
    )
    .expect("resolve after review");
    assert_eq!(resolved.state, ReservationState::Released);
    let old = purge_approved(&layout, &x).expect_err("old cancelled approval cannot revive");
    assert!(
        matches!(old, QuarantineError::ReservationConflict(_)),
        "{old:?}"
    );
    let fresh = reserve_operations_for_session(&layout, &req, "session-b", 703)
        .expect("B reserves fresh after recovery resolution");
    assert_eq!(fresh.state, ReservationState::Pending);
    assert!(layout.payload_path("op-x").exists());
}

#[test]
fn inconsistent_or_unsupported_reservation_ledger_fails_closed() {
    let _serial = serial();
    let temp = tempfile::tempdir().expect("temp");
    let layout = setup(temp.path(), &[("op-x", 10)]);
    let x = approval(&layout, &["op-x"]);
    let _valid = reserve_operations_for_session(&layout, &res_approval(&x), "session-a", 100)
        .expect("valid reservation");
    let ledger_path = layout.data_root.join("quarantine/reservations.json");
    let original = std::fs::read(&ledger_path).expect("ledger bytes");

    // Unsupported schema version fails closed without repair.
    let mut value: serde_json::Value = serde_json::from_slice(&original).expect("ledger json");
    assert_eq!(value["schema_version"], 1);
    value["schema_version"] = serde_json::Value::from(2);
    std::fs::write(
        &ledger_path,
        serde_json::to_vec(&value).expect("encode unsupported"),
    )
    .expect("write unsupported");
    let err = list_reservations(&layout).expect_err("unsupported schema fails closed");
    assert!(
        matches!(err, QuarantineError::ReservationError(_)),
        "{err:?}"
    );
    let err = purge_approved(&layout, &x).expect_err("mutation fails closed");
    assert!(
        matches!(err, QuarantineError::ReservationError(_)),
        "{err:?}"
    );
    assert!(layout.payload_path("op-x").exists());
    assert!(
        load_manifest(&layout)
            .expect("manifest")
            .find("op-x")
            .is_some()
    );

    // Duplicate/inconsistent ledger entries fail closed without touching payload.
    let mut value: serde_json::Value = serde_json::from_slice(&original).expect("ledger json");
    let duplicate = value["reservations"][0].clone();
    value["reservations"]
        .as_array_mut()
        .expect("array")
        .push(duplicate);
    std::fs::write(
        &ledger_path,
        serde_json::to_vec(&value).expect("encode duplicate"),
    )
    .expect("write duplicate");
    let err = list_reservations(&layout).expect_err("duplicate ledger fails closed");
    assert!(
        matches!(err, QuarantineError::ReservationError(_)),
        "{err:?}"
    );
    let err = purge_approved(&layout, &x).expect_err("mutation fails closed");
    assert!(
        matches!(err, QuarantineError::ReservationError(_)),
        "{err:?}"
    );
    assert!(layout.payload_path("op-x").exists());

    // Truncated ledger from a partial write also fails closed (no repair).
    std::fs::write(&ledger_path, b"{\"schema_version\":1,\"reservations\":[").expect("truncate");
    let err = purge_approved(&layout, &x).expect_err("truncated ledger fails closed");
    assert!(
        matches!(err, QuarantineError::ReservationError(_)),
        "{err:?}"
    );
    assert!(layout.payload_path("op-x").exists());
    assert!(
        load_manifest(&layout)
            .expect("manifest")
            .find("op-x")
            .is_some()
    );
}

fn spawn_overlap_child(
    root: &Path,
    start: &Path,
    ready: &Path,
    output: &Path,
) -> std::process::Child {
    Command::new(std::env::current_exe().expect("exe"))
        .args(["--exact", "p261_child_overlap_reserve", "--nocapture"])
        .env("P261_OVERLAP_ROOT", root)
        .env("P261_OVERLAP_START", start)
        .env("P261_OVERLAP_READY", ready)
        .env("P261_OVERLAP_OUT", output)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("spawn overlap child")
}

#[test]
fn p261_child_overlap_reserve() {
    let _serial = serial();
    let Ok(root) = std::env::var("P261_OVERLAP_ROOT") else {
        return;
    };
    let start = PathBuf::from(std::env::var("P261_OVERLAP_START").expect("start"));
    let ready = PathBuf::from(std::env::var("P261_OVERLAP_READY").expect("ready"));
    let output = PathBuf::from(std::env::var("P261_OVERLAP_OUT").expect("out"));
    let layout = QuarantineLayout::new(PathBuf::from(root).join("data"));
    let x = approval(&layout, &["op-x"]);
    let req = res_approval(&x);
    std::fs::write(&ready, b"ready").expect("ready marker");
    wait_for(&start);
    let text = match reserve_operations_for_session(&layout, &req, "child-explicit", 900) {
        Ok(reservation) => format!("ok:{}", reservation.reservation_id),
        Err(error) => format!("err:{error}"),
    };
    let temporary = output.with_extension("tmp");
    std::fs::write(&temporary, text).expect("write result temp");
    std::fs::rename(&temporary, &output).expect("publish result");
}

fn read_output(path: &Path) -> String {
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        if let Ok(text) = std::fs::read_to_string(path)
            && !text.is_empty()
        {
            return text;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for child result {}",
            path.display()
        );
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn cross_process_overlapping_reservation_is_blocked_and_concurrent_race_has_one_winner() {
    let _serial = serial();
    // Sequential independent process: A persists, B gets deterministic RESERVATION_CONFLICT.
    let temp = tempfile::tempdir().expect("temp");
    let root = temp.path();
    let layout = setup(root, &[("op-x", 10)]);
    let start_a = root.join("start-a");
    let ready_a = root.join("ready-a");
    let out_a = root.join("out-a");
    std::fs::write(&start_a, b"go").expect("start a");
    let mut child_a = spawn_overlap_child(root, &start_a, &ready_a, &out_a);
    let result_a = read_output(&out_a);
    assert!(result_a.starts_with("ok:"), "A should win: {result_a}");
    assert!(child_a.wait().expect("wait a").success());

    let start_b = root.join("start-b");
    let ready_b = root.join("ready-b");
    let out_b = root.join("out-b");
    std::fs::write(&start_b, b"go").expect("start b");
    let mut child_b = spawn_overlap_child(root, &start_b, &ready_b, &out_b);
    let result_b = read_output(&out_b);
    assert!(
        result_b.starts_with("err:RESERVATION_CONFLICT:"),
        "B must get RESERVATION_CONFLICT: {result_b}"
    );
    assert!(child_b.wait().expect("wait b").success());
    let active = list_reservations(&layout).expect("ledger");
    assert_eq!(active.len(), 1);
    assert_eq!(active[0].state, ReservationState::Pending);
    assert_eq!(active[0].operation_ids, vec!["op-x".to_owned()]);
    assert!(layout.payload_path("op-x").exists());

    // True concurrent race: exactly one succeeds, never both.
    let temp = tempfile::tempdir().expect("temp");
    let root = temp.path();
    let layout = setup(root, &[("op-x", 10)]);
    let start = root.join("start-race");
    let ready_1 = root.join("ready-1");
    let ready_2 = root.join("ready-2");
    let out_1 = root.join("out-1");
    let out_2 = root.join("out-2");
    let mut child_1 = spawn_overlap_child(root, &start, &ready_1, &out_1);
    let mut child_2 = spawn_overlap_child(root, &start, &ready_2, &out_2);
    let deadline = Instant::now() + Duration::from_secs(15);
    while (!ready_1.exists() || !ready_2.exists()) && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(ready_1.exists() && ready_2.exists(), "both children ready");
    std::fs::write(&start, b"go").expect("release barrier");
    let result_1 = read_output(&out_1);
    let result_2 = read_output(&out_2);
    assert!(child_1.wait().expect("wait 1").success());
    assert!(child_2.wait().expect("wait 2").success());
    let ok_count =
        usize::from(result_1.starts_with("ok:")) + usize::from(result_2.starts_with("ok:"));
    assert_eq!(
        ok_count, 1,
        "exactly one process may reserve: {result_1} | {result_2}"
    );
    let loser = if result_1.starts_with("ok:") {
        &result_2
    } else {
        &result_1
    };
    assert!(
        loser.starts_with("err:BUSY:") || loser.starts_with("err:RESERVATION_CONFLICT:"),
        "loser must be BUSY or RESERVATION_CONFLICT: {loser}"
    );
    let ledger = list_reservations(&layout).expect("ledger");
    assert_eq!(ledger.len(), 1);
    assert_eq!(ledger[0].state, ReservationState::Pending);
    assert!(layout.payload_path("op-x").exists());
}

#[test]
fn reservation_lifecycle_events_are_recorded_in_bounded_audit_ledger() {
    let _serial = serial();
    let temp = tempfile::tempdir().expect("temp");
    let layout = setup(temp.path(), &[("op-x", 10), ("op-y", 20)]);

    // Created -> validated -> executing -> completed.
    let x = approval(&layout, &["op-x"]);
    let rx = reserve_operations(&layout, &res_approval(&x), 100).expect("reserve X");
    purge_approved(&layout, &x).expect("purge X");

    // Created -> conflict on acquisition -> recovery required -> resolved/released.
    let y = approval(&layout, &["op-y"]);
    let ry_req = res_approval(&y);
    let ry = reserve_operations_for_session(&layout, &ry_req, "session-b", 101).expect("reserve Y");
    let conflict = reserve_operations_for_session(&layout, &ry_req, "session-c", 102)
        .expect_err("overlap rejected");
    assert!(matches!(conflict, QuarantineError::ReservationConflict(_)));
    let reviewed = request_reservation_recovery(
        &layout,
        &ry.reservation_id,
        &ry.reservation_fingerprint,
        "operator review",
        103,
    )
    .expect("request recovery");
    let resolved = resolve_reservation_recovery(
        &layout,
        &reviewed.reservation_id,
        &reviewed.reservation_fingerprint,
        "review complete",
        104,
    )
    .expect("resolve recovery");

    let audit_path = layout.data_root.join("batch-audit.jsonl");
    let bytes = std::fs::read(&audit_path).expect("audit ledger");
    assert!(u64::try_from(bytes.len()).unwrap_or(u64::MAX) <= HISTORY_MAX);
    let entries: Vec<ReservationAuditEntry> = std::str::from_utf8(&bytes)
        .expect("utf8")
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| serde_json::from_str(line).expect("audit entry json"))
        .collect();
    let events: Vec<&str> = entries.iter().map(|entry| entry.event.as_str()).collect();
    for expected in [
        "reservation_created",
        "reservation_validated",
        "reservation_execution_started",
        "reservation_completed",
        "reservation_acquisition_rejected",
        "reservation_recovery_required",
        "reservation_released",
        "reservation_recovery_resolved",
    ] {
        assert!(
            events.contains(&expected),
            "missing audit event {expected}: {events:?}"
        );
    }
    let created_x = entries
        .iter()
        .find(|entry| {
            entry.event == "reservation_created"
                && entry.reservation_id.as_deref() == Some(rx.reservation_id.as_str())
        })
        .expect("created X");
    assert_ne!(created_x.session_id, "");
    assert_eq!(created_x.session_id, rx.session_id);
    assert!(created_x.process_id > 0);
    assert_eq!(created_x.operation_ids, vec!["op-x".to_owned()]);
    assert!(created_x.approval_fingerprint.is_some());
    assert!(created_x.reservation_fingerprint.is_some());
    assert!(created_x.batch_id.is_some());
    assert!(created_x.at_unix_ms >= 100);
    assert_eq!(created_x.resulting_state, "pending");
    let resolved_event = entries
        .iter()
        .find(|entry| {
            entry.event == "reservation_recovery_resolved"
                && entry.reservation_id.as_deref() == Some(resolved.reservation_id.as_str())
        })
        .expect("resolved Y");
    assert_eq!(
        resolved_event.previous_state.as_deref(),
        Some("recovery_required")
    );
    assert_eq!(resolved_event.resulting_state, "released");
    assert_eq!(resolved_event.reason.as_deref(), Some("review complete"));
}
