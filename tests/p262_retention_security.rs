//! P26.2 adversarial security, metadata, diagnostics and retention tests.
//! All operations use isolated temporary roots and synthetic manifests only.
#![allow(clippy::expect_used, clippy::unwrap_used)]

#[cfg(target_os = "linux")]
mod common;

use std::path::Path;
use std::sync::{Arc, Barrier};

#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

#[cfg(unix)]
use cleanforge::quarantine::QuarantineLock;

/// Serialize tests in this binary so a `Command::spawn` for CLI tests never
/// forks while another thread holds an OS lock descriptor (the forked child
/// briefly inherits non-CLOEXEC/OS file descriptions until exec closes them).
fn serial() -> std::sync::MutexGuard<'static, ()> {
    static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());
    SERIAL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

use cleanforge::quarantine::{
    MeasuredPayload, OperationRecord, OperationState, PurgeApproval, QuarantineError,
    QuarantineLayout, ReservationApproval, ReservationState, SourceKind,
    apply_reservation_compaction, approve_purge, inspect_reservation_ledger, list_reservations,
    load_manifest, mark_quarantined, preview_reservation_compaction, purge_approved,
    release_reservation_for_session, request_reservation_recovery, reservation_archive_summary,
    reserve, reserve_operations, reserve_operations_for_session,
};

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
            plan_id: Some("plan-p262".to_owned()),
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
fn diagnostics_report_is_read_only_complete_and_warns_on_permissions() {
    let _serial = serial();
    let temp = tempfile::tempdir().expect("temp");
    let layout = setup(temp.path(), &[("op-x", 10), ("op-y", 20)]);
    let x = approval(&layout, &["op-x"]);
    let _rx = reserve_operations(&layout, &res_approval(&x), 100).expect("reserve X");
    purge_approved(&layout, &x).expect("complete X");
    let y = approval(&layout, &["op-y"]);
    let _ry = reserve_operations_for_session(&layout, &res_approval(&y), "session-a", 101)
        .expect("reserve Y pending");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(
            layout.data_root.join("quarantine"),
            std::fs::Permissions::from_mode(0o755),
        )
        .expect("chmod warn mode");
    }

    let report = inspect_reservation_ledger(&layout).expect("diagnostics");
    assert_eq!(report.schema_version, 1);
    assert!(report.ledger_exists);
    assert!(report.ledger_bytes > 0 && report.ledger_bytes <= report.ledger_max_bytes);
    assert_eq!(report.entry_count, 2);
    assert_eq!(report.max_entries, 256);
    assert_eq!(report.available_entries, 254);
    assert_eq!(report.active_count, 1);
    assert_eq!(report.pending_count, 1);
    assert_eq!(report.executing_count, 0);
    assert_eq!(report.recovery_required_count, 0);
    assert_eq!(report.terminal_count, 1);
    assert_eq!(report.completed_count, 1);
    assert_eq!(report.released_count, 0);
    assert_eq!(report.conflict_count, 0);
    assert_eq!(report.archive_entry_count, 0);
    assert!(!report.integrity_authenticated);
    assert!(report.integrity_mechanism.contains("NOT authenticated"));
    assert!(report.integrity_mechanism.contains("FNV"));
    assert!(report.migration_status.contains("no migration"));
    assert!(!report.retention_policy.automatic_pruning);
    assert!(!report.retention_policy.automatic_release_or_expiry);
    assert!(
        report
            .retention_policy
            .summary
            .contains("capacity exhaustion fails closed")
    );
    assert_ne!(report.platform.target_os, "");
    assert!(report.platform.linux_runtime_verification.contains("Linux"));
    assert!(
        report
            .platform
            .windows_native_runtime_verification
            .contains("NOT VERIFIED")
    );
    assert_eq!(report.reservations.len(), 2);
    #[cfg(unix)]
    {
        assert_eq!(report.metadata.ledger_mode.as_deref(), Some("0600"));
        assert!(report.metadata.ledger_owner_uid.is_some());
        assert_eq!(
            report.metadata.ledger_owner_uid,
            report.metadata.expected_owner_uid
        );
        assert!(
            report
                .metadata
                .warnings
                .iter()
                .any(|warning| warning.contains("mode") && warning.contains("group/other")),
            "expected directory mode warning: {:?}",
            report.metadata.warnings
        );
    }
    // Report is JSON-serializable diagnostics; it does not mutate state.
    let before = std::fs::read(
        layout
            .data_root
            .join("quarantine")
            .join("reservations.json"),
    )
    .expect("ledger bytes");
    let _ = serde_json::to_string(&report).expect("serialize report");
    let after = std::fs::read(
        layout
            .data_root
            .join("quarantine")
            .join("reservations.json"),
    )
    .expect("ledger bytes");
    assert_eq!(before, after);
    assert!(layout.payload_path("op-y").exists());
    assert!(
        load_manifest(&layout)
            .expect("manifest")
            .find("op-y")
            .is_some()
    );
}

#[test]
fn tampered_ledger_fails_closed_with_explicit_operator_explanation() {
    let _serial = serial();
    let temp = tempfile::tempdir().expect("temp");
    let layout = setup(temp.path(), &[("op-x", 10)]);
    let x = approval(&layout, &["op-x"]);
    let _reserve = reserve_operations_for_session(&layout, &res_approval(&x), "session-a", 100)
        .expect("reserve");
    let ledger_path = layout
        .data_root
        .join("quarantine")
        .join("reservations.json");
    let mut tampered = std::fs::read(&ledger_path).expect("ledger bytes");
    tampered[0] = b'!';
    std::fs::write(&ledger_path, &tampered).expect("tamper");
    let manifest_before = std::fs::read(&layout.manifest_path).expect("manifest bytes");

    let error = inspect_reservation_ledger(&layout).expect_err("tampered diagnostics fail");
    assert!(matches!(error, QuarantineError::ReservationError(_)));
    let text = error.to_string();
    assert!(text.starts_with("RESERVATION_ERROR:"), "{text}");
    for phrase in [
        "mutation is blocked",
        "no fallback to an empty reservation ledger occurred",
        "no data was modified",
        "operator intervention",
    ] {
        assert!(text.contains(phrase), "missing `{phrase}` in {text}");
    }
    let mutation = purge_approved(&layout, &x).expect_err("mutation fails closed");
    assert!(matches!(mutation, QuarantineError::ReservationError(_)));
    assert!(
        mutation
            .to_string()
            .contains("no fallback to an empty reservation ledger occurred")
    );
    assert_eq!(
        std::fs::read(&ledger_path).expect("ledger bytes"),
        tampered,
        "malformed ledger must not be auto-repaired or replaced"
    );
    assert_eq!(
        std::fs::read(&layout.manifest_path).expect("manifest bytes"),
        manifest_before
    );
    assert!(layout.payload_path("op-x").exists());

    // Replacing with a structurally valid empty ledger erases local
    // coordination state. The unkeyed ledger cannot authenticate this; the
    // exact approval still remains required for any later mutation.
    std::fs::write(&ledger_path, br#"{"schema_version":1,"reservations":[]}"#)
        .expect("replace valid empty");
    let report = inspect_reservation_ledger(&layout).expect("valid empty ledger is parseable");
    assert_eq!(report.entry_count, 0);
    assert!(layout.payload_path("op-x").exists());
}

#[cfg(unix)]
#[test]
fn permission_changes_and_ownership_checks_fail_closed_or_warn() {
    let _serial = serial();
    let temp = tempfile::tempdir().expect("temp");
    let layout = setup(temp.path(), &[("op-x", 10)]);
    let x = approval(&layout, &["op-x"]);
    let _res = reserve_operations_for_session(&layout, &res_approval(&x), "session-a", 100)
        .expect("reserve");
    let ledger_path = layout
        .data_root
        .join("quarantine")
        .join("reservations.json");
    std::fs::set_permissions(&ledger_path, std::fs::Permissions::from_mode(0o644))
        .expect("chmod ledger");
    let error = inspect_reservation_ledger(&layout).expect_err("permissive ledger refused");
    assert!(matches!(error, QuarantineError::ReservationError(_)));
    assert!(error.to_string().contains("permissions"), "{error}");
    let error = purge_approved(&layout, &x).expect_err("permissive ledger blocks mutation");
    assert!(matches!(error, QuarantineError::ReservationError(_)));
    assert!(layout.payload_path("op-x").exists());
    assert!(
        load_manifest(&layout)
            .expect("manifest")
            .find("op-x")
            .is_some()
    );
    std::fs::set_permissions(&ledger_path, std::fs::Permissions::from_mode(0o600))
        .expect("restore chmod");

    // Permissive mutation lock must fail closed and be reported by diagnostics.
    let temp2 = tempfile::tempdir().expect("temp2");
    let layout2 = setup(temp2.path(), &[("op-x", 10)]);
    let lock_path = layout2.data_root.join("quarantine").join(".lock");
    std::fs::set_permissions(&lock_path, std::fs::Permissions::from_mode(0o644))
        .expect("chmod lock");
    let report = inspect_reservation_ledger(&layout2).expect("missing ledger report");
    assert!(
        report
            .metadata
            .warnings
            .iter()
            .any(|warning| warning.contains("mutation lock") && warning.contains("permissions")),
        "lock warning missing: {:?}",
        report.metadata.warnings
    );
    let x2 = approval(&layout2, &["op-x"]);
    let error = reserve_operations_for_session(&layout2, &res_approval(&x2), "session-a", 100)
        .expect_err("permissive lock blocks mutation");
    assert!(matches!(error, QuarantineError::LockError(_)), "{error:?}");
    std::fs::set_permissions(&lock_path, std::fs::Permissions::from_mode(0o600))
        .expect("restore lock chmod");

    // Symlink lock substitution is refused without following.
    std::fs::remove_file(&lock_path).expect("remove lock");
    let target = layout2.data_root.join("lock-target");
    std::fs::write(&target, b"x").expect("target");
    std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o600)).expect("target mode");
    std::os::unix::fs::symlink(&target, &lock_path).expect("symlink lock");
    let error = QuarantineLock::acquire(&layout2).expect_err("symlink lock refused");
    assert!(matches!(error, QuarantineError::LockError(_)));
    assert!(
        std::fs::symlink_metadata(&lock_path)
            .expect("link metadata")
            .file_type()
            .is_symlink()
    );

    // Replacement of a held lock path is detected by identity revalidation.
    let temp3 = tempfile::tempdir().expect("temp3");
    let layout3 = setup(temp3.path(), &[("op-x", 10)]);
    let hold = QuarantineLock::acquire(&layout3).expect("hold lock");
    hold.verify_path_identity().expect("identity initial");
    let lock3 = layout3.data_root.join("quarantine").join(".lock");
    std::fs::remove_file(&lock3).expect("unlink held lock");
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(false).mode(0o600);
    drop(options.open(&lock3).expect("replacement lock"));
    let error = hold
        .verify_path_identity()
        .expect_err("replacement detected");
    assert!(matches!(error, QuarantineError::LockError(_)));
}

#[cfg(unix)]
#[test]
fn symlink_substitution_of_ledger_and_archive_is_rejected() {
    let _serial = serial();
    let temp = tempfile::tempdir().expect("temp");
    let layout = setup(temp.path(), &[("op-x", 10)]);
    let x = approval(&layout, &["op-x"]);
    let _res = reserve_operations_for_session(&layout, &res_approval(&x), "session-a", 100)
        .expect("reserve");
    let quarantine = layout.data_root.join("quarantine");
    let ledger = quarantine.join("reservations.json");
    let real = quarantine.join("real-ledger.json");
    std::fs::rename(&ledger, &real).expect("move ledger");
    std::os::unix::fs::symlink(&real, &ledger).expect("symlink ledger");
    let error = inspect_reservation_ledger(&layout).expect_err("symlink ledger refused");
    assert!(matches!(error, QuarantineError::ReservationError(_)));
    let error = purge_approved(&layout, &x).expect_err("symlink ledger blocks mutation");
    assert!(matches!(error, QuarantineError::ReservationError(_)));
    assert!(layout.payload_path("op-x").exists());
    assert!(
        load_manifest(&layout)
            .expect("manifest")
            .find("op-x")
            .is_some()
    );
    std::fs::remove_file(&ledger).expect("remove symlink");
    std::fs::rename(&real, &ledger).expect("restore ledger");

    let archive = quarantine.join("reservations-archive.json");
    let target = layout.data_root.join("archive-target");
    std::fs::write(&target, b"{}").expect("target");
    std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o600)).expect("target mode");
    std::os::unix::fs::symlink(&target, &archive).expect("symlink archive");
    let error = preview_reservation_compaction(&layout).expect_err("symlink archive refused");
    assert!(matches!(error, QuarantineError::ReservationError(_)));
    assert!(error.to_string().contains("archive"));
    assert!(layout.payload_path("op-x").exists());
}

#[test]
fn ledger_replacement_between_reservation_and_execution_rejects_malformed_state() {
    let _serial = serial();
    let temp = tempfile::tempdir().expect("temp");
    let layout = setup(temp.path(), &[("op-x", 10)]);
    let x = approval(&layout, &["op-x"]);
    let _res = reserve_operations_for_session(&layout, &res_approval(&x), "session-a", 100)
        .expect("reserve");
    let ledger_path = layout
        .data_root
        .join("quarantine")
        .join("reservations.json");
    let manifest_before = std::fs::read(&layout.manifest_path).expect("manifest");
    // Replace with malformed/truncated local state before execution validates.
    std::fs::write(&ledger_path, b"{\"schema_version\":1,\"reservations\":[").expect("replace");
    let error = purge_approved(&layout, &x).expect_err("malformed replacement blocks execution");
    assert!(matches!(error, QuarantineError::ReservationError(_)));
    assert!(error.to_string().contains("no data was modified"));
    assert_eq!(
        std::fs::read(&layout.manifest_path).expect("manifest"),
        manifest_before
    );
    assert!(layout.payload_path("op-x").exists());
    assert_eq!(
        std::fs::read(&ledger_path).expect("ledger"),
        b"{\"schema_version\":1,\"reservations\":["
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn capacity_exhaustion_fails_closed_until_explicit_compaction_archives_terminals() {
    let _serial = serial();
    let temp = tempfile::tempdir().expect("temp");
    let layout = setup(temp.path(), &[("op-x", 10)]);
    let x = approval(&layout, &["op-x"]);
    let request = res_approval(&x);
    for index in 0..256_u64 {
        let reservation =
            reserve_operations_for_session(&layout, &request, "session-a", 1000 + index)
                .expect("reserve before capacity");
        release_reservation_for_session(
            &layout,
            &reservation.reservation_id,
            "session-a",
            "terminal tombstone for retention test",
            2000 + index,
        )
        .expect("release terminal");
    }
    assert_eq!(list_reservations(&layout).expect("ledger").len(), 256);
    let error = reserve_operations_for_session(&layout, &request, "session-a", 3000)
        .expect_err("full ledger fails closed");
    assert!(matches!(error, QuarantineError::ReservationError(_)));
    let text = error.to_string();
    assert!(text.contains("capacity limit"), "{text}");
    assert!(
        text.contains("explicit operator-approved retention compaction"),
        "{text}"
    );
    assert_eq!(
        list_reservations(&layout).expect("ledger intact").len(),
        256,
        "ordinary mutation must not silently prune evidence"
    );
    assert!(layout.payload_path("op-x").exists());
    assert!(
        load_manifest(&layout)
            .expect("manifest")
            .find("op-x")
            .is_some()
    );

    let plan = preview_reservation_compaction(&layout).expect("preview");
    assert_eq!(plan.eligible_terminal_count, 256);
    assert_eq!(plan.retained_count, 0);
    assert_eq!(plan.archive_entries_before, 0);
    assert_eq!(plan.archive_entries_after, 256);
    assert_eq!(
        plan.would_archive
            .iter()
            .filter(|item| item.state == "released")
            .count(),
        256
    );
    let archive_path = layout
        .data_root
        .join("quarantine")
        .join("reservations-archive.json");
    let ledger_path = layout
        .data_root
        .join("quarantine")
        .join("reservations.json");
    let ledger_before = std::fs::read(&ledger_path).expect("ledger before");
    let wrong = apply_reservation_compaction(&layout, "wrong-fingerprint", "test", 3100)
        .expect_err("wrong authorization rejected");
    assert!(matches!(wrong, QuarantineError::ApprovalConflict(_)));
    assert!(!archive_path.exists());
    assert_eq!(std::fs::read(&ledger_path).expect("ledger"), ledger_before);
    let empty_reason =
        apply_reservation_compaction(&layout, &plan.authorization_fingerprint, "  ", 3101)
            .expect_err("empty reason rejected");
    assert!(matches!(empty_reason, QuarantineError::Rejected(_)));
    assert!(!archive_path.exists());

    let outcome = apply_reservation_compaction(
        &layout,
        &plan.authorization_fingerprint,
        "operator archived terminal release tombstones",
        3200,
    )
    .expect("authorized compaction");
    assert_eq!(outcome.archived.len(), 256);
    assert_eq!(outcome.retained.len(), 0);
    assert_eq!(outcome.ledger_entries_after, 0);
    assert_eq!(outcome.archive_entries_after, 256);
    assert_eq!(list_reservations(&layout).expect("ledger").len(), 0);
    let archive_json: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&archive_path).expect("archive"))
            .expect("archive json");
    let entries = archive_json["entries"].as_array().expect("entries");
    assert_eq!(entries.len(), 256);
    assert_eq!(
        entries[0]["reason"],
        "operator archived terminal release tombstones"
    );
    assert_eq!(
        entries[0]["authorization_fingerprint"],
        plan.authorization_fingerprint
    );
    assert_eq!(
        entries[0]["reservation"]["state"],
        serde_json::Value::String("released".to_owned())
    );
    let (count, bytes) = reservation_archive_summary(&layout).expect("archive summary");
    assert_eq!(count, 256);
    assert!(bytes > 0);
    let audit =
        std::fs::read_to_string(layout.data_root.join("batch-audit.jsonl")).expect("audit ledger");
    assert!(
        audit.contains("reservation_compacted"),
        "audit missing compaction"
    );
    // Capacity is available again after explicit archival; evidence is preserved.
    let fresh = reserve_operations_for_session(&layout, &request, "session-b", 3300)
        .expect("fresh reservation after compaction");
    assert_eq!(fresh.state, ReservationState::Pending);
    assert!(layout.payload_path("op-x").exists());
}

#[test]
#[allow(clippy::too_many_lines)]
fn compaction_retains_active_pending_executing_and_recovery_required() {
    let _serial = serial();
    let temp = tempfile::tempdir().expect("temp");
    let layout = setup(temp.path(), &[("op-x", 10), ("op-y", 20), ("op-z", 30)]);
    let x = approval(&layout, &["op-x"]);
    let rx = reserve_operations_for_session(&layout, &res_approval(&x), "session-a", 100)
        .expect("reserve X");
    release_reservation_for_session(
        &layout,
        &rx.reservation_id,
        "session-a",
        "owner cancelled",
        101,
    )
    .expect("release X");
    let y = approval(&layout, &["op-y"]);
    let ry = reserve_operations_for_session(&layout, &res_approval(&y), "session-b", 102)
        .expect("reserve Y pending");
    let z = approval(&layout, &["op-z"]);
    let rz = reserve_operations_for_session(&layout, &res_approval(&z), "session-c", 103)
        .expect("reserve Z pending");
    let reviewed = request_reservation_recovery(
        &layout,
        &rz.reservation_id,
        &rz.reservation_fingerprint,
        "crash review required",
        104,
    )
    .expect("mark Z recovery required");

    let quarantine = layout.data_root.join("quarantine");
    let ledger_path = quarantine.join("reservations.json");
    let audit_path = layout.data_root.join("batch-audit.jsonl");
    let ledger_before = std::fs::read(&ledger_path).expect("ledger before");
    let audit_before = std::fs::read(&audit_path).expect("audit before");
    let entries_before: Vec<_> = std::fs::read_dir(&quarantine)
        .expect("entries")
        .map(|entry| entry.expect("entry").file_name())
        .collect();
    let plan_a = preview_reservation_compaction(&layout).expect("preview A");
    let plan_b = preview_reservation_compaction(&layout).expect("preview B");
    assert_eq!(plan_a, plan_b);
    assert_eq!(plan_a.eligible_terminal_count, 1);
    assert_eq!(plan_a.would_archive[0].reservation_id, rx.reservation_id);
    assert_eq!(plan_a.retained_count, 2);
    let states: Vec<&str> = plan_a
        .would_retain
        .iter()
        .map(|item| item.state.as_str())
        .collect();
    assert!(states.contains(&"pending"));
    assert!(states.contains(&"recovery_required"));
    assert_eq!(
        std::fs::read(&ledger_path).expect("ledger after preview"),
        ledger_before,
        "preview must be read-only"
    );
    assert_eq!(
        std::fs::read(&audit_path).expect("audit after preview"),
        audit_before,
        "preview must not append audit"
    );
    assert!(!quarantine.join("reservations-archive.json").exists());
    let entries_after: Vec<_> = std::fs::read_dir(&quarantine)
        .expect("entries")
        .map(|entry| entry.expect("entry").file_name())
        .collect();
    assert_eq!(entries_before.len(), entries_after.len());

    let outcome = apply_reservation_compaction(
        &layout,
        &plan_a.authorization_fingerprint,
        "archive only released terminal",
        200,
    )
    .expect("compact");
    assert_eq!(outcome.archived.len(), 1);
    assert_eq!(outcome.archived[0].reservation_id, rx.reservation_id);
    assert_eq!(outcome.retained.len(), 2);
    assert_eq!(outcome.archive_entries_after, 1);
    let remaining = list_reservations(&layout).expect("remaining reservations");
    assert_eq!(remaining.len(), 2);
    let states: Vec<(String, ReservationState)> = remaining
        .into_iter()
        .map(|reservation| (reservation.reservation_id, reservation.state))
        .collect();
    assert!(
        states
            .iter()
            .any(|(id, state)| id == &ry.reservation_id && *state == ReservationState::Pending)
    );
    assert!(
        states
            .iter()
            .any(|(id, state)| id == &reviewed.reservation_id
                && *state == ReservationState::RecoveryRequired)
    );
    assert_eq!(reservation_archive_summary(&layout).expect("archive").0, 1);
    assert!(layout.payload_path("op-x").exists());
    assert!(layout.payload_path("op-y").exists());
    assert!(layout.payload_path("op-z").exists());

    let next = preview_reservation_compaction(&layout).expect("next preview");
    assert_eq!(next.eligible_terminal_count, 0);
    assert_eq!(next.retained_count, 2);
    let rejected = apply_reservation_compaction(
        &layout,
        &next.authorization_fingerprint,
        "nothing terminal left",
        201,
    )
    .expect_err("no terminal is rejected");
    assert!(matches!(rejected, QuarantineError::Rejected(_)));
    assert_eq!(list_reservations(&layout).expect("ledger").len(), 2);
}

#[test]
fn concurrent_compaction_versus_reservation_acquisition_is_serialized() {
    let _serial = serial();
    for round in 0..8_u64 {
        let temp = tempfile::tempdir().expect("temp");
        let layout = setup(temp.path(), &[("op-x", 10), ("op-y", 20)]);
        let x = approval(&layout, &["op-x"]);
        let rx = reserve_operations_for_session(&layout, &res_approval(&x), "session-a", 100)
            .expect("reserve X");
        release_reservation_for_session(
            &layout,
            &rx.reservation_id,
            "session-a",
            "terminal for race",
            101,
        )
        .expect("release X");
        let plan = preview_reservation_compaction(&layout).expect("preview");
        assert_eq!(plan.eligible_terminal_count, 1);
        let y_approval = approval(&layout, &["op-y"]);
        let y_request = res_approval(&y_approval);
        let barrier = Arc::new(Barrier::new(2));
        let b1 = Arc::clone(&barrier);
        let layout_a = layout.clone();
        let fingerprint = plan.authorization_fingerprint.clone();
        let compactor = std::thread::spawn(move || {
            b1.wait();
            apply_reservation_compaction(
                &layout_a,
                &fingerprint,
                "concurrent compaction",
                500 + round,
            )
        });
        let b2 = Arc::clone(&barrier);
        let layout_b = layout.clone();
        let reserver = std::thread::spawn(move || {
            b2.wait();
            reserve_operations_for_session(&layout_b, &y_request, "session-b", 600 + round)
        });
        let compact_result = compactor.join().expect("join compactor");
        let reserve_result = reserver.join().expect("join reserver");
        if let Err(error) = &compact_result {
            assert!(
                matches!(
                    error,
                    QuarantineError::ApprovalConflict(_) | QuarantineError::Busy(_)
                ),
                "round {round}: unexpected compaction error {error:?}"
            );
        }
        if let Err(error) = &reserve_result {
            assert!(
                matches!(error, QuarantineError::Busy(_)),
                "round {round}: unexpected reservation error {error:?}"
            );
            // Retrying after the lock holder finishes must be able to reserve Y.
            reserve_operations_for_session(&layout, &res_approval(&y_approval), "session-b", 700)
                .expect("retry reserve Y after lock prevents busy");
        }
        let ledger = list_reservations(&layout).expect("ledger");
        let y_pending = ledger
            .iter()
            .find(|reservation| reservation.operation_ids == vec!["op-y".to_owned()])
            .expect("Y reservation present");
        assert_eq!(y_pending.state, ReservationState::Pending);
        let (archive_count, _) = reservation_archive_summary(&layout).expect("archive");
        if compact_result.is_ok() {
            assert_eq!(archive_count, 1, "round {round}");
            assert_eq!(ledger.len(), 1, "round {round}: only active Y retained");
            assert_eq!(ledger[0].operation_ids, vec!["op-y".to_owned()]);
        } else {
            assert_eq!(
                archive_count, 0,
                "round {round}: nothing archived on conflict/busy"
            );
            assert!(
                ledger
                    .iter()
                    .any(|reservation| reservation.state == ReservationState::Released),
                "round {round}: released evidence retained"
            );
            assert_eq!(ledger.len(), 2, "round {round}: X + Y retained");
        }
        assert!(layout.payload_path("op-x").exists());
        assert!(layout.payload_path("op-y").exists());
    }
}

#[cfg(target_os = "linux")]
#[test]
fn cli_diagnostics_and_retention_preview_are_read_only_and_explicit() {
    let _serial = serial();
    let sandbox = common::Sandbox::new();
    let output = sandbox.run(&["quarantine", "reservations", "--json"]);
    assert!(
        output.status.success(),
        "diagnostics failed: {}",
        common::stderr(&output)
    );
    let parsed: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("diagnostics json");
    assert_eq!(parsed["data"]["schema_version"], 1);
    assert_eq!(parsed["data"]["entry_count"], 0);
    assert_eq!(parsed["data"]["max_entries"], 256);
    assert_eq!(parsed["data"]["available_entries"], 256);
    assert_eq!(parsed["data"]["integrity_authenticated"], false);
    assert!(
        parsed["data"]["integrity_mechanism"]
            .as_str()
            .expect("mechanism")
            .contains("NOT authenticated")
    );
    assert_eq!(
        parsed["data"]["retention_policy"]["automatic_pruning"],
        false
    );
    assert!(
        parsed["data"]["platform"]["windows_native_runtime_verification"]
            .as_str()
            .expect("windows status")
            .contains("NOT VERIFIED")
    );

    let preview = sandbox.run(&["quarantine", "reservation-retention", "--json"]);
    assert!(
        preview.status.success(),
        "preview failed: {}",
        common::stderr(&preview)
    );
    let plan: serde_json::Value = serde_json::from_slice(&preview.stdout).expect("preview json");
    assert_eq!(plan["data"]["eligible_terminal_count"], 0);
    assert_eq!(plan["data"]["archive_entries_before"], 0);
    assert!(
        plan["data"]["authorization_fingerprint"]
            .as_str()
            .is_some_and(|fingerprint| !fingerprint.is_empty())
    );
    // Both read-only commands must not create the quarantine directory,
    // lock file, reservation ledger, or archive.
    let quarantine = sandbox.data_root().join("quarantine");
    assert!(
        !quarantine.exists(),
        "read-only diagnostics created {quarantine:?}"
    );
}

#[cfg(unix)]
#[test]
fn linux_child_process_does_not_retain_inherited_lock_descriptor() {
    use std::time::{Duration, Instant};
    let _serial = serial();
    let temp = tempfile::tempdir().expect("temp");
    let root = temp.path();
    let layout = setup(root, &[("op-x", 10)]);
    let lock = QuarantineLock::acquire(&layout).expect("hold parent lock");
    let ready = root.join("child-ready");
    let mut child = std::process::Command::new("/bin/sh")
        .arg("-c")
        .arg("printf ready > \"$1\"; sleep 15")
        .arg("_")
        .arg(&ready)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("spawn child while parent holds lock");
    let deadline = Instant::now() + Duration::from_secs(5);
    while !ready.exists() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(ready.exists(), "child did not exec/start");
    drop(lock);
    // The child is still alive; if it retained the lock descriptor after exec,
    // this acquisition would return BUSY until the child exited.
    QuarantineLock::acquire(&layout).expect("exec'd child must not retain parent lock descriptor");
    let _ = child.kill();
    let _ = child.wait();
}
