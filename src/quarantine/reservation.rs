//! Durable cross-process operation reservations (P26.1).
//!
//! Stored in a dedicated bounded, versioned ledger `reservations.json` rather
//! than the authoritative quarantine manifest: pending approvals are
//! coordination state and should not force manifest rewrites; active
//! reservations remain authoritative in this ledger, while the bounded batch
//! audit ledger only records supplementary events.
//!
//! All ledger mutation happens under the single `QuarantineLock`; there is no
//! second lock and therefore no lock-order cycle. A reservation is never
//! authorization by itself: execution still validates the immutable approval,
//! manifest state, identity and payload before mutation.
//!
//! Fingerprints are deterministic unkeyed dual-FNV-1a projections used to
//! detect accidental corruption and bind coordination snapshots. They are NOT
//! cryptographic authentication against a same-account attacker who can edit
//! metadata and recompute hashes. See `docs/P26.2_SECURITY.md`.

#![allow(
    clippy::too_many_lines,
    clippy::too_many_arguments,
    clippy::large_enum_variant
)]

use std::path::PathBuf;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};

use super::QuarantineError;
use super::QuarantineLayout;
use super::manager::{PurgeApproval, snapshot_operation};
use super::manifest::Manifest;

pub(crate) const RESERVATION_SCHEMA_VERSION: u32 = 1;
pub(crate) const RESERVATION_MAX_BYTES: u64 = 512 * 1024;
pub(crate) const RESERVATION_MAX_ENTRIES: usize = 256;
static RESERVATION_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Deterministic crash injection for unit tests only. Integration/production
/// builds do not compile this path; no runtime crash control exists in the
/// shipped library.
#[cfg(test)]
pub(crate) fn test_failpoint(name: &str) {
    if std::env::var("CLEANFORGE_TEST_CRASH_AT").as_deref() == Ok(name) {
        std::process::abort();
    }
}

#[cfg(test)]
thread_local! {
    static TEST_ERROR_FAILPOINT: std::cell::RefCell<Option<String>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
pub(crate) fn with_test_error_failpoint<T>(name: &str, body: impl FnOnce() -> T) -> T {
    TEST_ERROR_FAILPOINT.with(|cell| *cell.borrow_mut() = Some(name.to_owned()));
    let result = body();
    TEST_ERROR_FAILPOINT.with(|cell| *cell.borrow_mut() = None);
    result
}

#[cfg(test)]
fn test_error_failpoint_active(name: &str) -> bool {
    TEST_ERROR_FAILPOINT.with(|cell| cell.borrow().as_deref() == Some(name))
}

/// Reservation lifecycle type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReservationType {
    Quarantine,
    Purge,
    Restore,
}

impl ReservationType {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Quarantine => "quarantine",
            Self::Purge => "purge",
            Self::Restore => "restore",
        }
    }
}

/// Reservation lifecycle state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReservationState {
    Pending,
    Executing,
    Completed,
    Released,
    Conflict,
    RecoveryRequired,
}

impl ReservationState {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Executing => "executing",
            Self::Completed => "completed",
            Self::Released => "released",
            Self::Conflict => "conflict",
            Self::RecoveryRequired => "recovery_required",
        }
    }

    #[must_use]
    pub fn is_active(self) -> bool {
        matches!(
            self,
            Self::Pending | Self::Executing | Self::RecoveryRequired
        )
    }
}

/// Immutable per-operation snapshot inside a reservation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReservationOperation {
    pub operation_id: String,
    pub snapshot_fingerprint: String,
}

/// Immutable approval binding used for reservation acquisition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReservationApproval {
    pub reservation_type: ReservationType,
    pub operation_ids: Vec<String>,
    pub operations: Vec<ReservationOperation>,
    pub approval_fingerprint: String,
}

impl ReservationApproval {
    #[must_use]
    pub fn from_purge(approval: &PurgeApproval) -> Self {
        let operations = approval
            .operations
            .iter()
            .map(|op| ReservationOperation {
                operation_id: op.operation_id.clone(),
                snapshot_fingerprint: op.snapshot_fingerprint.clone(),
            })
            .collect();
        Self {
            reservation_type: ReservationType::Purge,
            operation_ids: approval.operation_ids.clone(),
            operations,
            approval_fingerprint: approval.approval_fingerprint.clone(),
        }
    }

    /// Build an immutable reservation approval from current manifest state.
    ///
    /// # Errors
    ///
    /// Returns an error for empty/duplicate IDs, missing operations, or
    /// manifest load failure.
    pub fn from_manifest(
        layout: &QuarantineLayout,
        reservation_type: ReservationType,
        operation_ids: &[String],
    ) -> Result<Self, QuarantineError> {
        let ids = validate_ids(operation_ids)?;
        if reservation_type == ReservationType::Purge {
            let purge = super::manager::approve_purge(layout, &ids)?;
            return Ok(Self::from_purge(&purge));
        }
        let manifest = Manifest::load(layout)?;
        build_approval(&manifest, reservation_type, &ids)
    }
}

/// Durable reservation record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Reservation {
    pub schema_version: u32,
    pub reservation_id: String,
    pub session_id: String,
    pub process_id: u32,
    pub reservation_type: ReservationType,
    pub operation_ids: Vec<String>,
    pub operation_count: u32,
    pub operations: Vec<ReservationOperation>,
    pub approval_fingerprint: String,
    pub created_at_unix_ms: u64,
    pub last_validated_unix_ms: Option<u64>,
    pub state: ReservationState,
    pub release_reason: Option<String>,
    pub audit_correlation_id: String,
    pub reservation_fingerprint: String,
}

impl Reservation {
    fn refresh_fingerprint(&mut self) {
        let mut body = self.clone();
        body.reservation_fingerprint.clear();
        self.reservation_fingerprint = super::manager::stable_fingerprint_for_reservation(&body);
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ReservationLedger {
    pub(crate) schema_version: u32,
    pub(crate) reservations: Vec<Reservation>,
}

impl Default for ReservationLedger {
    fn default() -> Self {
        Self {
            schema_version: RESERVATION_SCHEMA_VERSION,
            reservations: Vec::new(),
        }
    }
}

fn ledger_error(detail: impl std::fmt::Display) -> QuarantineError {
    QuarantineError::ReservationError(format!(
        "{detail}; mutation is blocked; no fallback to an empty reservation ledger occurred; no data was modified; inspect the reservation ledger and request explicit operator intervention"
    ))
}

fn validate_ledger_path_metadata(layout: &QuarantineLayout) -> Result<(), QuarantineError> {
    let path = ledger_path(layout);
    let metadata = match std::fs::symlink_metadata(&path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => {
            return Err(ledger_error(format!(
                "reservation ledger metadata cannot be inspected at {}: {error}",
                path.display()
            )));
        }
    };
    super::metadata_guard::validate_private_regular_file(
        &metadata,
        super::metadata_guard::expected_owner_uid(),
    )
    .map_err(|reason| {
        ledger_error(format!(
            "reservation ledger {} metadata refused: {reason}",
            path.display()
        ))
    })
}

pub(crate) fn ledger_path(layout: &QuarantineLayout) -> PathBuf {
    layout
        .data_root
        .join("quarantine")
        .join("reservations.json")
}

fn validate_ids(operation_ids: &[String]) -> Result<Vec<String>, QuarantineError> {
    if operation_ids.is_empty() {
        return Err(QuarantineError::Rejected(
            "empty operation reservation request is not allowed".to_owned(),
        ));
    }
    let mut sorted = operation_ids.to_vec();
    sorted.sort();
    let before_len = sorted.len();
    sorted.dedup();
    if sorted.len() != before_len {
        return Err(QuarantineError::Rejected(
            "duplicate operation id in reservation request".to_owned(),
        ));
    }
    // Preserve sorted canonical order regardless of caller order.
    Ok(sorted)
}

fn build_approval(
    manifest: &Manifest,
    reservation_type: ReservationType,
    operation_ids: &[String],
) -> Result<ReservationApproval, QuarantineError> {
    let ids = validate_ids(operation_ids)?;
    let mut operations = Vec::with_capacity(ids.len());
    for id in &ids {
        let record = manifest.find(id).cloned().ok_or_else(|| {
            QuarantineError::ReservationConflict(format!(
                "operation `{id}` is not in the holding manifest"
            ))
        })?;
        operations.push(ReservationOperation {
            operation_id: id.clone(),
            snapshot_fingerprint: snapshot_operation(&record).fingerprint(),
        });
    }
    let body = (&reservation_type, &ids, &operations);
    let approval_fingerprint = super::manager::stable_fingerprint_for_reservation(&body);
    Ok(ReservationApproval {
        reservation_type,
        operation_ids: ids,
        operations,
        approval_fingerprint,
    })
}

pub(crate) fn load_ledger(layout: &QuarantineLayout) -> Result<ReservationLedger, QuarantineError> {
    let path = ledger_path(layout);
    let bytes = match super::metadata_guard::read_private_file(
        &path,
        RESERVATION_MAX_BYTES,
        "quarantine/reservations.json",
    ) {
        Ok(Some(bytes)) => bytes,
        Ok(None) => return Ok(ReservationLedger::default()),
        Err(reason) => return Err(ledger_error(reason)),
    };
    let ledger: ReservationLedger = serde_json::from_slice(&bytes).map_err(|error| {
        ledger_error(format!(
            "reservation ledger {} is malformed: {error}",
            path.display()
        ))
    })?;
    if ledger.schema_version != RESERVATION_SCHEMA_VERSION {
        return Err(ledger_error(format!(
            "unsupported reservation ledger schema {} in {}",
            ledger.schema_version,
            path.display()
        )));
    }
    if ledger.reservations.len() > RESERVATION_MAX_ENTRIES {
        return Err(ledger_error(format!(
            "reservation ledger {} contains {} entries, exceeding the {RESERVATION_MAX_ENTRIES}-entry limit",
            path.display(),
            ledger.reservations.len()
        )));
    }
    validate_ledger(&ledger)?;
    Ok(ledger)
}

pub(crate) fn validate_reservation_record(reservation: &Reservation) -> Result<(), String> {
    if reservation.schema_version != RESERVATION_SCHEMA_VERSION {
        return Err("reservation entry has unsupported schema".to_owned());
    }
    let ids_sorted = &reservation.operation_ids;
    if ids_sorted.is_empty()
        || ids_sorted.windows(2).any(|pair| pair[0] >= pair[1])
        || reservation.operation_count != u32::try_from(ids_sorted.len()).unwrap_or(u32::MAX)
        || reservation.operations.len() != ids_sorted.len()
        || reservation
            .operations
            .iter()
            .zip(ids_sorted)
            .any(|(op, id)| &op.operation_id != id)
    {
        return Err("reservation has inconsistent operation lists".to_owned());
    }
    if reservation.reservation_id.trim().is_empty()
        || reservation.session_id.trim().is_empty()
        || reservation.approval_fingerprint.trim().is_empty()
        || reservation.reservation_fingerprint.trim().is_empty()
    {
        return Err("reservation is missing a required identity field".to_owned());
    }
    if reservation
        .operations
        .iter()
        .any(|op| op.snapshot_fingerprint.trim().is_empty())
    {
        return Err("reservation operation snapshot fingerprint is empty".to_owned());
    }
    let mut body = reservation.clone();
    body.reservation_fingerprint.clear();
    let expected = super::manager::stable_fingerprint_for_reservation(&body);
    if expected != reservation.reservation_fingerprint {
        return Err("reservation fingerprint mismatch".to_owned());
    }
    Ok(())
}

fn validate_ledger(ledger: &ReservationLedger) -> Result<(), QuarantineError> {
    if ledger.schema_version != RESERVATION_SCHEMA_VERSION {
        return Err(ledger_error(format!(
            "unsupported reservation ledger schema {}",
            ledger.schema_version
        )));
    }
    if ledger.reservations.len() > RESERVATION_MAX_ENTRIES {
        return Err(ledger_error(format!(
            "reservation ledger contains {} entries, at or above the {RESERVATION_MAX_ENTRIES}-entry capacity limit; explicit operator-approved retention compaction is required; no automatic pruning or reservation release occurred",
            ledger.reservations.len()
        )));
    }
    let mut ids = std::collections::BTreeSet::new();
    let mut active_claims = std::collections::BTreeSet::new();
    for reservation in &ledger.reservations {
        if !ids.insert(reservation.reservation_id.clone()) {
            return Err(ledger_error("duplicate reservation id in ledger"));
        }
        validate_reservation_record(reservation).map_err(|reason| {
            ledger_error(format!("reservation ledger entry invalid: {reason}"))
        })?;
        if reservation.state.is_active() {
            for id in &reservation.operation_ids {
                if !active_claims.insert(id.clone()) {
                    return Err(ledger_error(format!(
                        "overlapping active reservations for operation `{id}` in ledger"
                    )));
                }
            }
        }
    }
    Ok(())
}

pub(crate) fn save_ledger(
    layout: &QuarantineLayout,
    ledger: &mut ReservationLedger,
) -> Result<(), QuarantineError> {
    validate_ledger(ledger)?;
    validate_ledger_path_metadata(layout)?;
    let bytes = serde_json::to_vec(ledger)
        .map_err(|error| ledger_error(format!("cannot encode reservation ledger: {error}")))?;
    #[cfg(test)]
    test_failpoint("during_reservation_persist");
    #[cfg(test)]
    let inject_directory_sync_failure =
        test_error_failpoint_active("ledger_directory_sync_failure");
    let result = crate::metadata::storage::write_atomic(
        &ledger_path(layout),
        &bytes,
        RESERVATION_MAX_BYTES,
        "quarantine/reservations.json",
    );
    #[cfg(test)]
    if result.is_ok() && inject_directory_sync_failure {
        return Err(ledger_error(
            "injected reservation ledger directory synchronization failure after atomic replacement",
        ));
    }
    result.map_err(|error| ledger_error(format!("cannot persist reservation ledger: {error}")))?;
    validate_ledger_path_metadata(layout)
}

fn append_event(
    layout: &QuarantineLayout,
    event: &str,
    reservation: Option<&Reservation>,
    operation_ids: &[String],
    approval_fingerprint: Option<&str>,
    previous: Option<&str>,
    result: &str,
    outcome: &str,
    reason: Option<&str>,
) {
    let session_id =
        reservation.map_or_else(|| current_session_id().to_owned(), |r| r.session_id.clone());
    let entry = crate::metadata::batch_audit::ReservationAuditEntry {
        event: event.to_owned(),
        reservation_id: reservation.map(|r| r.reservation_id.clone()),
        batch_id: reservation.map(|r| r.audit_correlation_id.clone()),
        session_id,
        process_id: std::process::id(),
        operation_ids: operation_ids.to_vec(),
        approval_fingerprint: approval_fingerprint.map(str::to_owned),
        reservation_fingerprint: reservation.map(|r| r.reservation_fingerprint.clone()),
        at_unix_ms: crate::time::now_unix_millis(),
        previous_state: previous.map(str::to_owned),
        resulting_state: result.to_owned(),
        outcome: outcome.to_owned(),
        reason: reason.map(str::to_owned),
    };
    if let Err(error) = crate::metadata::batch_audit::append_reservation_entry(
        &layout.data_root.join("batch-audit.jsonl"),
        &entry,
    ) {
        tracing::warn!(%error, "cannot append reservation audit event");
    }
}

/// Process/session identity used for reservation coordination. This is not a
/// cryptographic credential; local users able to edit private state can forge
/// it. Reservation data never overrides manifest/approval validation.
#[must_use]
pub fn current_session_id() -> &'static str {
    static SESSION: OnceLock<String> = OnceLock::new();
    SESSION.get_or_init(|| {
        let started = crate::time::now_unix_millis();
        format!("session-{}-{started}", std::process::id())
    })
}

/// Atomically reserve the exact operations in `approval` for the current
/// session. Acquires the mutation lock and fails closed on any conflict,
/// duplicate, empty request or corrupt ledger.
/// # Errors
///
/// Returns [`QuarantineError::ReservationConflict`] for overlapping or stale
/// approvals, [`QuarantineError::Busy`] for lock contention, and
/// [`QuarantineError::ReservationError`] for corrupt/unwritable ledger state.
pub fn reserve_operations(
    layout: &QuarantineLayout,
    approval: &ReservationApproval,
    now_ms: u64,
) -> Result<Reservation, QuarantineError> {
    reserve_operations_for_session(layout, approval, current_session_id(), now_ms)
}

/// Explicit-session reservation acquisition (diagnostics/tests).
///
/// # Errors
///
/// Same as [`reserve_operations`], plus empty session IDs.
pub fn reserve_operations_for_session(
    layout: &QuarantineLayout,
    approval: &ReservationApproval,
    session_id: &str,
    now_ms: u64,
) -> Result<Reservation, QuarantineError> {
    let _lock = super::QuarantineLock::acquire(layout)?;
    let ids = validate_ids(&approval.operation_ids)?;
    if ids != approval.operation_ids
        || approval.operations.len() != ids.len()
        || approval
            .operations
            .iter()
            .zip(&ids)
            .any(|(op, id)| &op.operation_id != id)
    {
        append_event(
            layout,
            "reservation_acquisition_rejected",
            None,
            &approval.operation_ids,
            Some(&approval.approval_fingerprint),
            None,
            "rejected",
            "rejected",
            Some("approval operation list is not canonical"),
        );
        return Err(QuarantineError::ReservationConflict(
            "reservation approval operation list is not sorted unique or consistent".to_owned(),
        ));
    }
    if session_id.trim().is_empty() {
        return Err(QuarantineError::Rejected(
            "session id must not be empty".to_owned(),
        ));
    }
    // Verify the approval snapshot against the current manifest for every
    // reservation type. A reservation never overrides manifest state.
    let current = if approval.reservation_type == ReservationType::Purge {
        let purge = super::manager::approve_purge(layout, &ids)?;
        ReservationApproval::from_purge(&purge)
    } else {
        let manifest = Manifest::load(layout)?;
        build_approval(&manifest, approval.reservation_type, &ids)?
    };
    if current != *approval {
        append_event(
            layout,
            "reservation_acquisition_rejected",
            None,
            &ids,
            Some(&approval.approval_fingerprint),
            None,
            "rejected",
            "rejected",
            Some("approval snapshot is stale or does not match the manifest"),
        );
        return Err(QuarantineError::ReservationConflict(
            "reservation approval snapshot is stale or does not match current manifest".to_owned(),
        ));
    }
    #[cfg(test)]
    test_failpoint("after_reservation_approval_validation");
    let mut ledger = load_ledger(layout)?;
    for existing in &ledger.reservations {
        if existing.state.is_active() && existing.operation_ids.iter().any(|id| ids.contains(id)) {
            append_event(
                layout,
                "reservation_acquisition_rejected",
                Some(existing),
                &ids,
                Some(&approval.approval_fingerprint),
                Some(existing.state.as_str()),
                existing.state.as_str(),
                "conflict",
                Some("overlapping active reservation"),
            );
            return Err(QuarantineError::ReservationConflict(conflict_text(
                existing,
                &ids,
                "overlapping operation already reserved; request rejected completely",
            )));
        }
    }
    let seq = RESERVATION_COUNTER.fetch_add(1, Ordering::Relaxed);
    let reservation_id = format!("res-{now_ms}-{}-{seq}", std::process::id());
    let audit_correlation_id = format!("audit-{now_ms}-{}-{seq}", std::process::id());
    let operations = approval.operations.clone();
    let mut reservation = Reservation {
        schema_version: RESERVATION_SCHEMA_VERSION,
        reservation_id,
        session_id: session_id.to_owned(),
        process_id: std::process::id(),
        reservation_type: approval.reservation_type,
        operation_ids: ids,
        operation_count: u32::try_from(approval.operation_ids.len()).unwrap_or(u32::MAX),
        operations,
        approval_fingerprint: approval.approval_fingerprint.clone(),
        created_at_unix_ms: now_ms,
        last_validated_unix_ms: None,
        state: ReservationState::Pending,
        release_reason: None,
        audit_correlation_id,
        reservation_fingerprint: String::new(),
    };
    reservation.refresh_fingerprint();
    ledger.reservations.push(reservation.clone());
    #[cfg(test)]
    test_failpoint("before_reservation_persist");
    if let Err(error) = save_ledger(layout, &mut ledger) {
        append_event(
            layout,
            "reservation_acquisition_rejected",
            Some(&reservation),
            &reservation.operation_ids,
            Some(&reservation.approval_fingerprint),
            Some("pending"),
            "pending",
            "failed_persist",
            Some(&error.to_string()),
        );
        return Err(error);
    }
    #[cfg(test)]
    test_failpoint("after_reservation_persist");
    append_event(
        layout,
        "reservation_created",
        Some(&reservation),
        &reservation.operation_ids,
        Some(&reservation.approval_fingerprint),
        None,
        reservation.state.as_str(),
        "created",
        None,
    );
    Ok(reservation)
}

/// Read-only list of reservations (for inspection/CLI/TUI). Missing ledger is
/// empty; malformed/unsupported ledger fails closed.
///
/// # Errors
///
/// Returns [`QuarantineError::ReservationError`] when the ledger is malformed,
/// oversized or unreadable.
pub fn list_reservations(layout: &QuarantineLayout) -> Result<Vec<Reservation>, QuarantineError> {
    Ok(load_ledger(layout)?.reservations)
}

fn transition_state_unlocked(
    layout: &QuarantineLayout,
    reservation_id: &str,
    from: &[ReservationState],
    to: ReservationState,
    reason: Option<&str>,
    now_ms: u64,
) -> Result<Reservation, QuarantineError> {
    let mut ledger = load_ledger(layout)?;
    let Some(index) = ledger
        .reservations
        .iter()
        .position(|reservation| reservation.reservation_id == reservation_id)
    else {
        return Err(QuarantineError::ReservationConflict(format!(
            "reservation `{reservation_id}` not found"
        )));
    };
    let previous = ledger.reservations[index].clone();
    if !from.contains(&previous.state) {
        return Err(QuarantineError::ReservationConflict(format!(
            "reservation {reservation_id} is in state {}; expected one of {:?}",
            previous.state.as_str(),
            from.iter().map(|s| s.as_str()).collect::<Vec<_>>()
        )));
    }
    let mut updated = previous.clone();
    updated.state = to;
    updated.release_reason = reason.map(str::to_owned);
    updated.last_validated_unix_ms = Some(now_ms);
    updated.refresh_fingerprint();
    ledger.reservations[index] = updated.clone();
    #[cfg(test)]
    if matches!(to, ReservationState::Completed | ReservationState::Released) {
        test_failpoint("during_terminal_persist");
    }
    save_ledger(layout, &mut ledger)?;
    #[cfg(test)]
    if matches!(to, ReservationState::Completed | ReservationState::Released) {
        test_failpoint("after_terminal_persist");
    }
    append_event(
        layout,
        match to {
            ReservationState::Executing => "reservation_execution_started",
            ReservationState::Completed => "reservation_completed",
            ReservationState::Released => "reservation_released",
            ReservationState::Conflict => "reservation_conflicted",
            ReservationState::RecoveryRequired => "reservation_recovery_required",
            ReservationState::Pending => "reservation_pending",
        },
        Some(&updated),
        &updated.operation_ids,
        Some(&updated.approval_fingerprint),
        Some(previous.state.as_str()),
        to.as_str(),
        match to {
            ReservationState::RecoveryRequired => "recovery_required",
            ReservationState::Conflict => "conflict",
            ReservationState::Released => "released",
            ReservationState::Completed => "completed",
            _ => "updated",
        },
        reason,
    );
    Ok(updated)
}

/// Explicitly release a `Pending` reservation owned by the current session.
/// Executing/recovery reservations cannot be released by this path.
///
/// # Errors
///
/// Returns [`QuarantineError::ReservationConflict`] for missing, non-pending
/// or non-owned reservations, or ledger/lock failures.
pub fn release_reservation(
    layout: &QuarantineLayout,
    reservation_id: &str,
    reason: &str,
    now_ms: u64,
) -> Result<Reservation, QuarantineError> {
    release_reservation_for_session(layout, reservation_id, current_session_id(), reason, now_ms)
}

/// Explicit-session pending release.
///
/// # Errors
///
/// Returns [`QuarantineError::ReservationConflict`] unless the session owns a
/// pending reservation, or ledger/lock failure.
pub fn release_reservation_for_session(
    layout: &QuarantineLayout,
    reservation_id: &str,
    session_id: &str,
    reason: &str,
    now_ms: u64,
) -> Result<Reservation, QuarantineError> {
    let _lock = super::QuarantineLock::acquire(layout)?;
    let ledger = load_ledger(layout)?;
    let reservation = ledger
        .reservations
        .iter()
        .find(|reservation| reservation.reservation_id == reservation_id)
        .ok_or_else(|| {
            QuarantineError::ReservationConflict(format!(
                "reservation `{reservation_id}` not found"
            ))
        })?;
    if reservation.session_id != session_id {
        append_event(
            layout,
            "reservation_release_rejected",
            Some(reservation),
            &reservation.operation_ids,
            Some(&reservation.approval_fingerprint),
            Some(reservation.state.as_str()),
            reservation.state.as_str(),
            "rejected",
            Some("session does not own reservation"),
        );
        return Err(QuarantineError::ReservationConflict(
            "only the owning session can release this reservation".to_owned(),
        ));
    }
    if reservation.state != ReservationState::Pending {
        return Err(QuarantineError::ReservationConflict(format!(
            "reservation {reservation_id} is {}; only pending reservations can be released; executing/recovery reservations require explicit recovery review",
            reservation.state.as_str()
        )));
    }
    if reason.trim().is_empty() {
        return Err(QuarantineError::Rejected(
            "an explicit release reason is required".to_owned(),
        ));
    }
    #[cfg(test)]
    test_failpoint("during_release_persist");
    let released = transition_state_unlocked(
        layout,
        reservation_id,
        &[ReservationState::Pending],
        ReservationState::Released,
        Some(reason),
        now_ms,
    )?;
    #[cfg(test)]
    test_failpoint("after_release_persist");
    Ok(released)
}

/// Explicitly mark a pending or executing reservation as requiring recovery
/// review after inspecting the reservation fingerprint. This never
/// authorizes a payload mutation and never runs automatically from PID/age
/// heuristics.
///
/// # Errors
///
/// Returns [`QuarantineError::ReservationConflict`] for missing/fingerprint or
/// state mismatch, [`QuarantineError::Rejected`] for an empty reason, or
/// ledger/lock failure.
pub fn request_reservation_recovery(
    layout: &QuarantineLayout,
    reservation_id: &str,
    expected_fingerprint: &str,
    reason: &str,
    now_ms: u64,
) -> Result<Reservation, QuarantineError> {
    let _lock = super::QuarantineLock::acquire(layout)?;
    if reason.trim().is_empty() {
        return Err(QuarantineError::Rejected(
            "an explicit recovery review reason is required".to_owned(),
        ));
    }
    let ledger = load_ledger(layout)?;
    let reservation = ledger
        .reservations
        .iter()
        .find(|reservation| reservation.reservation_id == reservation_id)
        .ok_or_else(|| {
            QuarantineError::ReservationConflict(format!(
                "reservation `{reservation_id}` not found"
            ))
        })?;
    if reservation.reservation_fingerprint != expected_fingerprint {
        return Err(QuarantineError::ReservationConflict(
            "reservation recovery review snapshot does not match current reservation".to_owned(),
        ));
    }
    transition_state_unlocked(
        layout,
        reservation_id,
        &[ReservationState::Pending, ReservationState::Executing],
        ReservationState::RecoveryRequired,
        Some(reason),
        now_ms,
    )
}

/// Explicit owner-mediated recovery review resolution. Requires the exact
/// current reservation fingerprint and a recovery-required reservation. This
/// never authorizes a payload operation; it only releases/records the
/// reservation after explicit review.
///
/// # Errors
///
/// Returns [`QuarantineError::ReservationConflict`] for missing reservations,
/// fingerprint/state mismatch, or ledger/lock failure, and
/// [`QuarantineError::Rejected`] for an empty reason.
pub fn resolve_reservation_recovery(
    layout: &QuarantineLayout,
    reservation_id: &str,
    expected_fingerprint: &str,
    reason: &str,
    now_ms: u64,
) -> Result<Reservation, QuarantineError> {
    let _lock = super::QuarantineLock::acquire(layout)?;
    if reason.trim().is_empty() {
        return Err(QuarantineError::Rejected(
            "an explicit recovery resolution reason is required".to_owned(),
        ));
    }
    let ledger = load_ledger(layout)?;
    let reservation = ledger
        .reservations
        .iter()
        .find(|reservation| reservation.reservation_id == reservation_id)
        .ok_or_else(|| {
            QuarantineError::ReservationConflict(format!(
                "reservation `{reservation_id}` not found"
            ))
        })?;
    if reservation.reservation_fingerprint != expected_fingerprint {
        return Err(QuarantineError::ReservationConflict(
            "reservation recovery approval snapshot does not match current reservation".to_owned(),
        ));
    }
    let updated = transition_state_unlocked(
        layout,
        reservation_id,
        &[ReservationState::RecoveryRequired],
        ReservationState::Released,
        Some(reason),
        now_ms,
    )?;
    append_event(
        layout,
        "reservation_recovery_resolved",
        Some(&updated),
        &updated.operation_ids,
        Some(&updated.approval_fingerprint),
        Some(ReservationState::RecoveryRequired.as_str()),
        updated.state.as_str(),
        "resolved",
        Some(reason),
    );
    Ok(updated)
}

/// Format a deterministic conflict explanation including exact operation ids,
/// reservation identity, type, owning session, creation time, state and
/// whether the owning session must intervene.
fn conflict_text(reservation: &Reservation, requested: &[String], why: &str) -> String {
    let overlap: Vec<&str> = requested
        .iter()
        .filter(|id| reservation.operation_ids.contains(id))
        .map(String::as_str)
        .collect();
    format!(
        "reservation {} ({}, session {}, pid {}, created {} ms, state {}) holds exact operation(s) {:?}; blocked request for {:?}: {why}. Nothing was mutated; the owning session must intervene or an operator must perform explicit recovery review.",
        reservation.reservation_id,
        reservation.reservation_type.as_str(),
        reservation.session_id,
        reservation.process_id,
        reservation.created_at_unix_ms,
        reservation.state.as_str(),
        reservation.operation_ids,
        overlap
    )
}

/// Result of checking active reservations for a proposed mutation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReservationCheck {
    /// No active reservation covers the requested operations.
    Unreserved,
    /// Current session owns an exact pending reservation; execution may
    /// transition it to `Executing` after all other validations succeed.
    OwnedPending(Reservation),
}

/// Whether any active reservation blocks this mutation. Must be
/// called while the mutation lock is held (all callers acquire it first).
///
/// # Errors
///
/// Returns [`QuarantineError::ReservationConflict`] when another session,
/// type, or expanded allowlist conflicts, and [`QuarantineError::ReservationError`]
/// for corrupt/unreadable ledger state.
pub fn check_mutation(
    layout: &QuarantineLayout,
    reservation_type: ReservationType,
    operation_ids: &[String],
    approval_fingerprint: Option<&str>,
) -> Result<ReservationCheck, QuarantineError> {
    let ledger = load_ledger(layout)?;
    let ids = validate_ids(operation_ids).unwrap_or_else(|_| operation_ids.to_vec());
    let mut matching: Vec<&Reservation> = Vec::new();
    for reservation in &ledger.reservations {
        if !reservation.state.is_active() {
            continue;
        }
        if reservation.operation_ids.iter().any(|id| ids.contains(id)) {
            matching.push(reservation);
        }
    }
    if matching.is_empty() {
        if let Some(expected) = approval_fingerprint
            && let Some(previous) = ledger.reservations.iter().rev().find(|reservation| {
                !reservation.state.is_active()
                    && matches!(
                        reservation.state,
                        ReservationState::Released | ReservationState::Conflict
                    )
                    && reservation.approval_fingerprint == expected
                    && reservation.operation_ids == ids
            })
        {
            return Err(QuarantineError::ReservationConflict(format!(
                "this approval was already released/cancelled by reservation {} ({}); prepare and reserve a fresh approval",
                previous.reservation_id,
                previous.state.as_str()
            )));
        }
        return Ok(ReservationCheck::Unreserved);
    }
    if matching.len() != 1 {
        return Err(QuarantineError::ReservationConflict(
            "multiple active reservations cover the requested operations; no mutation performed"
                .to_owned(),
        ));
    }
    let reservation = matching[0];
    let session = current_session_id();
    if reservation.session_id != session {
        let why = "reservation is owned by another session";
        append_event(
            layout,
            "reservation_conflicted",
            Some(reservation),
            &ids,
            approval_fingerprint,
            Some(reservation.state.as_str()),
            reservation.state.as_str(),
            "conflict",
            Some(why),
        );
        return Err(QuarantineError::ReservationConflict(conflict_text(
            reservation,
            &ids,
            why,
        )));
    }
    if reservation.reservation_type != reservation_type || reservation.operation_ids != ids {
        let why = if reservation.reservation_type == reservation_type {
            "reservation does not cover the exact requested operation set"
        } else {
            "reservation type does not authorize this mutation"
        };
        append_event(
            layout,
            "reservation_conflicted",
            Some(reservation),
            &ids,
            approval_fingerprint,
            Some(reservation.state.as_str()),
            reservation.state.as_str(),
            "conflict",
            Some(why),
        );
        return Err(QuarantineError::ReservationConflict(conflict_text(
            reservation,
            &ids,
            why,
        )));
    }
    if let Some(expected) = approval_fingerprint
        && reservation.approval_fingerprint != expected
    {
        let why = "reservation approval fingerprint does not match the requested approval";
        append_event(
            layout,
            "reservation_conflicted",
            Some(reservation),
            &ids,
            approval_fingerprint,
            Some(reservation.state.as_str()),
            reservation.state.as_str(),
            "conflict",
            Some(why),
        );
        return Err(QuarantineError::ReservationConflict(conflict_text(
            reservation,
            &ids,
            why,
        )));
    }
    if reservation.state != ReservationState::Pending {
        let why = "reservation is not pending and new execution requires explicit recovery review";
        append_event(
            layout,
            "reservation_conflicted",
            Some(reservation),
            &ids,
            approval_fingerprint,
            Some(reservation.state.as_str()),
            reservation.state.as_str(),
            "conflict",
            Some(why),
        );
        return Err(QuarantineError::ReservationConflict(conflict_text(
            reservation,
            &ids,
            why,
        )));
    }
    append_event(
        layout,
        "reservation_validated",
        Some(reservation),
        &ids,
        approval_fingerprint,
        Some(reservation.state.as_str()),
        reservation.state.as_str(),
        "validated",
        Some("exact pending reservation matches requested mutation"),
    );
    Ok(ReservationCheck::OwnedPending(reservation.clone()))
}

pub(crate) fn begin_owned_execution(
    layout: &QuarantineLayout,
    reservation: &Reservation,
    now_ms: u64,
) -> Result<Reservation, QuarantineError> {
    transition_state_unlocked(
        layout,
        &reservation.reservation_id,
        &[ReservationState::Pending],
        ReservationState::Executing,
        None,
        now_ms,
    )
}

pub(crate) fn finish_owned_execution(
    layout: &QuarantineLayout,
    reservation: &Reservation,
    state: ReservationState,
    reason: Option<&str>,
    now_ms: u64,
) -> Result<Reservation, QuarantineError> {
    #[cfg(test)]
    if matches!(
        state,
        ReservationState::Completed | ReservationState::Released
    ) {
        test_failpoint("before_terminal_persist");
    }
    transition_state_unlocked(
        layout,
        &reservation.reservation_id,
        &[ReservationState::Executing],
        state,
        reason,
        now_ms,
    )
}

pub(crate) fn release_recovery_after_reconcile(
    layout: &QuarantineLayout,
    reservation_id: &str,
    reason: &str,
    now_ms: u64,
) -> Result<(), QuarantineError> {
    transition_state_unlocked(
        layout,
        reservation_id,
        &[ReservationState::RecoveryRequired],
        ReservationState::Released,
        Some(reason),
        now_ms,
    )?;
    Ok(())
}

/// Whether any active reservation references `operation_id` (used by legacy
/// mutation entry points that cannot prove exact approval ownership).
pub(crate) fn any_active_for(
    layout: &QuarantineLayout,
    operation_ids: &[String],
) -> Result<Option<Reservation>, QuarantineError> {
    let ledger = load_ledger(layout)?;
    Ok(ledger.reservations.into_iter().find(|reservation| {
        reservation.state.is_active()
            && reservation
                .operation_ids
                .iter()
                .any(|id| operation_ids.contains(id))
    }))
}

#[cfg(test)]
mod p261_crash_tests {
    #![allow(clippy::expect_used, clippy::unwrap_used)]

    use std::path::{Path, PathBuf};
    use std::process::Stdio;

    use super::*;
    use crate::quarantine::{
        MeasuredPayload, OperationRecord, OperationState, PurgeApproval, SourceKind, approve_purge,
        list_reservations, load_manifest, mark_quarantined, purge_approved, reconcile_recovery,
        release_reservation, request_reservation_recovery, reserve, reserve_operations,
        reserve_operations_for_session, resolve_reservation_recovery, snapshot_operation,
    };

    fn setup(root: &Path, ids: &[(&str, usize)]) -> QuarantineLayout {
        let layout = QuarantineLayout::new(root.join("data"));
        let home = root.join("home");
        std::fs::create_dir_all(&home).expect("home");
        for (id, bytes) in ids {
            let source = home.join(format!("source-{id}"));
            std::fs::write(&source, vec![b'x'; *bytes]).expect("source");
            let meta = std::fs::symlink_metadata(&source).expect("meta");
            let identity = crate::platform::file_identity(&meta).expect("identity");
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

    fn spawn_crash(root: &Path, case: &str) {
        let spawn_gate = crate::quarantine::lock::test_spawn_guard();
        let status = std::process::Command::new(std::env::current_exe().expect("exe"))
            .args([
                "--exact",
                "quarantine::reservation::p261_crash_tests::crash_child",
                "--nocapture",
            ])
            .env("P261_CRASH_ROOT", root)
            .env("P261_CRASH_CASE", case)
            .env("CLEANFORGE_TEST_CRASH_AT", case)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .expect("spawn crash child");
        drop(spawn_gate);
        assert!(!status.success(), "child must crash at {case}");
    }

    fn latest(layout: &QuarantineLayout) -> Reservation {
        let all = list_reservations(layout).expect("ledger");
        assert_eq!(all.len(), 1, "one reservation expected");
        all.into_iter().next().expect("reservation")
    }

    fn recover_and_release(layout: &QuarantineLayout) -> Reservation {
        let current = latest(layout);
        let requested = request_reservation_recovery(
            layout,
            &current.reservation_id,
            &current.reservation_fingerprint,
            "test crash recovery review",
            500,
        )
        .expect("mark recovery required");
        assert_eq!(requested.state, ReservationState::RecoveryRequired);
        let released = resolve_reservation_recovery(
            layout,
            &requested.reservation_id,
            &requested.reservation_fingerprint,
            "test explicit recovery resolution",
            501,
        )
        .expect("release recovery");
        assert_eq!(released.state, ReservationState::Released);
        released
    }

    #[test]
    fn crash_child() {
        let Ok(root) = std::env::var("P261_CRASH_ROOT") else {
            return;
        };
        let case = std::env::var("P261_CRASH_CASE").expect("case");
        let layout = QuarantineLayout::new(PathBuf::from(root).join("data"));
        let ids: Vec<String> = match case.as_str() {
            "after_payload_before_manifest" => vec!["op-x".to_owned(), "op-y".to_owned()],
            _ => vec!["op-x".to_owned()],
        };
        let approval = approve_purge(&layout, &ids).expect("child approval");
        let request = ReservationApproval::from_purge(&approval);
        match case.as_str() {
            "before_reservation_persist"
            | "during_reservation_persist"
            | "after_reservation_persist" => {
                let _ = reserve_operations(&layout, &request, 100).expect("reserve");
                panic!("expected reservation persistence crash");
            }
            "after_purge_approval_validation"
            | "after_execution_start"
            | "after_payload_before_manifest"
            | "after_manifest_before_reservation_complete"
            | "before_terminal_persist"
            | "during_terminal_persist"
            | "after_terminal_persist" => {
                let _reservation =
                    reserve_operations(&layout, &request, 100).expect("child reserve");
                let _ = purge_approved(&layout, &approval).expect("purge");
                panic!("expected execution crash");
            }
            "during_release_persist" | "after_release_persist" => {
                let reservation =
                    reserve_operations(&layout, &request, 100).expect("child reserve");
                let _ = release_reservation(
                    &layout,
                    &reservation.reservation_id,
                    "child owner cancel",
                    101,
                )
                .expect("release");
                panic!("expected release crash");
            }
            other => panic!("unknown crash case {other}"),
        }
    }

    #[test]
    fn p261_crash_boundaries_preserve_safe_state() {
        // 1/2/3: reservation persistence boundaries.
        for case in [
            "before_reservation_persist",
            "during_reservation_persist",
            "after_reservation_persist",
        ] {
            let temp = tempfile::tempdir().expect("temp");
            let root = temp.path();
            let layout = setup(root, &[("op-x", 10)]);
            spawn_crash(root, case);
            let all = list_reservations(&layout).expect("ledger readable after crash");
            if case == "after_reservation_persist" {
                assert_eq!(all.len(), 1);
                assert_eq!(all[0].state, ReservationState::Pending);
                assert_ne!(all[0].session_id, current_session_id());
                let blocked = reserve_operations_for_session(
                    &layout,
                    &ReservationApproval::from_purge(&approval(&layout, &["op-x"])),
                    "session-b",
                    300,
                )
                .expect_err("crashed pending reservation blocks B");
                assert!(matches!(blocked, QuarantineError::ReservationConflict(_)));
                recover_and_release(&layout);
                let x = approval(&layout, &["op-x"]);
                let old = purge_approved(&layout, &x)
                    .expect_err("cancelled/resolved old approval rejected");
                assert!(matches!(old, QuarantineError::ReservationConflict(_)));
                let fresh = reserve_operations_for_session(
                    &layout,
                    &ReservationApproval::from_purge(&x),
                    "session-b",
                    301,
                )
                .expect("B can reserve after explicit recovery");
                assert_eq!(fresh.state, ReservationState::Pending);
            } else {
                assert!(all.is_empty(), "no partial reservation after {case}");
                let req = ReservationApproval::from_purge(&approval(&layout, &["op-x"]));
                reserve_operations_for_session(&layout, &req, "session-b", 302)
                    .expect("B can reserve when crash lost no persisted reservation");
            }
            assert!(layout.payload_path("op-x").exists());
        }

        // 4: crash after approval validation, before execution transition.
        {
            let temp = tempfile::tempdir().expect("temp");
            let root = temp.path();
            let layout = setup(root, &[("op-x", 10)]);
            spawn_crash(root, "after_purge_approval_validation");
            let res = latest(&layout);
            assert_eq!(res.state, ReservationState::Pending);
            assert!(layout.payload_path("op-x").exists());
        }

        // 5: crash immediately after transition to Executing.
        {
            let temp = tempfile::tempdir().expect("temp");
            let root = temp.path();
            let layout = setup(root, &[("op-x", 10)]);
            spawn_crash(root, "after_execution_start");
            let res = latest(&layout);
            assert_eq!(res.state, ReservationState::Executing);
            let blocked = reserve_operations_for_session(
                &layout,
                &ReservationApproval::from_manifest(
                    &layout,
                    ReservationType::Purge,
                    &["op-x".to_owned()],
                )
                .expect("manifest approval"),
                "session-b",
                303,
            )
            .expect_err("executing reservation blocks B");
            assert!(matches!(blocked, QuarantineError::ReservationConflict(_)));
            assert!(layout.payload_path("op-x").exists());
            recover_and_release(&layout);
            assert!(layout.payload_path("op-x").exists());
            assert!(
                load_manifest(&layout)
                    .expect("manifest")
                    .find("op-x")
                    .is_some()
            );
        }

        // 6/7: crash during multi-op batch after first payload mutation but before manifest update.
        {
            let temp = tempfile::tempdir().expect("temp");
            let root = temp.path();
            let layout = setup(root, &[("op-x", 10), ("op-y", 20)]);
            spawn_crash(root, "after_payload_before_manifest");
            let res = latest(&layout);
            assert_eq!(res.state, ReservationState::Executing);
            assert!(
                !layout.payload_path("op-x").exists(),
                "first payload deleted"
            );
            assert!(
                layout.payload_path("op-y").exists(),
                "second payload untouched"
            );
            let manifest = load_manifest(&layout).expect("manifest");
            let op_x = manifest.find("op-x").expect("op-x record");
            assert_eq!(op_x.state, OperationState::RecoveryRequired);
            assert!(op_x.purge_started);
            assert_eq!(
                manifest.find("op-y").expect("op-y").state,
                OperationState::Quarantined
            );
            let requested = request_reservation_recovery(
                &layout,
                &res.reservation_id,
                &res.reservation_fingerprint,
                "review interrupted purge",
                510,
            )
            .expect("executing -> recovery required");
            assert_eq!(requested.state, ReservationState::RecoveryRequired);
            let snapshot = snapshot_operation(op_x).fingerprint();
            let report = reconcile_recovery(&layout, "op-x", &snapshot, 511, &|_| None)
                .expect("explicit recovery reconciliation");
            assert_eq!(report.purged, vec!["op-x".to_owned()]);
            assert!(
                load_manifest(&layout)
                    .expect("manifest")
                    .find("op-x")
                    .is_none()
            );
            let after = latest(&layout);
            assert_eq!(after.state, ReservationState::Released);
            let y_only = ReservationApproval::from_manifest(
                &layout,
                ReservationType::Purge,
                &["op-y".to_owned()],
            )
            .expect("op-y fresh approval");
            let fresh = reserve_operations_for_session(&layout, &y_only, "session-b", 512)
                .expect("B reserves surviving op-y");
            assert_eq!(fresh.operation_ids, vec!["op-y".to_owned()]);
            assert!(layout.payload_path("op-y").exists());
        }

        // 8/9: crash after manifest transition but before terminal reservation persistence.
        for case in [
            "after_manifest_before_reservation_complete",
            "before_terminal_persist",
            "during_terminal_persist",
        ] {
            let temp = tempfile::tempdir().expect("temp");
            let root = temp.path();
            let layout = setup(root, &[("op-x", 10)]);
            spawn_crash(root, case);
            let res = latest(&layout);
            assert_eq!(res.state, ReservationState::Executing, "{case}");
            assert!(!layout.payload_path("op-x").exists(), "{case}");
            assert!(
                load_manifest(&layout)
                    .expect("manifest")
                    .find("op-x")
                    .is_none()
            );
            recover_and_release(&layout);
            assert_eq!(latest(&layout).state, ReservationState::Released);
        }
        {
            let temp = tempfile::tempdir().expect("temp");
            let root = temp.path();
            let layout = setup(root, &[("op-x", 10)]);
            spawn_crash(root, "after_terminal_persist");
            let res = latest(&layout);
            assert_eq!(res.state, ReservationState::Completed);
            assert!(!layout.payload_path("op-x").exists());
            assert!(
                load_manifest(&layout)
                    .expect("manifest")
                    .find("op-x")
                    .is_none()
            );
            let err = resolve_reservation_recovery(
                &layout,
                &res.reservation_id,
                &res.reservation_fingerprint,
                "already completed",
                520,
            )
            .expect_err("completed cannot resolve recovery");
            assert!(matches!(err, QuarantineError::ReservationConflict(_)));
        }

        // 10: crash during explicit release.
        for case in ["during_release_persist", "after_release_persist"] {
            let temp = tempfile::tempdir().expect("temp");
            let root = temp.path();
            let layout = setup(root, &[("op-x", 10)]);
            spawn_crash(root, case);
            let res = latest(&layout);
            if case == "during_release_persist" {
                assert_eq!(res.state, ReservationState::Pending);
                recover_and_release(&layout);
            } else {
                assert_eq!(res.state, ReservationState::Released);
            }
            assert!(layout.payload_path("op-x").exists());
            let x = approval(&layout, &["op-x"]);
            let old = purge_approved(&layout, &x).expect_err("old approval cannot revive");
            assert!(matches!(old, QuarantineError::ReservationConflict(_)));
            let fresh = reserve_operations_for_session(
                &layout,
                &ReservationApproval::from_purge(&x),
                "session-b",
                530,
            )
            .expect("fresh reservation after release");
            assert_eq!(fresh.state, ReservationState::Pending);
            assert!(layout.payload_path("op-x").exists());
        }
    }

    #[test]
    fn directory_sync_failure_is_reported_and_ledger_remains_parseable() {
        let temp = tempfile::tempdir().expect("temp");
        let root = temp.path();
        let layout = setup(root, &[("op-x", 10)]);
        let x = approval(&layout, &["op-x"]);
        let request = ReservationApproval::from_purge(&x);
        let error = with_test_error_failpoint("ledger_directory_sync_failure", || {
            reserve_operations_for_session(&layout, &request, "session-a", 900)
        })
        .expect_err("directory sync failure must surface");
        assert!(matches!(error, QuarantineError::ReservationError(_)));
        assert!(
            error
                .to_string()
                .contains("injected reservation ledger directory synchronization failure"),
            "{error}"
        );
        // The atomic replacement happened before the simulated directory sync
        // failure. The next reader sees a complete, parseable ledger and never
        // treats the partial failure as authorization to mutate payloads.
        let all = list_reservations(&layout).expect("ledger still parseable");
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].state, ReservationState::Pending);
        assert!(layout.payload_path("op-x").exists());
        assert!(
            load_manifest(&layout)
                .expect("manifest")
                .find("op-x")
                .is_some()
        );
    }

    #[test]
    fn recomputed_unkeyed_fingerprint_is_not_authentication() {
        let temp = tempfile::tempdir().expect("temp");
        let root = temp.path();
        let layout = setup(root, &[("op-x", 10)]);
        let x = approval(&layout, &["op-x"]);
        let request = ReservationApproval::from_purge(&x);
        let _reservation =
            reserve_operations_for_session(&layout, &request, "session-a", 950).expect("reserve");
        let path = ledger_path(&layout);
        let mut ledger: ReservationLedger =
            serde_json::from_slice(&std::fs::read(&path).expect("ledger bytes")).expect("ledger");
        ledger.reservations[0].state = ReservationState::Released;
        ledger.reservations[0].release_reason = Some("forged local edit".to_owned());
        let mut body = ledger.reservations[0].clone();
        body.reservation_fingerprint.clear();
        ledger.reservations[0].reservation_fingerprint =
            crate::quarantine::manager::stable_fingerprint_for_reservation(&body);
        std::fs::write(&path, serde_json::to_vec(&ledger).expect("encode")).expect("write");
        // Structural validation accepts a locally recomputed unkeyed fingerprint:
        // this projection detects accidents, not a same-account attacker with
        // write access to both the ledger and the fingerprint.
        let parsed = list_reservations(&layout).expect("recomputed FNV is structurally valid");
        assert_eq!(parsed[0].state, ReservationState::Released);
        assert_eq!(
            parsed[0].release_reason.as_deref(),
            Some("forged local edit")
        );
    }
}
