//! Quarantine state transitions, restore and crash recovery.
//!
//! # Transaction shape
//!
//! 1. `reserve` writes one `prepared` record per planned operation, atomically,
//!    **before** any payload moves. If the manifest cannot hold them, nothing
//!    moves.
//! 2. The executor creates the operation directory and performs an atomic,
//!    no-overwrite rename, then `mark_quarantined` records the measured payload.
//! 3. A crash between (1) and (2) leaves the original in place, so recovery
//!    marks the record `failed`.
//! 4. A crash between the rename and (2) leaves a payload whose path is derived
//!    from the operation id; recovery identifies it and marks it `quarantined`.
//!    If the filesystem is ambiguous, it marks `recovery_required` and changes
//!    nothing.
//!
//! A payload is never deleted here. Restore is a rename back to the original
//! path, and only when that path is free.

#[cfg(target_os = "linux")]
use std::ffi::OsStr;
use std::path::{Path, PathBuf};

use crate::time;

use crate::platform::anchored::{DirFd, FileStat};

use super::manifest::{Manifest, OperationRecord, OperationState, SourceKind};
use super::{
    Checkpoint, MeasuredPayload, NoopTransactionObserver, QuarantineError, QuarantineLayout,
    TransactionObserver,
};

/// Result of a successful restore.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestoreOutcome {
    /// Operation restored.
    pub operation_id: String,
    /// Path the payload was restored to.
    pub restored_path: PathBuf,
    /// Apparent bytes recorded for the payload.
    pub apparent_bytes: Option<u64>,
    /// Allocated bytes recorded for the payload, when available.
    pub allocated_bytes: Option<u64>,
}

/// One state change performed by recovery.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reconciliation {
    /// Operation id.
    pub operation_id: String,
    /// State before recovery.
    pub from: OperationState,
    /// State after recovery.
    pub to: OperationState,
    /// Human-readable explanation.
    pub message: Option<String>,
}

/// One operation recovery inspection reports for manual attention.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unresolved {
    /// Operation id.
    pub operation_id: String,
    /// Current state.
    pub state: OperationState,
    /// Why it needs a human.
    pub reason: String,
    /// What inspection established with certainty.
    pub known: String,
    /// What could not be established or remains uncertain.
    pub unknown: String,
    /// Whether stored bytes may still exist and could potentially be
    /// recovered or inspected manually.
    pub potentially_recoverable: bool,
    /// Whether an explicit snapshot-bound reconciliation action is
    /// available; recovery never performs it automatically.
    pub explicit_reconciliation_available: bool,
    /// Fingerprint of the immutable operation snapshot at inspection time.
    pub snapshot_fingerprint: String,
}

/// Immutable snapshot of one operation record used to bind explicit
/// recovery approval to exactly what inspection displayed.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct RecoverySnapshot {
    operation_id: String,
    candidate_id: String,
    plan_id: Option<String>,
    plan_root: Option<String>,
    original_path: PathBuf,
    payload_path: PathBuf,
    device: u64,
    inode: u64,
    source_kind: crate::quarantine::manifest::SourceKind,
    expected_bytes: u64,
    actual_bytes: Option<u64>,
    actual_allocated_bytes: Option<u64>,
    actual_files: Option<u64>,
    actual_directories: Option<u64>,
    created_at_unix_ms: u64,
    updated_at_unix_ms: u64,
    state: OperationState,
    message: Option<String>,
    recovery_from: Option<OperationState>,
    purge_started: bool,
    mount_id: Option<u64>,
    birth_time_secs: Option<i64>,
    birth_time_nanos: Option<i64>,
}

impl RecoverySnapshot {
    /// Stable fingerprint of this exact operation snapshot. Recovery approval
    /// must name this fingerprint; any record change invalidates approval.
    #[must_use]
    pub fn fingerprint(&self) -> String {
        stable_fingerprint(self)
    }
}

/// Deterministic 64-hex (two independent 128-bit FNV accumulators) digest
/// over canonical JSON. Used for local approval/snapshot binding, not as a
/// cryptographic signature.
/// Stable fingerprint helper shared with the reservation ledger.
pub(crate) fn stable_fingerprint_for_reservation<T: serde::Serialize>(value: &T) -> String {
    stable_fingerprint(value)
}

fn stable_fingerprint<T: serde::Serialize>(value: &T) -> String {
    let bytes = serde_json::to_vec(value).unwrap_or_default();
    let mut a: u128 = 0x6c62_272e_07bb_0142_62b8_2175_6295_c58d;
    let mut b: u128 = 0x9e37_79b9_7f4a_7c15_f39c_c060_5ced_c835;
    for (index, byte) in bytes.iter().enumerate() {
        let value = u128::from(*byte) ^ ((index as u128) & 0xff);
        a = (a ^ value).wrapping_mul(0x0000_0000_0100_0000_0000_0000_0000_013b);
        b = (b ^ value.rotate_left(5)).wrapping_mul(0x0000_0000_0100_0000_0000_0000_0000_013b);
    }
    format!("{a:032x}{b:032x}")
}

/// One operation's immutable approval snapshot inside a purge batch.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PurgeSnapshot {
    /// Operation id.
    pub operation_id: String,
    /// Fingerprint of the complete immutable operation record snapshot.
    pub snapshot_fingerprint: String,
    /// Logical apparent bytes recorded for this operation.
    pub apparent_bytes: u64,
    /// Allocated bytes when recorded.
    pub allocated_bytes: Option<u64>,
}

/// Explicit immutable batch purge approval.
///
/// Approval is exact: IDs, count, total sizes, per-operation snapshots and
/// the deterministic approval fingerprint must all match current state at
/// execution time. An empty list is never treated as "all".
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PurgeApproval {
    /// Sorted unique operation ids authorized for purge.
    pub operation_ids: Vec<String>,
    /// Exact authorized count.
    pub operation_count: u32,
    /// Sum of logical apparent bytes.
    pub total_apparent_bytes: u64,
    /// Sum of allocated bytes when every operation has one; otherwise `None`.
    pub total_allocated_bytes: Option<u64>,
    /// Per-operation immutable snapshots, sorted by operation id.
    pub operations: Vec<PurgeSnapshot>,
    /// Deterministic fingerprint binding every field above.
    pub approval_fingerprint: String,
}

impl PurgeApproval {
    /// Build an approval from the exact selected operation records.
    ///
    /// # Errors
    ///
    /// Rejects an empty allowlist, duplicate ids or duplicate operation records.
    pub fn from_records(records: &[OperationRecord]) -> Result<Self, QuarantineError> {
        if records.is_empty() {
            return Err(QuarantineError::Rejected(
                "empty purge allowlist is not allowed; select exact operation ids".to_owned(),
            ));
        }
        let mut snapshots = Vec::with_capacity(records.len());
        let mut seen = std::collections::BTreeSet::new();
        for record in records {
            if !seen.insert(record.operation_id.clone()) {
                return Err(QuarantineError::Rejected(format!(
                    "duplicate operation id `{}` in purge allowlist",
                    record.operation_id
                )));
            }
            snapshots.push(PurgeSnapshot {
                operation_id: record.operation_id.clone(),
                snapshot_fingerprint: snapshot_operation(record).fingerprint(),
                apparent_bytes: record.actual_bytes.unwrap_or(record.expected_bytes),
                allocated_bytes: record.actual_allocated_bytes,
            });
        }
        snapshots.sort_by(|left, right| left.operation_id.cmp(&right.operation_id));
        let operation_ids: Vec<String> = snapshots
            .iter()
            .map(|snapshot| snapshot.operation_id.clone())
            .collect();
        let operation_count = u32::try_from(operation_ids.len()).map_err(|_| {
            QuarantineError::Rejected("too many operations in purge allowlist".to_owned())
        })?;
        let total_apparent_bytes = snapshots.iter().fold(0_u64, |total, snapshot| {
            total.saturating_add(snapshot.apparent_bytes)
        });
        let total_allocated_bytes = snapshots
            .iter()
            .map(|snapshot| snapshot.allocated_bytes)
            .try_fold(0_u64, |total, value| {
                value.map(|bytes| total.saturating_add(bytes))
            });
        let mut approval = Self {
            operation_ids,
            operation_count,
            total_apparent_bytes,
            total_allocated_bytes,
            operations: snapshots,
            approval_fingerprint: String::new(),
        };
        approval.approval_fingerprint = stable_fingerprint(&approval);
        Ok(approval)
    }

    /// Verify internal consistency and the deterministic approval fingerprint.
    ///
    /// # Errors
    ///
    /// Returns [`QuarantineError::ApprovalConflict`] for an empty list, count,
    /// size, snapshot or fingerprint mismatch.
    pub fn verify_integrity(&self) -> Result<(), QuarantineError> {
        if self.operation_ids.is_empty() || self.operations.is_empty() {
            return Err(QuarantineError::ApprovalConflict(
                "empty purge allowlist is not allowed".to_owned(),
            ));
        }
        if self.operation_ids.len() != self.operations.len()
            || self.operation_count != u32::try_from(self.operation_ids.len()).unwrap_or(0)
        {
            return Err(QuarantineError::ApprovalConflict(
                "purge approval count does not match its operation list".to_owned(),
            ));
        }
        let mut sorted = self.operation_ids.clone();
        sorted.sort();
        sorted.dedup();
        if sorted != self.operation_ids {
            return Err(QuarantineError::ApprovalConflict(
                "purge approval operation ids are not sorted unique".to_owned(),
            ));
        }
        for (index, snapshot) in self.operations.iter().enumerate() {
            if self.operation_ids.get(index) != Some(&snapshot.operation_id) {
                return Err(QuarantineError::ApprovalConflict(
                    "purge approval operation snapshots do not match the id list".to_owned(),
                ));
            }
        }
        let apparent = self.operations.iter().fold(0_u64, |total, snapshot| {
            total.saturating_add(snapshot.apparent_bytes)
        });
        if apparent != self.total_apparent_bytes {
            return Err(QuarantineError::ApprovalConflict(
                "purge approval apparent byte total does not match its snapshots".to_owned(),
            ));
        }
        let allocated = self
            .operations
            .iter()
            .map(|snapshot| snapshot.allocated_bytes)
            .try_fold(0_u64, |total, value| {
                value.map(|bytes| total.saturating_add(bytes))
            });
        if allocated != self.total_allocated_bytes {
            return Err(QuarantineError::ApprovalConflict(
                "purge approval allocated byte total does not match its snapshots".to_owned(),
            ));
        }
        let mut candidate = self.clone();
        candidate.approval_fingerprint = String::new();
        let recomputed = stable_fingerprint(&candidate);
        if recomputed != self.approval_fingerprint {
            return Err(QuarantineError::ApprovalConflict(
                "purge approval fingerprint does not match its contents".to_owned(),
            ));
        }
        Ok(())
    }

    /// Verify this approval still exactly describes the current manifest
    /// records for its operation ids.
    ///
    /// # Errors
    ///
    /// Returns [`QuarantineError::ApprovalConflict`] if any record is missing
    /// or any state/size/snapshot/fingerprint differs.
    pub fn verify_against(&self, records: &[OperationRecord]) -> Result<(), QuarantineError> {
        self.verify_integrity()?;
        let current = Self::from_records(records)?;
        if &current != self {
            return Err(QuarantineError::ApprovalConflict(
                "batch purge approval is stale: operation ids, count, sizes, snapshots or fingerprint changed; re-inspect and approve again"
                    .to_owned(),
            ));
        }
        Ok(())
    }
}

/// Build current batch approval for exact operation ids (read-only).
///
/// # Errors
///
/// Returns [`QuarantineError::ApprovalConflict`] if any id is missing or duplicated.
pub fn approve_purge(
    layout: &QuarantineLayout,
    operation_ids: &[String],
) -> Result<PurgeApproval, QuarantineError> {
    let manifest = Manifest::load(layout)?;
    let mut records = Vec::with_capacity(operation_ids.len());
    for id in operation_ids {
        let record = manifest.find(id).cloned().ok_or_else(|| {
            QuarantineError::ApprovalConflict(format!(
                "operation `{id}` is not in the holding manifest"
            ))
        })?;
        records.push(record);
    }
    PurgeApproval::from_records(&records)
}

/// Build the immutable snapshot of one operation record.
#[must_use]
pub fn snapshot_operation(operation: &OperationRecord) -> RecoverySnapshot {
    RecoverySnapshot {
        operation_id: operation.operation_id.clone(),
        candidate_id: operation.candidate_id.clone(),
        plan_id: operation.plan_id.clone(),
        plan_root: operation.plan_root.clone(),
        original_path: operation.original_path.clone(),
        payload_path: operation.payload_path.clone(),
        device: operation.device,
        inode: operation.inode,
        source_kind: operation.source_kind,
        expected_bytes: operation.expected_bytes,
        actual_bytes: operation.actual_bytes,
        actual_allocated_bytes: operation.actual_allocated_bytes,
        actual_files: operation.actual_files,
        actual_directories: operation.actual_directories,
        created_at_unix_ms: operation.created_at_unix_ms,
        updated_at_unix_ms: operation.updated_at_unix_ms,
        state: operation.state,
        message: operation.message.clone(),
        recovery_from: operation.recovery_from,
        purge_started: operation.purge_started,
        mount_id: operation.mount_id,
        birth_time_secs: operation.birth_time_secs,
        birth_time_nanos: operation.birth_time_nanos,
    }
}

fn unresolved_entry(
    operation: &OperationRecord,
    reason: String,
    known: String,
    unknown: String,
    potentially_recoverable: bool,
    explicit_reconciliation_available: bool,
) -> Unresolved {
    Unresolved {
        operation_id: operation.operation_id.clone(),
        state: operation.state,
        reason,
        known,
        unknown,
        potentially_recoverable,
        explicit_reconciliation_available,
        snapshot_fingerprint: snapshot_operation(operation).fingerprint(),
    }
}

/// Result of a recovery pass.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryReport {
    /// Whether the manifest was changed.
    pub changed: bool,
    /// Records that were reconciled.
    pub reconciled: Vec<Reconciliation>,
    /// Records that still need inspection.
    pub unresolved: Vec<Unresolved>,
    /// Payload directories with no manifest record.
    pub orphans: Vec<PathBuf>,
    /// Interrupted purge records whose payload was verified absent and
    /// whose manifest record was therefore removed.
    pub purged: Vec<String>,
}

/// Load the manifest.
///
/// # Errors
///
/// Returns [`QuarantineError`] when the manifest cannot be trusted.
pub fn load_manifest(layout: &QuarantineLayout) -> Result<Manifest, QuarantineError> {
    Manifest::load(layout)
}

/// List the manifest.
///
/// # Errors
///
/// Returns [`QuarantineError`] when the manifest cannot be trusted.
pub fn list(layout: &QuarantineLayout) -> Result<Manifest, QuarantineError> {
    Manifest::load(layout)
}

/// Inspect one operation.
///
/// # Errors
///
/// Returns [`QuarantineError::NotFound`] when the operation is absent, or a
/// manifest error.
pub fn inspect(
    layout: &QuarantineLayout,
    operation_id: &str,
) -> Result<OperationRecord, QuarantineError> {
    manifest_operation(layout, operation_id)
}

fn manifest_operation(
    layout: &QuarantineLayout,
    operation_id: &str,
) -> Result<OperationRecord, QuarantineError> {
    let manifest = Manifest::load(layout)?;
    manifest
        .find(operation_id)
        .cloned()
        .ok_or_else(|| QuarantineError::NotFound(operation_id.to_owned()))
}

/// Reserve manifest records for operations that are about to run.
///
/// All records are written in one atomic step. If the manifest cannot hold
/// them, no record is written and the caller must not move any payload.
///
/// # Errors
///
/// Returns [`QuarantineError::BudgetExceeded`] when capacity is insufficient,
/// or a manifest error.
pub fn reserve(
    layout: &QuarantineLayout,
    records: Vec<OperationRecord>,
) -> Result<(), QuarantineError> {
    let _lock = crate::quarantine::QuarantineLock::acquire(layout)?;
    let ids: Vec<String> = records
        .iter()
        .map(|record| record.operation_id.clone())
        .collect();
    match crate::quarantine::reservation::check_mutation(
        layout,
        crate::quarantine::ReservationType::Quarantine,
        &ids,
        None,
    )? {
        crate::quarantine::ReservationCheck::Unreserved => {}
        crate::quarantine::ReservationCheck::OwnedPending(reservation) => {
            return Err(QuarantineError::ReservationConflict(format!(
                "reservation {} already covers operation(s) {:?}; cannot create duplicate manifest records",
                reservation.reservation_id, reservation.operation_ids
            )));
        }
    }
    let mut manifest = Manifest::load(layout)?;
    for record in records {
        manifest.push(record)?;
    }
    manifest.save(layout, None)
}

/// Mark an operation quarantined and record its measured payload.
///
/// # Errors
///
/// Returns [`QuarantineError`] when the record is missing, not `prepared`, or
/// the manifest cannot be written.
pub fn mark_quarantined(
    layout: &QuarantineLayout,
    operation_id: &str,
    measured: Option<MeasuredPayload>,
    now_ms: u64,
) -> Result<(), QuarantineError> {
    let _lock = crate::quarantine::QuarantineLock::acquire(layout)?;
    let owned = match crate::quarantine::reservation::check_mutation(
        layout,
        crate::quarantine::ReservationType::Quarantine,
        &[operation_id.to_owned()],
        None,
    )? {
        crate::quarantine::ReservationCheck::Unreserved => None,
        crate::quarantine::ReservationCheck::OwnedPending(reservation) => Some(
            crate::quarantine::reservation::begin_owned_execution(layout, &reservation, now_ms)?,
        ),
    };
    let result = (|| -> Result<(), QuarantineError> {
        let mut manifest = Manifest::load(layout)?;
        {
            let operation = manifest
                .find_mut(operation_id)
                .ok_or_else(|| QuarantineError::NotFound(operation_id.to_owned()))?;
            if operation.state != OperationState::Prepared {
                return Err(QuarantineError::InvalidState {
                    id: operation_id.to_owned(),
                    state: operation.state.as_str(),
                    action: "quarantined",
                });
            }
            operation.state = OperationState::Quarantined;
            operation.updated_at_unix_ms = now_ms;
            operation.message = None;
            operation.recovery_from = None;
            if let Some(measured) = measured {
                operation.actual_bytes = Some(measured.apparent_bytes);
                operation.actual_allocated_bytes = measured.allocated_bytes;
                operation.actual_files = Some(measured.files);
                operation.actual_directories = Some(measured.directories);
            }
            let payload_path = layout.payload_path(operation_id);
            operation.mount_id = crate::platform::current().mount_id(&payload_path);
            let birth = crate::platform::current().birth_time(&payload_path);
            operation.birth_time_secs = birth.map(|(secs, _)| secs);
            operation.birth_time_nanos = birth.map(|(_, nanos)| nanos);
        }
        manifest.save(layout, Some(operation_id))
    })();
    if let Some(reservation) = owned {
        match &result {
            Ok(()) => {
                crate::quarantine::reservation::finish_owned_execution(
                    layout,
                    &reservation,
                    crate::quarantine::ReservationState::Completed,
                    None,
                    now_ms,
                )?;
            }
            Err(error) => {
                let _ = crate::quarantine::reservation::finish_owned_execution(
                    layout,
                    &reservation,
                    crate::quarantine::ReservationState::RecoveryRequired,
                    Some(&error.to_string()),
                    now_ms,
                );
            }
        }
    }
    result
}

/// Mark an operation failed without a payload.
///
/// # Errors
///
/// Returns [`QuarantineError`] when the record is missing or the manifest
/// cannot be written.
pub fn mark_failed(
    layout: &QuarantineLayout,
    operation_id: &str,
    message: &str,
    now_ms: u64,
) -> Result<(), QuarantineError> {
    let _lock = crate::quarantine::QuarantineLock::acquire(layout)?;
    transition(
        layout,
        operation_id,
        OperationState::Failed,
        message,
        now_ms,
    )
}

/// Mark an operation as requiring human inspection.
///
/// # Errors
///
/// Returns [`QuarantineError`] when the record is missing or the manifest
/// cannot be written.
pub fn mark_recovery_required(
    layout: &QuarantineLayout,
    operation_id: &str,
    message: &str,
    now_ms: u64,
) -> Result<(), QuarantineError> {
    let _lock = crate::quarantine::QuarantineLock::acquire(layout)?;
    transition(
        layout,
        operation_id,
        OperationState::RecoveryRequired,
        message,
        now_ms,
    )
}

fn transition(
    layout: &QuarantineLayout,
    operation_id: &str,
    state: OperationState,
    message: &str,
    now_ms: u64,
) -> Result<(), QuarantineError> {
    let _ = crate::quarantine::reservation::check_mutation(
        layout,
        crate::quarantine::ReservationType::Quarantine,
        &[operation_id.to_owned()],
        None,
    )?;
    let mut manifest = Manifest::load(layout)?;
    {
        let operation = manifest
            .find_mut(operation_id)
            .ok_or_else(|| QuarantineError::NotFound(operation_id.to_owned()))?;
        if state == OperationState::Failed && operation.state == OperationState::Quarantined {
            return Err(QuarantineError::InvalidState {
                id: operation_id.to_owned(),
                state: operation.state.as_str(),
                action: "failed",
            });
        }
        if state == OperationState::RecoveryRequired {
            if operation.recovery_from.is_none() {
                operation.recovery_from = Some(operation.state);
            }
        } else {
            operation.recovery_from = None;
            operation.purge_started = false;
        }
        operation.state = state;
        operation.updated_at_unix_ms = now_ms;
        operation.message = Some(bounded(message, 240));
    }
    manifest.save(layout, Some(operation_id))
}

/// Restore a quarantined payload to its original path.
///
/// Never overwrites: an occupied destination is a conflict and the payload is
/// left untouched.
///
/// # Errors
///
/// Returns [`QuarantineError`] for unknown ids, invalid states, conflicts,
/// inconsistent payloads and I/O failures.
pub fn restore(
    layout: &QuarantineLayout,
    operation_id: &str,
    now_ms: u64,
) -> Result<RestoreOutcome, QuarantineError> {
    restore_inner(layout, operation_id, now_ms, &NoopTransactionObserver)
}

#[allow(clippy::too_many_lines)]
fn restore_inner(
    layout: &QuarantineLayout,
    operation_id: &str,
    now_ms: u64,
    observer: &dyn TransactionObserver,
) -> Result<RestoreOutcome, QuarantineError> {
    let _lock = crate::quarantine::QuarantineLock::acquire(layout)?;
    let owned = match crate::quarantine::reservation::check_mutation(
        layout,
        crate::quarantine::ReservationType::Restore,
        &[operation_id.to_owned()],
        None,
    )? {
        crate::quarantine::ReservationCheck::Unreserved => None,
        crate::quarantine::ReservationCheck::OwnedPending(reservation) => Some(
            crate::quarantine::reservation::begin_owned_execution(layout, &reservation, now_ms)?,
        ),
    };
    let result = restore_inner_locked(layout, operation_id, now_ms, observer);
    if let Some(reservation) = owned {
        match &result {
            Ok(_) => {
                let _ = crate::quarantine::reservation::finish_owned_execution(
                    layout,
                    &reservation,
                    crate::quarantine::ReservationState::Completed,
                    None,
                    now_ms,
                );
            }
            Err(QuarantineError::Conflict { .. }) => {
                let _ = crate::quarantine::reservation::finish_owned_execution(
                    layout,
                    &reservation,
                    crate::quarantine::ReservationState::Conflict,
                    Some("restore conflict before payload mutation"),
                    now_ms,
                );
            }
            Err(error) => {
                let _ = crate::quarantine::reservation::finish_owned_execution(
                    layout,
                    &reservation,
                    crate::quarantine::ReservationState::RecoveryRequired,
                    Some(&error.to_string()),
                    now_ms,
                );
            }
        }
    }
    result
}

#[allow(clippy::too_many_lines)]
fn restore_inner_locked(
    layout: &QuarantineLayout,
    operation_id: &str,
    now_ms: u64,
    observer: &dyn TransactionObserver,
) -> Result<RestoreOutcome, QuarantineError> {
    use crate::platform::anchored::DirFd;
    use crate::platform::split_beneath;

    let mut manifest = Manifest::load(layout)?;
    let operation = manifest
        .find(operation_id)
        .cloned()
        .ok_or_else(|| QuarantineError::NotFound(operation_id.to_owned()))?;

    if operation.state != OperationState::Quarantined {
        return Err(QuarantineError::InvalidState {
            id: operation_id.to_owned(),
            state: operation.state.as_str(),
            action: "restored",
        });
    }

    let Some(plan_root) = operation.plan_root.as_deref() else {
        return Err(QuarantineError::Unsupported(
            "operation was recorded before anchored restore; inspect it manually".to_owned(),
        ));
    };
    let plan_root = Path::new(plan_root);

    let payload_root_fd = DirFd::open_root(&layout.payload_root)
        .map_err(|source| QuarantineError::io(&layout.payload_root, source))?;
    let operation_dir =
        DirFd::open_beneath(&payload_root_fd, Path::new(operation_id)).map_err(|source| {
            if source.kind() == std::io::ErrorKind::NotFound {
                QuarantineError::RecoveryRequired {
                    id: operation_id.to_owned(),
                    reason: "the payload is missing".to_owned(),
                }
            } else {
                QuarantineError::io(layout.operation_dir(operation_id), source)
            }
        })?;

    let payload = operation_dir
        .stat(std::ffi::OsStr::new("item"))
        .map_err(|source| {
            if source.kind() == std::io::ErrorKind::NotFound {
                QuarantineError::RecoveryRequired {
                    id: operation_id.to_owned(),
                    reason: "the payload is missing".to_owned(),
                }
            } else {
                QuarantineError::io(layout.payload_path(operation_id), source)
            }
        })?;

    if payload.is_symlink() {
        return Err(QuarantineError::RecoveryRequired {
            id: operation_id.to_owned(),
            reason: "the payload is a symlink".to_owned(),
        });
    }
    if kind_of_stat(&payload) != Some(operation.source_kind) {
        return Err(QuarantineError::RecoveryRequired {
            id: operation_id.to_owned(),
            reason: "the payload type no longer matches the manifest".to_owned(),
        });
    }
    if payload.device != operation.device || payload.inode != operation.inode {
        return Err(QuarantineError::RecoveryRequired {
            id: operation_id.to_owned(),
            reason: "the payload inode no longer matches the manifest".to_owned(),
        });
    }
    #[cfg(target_os = "linux")]
    if let Some(reason) =
        anchored_extra_identity_mismatch(&operation_dir, std::ffi::OsStr::new("item"), &operation)
            .map_err(|reason| QuarantineError::RecoveryRequired {
            id: operation_id.to_owned(),
            reason,
        })?
    {
        return Err(QuarantineError::RecoveryRequired {
            id: operation_id.to_owned(),
            reason,
        });
    }

    let root_fd =
        DirFd::open_root(plan_root).map_err(|source| QuarantineError::io(plan_root, source))?;
    let (parent_relative, name) =
        split_beneath(plan_root, &operation.original_path).map_err(|error| {
            QuarantineError::Conflict {
                path: operation.original_path.clone(),
                reason: format!("the original path is not beneath its approved root: {error}"),
            }
        })?;
    let destination_parent =
        DirFd::open_beneath(&root_fd, &parent_relative.0).map_err(|source| {
            QuarantineError::Conflict {
                path: operation.original_path.clone(),
                reason: format!("the original parent is unavailable: {source}"),
            }
        })?;
    let parent_stat = destination_parent
        .fstat()
        .map_err(|source| QuarantineError::io(operation.original_path.clone(), source))?;
    let root_stat = root_fd
        .fstat()
        .map_err(|source| QuarantineError::io(plan_root, source))?;
    if parent_stat.device != payload.device {
        return Err(QuarantineError::Conflict {
            path: operation.original_path.clone(),
            reason: "the original path is on a different filesystem than the payload".to_owned(),
        });
    }
    if destination_parent
        .stat_optional(&name)
        .map_err(|source| QuarantineError::io(operation.original_path.clone(), source))?
        .is_some()
    {
        return Err(QuarantineError::Conflict {
            path: operation.original_path.clone(),
            reason: "the original path is occupied; it is never overwritten".to_owned(),
        });
    }

    observer
        .checkpoint(Checkpoint::BeforeRename)
        .map_err(QuarantineError::Aborted)?;

    operation_dir
        .rename_into(std::ffi::OsStr::new("item"), &destination_parent, &name)
        .map_err(|source| QuarantineError::io(operation.original_path.clone(), source))?;

    observer
        .checkpoint(Checkpoint::AfterRename)
        .map_err(QuarantineError::Aborted)?;

    // The rename used anchored descriptors. Verify the descriptors are still
    // reachable from their recorded paths before claiming success: if the root
    // or destination parent was renamed/replaced, the payload may be in a
    // detached directory. Return it to quarantine rather than report success.
    let destination_still_reachable = path_is_directory_with_identity(plan_root, &root_stat)
        && DirFd::open_beneath(&root_fd, &parent_relative.0)
            .and_then(|parent| parent.fstat())
            .is_ok_and(|stat| stat.device == parent_stat.device && stat.inode == parent_stat.inode);
    if !destination_still_reachable {
        let reason = "restore destination parent changed during the operation";
        let rollback =
            destination_parent.rename_into(&name, &operation_dir, std::ffi::OsStr::new("item"));
        let _synced = sync_pair(&destination_parent, &operation_dir);
        return Err(match rollback {
            Ok(()) => QuarantineError::RecoveryRequired {
                id: operation_id.to_owned(),
                reason: format!("{reason}; payload returned to quarantine"),
            },
            Err(source) => QuarantineError::RecoveryRequired {
                id: operation_id.to_owned(),
                reason: format!(
                    "{reason}; payload rollback also failed ({source}); inspect the original path"
                ),
            },
        });
    }

    if let Err(source) = sync_pair(&destination_parent, &operation_dir) {
        return Err(QuarantineError::Io {
            path: operation.original_path.clone(),
            source,
        });
    }

    observer
        .checkpoint(Checkpoint::AfterSync)
        .map_err(QuarantineError::Aborted)?;

    let restored = destination_parent
        .stat(&name)
        .map_err(|source| QuarantineError::io(operation.original_path.clone(), source))?;
    if restored.device != operation.device || restored.inode != operation.inode {
        return Err(QuarantineError::RecoveryRequired {
            id: operation_id.to_owned(),
            reason: "the restored object does not match the recorded identity".to_owned(),
        });
    }

    observer
        .checkpoint(Checkpoint::BeforeMark)
        .map_err(QuarantineError::Aborted)?;

    if let Some(entry) = manifest.find_mut(operation_id) {
        entry.state = OperationState::Restored;
        entry.updated_at_unix_ms = now_ms;
        entry.message = None;
        entry.recovery_from = None;
    }
    manifest.save(layout, Some(operation_id))?;

    observer
        .checkpoint(Checkpoint::AfterMark)
        .map_err(QuarantineError::Aborted)?;

    // The operation directory is now empty; removal is cosmetic and failure
    // is not an error.
    let _removed = payload_root_fd.remove_empty_dir(std::ffi::OsStr::new(operation_id));
    let _synced = payload_root_fd.sync();

    Ok(RestoreOutcome {
        operation_id: operation_id.to_owned(),
        restored_path: operation.original_path,
        apparent_bytes: operation.actual_bytes,
        allocated_bytes: operation.actual_allocated_bytes,
    })
}

fn path_is_directory_with_identity(path: &Path, expected: &FileStat) -> bool {
    let Ok(metadata) = std::fs::symlink_metadata(path) else {
        return false;
    };
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return false;
    }
    crate::platform::file_identity(&metadata).is_some_and(|identity| {
        identity.device == expected.device && identity.inode == expected.inode
    })
}

fn sync_pair(first: &DirFd, second: &DirFd) -> std::io::Result<()> {
    first.sync()?;
    second.sync()
}

fn kind_of_stat(stat: &FileStat) -> Option<SourceKind> {
    if stat.is_dir() {
        Some(SourceKind::Directory)
    } else if stat.is_file() {
        Some(SourceKind::File)
    } else {
        None
    }
}

/// One selected item that could not be permanently removed, with why.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct PurgeFailure {
    /// Operation id.
    pub operation_id: String,
    /// Plain-language reason.
    pub reason: String,
    /// Whether recursive deletion started and may have removed part of
    /// the payload before failing.
    #[serde(default)]
    pub partial: bool,
    /// Whether some payload bytes still exist at the layout path or in the
    /// operation directory.
    #[serde(default)]
    pub payload_remains: bool,
    /// Apparent payload bytes still stored after the failure, when they
    /// could be measured. `None` means not measured or not applicable.
    #[serde(default)]
    pub remaining_bytes: Option<u64>,
    /// Apparent payload bytes deleted before this item's failure stopped.
    /// Zero when nothing was deleted or the remaining size is unknown.
    #[serde(default)]
    pub deleted_bytes: u64,
}

/// A payload whose stored size changed while it was held, but whose
/// filesystem identity (device + inode) still matches its record.
///
/// Applications can keep writing through already-open descriptors after
/// a directory is moved, so the snapshot size taken at quarantine time
/// can differ later even though the exact same object is stored. The
/// mismatch is reported instead of silently ignored; replacement of the
/// object (different identity) is still refused.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct PurgeReconciliation {
    /// Operation id.
    pub operation_id: String,
    /// Bytes recorded when the item was quarantined.
    pub recorded_bytes: u64,
    /// Bytes measured immediately before deletion.
    pub measured_bytes: u64,
}

/// Result of permanently removing quarantined payloads.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct PurgeOutcome {
    /// Operation ids whose payload was removed and metadata reconciled.
    pub removed: Vec<String>,
    /// Apparent bytes of the removed payloads.
    pub removed_bytes: u64,
    /// Available bytes before deletion, when measurable.
    pub free_before: Option<u64>,
    /// Available bytes after deletion, when measurable.
    pub free_after: Option<u64>,
    /// Selected items that were refused and left untouched.
    #[serde(default)]
    pub failures: Vec<PurgeFailure>,
    /// Removed items whose snapshot size differed from the live payload
    /// while the stored object identity still matched.
    #[serde(default)]
    pub reconciled: Vec<PurgeReconciliation>,
    /// Processes observed with open files inside removed payloads at
    /// validation time (Linux; informational, never used to kill anything).
    #[serde(default)]
    pub active_writers: Vec<u32>,
    /// Whether some processes could not be inspected, so writer state is
    /// uncertain.
    #[serde(default)]
    pub writer_detection_incomplete: bool,
}

impl PurgeOutcome {
    /// Measured free-space delta.
    #[must_use]
    pub fn free_delta(&self) -> Option<i64> {
        let before = i64::try_from(self.free_before?).ok()?;
        let after = i64::try_from(self.free_after?).ok()?;
        Some(after - before)
    }

    /// Apparent bytes measured as still stored in failed items after the
    /// attempt (sum of known measurements).
    #[must_use]
    pub fn retained_bytes(&self) -> u64 {
        self.failures
            .iter()
            .filter_map(|failure| failure.remaining_bytes)
            .fold(0_u64, u64::saturating_add)
    }

    /// Apparent bytes deleted from failed items whose payload still
    /// partially remains.
    #[must_use]
    pub fn partially_deleted_bytes(&self) -> u64 {
        self.failures
            .iter()
            .filter(|failure| failure.payload_remains)
            .map(|failure| failure.deleted_bytes)
            .fold(0_u64, u64::saturating_add)
    }

    /// Apparent bytes deleted from failed items whose payload is absent but
    /// whose manifest record could not be finalized.
    #[must_use]
    pub fn unreconciled_deleted_bytes(&self) -> u64 {
        self.failures
            .iter()
            .filter(|failure| !failure.payload_remains)
            .map(|failure| failure.deleted_bytes)
            .fold(0_u64, u64::saturating_add)
    }

    /// Total apparent bytes physically deleted across successful and failed
    /// items (fully removed, partially removed, or removed without manifest
    /// finalization).
    #[must_use]
    pub fn total_deleted_bytes(&self) -> u64 {
        self.removed_bytes
            .saturating_add(self.partially_deleted_bytes())
            .saturating_add(self.unreconciled_deleted_bytes())
    }
}

#[cfg(test)]
thread_local! {
    static PURGE_SAVE_ATTEMPT: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static PURGE_SAVE_FAIL_AT: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };
}

/// Save the manifest during purge, with a deterministic test-only failure
/// injection point on the Nth save call of the current thread.
fn save_purge_manifest(
    manifest: &mut Manifest,
    layout: &QuarantineLayout,
    keep: Option<&str>,
) -> Result<(), QuarantineError> {
    #[cfg(test)]
    {
        let attempt = PURGE_SAVE_ATTEMPT.with(|cell| {
            let next = cell.get().saturating_add(1);
            cell.set(next);
            next
        });
        let should_fail = PURGE_SAVE_FAIL_AT.with(|cell| cell.get() == Some(attempt));
        if should_fail {
            return Err(QuarantineError::Io {
                path: layout.manifest_path.clone(),
                source: std::io::Error::other("injected manifest write failure"),
            });
        }
    }
    manifest.save(layout, keep)
}

#[cfg(test)]
fn with_purge_save_failure_at(attempt: Option<usize>, body: impl FnOnce()) {
    PURGE_SAVE_ATTEMPT.with(|cell| cell.set(0));
    PURGE_SAVE_FAIL_AT.with(|cell| cell.set(attempt));
    body();
    PURGE_SAVE_ATTEMPT.with(|cell| cell.set(0));
    PURGE_SAVE_FAIL_AT.with(|cell| cell.set(None));
}

/// Permanently remove exactly the operations in an immutable batch approval.
///
/// Revalidates the approval's internal fingerprint/count/size/snapshots and
/// matches it against the current manifest immediately under the mutation
/// lock before any deletion. Any change aborts the entire request safely.
///
/// # Errors
///
/// Returns [`QuarantineError::ApprovalConflict`] for empty/stale/mismatched
/// approval, [`QuarantineError::Busy`]/[`QuarantineError::LockError`] for lock
/// failures, or manifest/I/O errors.
pub fn purge_approved(
    layout: &QuarantineLayout,
    approval: &PurgeApproval,
) -> Result<PurgeOutcome, QuarantineError> {
    let _lock = crate::quarantine::QuarantineLock::acquire(layout)?;
    approval.verify_integrity()?;
    let manifest = Manifest::load(layout)?;
    let mut current_records = Vec::with_capacity(approval.operation_ids.len());
    for id in &approval.operation_ids {
        let record = manifest.find(id).cloned().ok_or_else(|| {
            QuarantineError::ApprovalConflict(format!(
                "approved operation `{id}` is no longer in the holding manifest; nothing was deleted"
            ))
        })?;
        current_records.push(record);
    }
    approval.verify_against(&current_records)?;
    #[cfg(test)]
    crate::quarantine::reservation::test_failpoint("after_purge_approval_validation");
    let owned = match crate::quarantine::reservation::check_mutation(
        layout,
        crate::quarantine::ReservationType::Purge,
        &approval.operation_ids,
        Some(&approval.approval_fingerprint),
    )? {
        crate::quarantine::ReservationCheck::Unreserved => None,
        crate::quarantine::ReservationCheck::OwnedPending(reservation) => {
            Some(crate::quarantine::reservation::begin_owned_execution(
                layout,
                &reservation,
                crate::time::now_unix_millis(),
            )?)
        }
    };
    #[cfg(test)]
    crate::quarantine::reservation::test_failpoint("after_execution_start");
    let result = purge_impl(layout, &approval.operation_ids, &approval.operation_ids);
    #[cfg(test)]
    crate::quarantine::reservation::test_failpoint("after_manifest_before_reservation_complete");
    if let Some(reservation) = owned {
        let now = crate::time::now_unix_millis();
        match &result {
            Ok(outcome)
                if outcome.failures.is_empty()
                    && outcome.removed.len() == approval.operation_ids.len() =>
            {
                crate::quarantine::reservation::finish_owned_execution(
                    layout,
                    &reservation,
                    crate::quarantine::ReservationState::Completed,
                    None,
                    now,
                )?;
            }
            Ok(outcome) => {
                let reason = format!(
                    "purge partial/refused: removed={} failures={}",
                    outcome.removed.len(),
                    outcome.failures.len()
                );
                crate::quarantine::reservation::finish_owned_execution(
                    layout,
                    &reservation,
                    crate::quarantine::ReservationState::RecoveryRequired,
                    Some(&reason),
                    now,
                )?;
            }
            Err(error) => {
                crate::quarantine::reservation::finish_owned_execution(
                    layout,
                    &reservation,
                    crate::quarantine::ReservationState::RecoveryRequired,
                    Some(&error.to_string()),
                    now,
                )?;
            }
        }
    }
    result
}

/// Permanently remove selected quarantined payloads.
///
/// The approved list must exactly match the requested list. Each selected
/// item is validated and removed independently: an item in the wrong
/// state, missing, modified or unreadable is reported in
/// [`PurgeOutcome::failures`] and left completely untouched (payload and
/// manifest record), while other valid selected items still proceed.
/// Metadata for an item is deleted only after its payload is gone.
///
/// # Errors
///
/// Returns [`QuarantineError`] for approval mismatches, duplicate or empty
/// selections, a corrupt manifest, or when the manifest cannot be saved.
#[allow(clippy::too_many_lines)] // one ordered destructive sequence
pub fn purge(
    layout: &QuarantineLayout,
    operation_ids: &[String],
    approved: &[String],
) -> Result<PurgeOutcome, QuarantineError> {
    let _lock = crate::quarantine::QuarantineLock::acquire(layout)?;
    if let Some(reservation) =
        crate::quarantine::reservation::any_active_for(layout, operation_ids)?
    {
        return Err(QuarantineError::ReservationConflict(format!(
            "operation(s) are covered by active reservation {} (state {}); use reservation-owned purge approval",
            reservation.reservation_id,
            reservation.state.as_str()
        )));
    }
    purge_impl(layout, operation_ids, approved)
}

#[allow(clippy::too_many_lines)]
fn purge_impl(
    layout: &QuarantineLayout,
    operation_ids: &[String],
    approved: &[String],
) -> Result<PurgeOutcome, QuarantineError> {
    if operation_ids.is_empty() {
        return Err(QuarantineError::Rejected(
            "at least one held item must be selected".to_owned(),
        ));
    }
    let mut ids = operation_ids.to_vec();
    ids.sort();
    ids.dedup();
    if ids.len() != operation_ids.len() {
        return Err(QuarantineError::Rejected(
            "duplicate held item ids are not allowed".to_owned(),
        ));
    }
    let mut approved = approved.to_vec();
    approved.sort();
    if approved != ids {
        return Err(QuarantineError::Rejected(
            "explicit approval does not exactly match the selected held items".to_owned(),
        ));
    }
    let mut manifest = Manifest::load(layout)?;
    let free_before = crate::platform::current().available_bytes(&layout.payload_root);
    #[cfg(target_os = "linux")]
    let (open_targets, writer_detection_incomplete) = collect_open_targets();
    #[cfg(not(target_os = "linux"))]
    let (open_targets, writer_detection_incomplete): (Vec<(u32, PathBuf)>, bool) =
        (Vec::new(), true);
    let mut active_writers: std::collections::BTreeSet<u32> = std::collections::BTreeSet::new();
    let mut removed: Vec<String> = Vec::new();
    let mut removed_bytes = 0_u64;
    let mut failures: Vec<PurgeFailure> = Vec::new();
    let mut reconciled: Vec<PurgeReconciliation> = Vec::new();
    for (position, id) in ids.iter().enumerate() {
        let Some(operation) = manifest.find(id).cloned() else {
            failures.push(PurgeFailure {
                operation_id: id.clone(),
                reason: "no longer in the holding manifest".to_owned(),
                partial: false,
                remaining_bytes: None,
                deleted_bytes: 0,
                payload_remains: false,
            });
            continue;
        };
        if operation.state != OperationState::Quarantined {
            failures.push(PurgeFailure {
                operation_id: id.clone(),
                reason: format!("record is {}, not held", operation.state.as_str()),
                partial: false,
                remaining_bytes: None,
                deleted_bytes: 0,
                payload_remains: true,
            });
            continue;
        }
        let expected_payload = layout.payload_path(id);
        if operation.payload_path != expected_payload {
            failures.push(PurgeFailure {
                operation_id: id.clone(),
                reason: "recorded payload path does not match the holding area".to_owned(),
                partial: false,
                remaining_bytes: None,
                deleted_bytes: 0,
                payload_remains: false,
            });
            continue;
        }
        let metadata = match std::fs::symlink_metadata(&expected_payload) {
            Ok(metadata) => metadata,
            Err(source) => {
                failures.push(PurgeFailure {
                    operation_id: id.clone(),
                    reason: format!("payload is missing or unreadable: {source}"),
                    partial: false,
                    remaining_bytes: None,
                    deleted_bytes: 0,
                    payload_remains: false,
                });
                continue;
            }
        };
        if metadata.file_type().is_symlink() {
            failures.push(PurgeFailure {
                operation_id: id.clone(),
                reason: "payload is a symlink".to_owned(),
                partial: false,
                remaining_bytes: None,
                deleted_bytes: 0,
                payload_remains: true,
            });
            continue;
        }
        let kind_ok = match operation.source_kind {
            crate::quarantine::manifest::SourceKind::Directory => metadata.is_dir(),
            crate::quarantine::manifest::SourceKind::File => metadata.is_file(),
        };
        if !kind_ok {
            failures.push(PurgeFailure {
                operation_id: id.clone(),
                reason: "payload type no longer matches the record".to_owned(),
                partial: false,
                remaining_bytes: None,
                deleted_bytes: 0,
                payload_remains: true,
            });
            continue;
        }
        // Identity is the safety gate for permanent removal: the stored
        // object must be the exact one that was moved into quarantine.
        // (A size snapshot alone is not identity: a running application
        // can keep writing through open descriptors after the move.)
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            if metadata.dev() != operation.device || metadata.ino() != operation.inode {
                failures.push(PurgeFailure {
                    operation_id: id.clone(),
                    reason: "stored object identity no longer matches the record".to_owned(),
                    partial: false,
                    remaining_bytes: None,
                    deleted_bytes: 0,
                    payload_remains: true,
                });
                continue;
            }
        }
        if let Some(reason) = extra_identity_mismatch(&operation, &expected_payload) {
            failures.push(PurgeFailure {
                operation_id: id.clone(),
                reason,
                partial: false,
                payload_remains: true,
                remaining_bytes: None,
                deleted_bytes: 0,
            });
            continue;
        }
        let pre_measured = match measure_payload(&expected_payload, id) {
            Ok(measured) => measured,
            Err(error) => {
                failures.push(PurgeFailure {
                    operation_id: id.clone(),
                    reason: error.to_string(),
                    partial: false,
                    remaining_bytes: None,
                    deleted_bytes: 0,
                    payload_remains: true,
                });
                continue;
            }
        };
        let recorded = operation.actual_bytes.unwrap_or(operation.expected_bytes);
        // Writers are informational: the user approved removal of this
        // quarantined object. Record them so the outcome is honest.
        for (pid, target) in &open_targets {
            if target.starts_with(&expected_payload) {
                active_writers.insert(*pid);
            }
        }
        // Persist an intent state before touching the payload. If this
        // fails, nothing is deleted and the record stays `quarantined`.
        let original = operation.clone();
        if let Some(record) = manifest
            .operations
            .iter_mut()
            .find(|record| record.operation_id == *id)
        {
            record.state = OperationState::RecoveryRequired;
            record.recovery_from = Some(OperationState::Quarantined);
            record.purge_started = true;
            record.message = Some("permanent removal in progress".to_owned());
        }
        if let Err(error) = save_purge_manifest(&mut manifest, layout, None) {
            if let Some(record) = manifest
                .operations
                .iter_mut()
                .find(|record| record.operation_id == *id)
            {
                *record = original;
            }
            failures.push(PurgeFailure {
                operation_id: id.clone(),
                reason: format!("could not record removal intent; nothing was deleted: {error}"),
                partial: false,
                remaining_bytes: None,
                deleted_bytes: 0,
                payload_remains: true,
            });
            continue;
        }
        let deletion_result =
            delete_payload(layout, id, &operation, &expected_payload, pre_measured);
        let deleted_measured = match deletion_result {
            Ok(measured) => measured,
            Err(failure) => {
                let payload_remains =
                    operation_has_payload_or_entries(layout, id, &expected_payload);
                let remaining_bytes = if payload_remains {
                    measure_payload(&expected_payload, id).ok()
                } else {
                    Some(0)
                };
                let deleted_bytes =
                    remaining_bytes.map_or(0, |remaining| pre_measured.saturating_sub(remaining));
                let mut reason = failure.reason.clone();
                if failure.partial {
                    // Keep the recovery-required record so the partial state
                    // is visible and recoverable; never restore a
                    // "quarantined" claim over a partially deleted tree.
                    if let Some(record) = manifest
                        .operations
                        .iter_mut()
                        .find(|record| record.operation_id == *id)
                    {
                        record.state = OperationState::RecoveryRequired;
                        record.message = Some(failure.reason.clone());
                    }
                } else if let Some(record) = manifest
                    .operations
                    .iter_mut()
                    .find(|record| record.operation_id == *id)
                {
                    // Nothing was deleted: restore the exact original record.
                    *record = original;
                }
                if let Err(error) = save_purge_manifest(&mut manifest, layout, None) {
                    reason = if failure.partial {
                        format!("{reason}; the recovery record could not be updated: {error}")
                    } else {
                        format!(
                            "nothing was deleted, but the holding record could not be restored \
                             and needs recovery inspection: {error}"
                        )
                    };
                }
                failures.push(PurgeFailure {
                    operation_id: id.clone(),
                    reason,
                    partial: failure.partial,
                    payload_remains,
                    remaining_bytes,
                    deleted_bytes,
                });
                continue;
            }
        };
        #[cfg(test)]
        crate::quarantine::reservation::test_failpoint("after_payload_before_manifest");
        manifest
            .operations
            .retain(|record| record.operation_id != *id);
        if let Err(error) = save_purge_manifest(&mut manifest, layout, None) {
            // The payload is gone but the holding list could not be
            // updated. Never report this as a clean success.
            failures.push(PurgeFailure {
                operation_id: id.clone(),
                reason: format!(
                    "payload was deleted but the holding list could not be updated: {error}"
                ),
                partial: true,
                payload_remains: false,
                remaining_bytes: Some(0),
                deleted_bytes: deleted_measured,
            });
            for pending in &ids[position.saturating_add(1)..] {
                failures.push(PurgeFailure {
                    operation_id: pending.clone(),
                    reason: "not attempted because the holding list could not be updated after another removal".to_owned(),
                    partial: false,
                    payload_remains: true,
                    remaining_bytes: None,
                    deleted_bytes: 0,
                });
            }
            break;
        }
        if recorded > 0 && deleted_measured != recorded {
            // Same verified object, different snapshot size: report it
            // only once the object is actually gone, using live bytes for
            // accounting.
            reconciled.push(PurgeReconciliation {
                operation_id: id.clone(),
                recorded_bytes: recorded,
                measured_bytes: deleted_measured,
            });
        }
        removed.push(id.clone());
        removed_bytes = removed_bytes.saturating_add(deleted_measured);
    }
    let free_after = crate::platform::current().available_bytes(&layout.payload_root);
    Ok(PurgeOutcome {
        removed,
        removed_bytes,
        free_before,
        free_after,
        failures,
        reconciled,
        active_writers: active_writers.into_iter().collect(),
        writer_detection_incomplete,
    })
}

/// Why a payload could not be fully deleted, and whether deletion had
/// already started (so the tree may be partially removed).
#[derive(Debug)]
struct DeleteFailure {
    reason: String,
    partial: bool,
}

/// Delete one validated payload, bound to the verified object.
///
/// Linux: the holding area and operation directory are opened once as
/// descriptors; the payload is `fstatat`-validated through them, renamed
/// to a unique name inside the pinned directory, revalidated after the
/// rename, and only then removed with fd-relative syscalls. Replacing the
/// payload or its parent path cannot redirect the deletion.
///
/// Other platforms: the same identity check is performed on the path and
/// the payload is removed by path (no descriptor helpers exist there).
#[cfg(target_os = "linux")]
#[allow(clippy::too_many_lines)] // one ordered destructive sequence
fn delete_payload(
    layout: &QuarantineLayout,
    id: &str,
    operation: &OperationRecord,
    expected_payload: &Path,
    _pre_measured: u64,
) -> Result<u64, DeleteFailure> {
    use crate::platform::anchored::DirFd;
    let not_started = |reason: String| DeleteFailure {
        reason,
        partial: false,
    };
    let root = DirFd::open_root(&layout.payload_root)
        .map_err(|error| not_started(format!("cannot anchor the holding area: {error}")))?;
    let dir = DirFd::open_beneath(&root, Path::new(id))
        .map_err(|error| not_started(format!("cannot anchor the stored item: {error}")))?;
    let item = OsStr::new("item");
    let stat = dir
        .stat(item)
        .map_err(|error| not_started(format!("cannot inspect the stored item: {error}")))?;
    if stat.device != operation.device || stat.inode != operation.inode {
        return Err(not_started(
            "stored object identity changed before deletion".to_owned(),
        ));
    }
    let kind_ok = match operation.source_kind {
        crate::quarantine::manifest::SourceKind::Directory => stat.is_dir(),
        crate::quarantine::manifest::SourceKind::File => stat.is_file(),
    };
    if !kind_ok {
        return Err(not_started(
            "stored object type changed before deletion".to_owned(),
        ));
    }
    let temporary = format!(".purging-{id}-{}", crate::time::now_unix_millis());
    let temp = OsStr::new(&temporary);
    dir.rename_into(item, &dir, temp)
        .map_err(|error| not_started(format!("cannot pin the stored item: {error}")))?;
    // Deletion has started from here on: any failure is partial unless the
    // tree is verified absent.
    let moved = match dir.stat(temp) {
        Ok(moved) => moved,
        Err(error) => {
            let _ = dir.rename_into(temp, &dir, item);
            return Err(DeleteFailure {
                reason: format!("cannot verify the stored item: {error}"),
                partial: true,
            });
        }
    };
    if moved.device != operation.device || moved.inode != operation.inode {
        let _ = dir.rename_into(temp, &dir, item);
        return Err(DeleteFailure {
            reason: "stored object identity changed during removal".to_owned(),
            partial: false,
        });
    }
    match anchored_extra_identity_mismatch(&dir, temp, operation) {
        Ok(None) => {}
        Ok(Some(reason)) | Err(reason) => {
            let _ = dir.rename_into(temp, &dir, item);
            return Err(DeleteFailure {
                reason,
                partial: false,
            });
        }
    }
    let measured = match measure_entry_anchored(
        &dir,
        temp,
        expected_payload,
        Path::new(""),
        id,
        &mut std::collections::HashSet::new(),
    ) {
        Ok(measured) => measured,
        Err(error) => {
            let _ = dir.rename_into(temp, &dir, item);
            return Err(DeleteFailure {
                reason: format!("cannot measure the stored item before deletion: {error}"),
                partial: false,
            });
        }
    };
    if let Err(error) = dir.remove_entry_tree(temp) {
        // Put what remains back under the layout name so recovery can see
        // it; report partial deletion honestly either way.
        let restored = dir.rename_into(temp, &dir, item).is_ok();
        return Err(DeleteFailure {
            reason: if restored {
                format!("partial deletion: {error}")
            } else {
                format!("partial deletion (payload could not be renamed back): {error}")
            },
            partial: true,
        });
    }
    // Verify the entry is gone before the caller records success.
    let item_absent = matches!(dir.stat_optional(item), Ok(None));
    let temp_absent = matches!(dir.stat_optional(temp), Ok(None));
    if !(item_absent && temp_absent) {
        return Err(DeleteFailure {
            reason: "payload still exists after deletion".to_owned(),
            partial: true,
        });
    }
    // The operation directory is now empty; removal is cosmetic and failure
    // is not an error (recovery reports any leftover directory as orphan).
    let _removed = root.remove_empty_dir(OsStr::new(id));
    Ok(measured)
}

#[cfg(not(target_os = "linux"))]
fn delete_payload(
    _layout: &QuarantineLayout,
    _id: &str,
    operation: &OperationRecord,
    expected_payload: &Path,
    pre_measured: u64,
) -> Result<u64, DeleteFailure> {
    let not_started = |reason: String| DeleteFailure {
        reason,
        partial: false,
    };
    let metadata = std::fs::symlink_metadata(expected_payload)
        .map_err(|error| not_started(format!("cannot inspect the stored item: {error}")))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if metadata.dev() != operation.device || metadata.ino() != operation.inode {
            return Err(not_started(
                "stored object identity changed before deletion".to_owned(),
            ));
        }
    }
    if let Some(reason) = extra_identity_mismatch(operation, expected_payload) {
        return Err(not_started(reason));
    }
    let deletion = if metadata.is_dir() {
        std::fs::remove_dir_all(expected_payload)
    } else {
        std::fs::remove_file(expected_payload)
    };
    deletion.map_err(|error| DeleteFailure {
        reason: format!("partial deletion: {error}"),
        partial: true,
    })?;
    Ok(pre_measured)
}

/// Open files of running processes, read-only, for informational writer
/// detection. Returns `(pid, path)` and whether any same-user process
/// could not be inspected.
#[cfg(target_os = "linux")]
fn collect_open_targets() -> (Vec<(u32, PathBuf)>, bool) {
    use std::os::unix::fs::MetadataExt as _;
    let Ok(current_uid) = std::fs::metadata("/proc/self").map(|meta| meta.uid()) else {
        return (Vec::new(), true);
    };
    let current = std::process::id();
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return (Vec::new(), true);
    };
    let mut targets = Vec::new();
    let mut incomplete = false;
    for entry in entries.flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|name| name.parse::<u32>().ok())
        else {
            continue;
        };
        if pid == current {
            continue;
        }
        let base = entry.path();
        let Ok(status) = std::fs::read_to_string(base.join("status")) else {
            continue;
        };
        let uid = status
            .lines()
            .find_map(|line| line.strip_prefix("Uid:"))
            .and_then(|rest| rest.split_whitespace().next())
            .and_then(|value| value.parse::<u32>().ok());
        if uid != Some(current_uid) && current_uid != 0 {
            continue;
        }
        let Ok(fds) = std::fs::read_dir(base.join("fd")) else {
            // A process that exited between listing and opening its fd
            // directory is not an inspection failure.
            if uid == Some(current_uid)
                && std::fs::symlink_metadata(base.join("fd"))
                    .err()
                    .is_some_and(|error| error.kind() != std::io::ErrorKind::NotFound)
            {
                incomplete = true;
            }
            continue;
        };
        for fd in fds.flatten() {
            if let Ok(target) = std::fs::read_link(fd.path())
                && target.is_absolute()
            {
                targets.push((pid, target));
            }
        }
    }
    (targets, incomplete)
}

/// Measure a payload's apparent bytes, counting hard links once.
///
/// Linux: traversal is descriptor-relative through `DirFd` so a symlink
/// substitution during measurement cannot redirect it outside the payload.
#[cfg(target_os = "linux")]
fn measure_payload(path: &Path, id: &str) -> Result<u64, QuarantineError> {
    use crate::platform::anchored::DirFd;
    let parent_path = path
        .parent()
        .ok_or_else(|| QuarantineError::RecoveryRequired {
            id: id.to_owned(),
            reason: "payload path has no parent directory".to_owned(),
        })?;
    let name = path
        .file_name()
        .ok_or_else(|| QuarantineError::RecoveryRequired {
            id: id.to_owned(),
            reason: "payload path has no file name".to_owned(),
        })?;
    let parent =
        DirFd::open_root(parent_path).map_err(|source| QuarantineError::io(parent_path, source))?;
    let mut seen_links: std::collections::HashSet<(u64, u64)> = std::collections::HashSet::new();
    measure_entry_anchored(&parent, name, path, Path::new(""), id, &mut seen_links)
}

/// Measure one entry through its pinned parent descriptor.
#[cfg(target_os = "linux")]
fn measure_entry_anchored(
    parent: &crate::platform::anchored::DirFd,
    name: &OsStr,
    root: &Path,
    relative: &Path,
    id: &str,
    seen_links: &mut std::collections::HashSet<(u64, u64)>,
) -> Result<u64, QuarantineError> {
    let current_path = root.join(relative);
    let stat = parent
        .stat(name)
        .map_err(|source| QuarantineError::io(current_path.clone(), source))?;
    if stat.is_symlink() {
        let target = parent
            .read_link(name)
            .map_err(|source| QuarantineError::io(current_path.clone(), source))?;
        if !in_tree_target(root, &current_path, Path::new(&target)) {
            return Err(QuarantineError::RecoveryRequired {
                id: id.to_owned(),
                reason: "payload contains a symlink that escapes the payload or would change meaning when moved"
                    .to_owned(),
            });
        }
        // Link targets are metadata; their bytes are not payload content.
        return Ok(0);
    }
    if stat.is_file() {
        if !seen_links.insert((stat.device, stat.inode)) {
            return Ok(0);
        }
        return Ok(stat.size);
    }
    if !stat.is_dir() {
        // A socket/FIFO/device node is never opened; it moves with its
        // directory and carries no measured payload bytes.
        return Ok(0);
    }
    let child = crate::platform::anchored::DirFd::open_beneath(parent, Path::new(name))
        .map_err(|source| QuarantineError::io(current_path.clone(), source))?;
    let names = child
        .names()
        .map_err(|source| QuarantineError::io(current_path, source))?;
    let mut total = 0_u64;
    for child_name in names {
        let child_relative = relative.join(&child_name);
        total = total.saturating_add(measure_entry_anchored(
            &child,
            &child_name,
            root,
            &child_relative,
            id,
            seen_links,
        )?);
    }
    Ok(total)
}

/// Measure a payload's apparent bytes, counting hard links once.
#[cfg(not(target_os = "linux"))]
fn measure_payload(path: &Path, id: &str) -> Result<u64, QuarantineError> {
    // Hard-linked files are counted once, matching the scan/candidate
    // measurement recorded when the item was quarantined. Counting every
    // link made purge refuse valid node_modules/npm payloads whose
    // recorded apparent bytes were deduplicated.
    let mut seen_links: std::collections::HashSet<(u64, u64)> = std::collections::HashSet::new();
    measure_payload_within(path, path, id, &mut seen_links)
}

/// Measure a payload, allowing symlinks that stay inside the payload root.
///
/// Payloads are moved with `rename`, so a relative in-tree symlink (npm's
/// `.bin` entries, for example) survives unchanged and is safe. A link
/// that is absolute or lexically escapes the payload root makes the
/// recorded identity unreliable and is reported for recovery.
#[cfg(not(target_os = "linux"))]
#[cfg_attr(not(unix), allow(clippy::only_used_in_recursion))]
fn measure_payload_within(
    root: &Path,
    path: &Path,
    id: &str,
    seen_links: &mut std::collections::HashSet<(u64, u64)>,
) -> Result<u64, QuarantineError> {
    let metadata = std::fs::symlink_metadata(path).map_err(|source| QuarantineError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    if metadata.file_type().is_symlink() {
        let target = std::fs::read_link(path).map_err(|source| QuarantineError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        if !in_tree_target(root, path, &target) {
            return Err(QuarantineError::RecoveryRequired {
                id: id.to_owned(),
                reason: "payload contains a symlink that escapes the payload or would change meaning when moved"
                    .to_owned(),
            });
        }
        // Link targets are metadata; their bytes are not payload content.
        return Ok(0);
    }
    if metadata.is_file() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            if metadata.nlink() > 1 {
                let key = (metadata.dev(), metadata.ino());
                if !seen_links.insert(key) {
                    return Ok(0);
                }
            }
        }
        return Ok(metadata.len());
    }
    if !metadata.is_dir() {
        // A socket/FIFO/device node is never opened; it moves with its
        // directory and carries no measured payload bytes.
        return Ok(0);
    }
    let mut total = 0_u64;
    let entries = std::fs::read_dir(path).map_err(|source| QuarantineError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    for entry in entries {
        let entry = entry.map_err(|source| QuarantineError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        total = total.saturating_add(measure_payload_within(root, &entry.path(), id, seen_links)?);
    }
    Ok(total)
}

/// Lexical containment check for a symlink target (never resolved).
fn in_tree_target(root: &Path, link: &Path, target: &Path) -> bool {
    use std::path::Component;
    if target.is_absolute() {
        // An absolute target is not relative to the moved payload and
        // changes meaning when the payload is moved; never trust it.
        return false;
    }
    let Some(parent) = link.parent() else {
        return false;
    };
    let mut normalized = parent.to_path_buf();
    for component in target.components() {
        match component {
            Component::Normal(part) => normalized.push(part),
            Component::CurDir => {}
            Component::ParentDir => {
                if !normalized.pop() {
                    return false;
                }
            }
            Component::RootDir | Component::Prefix(_) => return false,
        }
    }
    normalized.starts_with(root)
}

/// Inspect interrupted operations. This pass is strictly read-only: it never
/// changes the manifest, never removes a directory, never resumes or retries
/// deletion, and never finalizes a purge record. Explicit, snapshot-bound
/// reconciliation is a separate action ([`reconcile_recovery`]).
///
/// # Errors
///
/// Returns [`QuarantineError`] when the manifest cannot be trusted.
#[allow(clippy::too_many_lines)] // one linear inspection report
pub fn recover(
    layout: &QuarantineLayout,
    _now_ms: u64,
    _measure: &dyn Fn(&Path) -> Option<MeasuredPayload>,
) -> Result<RecoveryReport, QuarantineError> {
    let manifest = Manifest::load(layout)?;
    let report = RecoveryReport {
        changed: false,
        reconciled: Vec::new(),
        unresolved: Vec::new(),
        orphans: Vec::new(),
        purged: Vec::new(),
    };
    let mut report = report;

    for operation in &manifest.operations {
        if operation.state == OperationState::RecoveryRequired && operation.purge_started {
            // Inspect the pinned operation directory; never finalize here.
            match purge_payload_absence(layout, &operation.operation_id) {
                Ok(true) => report.unresolved.push(unresolved_entry(
                    operation,
                    "permanent removal was interrupted; the operation directory is verified empty and no payload bytes remain. Explicit snapshot-bound reconciliation can remove the stale holding record; nothing is finalized automatically.".to_owned(),
                    "The operation directory is verified empty: no payload item and no leftover purge entries remain.".to_owned(),
                    "Whether the process stopped before writing the final manifest record; no payload bytes remain at the derived layout.".to_owned(),
                    false,
                    true,
                )),
                Ok(false) => report.unresolved.push(unresolved_entry(
                    operation,
                    "permanent removal was interrupted; the stored payload is still present and may be partially deleted. Recovery preserves the record and will not retry deletion.".to_owned(),
                    "The stored `item` entry still exists in the operation directory.".to_owned(),
                    "How much of the payload was deleted before the interruption; deletion will not be retried automatically.".to_owned(),
                    true,
                    false,
                )),
                Err(error) if error.contains("leftover") => report.unresolved.push(unresolved_entry(
                    operation,
                    format!(
                        "permanent removal was interrupted and leftover purge entries remain ({error}); recovery preserves the record and never retries deletion."
                    ),
                    format!("Inspection of the pinned operation directory found: {error}."),
                    "What those leftover entries contain and whether payload bytes remain; they are preserved untouched.".to_owned(),
                    true,
                    false,
                )),
                Err(error) => report.unresolved.push(unresolved_entry(
                    operation,
                    format!(
                        "permanent removal was interrupted and the operation directory could not be inspected ({error}); the record is preserved untouched."
                    ),
                    format!("Inspection failed: {error}."),
                    "Whether payload bytes remain or are recoverable; no result is guessed.".to_owned(),
                    true,
                    false,
                )),
            }
            continue;
        }

        let evidence = proposed_transition(operation, layout);
        match operation.state {
            OperationState::RecoveryRequired => match evidence {
                Some((next, message)) if next != OperationState::RecoveryRequired => {
                    report.unresolved.push(unresolved_entry(
                        operation,
                        format!(
                            "operation requires recovery: {message}. Inspection finds a deterministic next state of `{}`, but nothing is changed automatically; explicit snapshot-bound reconciliation is required.",
                            next.as_str()
                        ),
                        format!("Manifest state is `recovery_required`; inspection reports: {message}."),
                        "Manual confirmation is required before changing the record; recovery itself never moves or deletes payloads.".to_owned(),
                        payload_or_source_present(operation, layout),
                        true,
                    ));
                }
                Some((_next, message)) => {
                    report.unresolved.push(unresolved_entry(
                        operation,
                        format!("operation requires recovery: {message}. The evidence is contradictory or calls for manual inspection; no automatic action is available."),
                        format!("Manifest state is `recovery_required`; inspection reports: {message}."),
                        "What the correct state should be; evidence must be inspected manually and is preserved untouched.".to_owned(),
                        payload_or_source_present(operation, layout),
                        false,
                    ));
                }
                None => report.unresolved.push(unresolved_entry(
                    operation,
                    operation
                        .message
                        .clone()
                        .unwrap_or_else(|| "operation requires manual inspection; evidence is ambiguous and no automatic action is available".to_owned()),
                    format!(
                        "Manifest state is `recovery_required`; recorded message: {}.",
                        operation.message.as_deref().unwrap_or("none")
                    ),
                    "What the correct state should be; evidence must be inspected manually and is preserved untouched.".to_owned(),
                    payload_or_source_present(operation, layout),
                    false,
                )),
            },
            _ => {
                if let Some((next, message)) = evidence
                    && next != operation.state
                {
                    let explicit = next != OperationState::RecoveryRequired;
                    report.unresolved.push(unresolved_entry(
                        operation,
                        format!(
                            "manifest state `{}` disagrees with the filesystem evidence: {message}. The record is preserved and nothing is changed automatically{}.",
                            operation.state.as_str(),
                            if explicit {
                                "; explicit snapshot-bound reconciliation is required"
                            } else {
                                ""
                            }
                        ),
                        format!(
                            "Manifest state is `{}`; inspection reports: {message}.",
                            operation.state.as_str()
                        ),
                        "Manual confirmation is required before any record change; recovery never moves, restores, or deletes payloads.".to_owned(),
                        payload_or_source_present(operation, layout),
                        explicit,
                    ));
                }
            }
        }
    }

    report.orphans = find_orphans(layout, &manifest);
    Ok(report)
}

/// Apply one explicitly approved recovery reconciliation.
///
/// Approval is bound to the exact operation snapshot fingerprint reported by
/// inspection. Any change to the operation record after inspection changes
/// its fingerprint and causes refusal. This action never deletes payloads,
/// never retries deletion, and removes a purge record only after a fresh
/// pinned-directory verification proves the payload entry is absent and no
/// leftover entries remain.
///
/// # Errors
///
/// Returns [`QuarantineError`] when the manifest is invalid, the operation is
/// absent, approval does not match the current snapshot, evidence is
/// ambiguous, or the manifest cannot be saved.
#[allow(clippy::too_many_lines)]
pub fn reconcile_recovery(
    layout: &QuarantineLayout,
    operation_id: &str,
    approved_snapshot: &str,
    now_ms: u64,
    measure: &dyn Fn(&Path) -> Option<MeasuredPayload>,
) -> Result<RecoveryReport, QuarantineError> {
    let _lock = crate::quarantine::QuarantineLock::acquire(layout)?;
    let active_reservation =
        crate::quarantine::reservation::any_active_for(layout, &[operation_id.to_owned()])?;
    if let Some(reservation) = &active_reservation
        && reservation.state != crate::quarantine::ReservationState::RecoveryRequired
    {
        return Err(QuarantineError::ReservationConflict(format!(
            "operation is covered by active reservation {} (state {}); explicit recovery is only allowed for recovery_required reservations",
            reservation.reservation_id,
            reservation.state.as_str()
        )));
    }
    let mut manifest = Manifest::load(layout)?;
    let operation = manifest
        .find(operation_id)
        .cloned()
        .ok_or_else(|| QuarantineError::NotFound(operation_id.to_owned()))?;
    let current_fingerprint = snapshot_operation(&operation).fingerprint();
    if approved_snapshot != current_fingerprint {
        return Err(QuarantineError::Rejected(
            "approval snapshot does not match the current operation; inspect again before approving"
                .to_owned(),
        ));
    }

    if operation.state == OperationState::RecoveryRequired && operation.purge_started {
        match purge_payload_absence(layout, operation_id) {
            Ok(true) => {
                manifest
                    .operations
                    .retain(|record| record.operation_id != operation_id);
                manifest.save(layout, None)?;
                if let Some(reservation) = &active_reservation {
                    let _ = crate::quarantine::reservation::release_recovery_after_reconcile(
                        layout,
                        &reservation.reservation_id,
                        "explicit snapshot-approved recovery verified payload absent",
                        now_ms,
                    );
                }
                remove_dir_if_empty(&layout.operation_dir(operation_id));
                return Ok(RecoveryReport {
                    changed: true,
                    reconciled: Vec::new(),
                    unresolved: Vec::new(),
                    orphans: Vec::new(),
                    purged: vec![operation_id.to_owned()],
                });
            }
            Ok(false) => {
                return Err(QuarantineError::Rejected(
                    "the stored payload is still present; recovery will not delete or retry deletion"
                        .to_owned(),
                ));
            }
            Err(error) => {
                return Err(QuarantineError::Rejected(format!(
                    "payload absence could not be verified: {error}; nothing was changed"
                )));
            }
        }
    }

    let Some((next, message)) = proposed_transition(&operation, layout) else {
        return Err(QuarantineError::Rejected(
            "evidence is ambiguous; inspect manually and no automatic action is available"
                .to_owned(),
        ));
    };
    if next == OperationState::RecoveryRequired {
        return Err(QuarantineError::Rejected(
            "evidence is ambiguous or contradictory; recovery preserves the record for manual inspection instead of rewriting it"
                .to_owned(),
        ));
    }
    if next == operation.state {
        return Err(QuarantineError::Rejected(
            "no state change is supported by the current evidence".to_owned(),
        ));
    }
    let from = operation.state;
    {
        let record = manifest
            .find_mut(operation_id)
            .ok_or_else(|| QuarantineError::NotFound(operation_id.to_owned()))?;
        record.state = next;
        if next == OperationState::RecoveryRequired {
            if record.recovery_from.is_none() {
                record.recovery_from = Some(from);
            }
        } else {
            record.recovery_from = None;
            record.purge_started = false;
        }
        record.updated_at_unix_ms = now_ms;
        record.message = Some(bounded(&message, 240));
        if next == OperationState::Quarantined
            && record.actual_bytes.is_none()
            && let Some(measured) = measure(&layout.payload_path(operation_id))
        {
            record.actual_bytes = Some(measured.apparent_bytes);
            record.actual_allocated_bytes = measured.allocated_bytes;
            record.actual_files = Some(measured.files);
            record.actual_directories = Some(measured.directories);
        }
    }
    manifest.save(layout, Some(operation_id))?;
    if let Some(reservation) = active_reservation {
        let _ = crate::quarantine::reservation::release_recovery_after_reconcile(
            layout,
            &reservation.reservation_id,
            "explicit snapshot-approved recovery reconciliation",
            now_ms,
        );
    }
    if matches!(next, OperationState::Restored | OperationState::Failed) {
        remove_dir_if_empty(&layout.operation_dir(operation_id));
    }
    Ok(RecoveryReport {
        changed: true,
        reconciled: vec![Reconciliation {
            operation_id: operation_id.to_owned(),
            from,
            to: next,
            message: Some(message),
        }],
        unresolved: Vec::new(),
        orphans: Vec::new(),
        purged: Vec::new(),
    })
}

enum Observation {
    Present(std::fs::Metadata),
    Absent,
    Unknown(String),
}

fn observe(path: &Path) -> Observation {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) => Observation::Present(metadata),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Observation::Absent,
        Err(error) => Observation::Unknown(error.to_string()),
    }
}

fn payload_matches(operation: &OperationRecord, metadata: &std::fs::Metadata) -> bool {
    !metadata.file_type().is_symlink()
        && kind_of(metadata) == Some(operation.source_kind)
        && identity_matches(metadata, operation.device, operation.inode)
        && (operation.source_kind != SourceKind::File
            || metadata.len() == operation.actual_bytes.unwrap_or(operation.expected_bytes))
}

fn source_matches(operation: &OperationRecord, metadata: &std::fs::Metadata) -> bool {
    payload_matches(operation, metadata)
}

fn payload_or_source_present(operation: &OperationRecord, layout: &QuarantineLayout) -> bool {
    std::fs::symlink_metadata(layout.payload_path(&operation.operation_id)).is_ok()
        || std::fs::symlink_metadata(&operation.original_path).is_ok()
}

fn directory_is_empty(path: &Path) -> Result<bool, String> {
    match std::fs::read_dir(path) {
        Ok(mut entries) => Ok(entries.next().is_none()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(true),
        Err(error) => Err(error.to_string()),
    }
}

/// Pure evidence-to-state proposal. Never mutates the filesystem or manifest.
fn proposed_transition(
    operation: &OperationRecord,
    layout: &QuarantineLayout,
) -> Option<(OperationState, String)> {
    let payload = observe(&layout.payload_path(&operation.operation_id));
    let source = observe(&operation.original_path);
    match operation.state {
        OperationState::RecoveryRequired => {
            if operation.purge_started {
                return None;
            }
            match operation.recovery_from {
                Some(OperationState::Prepared) => {
                    Some(resolve_prepared(operation, &payload, &source, layout))
                }
                Some(OperationState::Quarantined) => {
                    resolve_quarantined(operation, &payload, &source)
                }
                _ => match (payload, source) {
                    (Observation::Present(payload), Observation::Absent)
                        if payload_matches(operation, &payload) =>
                    {
                        Some((
                            OperationState::Quarantined,
                            "recovered an interrupted move".to_owned(),
                        ))
                    }
                    _ => None,
                },
            }
        }
        OperationState::Prepared => Some(resolve_prepared(operation, &payload, &source, layout)),
        OperationState::Quarantined => resolve_quarantined(operation, &payload, &source),
        OperationState::Restored | OperationState::Failed => match payload {
            Observation::Absent => None,
            Observation::Present(_) => Some((
                OperationState::RecoveryRequired,
                "a payload exists for a terminal operation".to_owned(),
            )),
            Observation::Unknown(error) => Some((
                OperationState::RecoveryRequired,
                format!("cannot inspect the payload: {error}"),
            )),
        },
    }
}

fn resolve_prepared(
    operation: &OperationRecord,
    payload: &Observation,
    source: &Observation,
    layout: &QuarantineLayout,
) -> (OperationState, String) {
    match (payload, source) {
        (Observation::Present(payload), Observation::Absent) => {
            if payload_matches(operation, payload) {
                (
                    OperationState::Quarantined,
                    "recovered an interrupted move".to_owned(),
                )
            } else {
                (
                    OperationState::RecoveryRequired,
                    "the quarantined payload does not match the recorded identity".to_owned(),
                )
            }
        }
        (Observation::Absent, Observation::Present(_)) => {
            match directory_is_empty(&layout.operation_dir(&operation.operation_id)) {
                Ok(true) => (
                    OperationState::Failed,
                    "interrupted before the payload was moved".to_owned(),
                ),
                Ok(false) => (
                    OperationState::RecoveryRequired,
                    "no payload at the derived path, but the operation directory is not empty"
                        .to_owned(),
                ),
                Err(error) => (
                    OperationState::RecoveryRequired,
                    format!("cannot inspect the operation directory: {error}"),
                ),
            }
        }
        (Observation::Present(_), Observation::Present(_)) => (
            OperationState::RecoveryRequired,
            "both the payload and the original path exist".to_owned(),
        ),
        (Observation::Absent, Observation::Absent) => (
            OperationState::RecoveryRequired,
            "neither the payload nor the original path exists".to_owned(),
        ),
        (Observation::Unknown(error), _) => (
            OperationState::RecoveryRequired,
            format!("cannot inspect the payload: {error}"),
        ),
        (_, Observation::Unknown(error)) => (
            OperationState::RecoveryRequired,
            format!("cannot inspect the original path: {error}"),
        ),
    }
}

fn resolve_quarantined(
    operation: &OperationRecord,
    payload: &Observation,
    source: &Observation,
) -> Option<(OperationState, String)> {
    match (payload, source) {
        (Observation::Present(payload), _) => {
            if payload_matches(operation, payload) {
                None
            } else {
                Some((
                    OperationState::RecoveryRequired,
                    "the quarantined payload does not match the recorded identity".to_owned(),
                ))
            }
        }
        (Observation::Absent, Observation::Present(source)) => {
            if source_matches(operation, source) {
                Some((
                    OperationState::Restored,
                    "reconciled an interrupted restore".to_owned(),
                ))
            } else {
                Some((
                    OperationState::RecoveryRequired,
                    "the payload is missing and the original path is different".to_owned(),
                ))
            }
        }
        (Observation::Absent, Observation::Absent) => Some((
            OperationState::RecoveryRequired,
            "the quarantined payload is missing".to_owned(),
        )),
        (Observation::Absent, Observation::Unknown(error)) => Some((
            OperationState::RecoveryRequired,
            format!("the payload is missing and the original path cannot be inspected: {error}"),
        )),
        (Observation::Unknown(error), _) => Some((
            OperationState::RecoveryRequired,
            format!("cannot inspect the quarantined payload: {error}"),
        )),
    }
}

/// Whether any payload bytes from this operation are still present at the
/// layout path or as leftover entries in its operation directory. Used only
/// for truthful failure reporting, never to decide deletion.
#[cfg(target_os = "linux")]
fn operation_has_payload_or_entries(
    layout: &QuarantineLayout,
    id: &str,
    expected_payload: &Path,
) -> bool {
    use crate::platform::anchored::DirFd;
    if std::fs::symlink_metadata(expected_payload).is_ok() {
        return true;
    }
    let Ok(root) = DirFd::open_root(&layout.payload_root) else {
        return true;
    };
    match DirFd::open_beneath(&root, Path::new(id)) {
        Ok(dir) => dir.names().map_or(true, |names| !names.is_empty()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
        Err(_) => true,
    }
}

/// See the Linux variant; non-Linux uses the path-based equivalent.
#[cfg(not(target_os = "linux"))]
fn operation_has_payload_or_entries(
    layout: &QuarantineLayout,
    id: &str,
    expected_payload: &Path,
) -> bool {
    if std::fs::symlink_metadata(expected_payload).is_ok() {
        return true;
    }
    std::fs::read_dir(layout.operation_dir(id)).is_ok_and(|mut entries| entries.next().is_some())
}

/// Verify that a purge-started operation has no payload left.
///
/// Linux: inspect through the pinned payload root and operation directory.
/// Returns `Ok(true)` only when the operation directory is missing or empty;
/// `Ok(false)` when the `item` entry still exists; `Err` when leftover
/// entries exist or the directory cannot be inspected.
#[cfg(target_os = "linux")]
fn purge_payload_absence(layout: &QuarantineLayout, id: &str) -> Result<bool, String> {
    use crate::platform::anchored::DirFd;
    let root = DirFd::open_root(&layout.payload_root)
        .map_err(|error| format!("cannot anchor the holding area: {error}"))?;
    let dir = match DirFd::open_beneath(&root, Path::new(id)) {
        Ok(dir) => dir,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(true),
        Err(error) => {
            return Err(format!(
                "cannot anchor the interrupted operation directory: {error}"
            ));
        }
    };
    let names = dir
        .names()
        .map_err(|error| format!("cannot list the interrupted operation directory: {error}"))?;
    if names
        .iter()
        .any(|name| name == std::ffi::OsStr::new("item"))
    {
        return Ok(false);
    }
    if names.is_empty() {
        return Ok(true);
    }
    let example = names
        .first()
        .map_or_else(String::new, |name| name.to_string_lossy().into_owned());
    Err(format!(
        "{} leftover purge entry/entries remain (for example `{example}`)",
        names.len()
    ))
}

#[cfg(not(target_os = "linux"))]
fn purge_payload_absence(layout: &QuarantineLayout, id: &str) -> Result<bool, String> {
    let expected = layout.payload_path(id);
    match std::fs::symlink_metadata(&expected) {
        Ok(_) => return Ok(false),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(format!("cannot inspect the stored payload: {error}")),
    }
    match std::fs::read_dir(layout.operation_dir(id)) {
        Ok(mut entries) => {
            if entries.next().is_none() {
                Ok(true)
            } else {
                Err("leftover purge entries remain in the operation directory".to_owned())
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(true),
        Err(error) => Err(format!("cannot inspect the operation directory: {error}")),
    }
}

fn find_orphans(layout: &QuarantineLayout, manifest: &Manifest) -> Vec<PathBuf> {
    let Ok(entries) = std::fs::read_dir(&layout.payload_root) else {
        return Vec::new();
    };

    let mut orphans = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            orphans.push(entry.path());
            continue;
        };
        if let Some(operation) = manifest.find(name) {
            // Terminal records must not own a payload. A non-empty operation
            // directory there is leaked data, even though the id is known.
            if operation.is_prunable() {
                let path = entry.path();
                match std::fs::read_dir(&path) {
                    Ok(mut children) => {
                        if children.next().is_some() {
                            orphans.push(path);
                        }
                    }
                    Err(_) => orphans.push(path),
                }
            }
            continue;
        }
        orphans.push(entry.path());
    }
    orphans.sort();
    orphans
}

fn remove_dir_if_empty(path: &Path) {
    let Ok(mut entries) = std::fs::read_dir(path) else {
        return;
    };
    if entries.next().is_some() {
        return;
    }
    let _removed = std::fs::remove_dir(path);
}

fn kind_of(metadata: &std::fs::Metadata) -> Option<SourceKind> {
    if metadata.is_dir() {
        Some(SourceKind::Directory)
    } else if metadata.is_file() {
        Some(SourceKind::File)
    } else {
        None
    }
}

/// Optional recorded mount/birth identity checks against a live path.
///
/// Historical records and platforms without these values skip the check
/// (the fields are `None`); a recorded value that no longer matches, or can
/// no longer be verified, refuses the operation.
fn extra_identity_mismatch(operation: &OperationRecord, path: &Path) -> Option<String> {
    let platform = crate::platform::current();
    if let Some(recorded_mount) = operation.mount_id {
        match platform.mount_id(path) {
            Some(live) if live == recorded_mount => {}
            Some(_) => {
                return Some("filesystem mount identity no longer matches the record".to_owned());
            }
            None => {
                return Some("recorded filesystem mount identity could not be verified".to_owned());
            }
        }
    }
    if let Some(recorded_secs) = operation.birth_time_secs {
        let recorded_nanos = operation.birth_time_nanos.unwrap_or(0);
        match platform.birth_time(path) {
            Some((secs, nanos)) if secs == recorded_secs && nanos == recorded_nanos => {}
            Some(_) => return Some("file birth time no longer matches the record".to_owned()),
            None => return Some("recorded file birth time could not be verified".to_owned()),
        }
    }
    None
}

#[cfg(target_os = "linux")]
fn anchored_extra_identity_mismatch(
    dir: &crate::platform::anchored::DirFd,
    name: &OsStr,
    operation: &OperationRecord,
) -> Result<Option<String>, String> {
    if let Some(recorded_mount) = operation.mount_id {
        match dir
            .mount_id(name)
            .map_err(|error| format!("cannot inspect the filesystem mount identity: {error}"))?
        {
            Some(live) if live == recorded_mount => {}
            Some(_) => {
                return Ok(Some(
                    "filesystem mount identity changed during removal".to_owned(),
                ));
            }
            None => {
                return Ok(Some(
                    "recorded filesystem mount identity could not be verified".to_owned(),
                ));
            }
        }
    }
    if let Some(recorded_secs) = operation.birth_time_secs {
        let recorded_nanos = operation.birth_time_nanos.unwrap_or(0);
        match dir
            .birth_time(name)
            .map_err(|error| format!("cannot inspect the file birth time: {error}"))?
        {
            Some((secs, nanos)) if secs == recorded_secs && nanos == recorded_nanos => {}
            Some(_) => {
                return Ok(Some("file birth time changed during removal".to_owned()));
            }
            None => {
                return Ok(Some(
                    "recorded file birth time could not be verified".to_owned(),
                ));
            }
        }
    }
    Ok(None)
}

fn identity_matches(metadata: &std::fs::Metadata, device: u64, inode: u64) -> bool {
    crate::platform::file_identity(metadata)
        .is_some_and(|identity| identity.device == device && identity.inode == inode)
}

fn bounded(message: &str, limit: usize) -> String {
    if message.len() <= limit {
        return message.to_owned();
    }
    let mut truncated: String = message.chars().take(limit.saturating_sub(1)).collect();
    truncated.push('…');
    truncated
}

/// Current time helper used by callers that do not supply a timestamp.
#[must_use]
pub fn now_ms() -> u64 {
    time::now_unix_millis()
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{
        PurgeApproval, approve_purge, load_manifest, mark_failed, mark_quarantined,
        mark_recovery_required, purge, purge_approved, reconcile_recovery, recover, reserve,
        restore, with_purge_save_failure_at,
    };
    use crate::quarantine::manifest::{OperationRecord, OperationState, SourceKind};
    use crate::quarantine::{MeasuredPayload, QuarantineError, QuarantineLayout};

    fn layout() -> (tempfile::TempDir, QuarantineLayout) {
        let dir = tempfile::tempdir().expect("temp dir");
        let layout = QuarantineLayout::new(dir.path().join("data"));
        std::fs::create_dir_all(&layout.payload_root).expect("payload root");
        (dir, layout)
    }

    fn write_source(path: &Path, bytes: usize) {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).expect("dirs");
        }
        std::fs::write(path, vec![b'x'; bytes]).expect("write");
    }

    fn record(
        layout: &QuarantineLayout,
        id: &str,
        source: &Path,
        kind: SourceKind,
    ) -> OperationRecord {
        let metadata = std::fs::symlink_metadata(source).expect("metadata");
        let identity = crate::platform::file_identity(&metadata).expect("identity");
        OperationRecord {
            operation_id: id.to_owned(),
            candidate_id: "cf-test".to_owned(),
            plan_id: Some("plan-test".to_owned()),
            plan_root: source.parent().map(|parent| parent.display().to_string()),
            original_path: source.to_path_buf(),
            payload_path: layout.payload_path(id),
            device: identity.device,
            inode: identity.inode,
            source_kind: kind,
            expected_bytes: metadata.len(),
            actual_bytes: None,
            actual_allocated_bytes: None,
            actual_files: None,
            actual_directories: None,
            created_at_unix_ms: 1,
            updated_at_unix_ms: 1,
            recovery_from: None,
            purge_started: false,
            mount_id: None,
            birth_time_secs: None,
            birth_time_nanos: None,
            state: OperationState::Prepared,
            message: None,
        }
    }

    fn quarantine(
        layout: &QuarantineLayout,
        id: &str,
        source: &Path,
        kind: SourceKind,
    ) -> OperationRecord {
        let entry = record(layout, id, source, kind);
        reserve(layout, vec![entry.clone()]).expect("reserve");
        std::fs::create_dir_all(layout.operation_dir(id)).expect("op dir");
        crate::platform::rename_noreplace(source, &layout.payload_path(id)).expect("move");
        mark_quarantined(
            layout,
            id,
            Some(MeasuredPayload {
                apparent_bytes: entry.expected_bytes,
                allocated_bytes: None,
                files: 1,
                directories: 0,
            }),
            2,
        )
        .expect("mark");
        entry
    }

    fn reconcile_offered(
        layout: &QuarantineLayout,
        measure: &dyn Fn(&Path) -> Option<MeasuredPayload>,
    ) -> Vec<super::RecoveryReport> {
        let inspection = recover(layout, 4, measure).expect("inspect");
        let mut outcomes = Vec::new();
        for entry in &inspection.unresolved {
            if entry.explicit_reconciliation_available {
                outcomes.push(
                    reconcile_recovery(
                        layout,
                        &entry.operation_id,
                        &entry.snapshot_fingerprint,
                        5,
                        measure,
                    )
                    .expect("explicit reconciliation"),
                );
            }
        }
        outcomes
    }

    #[test]
    fn purge_removes_only_approved_quarantined_payloads_and_metadata() {
        let (dir, layout) = layout();
        let one = dir.path().join("home/one");
        let two = dir.path().join("home/two");
        write_source(&one, 12);
        write_source(&two, 7);
        quarantine(&layout, "op-a", &one, SourceKind::File);
        quarantine(&layout, "op-b", &two, SourceKind::File);
        let outcome = purge(&layout, &["op-a".to_owned()], &["op-a".to_owned()]).expect("purge");
        assert_eq!(outcome.removed, vec!["op-a".to_owned()]);
        assert_eq!(outcome.removed_bytes, 12);
        assert!(!layout.payload_path("op-a").exists());
        let manifest = load_manifest(&layout).expect("manifest");
        assert!(manifest.find("op-a").is_none());
        assert!(manifest.find("op-b").is_some());
        assert!(layout.payload_path("op-b").exists());
    }

    #[test]
    fn purge_rejects_approval_mismatch_without_deleting() {
        let (dir, layout) = layout();
        let source = dir.path().join("home/cache");
        write_source(&source, 4);
        quarantine(&layout, "op-a", &source, SourceKind::File);
        let error = purge(&layout, &["op-a".to_owned()], &["op-other".to_owned()])
            .expect_err("approval mismatch");
        assert!(error.to_string().contains("approval"));
        assert!(layout.payload_path("op-a").exists());
        assert!(
            load_manifest(&layout)
                .expect("manifest")
                .find("op-a")
                .is_some()
        );
    }

    #[test]
    fn purge_refuses_a_replaced_payload_and_keeps_metadata() {
        // P21: identity is the gate. Replacing the stored object (new
        // inode) is refused; its record and replacement are untouched.
        let (dir, layout) = layout();
        let source = dir.path().join("home/cache");
        write_source(&source, 10);
        quarantine(&layout, "op-a", &source, SourceKind::File);
        let payload = layout.payload_path("op-a");
        // A record whose identity no longer matches the stored object.
        let mut manifest = load_manifest(&layout).expect("manifest");
        let record = manifest
            .operations
            .iter_mut()
            .find(|record| record.operation_id == "op-a")
            .expect("record");
        record.inode = record.inode.wrapping_add(1);
        manifest.save(&layout, None).expect("save");
        let outcome = purge(&layout, &["op-a".to_owned()], &["op-a".to_owned()])
            .expect("item-level failure is reported in the outcome");
        assert_eq!(outcome.removed.len(), 0);
        assert_eq!(outcome.failures.len(), 1);
        assert!(outcome.failures[0].reason.contains("identity"));
        assert!(payload.exists());
        assert!(
            load_manifest(&layout)
                .expect("manifest")
                .find("op-a")
                .is_some()
        );
    }

    #[cfg(unix)]
    #[test]
    fn purge_reconciles_growth_of_the_same_stored_object() {
        // Applications can keep writing through open descriptors after
        // the move: the identity is unchanged, so removal proceeds and
        // the difference is reported, not silently ignored.
        let (dir, layout) = layout();
        let source = dir.path().join("home/cache");
        write_source(&source, 10);
        quarantine(&layout, "op-a", &source, SourceKind::File);
        std::fs::write(layout.payload_path("op-a"), vec![b'y'; 15]).expect("grow in place");
        let outcome = purge(&layout, &["op-a".to_owned()], &["op-a".to_owned()])
            .expect("same-object growth reconciles");
        assert_eq!(outcome.removed, vec!["op-a".to_owned()]);
        assert_eq!(outcome.failures.len(), 0);
        assert_eq!(outcome.reconciled.len(), 1);
        assert_eq!(outcome.reconciled[0].recorded_bytes, 10);
        assert_eq!(outcome.reconciled[0].measured_bytes, 15);
        assert_eq!(outcome.removed_bytes, 15, "accounting uses live bytes");
        assert!(!layout.payload_path("op-a").exists());
    }

    #[cfg(unix)]
    #[test]
    fn purge_reconciles_a_directory_written_after_quarantine() {
        let (dir, layout) = layout();
        let source = dir.path().join("home/cache");
        std::fs::create_dir_all(&source).expect("dir");
        std::fs::write(source.join("one"), vec![b'a'; 100]).expect("file");
        quarantine(&layout, "op-a", &source, SourceKind::Directory);
        std::fs::write(layout.payload_path("op-a").join("late"), vec![b'b'; 2772])
            .expect("write after quarantine");
        let outcome = purge(&layout, &["op-a".to_owned()], &["op-a".to_owned()])
            .expect("same-object directory reconciles");
        assert_eq!(outcome.removed, vec!["op-a".to_owned()]);
        assert_eq!(outcome.reconciled[0].measured_bytes, 2872);
        assert_eq!(outcome.removed_bytes, 2872);
        assert!(!layout.payload_path("op-a").exists());
    }

    #[test]
    fn purge_partial_success_keeps_invalid_items_and_removes_valid_ones() {
        // P20 replaced the all-or-nothing preflight: one refused item is
        // preserved while valid selected items are still permanently
        // removed; unselected items are never touched.
        let (dir, layout) = layout();
        let good = dir.path().join("home/good");
        let bad = dir.path().join("home/bad");
        let keep = dir.path().join("home/keep");
        write_source(&good, 5);
        write_source(&bad, 6);
        write_source(&keep, 7);
        quarantine(&layout, "op-good", &good, SourceKind::File);
        quarantine(&layout, "op-bad", &bad, SourceKind::File);
        quarantine(&layout, "op-keep", &keep, SourceKind::File);
        std::fs::remove_file(layout.payload_path("op-bad")).expect("remove payload");
        std::fs::create_dir_all(layout.payload_path("op-bad")).expect("empty replacement dir");
        let selected = vec!["op-bad".to_owned(), "op-good".to_owned()];
        let outcome = purge(&layout, &selected, &selected).expect("purge runs");
        assert_eq!(outcome.removed, vec!["op-good".to_owned()]);
        assert_eq!(outcome.removed_bytes, 5);
        assert_eq!(outcome.failures.len(), 1);
        assert_eq!(outcome.failures[0].operation_id, "op-bad");
        assert!(
            outcome.failures[0].reason.contains("type")
                || outcome.failures[0].reason.contains("missing")
                || outcome.failures[0].reason.contains("unreadable"),
            "{}",
            outcome.failures[0].reason
        );
        assert!(!layout.payload_path("op-good").exists());
        assert!(layout.payload_path("op-bad").exists(), "invalid item kept");
        assert!(layout.payload_path("op-keep").exists(), "unselected kept");
        let manifest = load_manifest(&layout).expect("manifest");
        assert!(manifest.find("op-good").is_none());
        assert!(manifest.find("op-bad").is_some());
        assert!(manifest.find("op-keep").is_some());
    }

    #[cfg(unix)]
    #[test]
    fn purge_accepts_a_payload_with_hard_links_recorded_deduplicated() {
        use std::os::unix::fs::MetadataExt as _;
        // The real failure: recorded apparent bytes deduplicate hard
        // links, so purge must measure the same way.
        let (dir, layout) = layout();
        let payload = layout.payload_path("op-a");
        std::fs::create_dir_all(payload.parent().expect("parent")).expect("op dir");
        std::fs::create_dir_all(&payload).expect("payload dir");
        let first = payload.join("one");
        std::fs::write(&first, vec![b'a'; 10]).expect("file");
        std::fs::hard_link(&first, payload.join("two")).expect("hard link");
        let metadata = std::fs::symlink_metadata(&payload).expect("payload meta");
        let (device, inode) = (metadata.dev(), metadata.ino());
        let record = OperationRecord {
            operation_id: "op-a".to_owned(),
            candidate_id: "cf-a".to_owned(),
            plan_id: None,
            plan_root: None,
            original_path: dir.path().join("home/cache"),
            payload_path: payload.clone(),
            device,
            inode,
            source_kind: SourceKind::Directory,
            expected_bytes: 10,
            actual_bytes: Some(10),
            actual_allocated_bytes: None,
            actual_files: Some(2),
            actual_directories: Some(0),
            created_at_unix_ms: 1,
            updated_at_unix_ms: 1,
            state: OperationState::Quarantined,
            message: None,
            recovery_from: None,
            purge_started: false,
            mount_id: None,
            birth_time_secs: None,
            birth_time_nanos: None,
        };
        let mut manifest = crate::quarantine::Manifest::default();
        manifest.operations.push(record);
        manifest.save(&layout, None).expect("manifest");
        let outcome = purge(&layout, &["op-a".to_owned()], &["op-a".to_owned()])
            .expect("hard-linked payload purges");
        assert_eq!(outcome.removed, vec!["op-a".to_owned()]);
        assert_eq!(outcome.removed_bytes, 10, "deduplicated bytes");
        assert_eq!(outcome.failures.len(), 0);
        assert!(!payload.exists());
    }

    #[cfg(unix)]
    #[test]
    fn purge_reconciles_a_shrinking_same_object() {
        let (dir, layout) = layout();
        let source = dir.path().join("home/cache");
        write_source(&source, 20);
        quarantine(&layout, "op-a", &source, SourceKind::File);
        std::fs::write(layout.payload_path("op-a"), b"short").expect("shrink");
        let outcome =
            purge(&layout, &["op-a".to_owned()], &["op-a".to_owned()]).expect("shrink reconciles");
        assert_eq!(outcome.removed, vec!["op-a".to_owned()]);
        assert_eq!(outcome.reconciled.len(), 1);
        assert_eq!(outcome.reconciled[0].recorded_bytes, 20);
        assert_eq!(outcome.reconciled[0].measured_bytes, 5);
        assert_eq!(outcome.removed_bytes, 5);
    }

    #[cfg(unix)]
    #[test]
    fn purge_refuses_a_payload_replaced_by_a_different_inode() {
        let (dir, layout) = layout();
        let source = dir.path().join("home/cache");
        write_source(&source, 10);
        quarantine(&layout, "op-a", &source, SourceKind::File);
        let payload = layout.payload_path("op-a");
        let replacement = dir.path().join("replacement");
        std::fs::write(&replacement, vec![b'z'; 10]).expect("replacement");
        std::fs::remove_file(&payload).expect("remove");
        std::fs::rename(&replacement, &payload).expect("swap in");
        let outcome =
            purge(&layout, &["op-a".to_owned()], &["op-a".to_owned()]).expect("refusal reported");
        assert_eq!(outcome.removed.len(), 0);
        assert!(outcome.failures[0].reason.contains("identity"));
        assert!(payload.exists(), "replacement is not deleted");
        let manifest = load_manifest(&layout).expect("manifest");
        let record = manifest.find("op-a").expect("record kept");
        assert_eq!(record.state, OperationState::Quarantined);
        assert_eq!(record.actual_bytes, Some(10), "historical bytes unchanged");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn purge_reports_an_active_writer_but_still_removes_the_object() {
        let (dir, layout) = layout();
        let source = dir.path().join("home/cache");
        std::fs::create_dir_all(&source).expect("dir");
        std::fs::write(source.join("held"), b"writer").expect("file");
        quarantine(&layout, "op-a", &source, SourceKind::Directory);
        let held = layout.payload_path("op-a").join("held");
        let spawn_gate = crate::quarantine::lock::test_spawn_guard();
        let mut child = std::process::Command::new("/bin/bash")
            .arg("-c")
            .arg("exec 3<\"$1\"; sleep 10")
            .arg("_")
            .arg(&held)
            .spawn()
            .expect("writer process");
        std::thread::sleep(std::time::Duration::from_millis(200));
        drop(spawn_gate);
        let outcome =
            purge(&layout, &["op-a".to_owned()], &["op-a".to_owned()]).expect("purge with writer");
        let _ = child.kill();
        let _ = child.wait();
        assert_eq!(outcome.removed, vec!["op-a".to_owned()]);
        assert!(
            outcome.active_writers.contains(&child.id()),
            "writer process reported: {:?}",
            outcome.active_writers
        );
        assert!(!layout.payload_path("op-a").exists());
    }

    #[cfg(unix)]
    #[test]
    fn purge_refusal_keeps_a_payload_with_an_escaping_symlink() {
        let (dir, layout) = layout();
        let source = dir.path().join("home/cache");
        std::fs::create_dir_all(&source).expect("dir");
        std::fs::write(source.join("file"), b"x").expect("file");
        quarantine(&layout, "op-a", &source, SourceKind::Directory);
        std::os::unix::fs::symlink("../../outside", layout.payload_path("op-a").join("escape"))
            .expect("symlink");
        let outcome =
            purge(&layout, &["op-a".to_owned()], &["op-a".to_owned()]).expect("refusal reported");
        assert_eq!(outcome.removed.len(), 0);
        assert!(outcome.failures[0].reason.contains("symlink"));
        assert!(layout.payload_path("op-a").exists());
    }

    #[cfg(unix)]
    #[test]
    fn purge_refuses_to_delete_when_the_intent_cannot_be_recorded() {
        use std::os::unix::fs::PermissionsExt;
        let (dir, layout) = layout();
        let source = dir.path().join("home/cache");
        write_source(&source, 10);
        quarantine(&layout, "op-a", &source, SourceKind::File);
        let quarantine_dir = layout.payload_root.parent().expect("quarantine dir");
        let original = std::fs::metadata(quarantine_dir)
            .expect("meta")
            .permissions();
        std::fs::set_permissions(quarantine_dir, std::fs::Permissions::from_mode(0o500))
            .expect("read-only");
        let outcome =
            purge(&layout, &["op-a".to_owned()], &["op-a".to_owned()]).expect("failure reported");
        std::fs::set_permissions(quarantine_dir, original).expect("restore perms");
        assert_eq!(outcome.removed.len(), 0);
        assert!(
            outcome.failures[0].reason.contains("intent")
                || outcome.failures[0].reason.contains("holding list"),
            "{}",
            outcome.failures[0].reason
        );
        assert!(
            layout.payload_path("op-a").exists(),
            "payload preserved when metadata cannot be written"
        );
        let manifest = load_manifest(&layout).expect("manifest");
        assert_eq!(
            manifest.find("op-a").expect("record").state,
            OperationState::Quarantined
        );
    }

    #[cfg(unix)]
    #[test]
    fn purge_never_deletes_a_replacement_holding_area() {
        // Simulates the payload root path being swapped between validation
        // and deletion: the derived path now points at a different object,
        // so the identity check refuses and nothing in the replacement is
        // deleted.
        let (dir, layout) = layout();
        let source = dir.path().join("home/cache");
        write_source(&source, 10);
        quarantine(&layout, "op-a", &source, SourceKind::File);
        let original_root = layout.payload_root.clone();
        let moved_root = dir.path().join("payloads-original");
        std::fs::rename(&original_root, &moved_root).expect("move root");
        std::fs::create_dir_all(original_root.join("op-a")).expect("replacement dir");
        let victim = original_root.join("op-a").join("item");
        std::fs::write(&victim, b"do not delete").expect("victim");
        let outcome =
            purge(&layout, &["op-a".to_owned()], &["op-a".to_owned()]).expect("refusal reported");
        assert_eq!(outcome.removed.len(), 0);
        assert!(outcome.failures[0].reason.contains("identity"));
        assert!(victim.exists(), "replacement object untouched");
        assert!(
            moved_root.join("op-a/item").exists(),
            "original payload untouched"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn purge_partial_deletion_keeps_recovery_state_and_is_not_success() {
        use std::os::unix::fs::PermissionsExt;
        let (dir, layout) = layout();
        let source = dir.path().join("home/cache");
        std::fs::create_dir_all(source.join("locked")).expect("dir");
        std::fs::write(source.join("locked/kept"), b"keep").expect("file");
        quarantine(&layout, "op-a", &source, SourceKind::Directory);
        let locked = layout.payload_path("op-a").join("locked");
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o500))
            .expect("read-only subdir");
        let outcome =
            purge(&layout, &["op-a".to_owned()], &["op-a".to_owned()]).expect("partial reported");
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o700)).ok();
        assert!(
            outcome.removed.is_empty(),
            "partial deletion is not success"
        );
        assert_eq!(outcome.failures.len(), 1);
        assert!(outcome.failures[0].partial);
        assert!(outcome.failures[0].payload_remains);
        let manifest = load_manifest(&layout).expect("manifest");
        let record = manifest.find("op-a").expect("record kept");
        assert_eq!(record.state, OperationState::RecoveryRequired);
        assert!(record.purge_started);
        // Recovery must not turn a partially deleted payload back into a
        // clean `quarantined` claim; it reports inspection instead.
        let report = recover(&layout, 2, &|_| None).expect("recover");
        assert_eq!(report.purged.len(), 0);
        assert!(
            report
                .unresolved
                .iter()
                .any(|entry| entry.operation_id == "op-a")
        );
        let manifest = load_manifest(&layout).expect("manifest");
        assert_eq!(
            manifest.find("op-a").expect("record").state,
            OperationState::RecoveryRequired
        );
    }

    #[test]
    fn recovery_removes_a_purge_record_only_when_the_payload_is_verified_absent() {
        let (dir, layout) = layout();
        let source = dir.path().join("home/cache");
        write_source(&source, 10);
        quarantine(&layout, "op-a", &source, SourceKind::File);
        std::fs::remove_file(layout.payload_path("op-a")).expect("simulate finished delete");
        let mut manifest = load_manifest(&layout).expect("manifest");
        {
            let record = manifest.find_mut("op-a").expect("record");
            record.state = OperationState::RecoveryRequired;
            record.recovery_from = Some(OperationState::Quarantined);
            record.purge_started = true;
            record.message = Some("permanent removal in progress".to_owned());
        }
        manifest.save(&layout, None).expect("save");
        let inspection = recover(&layout, 2, &|_| None).expect("inspect");
        assert!(!inspection.changed);
        assert_eq!(inspection.purged.len(), 0, "never finalized automatically");
        assert_eq!(inspection.unresolved.len(), 1);
        assert!(inspection.unresolved[0].explicit_reconciliation_available);
        assert!(
            load_manifest(&layout)
                .expect("manifest")
                .find("op-a")
                .is_some(),
            "inspection keeps the manifest evidence"
        );
        let reports = reconcile_offered(&layout, &|_| None);
        assert_eq!(reports.len(), 1);
        assert_eq!(reports[0].purged, vec!["op-a".to_owned()]);
        assert!(
            load_manifest(&layout)
                .expect("manifest")
                .find("op-a")
                .is_none()
        );
        assert!(!layout.operation_dir("op-a").exists());
    }

    #[cfg(unix)]
    #[test]
    fn purge_refuses_a_payload_whose_type_changed() {
        let (dir, layout) = layout();
        let source = dir.path().join("home/cache");
        write_source(&source, 10);
        quarantine(&layout, "op-a", &source, SourceKind::File);
        let payload = layout.payload_path("op-a");
        std::fs::remove_file(&payload).expect("remove");
        std::fs::create_dir_all(&payload).expect("replace with dir");
        let outcome =
            purge(&layout, &["op-a".to_owned()], &["op-a".to_owned()]).expect("refusal reported");
        assert_eq!(outcome.removed.len(), 0);
        assert!(
            outcome.failures[0].reason.contains("type")
                || outcome.failures[0].reason.contains("identity"),
            "{}",
            outcome.failures[0].reason
        );
        assert!(payload.exists());
    }

    #[test]
    fn purge_never_touches_untracked_files_in_the_payload_root() {
        let (dir, layout) = layout();
        let source = dir.path().join("home/cache");
        write_source(&source, 3);
        quarantine(&layout, "op-a", &source, SourceKind::File);
        let untracked = layout.payload_root.join("not-tracked");
        std::fs::create_dir_all(&untracked).expect("untracked");
        std::fs::write(untracked.join("keep"), b"keep").expect("keep");
        purge(&layout, &["op-a".to_owned()], &["op-a".to_owned()]).expect("purge");
        assert!(untracked.join("keep").exists());
    }

    #[test]
    fn purge_refuses_recovery_required_records() {
        let (dir, layout) = layout();
        let source = dir.path().join("home/cache");
        write_source(&source, 3);
        quarantine(&layout, "op-a", &source, SourceKind::File);
        mark_recovery_required(&layout, "op-a", "needs inspection", 3).expect("mark");
        let outcome = purge(&layout, &["op-a".to_owned()], &["op-a".to_owned()])
            .expect("item refusal is reported per item");
        assert_eq!(outcome.removed.len(), 0);
        assert_eq!(outcome.failures.len(), 1);
        assert!(outcome.failures[0].reason.contains("recovery_required"));
        assert!(layout.payload_path("op-a").exists());
        assert!(
            load_manifest(&layout)
                .expect("manifest")
                .find("op-a")
                .is_some()
        );
    }

    #[test]
    fn reserve_writes_prepared_records_before_any_move() {
        let (dir, layout) = layout();
        let source = dir.path().join("home/cache");
        write_source(&source, 10);

        let entry = record(&layout, "op-1", &source, SourceKind::File);
        reserve(&layout, vec![entry]).expect("reserve");

        let manifest = load_manifest(&layout).expect("load");
        assert_eq!(manifest.operations[0].state, OperationState::Prepared);
        assert!(source.exists(), "reserving must not move anything");
    }

    #[test]
    fn quarantine_and_restore_round_trip() {
        let (dir, layout) = layout();
        let source = dir.path().join("home/cache");
        write_source(&source, 10);

        quarantine(&layout, "op-1", &source, SourceKind::File);
        let manifest = load_manifest(&layout).expect("load");
        assert_eq!(manifest.operations[0].state, OperationState::Quarantined);
        assert!(!source.exists());
        assert!(layout.payload_path("op-1").exists());

        let outcome = restore(&layout, "op-1", 3).expect("restore");
        assert_eq!(outcome.restored_path, source);
        assert!(source.exists());
        assert!(!layout.payload_path("op-1").exists());

        let manifest = load_manifest(&layout).expect("load");
        assert_eq!(manifest.operations[0].state, OperationState::Restored);
    }

    #[test]
    fn restore_refuses_an_occupied_destination() {
        let (dir, layout) = layout();
        let source = dir.path().join("home/cache");
        write_source(&source, 10);
        quarantine(&layout, "op-1", &source, SourceKind::File);

        write_source(&source, 5);
        let error = restore(&layout, "op-1", 3).expect_err("must conflict");
        assert!(matches!(error, QuarantineError::Conflict { .. }));
        assert!(layout.payload_path("op-1").exists(), "payload untouched");
        assert_eq!(std::fs::read(&source).expect("read"), vec![b'x'; 5]);
    }

    #[test]
    fn restore_rejects_unknown_and_invalid_states() {
        let (_dir, layout) = layout();
        assert!(matches!(
            restore(&layout, "op-missing", 1),
            Err(QuarantineError::NotFound(_))
        ));
    }

    #[test]
    fn recovery_marks_an_interrupted_move_as_quarantined() {
        let (dir, layout) = layout();
        let source = dir.path().join("home/cache");
        write_source(&source, 10);
        let entry = record(&layout, "op-1", &source, SourceKind::File);
        reserve(&layout, vec![entry]).expect("reserve");
        std::fs::create_dir_all(layout.operation_dir("op-1")).expect("dir");
        crate::platform::rename_noreplace(&source, &layout.payload_path("op-1")).expect("move");

        let measure = |_: &Path| {
            Some(MeasuredPayload {
                apparent_bytes: 10,
                allocated_bytes: None,
                files: 1,
                directories: 0,
            })
        };
        let inspection = recover(&layout, 5, &|_| None).expect("inspect");
        assert!(!inspection.changed, "inspection is read-only");
        assert_eq!(inspection.unresolved.len(), 1);
        assert!(inspection.unresolved[0].explicit_reconciliation_available);
        assert_eq!(
            load_manifest(&layout).expect("load").operations[0].state,
            OperationState::Prepared,
            "inspection did not mutate state"
        );
        let reports = reconcile_offered(&layout, &measure);
        assert_eq!(reports.len(), 1);
        assert!(reports[0].changed);
        assert_eq!(reports[0].reconciled[0].to, OperationState::Quarantined);
        let manifest = load_manifest(&layout).expect("load");
        assert_eq!(manifest.operations[0].state, OperationState::Quarantined);
        assert_eq!(manifest.operations[0].actual_bytes, Some(10));
    }

    #[test]
    fn recovery_marks_an_unmoved_operation_failed() {
        let (dir, layout) = layout();
        let source = dir.path().join("home/cache");
        write_source(&source, 10);
        let entry = record(&layout, "op-1", &source, SourceKind::File);
        reserve(&layout, vec![entry]).expect("reserve");
        std::fs::create_dir_all(layout.operation_dir("op-1")).expect("dir");

        let inspection = recover(&layout, 5, &|_| None).expect("inspect");
        assert!(!inspection.changed);
        assert!(inspection.unresolved[0].explicit_reconciliation_available);
        assert!(
            layout.operation_dir("op-1").exists(),
            "inspection removes nothing"
        );
        let reports = reconcile_offered(&layout, &|_| None);
        assert_eq!(reports[0].reconciled[0].to, OperationState::Failed);
        assert!(source.exists());
        assert!(
            !layout.operation_dir("op-1").exists(),
            "explicit action removes empty dir"
        );
    }

    #[test]
    fn recovery_reports_ambiguous_operations_without_guessing() {
        let (dir, layout) = layout();
        let source = dir.path().join("home/cache");
        write_source(&source, 10);
        let entry = record(&layout, "op-1", &source, SourceKind::File);
        reserve(&layout, vec![entry]).expect("reserve");
        std::fs::create_dir_all(layout.operation_dir("op-1")).expect("dir");
        // Simulate both existing: move a copy, keep the source.
        std::fs::copy(&source, layout.payload_path("op-1")).expect("copy");

        let report = recover(&layout, 5, &|_| None).expect("inspect");
        assert!(!report.changed);
        assert_eq!(report.unresolved.len(), 1);
        assert!(!report.unresolved[0].explicit_reconciliation_available);
        assert!(
            reconcile_recovery(
                &layout,
                "op-1",
                &report.unresolved[0].snapshot_fingerprint,
                5,
                &|_| None
            )
            .is_err(),
            "ambiguous evidence cannot be reconciled"
        );
        assert!(source.exists());
        assert!(layout.payload_path("op-1").exists());
    }

    #[test]
    fn recovery_reports_orphans_without_deleting_them() {
        let (_dir, layout) = layout();
        let orphan = layout.payload_root.join("op-orphan");
        std::fs::create_dir_all(&orphan).expect("dir");
        write_source(&orphan.join("item"), 4);

        let report = recover(&layout, 5, &|_| None).expect("recover");
        assert_eq!(report.orphans, vec![orphan.clone()]);
        assert!(orphan.join("item").exists(), "orphans are never deleted");
    }

    #[test]
    fn recovery_resolves_a_stuck_prepared_operation_with_a_payload() {
        let (dir, layout) = layout();
        let source = dir.path().join("home/cache");
        write_source(&source, 10);
        let entry = record(&layout, "op-stuck", &source, SourceKind::File);
        reserve(&layout, vec![entry]).expect("reserve");
        std::fs::create_dir_all(layout.operation_dir("op-stuck")).expect("op dir");
        crate::platform::rename_noreplace(&source, &layout.payload_path("op-stuck")).expect("move");
        mark_recovery_required(&layout, "op-stuck", "ambiguous completion", 2)
            .expect("mark recovery");

        let inspection = recover(&layout, 5, &|_| None).expect("inspect");
        assert_eq!(inspection.unresolved.len(), 1);
        assert!(inspection.unresolved[0].explicit_reconciliation_available);
        assert_eq!(
            load_manifest(&layout).expect("manifest").operations[0].state,
            OperationState::RecoveryRequired
        );
        reconcile_offered(&layout, &|_| None);
        let manifest = load_manifest(&layout).expect("manifest");
        assert_eq!(manifest.operations[0].state, OperationState::Quarantined);
        assert!(layout.payload_path("op-stuck").exists());
    }

    #[test]
    fn recovery_resolves_a_stuck_restore_to_restored() {
        let (dir, layout) = layout();
        let source = dir.path().join("home/cache");
        write_source(&source, 10);
        quarantine(&layout, "op-stuck", &source, SourceKind::File);
        mark_recovery_required(&layout, "op-stuck", "restore was ambiguous", 2)
            .expect("mark recovery");
        crate::platform::rename_noreplace(&layout.payload_path("op-stuck"), &source)
            .expect("simulate restored payload");

        let inspection = recover(&layout, 5, &|_| None).expect("inspect");
        assert_eq!(inspection.unresolved.len(), 1);
        assert!(inspection.unresolved[0].explicit_reconciliation_available);
        reconcile_offered(&layout, &|_| None);
        let manifest = load_manifest(&layout).expect("manifest");
        assert_eq!(manifest.operations[0].state, OperationState::Restored);
        assert!(source.exists());
    }

    #[test]
    fn a_failed_record_can_never_hide_a_payload() {
        let (dir, layout) = layout();
        let source = dir.path().join("home/cache");
        write_source(&source, 10);
        let entry = record(&layout, "op-failed", &source, SourceKind::File);
        reserve(&layout, vec![entry]).expect("reserve");
        mark_failed(&layout, "op-failed", "rename reported an error", 2).expect("mark failed");
        std::fs::create_dir_all(layout.operation_dir("op-failed")).expect("op dir");
        crate::platform::rename_noreplace(&source, &layout.payload_path("op-failed"))
            .expect("move after the failed mark");

        let report = recover(&layout, 5, &|_| None).expect("inspect");
        assert_eq!(report.unresolved.len(), 1);
        assert_eq!(
            load_manifest(&layout).expect("manifest").operations[0].state,
            OperationState::Failed,
            "inspection preserves contradictory evidence"
        );
        assert!(!report.unresolved[0].explicit_reconciliation_available);
        assert!(
            reconcile_recovery(
                &layout,
                "op-failed",
                &report.unresolved[0].snapshot_fingerprint,
                5,
                &|_| None
            )
            .is_err(),
            "contradictory evidence is preserved, not rewritten"
        );
        let manifest = load_manifest(&layout).expect("manifest");
        assert_eq!(manifest.operations[0].state, OperationState::Failed);
        assert!(layout.payload_path("op-failed").exists());
    }

    #[test]
    fn corrupt_manifest_blocks_reserve() {
        let (dir, layout) = layout();
        std::fs::create_dir_all(layout.manifest_path.parent().expect("parent")).expect("dirs");
        std::fs::write(&layout.manifest_path, b"{broken").expect("write");
        let source = dir.path().join("home/cache");
        write_source(&source, 10);
        let entry = record(&layout, "op-1", &source, SourceKind::File);

        assert!(matches!(
            reserve(&layout, vec![entry]),
            Err(QuarantineError::Corrupt(_))
        ));
        assert!(source.exists());
    }

    #[test]
    fn restore_after_payload_removal_requires_recovery() {
        let (dir, layout) = layout();
        let source = dir.path().join("home/cache");
        write_source(&source, 10);
        quarantine(&layout, "op-1", &source, SourceKind::File);
        std::fs::remove_file(layout.payload_path("op-1")).expect("remove payload");
        std::fs::remove_dir(layout.operation_dir("op-1")).expect("remove dir");

        let error = restore(&layout, "op-1", 3).expect_err("must fail");
        assert!(matches!(error, QuarantineError::RecoveryRequired { .. }));
    }

    #[test]
    fn bounded_messages_are_truncated() {
        assert_eq!(super::bounded("short", 10), "short");
        assert!(super::bounded(&"x".repeat(300), 10).chars().count() <= 10);
    }

    #[test]
    fn purge_removes_the_empty_operation_dir_and_recovery_has_no_orphans() {
        let (dir, layout) = layout();
        let source = dir.path().join("home/cache");
        write_source(&source, 10);
        quarantine(&layout, "op-a", &source, SourceKind::File);
        let outcome = purge(&layout, &["op-a".to_owned()], &["op-a".to_owned()]).expect("purge");
        assert_eq!(outcome.removed, vec!["op-a".to_owned()]);
        assert!(
            !layout.operation_dir("op-a").exists(),
            "empty operation dir is removed after purge"
        );
        let report = recover(&layout, 3, &|_| None).expect("recover");
        assert!(report.orphans.is_empty(), "{:?}", report.orphans);
    }

    #[test]
    fn purge_refuses_a_corrupt_manifest_without_touching_the_payload() {
        let (dir, layout) = layout();
        let source = dir.path().join("home/cache");
        write_source(&source, 10);
        let sentinel = dir.path().join("home/sentinel");
        write_source(&sentinel, 7);
        quarantine(&layout, "op-a", &source, SourceKind::File);
        std::fs::write(&layout.manifest_path, b"{not valid json").expect("corrupt");
        let error = purge(&layout, &["op-a".to_owned()], &["op-a".to_owned()])
            .expect_err("corrupt manifest must refuse");
        assert!(matches!(error, QuarantineError::Corrupt(_)), "{error:?}");
        assert!(layout.payload_path("op-a").exists());
        assert_eq!(std::fs::read(&sentinel).expect("sentinel"), vec![b'x'; 7]);
    }

    #[cfg(unix)]
    #[test]
    fn purge_refuses_an_absolute_symlink_in_the_payload() {
        let (dir, layout) = layout();
        let source = dir.path().join("home/cache");
        std::fs::create_dir_all(&source).expect("dir");
        std::fs::write(source.join("file"), b"x").expect("file");
        let sentinel = dir.path().join("home/sentinel");
        std::fs::write(&sentinel, b"keep").expect("sentinel");
        std::os::unix::fs::symlink(&sentinel, source.join("link")).expect("symlink");
        quarantine(&layout, "op-a", &source, SourceKind::Directory);
        let outcome =
            purge(&layout, &["op-a".to_owned()], &["op-a".to_owned()]).expect("refusal reported");
        assert_eq!(outcome.removed.len(), 0);
        assert!(
            outcome.failures[0].reason.contains("symlink"),
            "{}",
            outcome.failures[0].reason
        );
        assert!(layout.payload_path("op-a").exists());
        assert_eq!(std::fs::read(&sentinel).expect("sentinel"), b"keep");
    }

    #[test]
    fn recovery_keeps_an_interrupted_purge_with_the_payload_present() {
        let (dir, layout) = layout();
        let source = dir.path().join("home/cache");
        write_source(&source, 10);
        let sentinel = dir.path().join("home/sentinel");
        write_source(&sentinel, 5);
        quarantine(&layout, "op-a", &source, SourceKind::File);
        let mut manifest = load_manifest(&layout).expect("manifest");
        {
            let record = manifest.find_mut("op-a").expect("record");
            record.state = OperationState::RecoveryRequired;
            record.recovery_from = Some(OperationState::Quarantined);
            record.purge_started = true;
            record.message = Some("permanent removal in progress".to_owned());
        }
        manifest.save(&layout, None).expect("save");
        let report = recover(&layout, 4, &|_| None).expect("recover");
        assert_eq!(report.purged.len(), 0);
        assert_eq!(report.unresolved.len(), 1);
        assert_eq!(report.unresolved[0].operation_id, "op-a");
        assert!(!report.unresolved[0].explicit_reconciliation_available);
        assert!(report.unresolved[0].potentially_recoverable);
        assert!(
            reconcile_recovery(
                &layout,
                "op-a",
                &report.unresolved[0].snapshot_fingerprint,
                5,
                &|_| None
            )
            .is_err(),
            "present payload cannot be finalized or retried"
        );
        let record = load_manifest(&layout).expect("manifest");
        let record = record.find("op-a").expect("record kept");
        assert_eq!(record.state, OperationState::RecoveryRequired);
        assert!(layout.payload_path("op-a").exists(), "no automatic retry");
        assert_eq!(std::fs::read(&sentinel).expect("sentinel"), vec![b'x'; 5]);
    }

    #[test]
    fn recovery_refuses_to_finalize_when_leftover_purge_entries_remain() {
        let (dir, layout) = layout();
        let source = dir.path().join("home/cache");
        write_source(&source, 10);
        quarantine(&layout, "op-a", &source, SourceKind::File);
        std::fs::remove_file(layout.payload_path("op-a")).expect("remove payload");
        let leftover = layout.operation_dir("op-a").join(".purging-op-a-1");
        std::fs::write(&leftover, b"leftover").expect("leftover");
        let mut manifest = load_manifest(&layout).expect("manifest");
        {
            let record = manifest.find_mut("op-a").expect("record");
            record.state = OperationState::RecoveryRequired;
            record.recovery_from = Some(OperationState::Quarantined);
            record.purge_started = true;
            record.message = Some("partial deletion: test".to_owned());
        }
        manifest.save(&layout, None).expect("save");
        let report = recover(&layout, 4, &|_| None).expect("recover");
        assert_eq!(report.purged.len(), 0);
        assert_eq!(report.unresolved.len(), 1);
        assert!(
            report.unresolved[0].reason.contains("leftover"),
            "{}",
            report.unresolved[0].reason
        );
        assert!(!report.unresolved[0].explicit_reconciliation_available);
        assert!(
            load_manifest(&layout)
                .expect("manifest")
                .find("op-a")
                .is_some(),
            "record stays recovery_required"
        );
        assert!(leftover.exists(), "leftover is never auto-deleted");
    }

    #[cfg(unix)]
    #[test]
    fn recovery_reports_unreadable_operation_dir_as_unresolved() {
        use std::os::unix::fs::PermissionsExt;
        let (temp, layout) = layout();
        let source = temp.path().join("home/cache");
        write_source(&source, 10);
        quarantine(&layout, "op-a", &source, SourceKind::File);
        let mut manifest = load_manifest(&layout).expect("manifest");
        {
            let record = manifest.find_mut("op-a").expect("record");
            record.state = OperationState::RecoveryRequired;
            record.recovery_from = Some(OperationState::Quarantined);
            record.purge_started = true;
            record.message = Some("permanent removal in progress".to_owned());
        }
        manifest.save(&layout, None).expect("save");
        let op_dir = layout.operation_dir("op-a");
        let original = std::fs::metadata(&op_dir).expect("meta").permissions();
        std::fs::set_permissions(&op_dir, std::fs::Permissions::from_mode(0o000))
            .expect("unreadable");
        let report = recover(&layout, 4, &|_| None).expect("recover");
        std::fs::set_permissions(&op_dir, original).expect("restore perms");
        assert_eq!(report.purged.len(), 0);
        assert_eq!(report.unresolved.len(), 1);
        assert!(report.unresolved[0].reason.contains("cannot"));
        assert!(layout.payload_path("op-a").exists());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn purge_partial_failure_reports_remaining_bytes_and_keeps_the_sentinel() {
        use std::os::unix::fs::PermissionsExt;
        let (dir, layout) = layout();
        let source = dir.path().join("home/cache");
        std::fs::create_dir_all(source.join("locked")).expect("dir");
        std::fs::write(source.join("data.bin"), vec![b'x'; 10]).expect("data");
        std::fs::write(source.join("locked/keep"), b"keep").expect("keep");
        let sentinel = dir.path().join("home/sentinel");
        std::fs::write(&sentinel, b"keep").expect("sentinel");
        quarantine(&layout, "op-a", &source, SourceKind::Directory);
        let locked = layout.payload_path("op-a").join("locked");
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o500))
            .expect("read-only subdir");
        let outcome =
            purge(&layout, &["op-a".to_owned()], &["op-a".to_owned()]).expect("partial reported");
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o700)).ok();
        assert_eq!(outcome.removed.len(), 0);
        let failure = &outcome.failures[0];
        assert!(failure.partial);
        assert!(failure.payload_remains);
        let remaining = failure.remaining_bytes.expect("remaining measured");
        assert!(
            remaining == 4 || remaining == 14,
            "unexpected remaining bytes: {remaining}"
        );
        assert_eq!(failure.deleted_bytes, 14 - remaining);
        assert_eq!(outcome.retained_bytes(), remaining);
        assert_eq!(outcome.partially_deleted_bytes(), 14 - remaining);
        assert_eq!(std::fs::read(&sentinel).expect("sentinel"), b"keep");
        assert_eq!(
            load_manifest(&layout)
                .expect("manifest")
                .find("op-a")
                .expect("record")
                .state,
            OperationState::RecoveryRequired
        );
    }

    #[cfg(unix)]
    #[test]
    fn sparse_purge_reports_apparent_bytes_not_allocated_blocks() {
        use std::os::unix::fs::MetadataExt as _;
        let (dir, layout) = layout();
        let source = dir.path().join("home/sparse.bin");
        std::fs::create_dir_all(source.parent().expect("parent")).expect("dirs");
        let file = std::fs::File::create(&source).expect("create");
        file.set_len(1024 * 1024).expect("sparse length");
        let allocated = std::fs::metadata(&source).expect("meta").blocks() * 512;
        quarantine(&layout, "op-a", &source, SourceKind::File);
        let outcome =
            purge(&layout, &["op-a".to_owned()], &["op-a".to_owned()]).expect("purge sparse");
        assert_eq!(outcome.removed, vec!["op-a".to_owned()]);
        assert_eq!(outcome.removed_bytes, 1024 * 1024);
        assert!(
            allocated < 1024 * 1024,
            "fixture should actually be sparse: allocated={allocated}"
        );
        assert_eq!(
            outcome.total_deleted_bytes(),
            1024 * 1024,
            "deleted accounting is apparent size; reclaim is reported separately"
        );
    }

    #[test]
    fn purge_outcome_accounting_methods_separate_partial_and_unreconciled_bytes() {
        let outcome = super::PurgeOutcome {
            removed: vec!["ok".to_owned()],
            removed_bytes: 500,
            free_before: Some(1_000),
            free_after: Some(1_200),
            failures: vec![
                super::PurgeFailure {
                    operation_id: "partial".to_owned(),
                    reason: "partial deletion".to_owned(),
                    partial: true,
                    payload_remains: true,
                    remaining_bytes: Some(300),
                    deleted_bytes: 700,
                },
                super::PurgeFailure {
                    operation_id: "unreconciled".to_owned(),
                    reason: "payload was deleted but the holding list could not be updated"
                        .to_owned(),
                    partial: true,
                    payload_remains: false,
                    remaining_bytes: Some(0),
                    deleted_bytes: 1_000,
                },
            ],
            reconciled: Vec::new(),
            active_writers: Vec::new(),
            writer_detection_incomplete: false,
        };
        assert_eq!(outcome.retained_bytes(), 300);
        assert_eq!(outcome.partially_deleted_bytes(), 700);
        assert_eq!(outcome.unreconciled_deleted_bytes(), 1_000);
        assert_eq!(outcome.total_deleted_bytes(), 2_200);
        assert_eq!(outcome.free_delta(), Some(200));
    }

    #[test]
    fn purge_manifest_finalization_failure_reports_not_success_and_recovers() {
        let (dir, layout) = layout();
        let source = dir.path().join("home/cache");
        write_source(&source, 10);
        let other = dir.path().join("home/other");
        write_source(&other, 7);
        let sentinel = dir.path().join("home/sentinel");
        write_source(&sentinel, 5);
        quarantine(&layout, "op-a", &source, SourceKind::File);
        quarantine(&layout, "op-b", &other, SourceKind::File);
        let selected = vec!["op-a".to_owned(), "op-b".to_owned()];
        let mut outcome = None;
        with_purge_save_failure_at(Some(2), || {
            outcome = Some(purge(&layout, &selected, &selected).expect("outcome"));
        });
        let outcome = outcome.expect("outcome");
        assert_eq!(outcome.removed.len(), 0, "not reported as success");
        assert_eq!(outcome.failures.len(), 2);
        let finalize = &outcome.failures[0];
        assert_eq!(finalize.operation_id, "op-a");
        assert!(finalize.partial);
        assert!(!finalize.payload_remains);
        assert_eq!(finalize.remaining_bytes, Some(0));
        assert_eq!(finalize.deleted_bytes, 10);
        assert!(
            finalize
                .reason
                .contains("holding list could not be updated"),
            "{}",
            finalize.reason
        );
        assert_eq!(outcome.unreconciled_deleted_bytes(), 10);
        assert_eq!(outcome.total_deleted_bytes(), 10);
        let pending = &outcome.failures[1];
        assert_eq!(pending.operation_id, "op-b");
        assert!(
            pending.reason.contains("not attempted"),
            "{}",
            pending.reason
        );
        assert!(
            layout.payload_path("op-b").exists(),
            "unselected-by-failure kept"
        );
        assert!(!layout.payload_path("op-a").exists());
        let manifest = load_manifest(&layout).expect("manifest");
        assert_eq!(
            manifest.find("op-a").expect("record").state,
            OperationState::RecoveryRequired
        );
        assert!(manifest.find("op-a").expect("record").purge_started);
        assert_eq!(
            manifest.find("op-b").expect("record").state,
            OperationState::Quarantined
        );
        assert_eq!(std::fs::read(&sentinel).expect("sentinel"), vec![b'x'; 5]);
        let inspection = recover(&layout, 4, &|_| None).expect("inspect");
        assert_eq!(inspection.unresolved.len(), 1);
        assert!(inspection.unresolved[0].explicit_reconciliation_available);
        let report = reconcile_recovery(
            &layout,
            "op-a",
            &inspection.unresolved[0].snapshot_fingerprint,
            5,
            &|_| None,
        )
        .expect("explicitly finalize absent purge record");
        assert_eq!(report.purged, vec!["op-a".to_owned()]);
        let after = recover(&layout, 6, &|_| None).expect("inspect clean");
        assert_eq!(after.orphans.len(), 0);
        assert!(
            load_manifest(&layout)
                .expect("manifest")
                .find("op-a")
                .is_none()
        );
        assert!(
            layout.payload_path("op-b").exists(),
            "recovery never deletes other items"
        );
    }

    #[cfg(unix)]
    #[test]
    fn recovery_manifest_write_failure_stays_recoverable() {
        use std::os::unix::fs::PermissionsExt;
        let (temp, layout) = layout();
        let source = temp.path().join("home/cache");
        write_source(&source, 10);
        quarantine(&layout, "op-a", &source, SourceKind::File);
        std::fs::remove_file(layout.payload_path("op-a")).expect("remove payload");
        let mut manifest = load_manifest(&layout).expect("manifest");
        {
            let record = manifest.find_mut("op-a").expect("record");
            record.state = OperationState::RecoveryRequired;
            record.recovery_from = Some(OperationState::Quarantined);
            record.purge_started = true;
            record.message = Some("permanent removal in progress".to_owned());
        }
        manifest.save(&layout, None).expect("save");
        let inspection = recover(&layout, 4, &|_| None).expect("inspect is read-only");
        let fingerprint = inspection.unresolved[0].snapshot_fingerprint.clone();
        let quarantine_dir = layout.payload_root.parent().expect("quarantine dir");
        let original = std::fs::metadata(quarantine_dir)
            .expect("meta")
            .permissions();
        std::fs::set_permissions(quarantine_dir, std::fs::Permissions::from_mode(0o500))
            .expect("read-only");
        let failed = reconcile_recovery(&layout, "op-a", &fingerprint, 4, &|_| None)
            .expect_err("manifest write fails");
        std::fs::set_permissions(quarantine_dir, original).expect("restore perms");
        assert!(
            matches!(failed, QuarantineError::Corrupt(ref message) if message.contains("cannot write manifest")),
            "{failed:?}"
        );
        assert!(
            load_manifest(&layout)
                .expect("manifest")
                .find("op-a")
                .is_some(),
            "record survives failed recovery write"
        );
        let report = reconcile_recovery(&layout, "op-a", &fingerprint, 5, &|_| None)
            .expect("recover after write works");
        assert_eq!(report.purged, vec!["op-a".to_owned()]);
        assert!(
            load_manifest(&layout)
                .expect("manifest")
                .find("op-a")
                .is_none()
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn purge_removes_the_verified_object_while_a_writer_continues_after_quarantine() {
        let (dir, layout) = layout();
        let source = dir.path().join("home/cache");
        std::fs::create_dir_all(&source).expect("dir");
        std::fs::write(source.join("held"), b"data").expect("file");
        let sentinel = dir.path().join("home/sentinel");
        std::fs::write(&sentinel, b"keep").expect("sentinel");
        quarantine(&layout, "op-a", &source, SourceKind::Directory);
        let held = layout.payload_path("op-a").join("held");
        let ready = dir.path().join("writer-ready");
        let spawn_gate = crate::quarantine::lock::test_spawn_guard();
        let mut child = std::process::Command::new("/bin/sh")
            .arg("-c")
            .arg("exec 3>>\"$1\"; printf x >&3; printf ready >\"$2\"; sleep 15")
            .arg("_")
            .arg(&held)
            .arg(&ready)
            .spawn()
            .expect("writer process");
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while !ready.exists() && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert!(ready.exists(), "writer failed to open the quarantined file");
        drop(spawn_gate);
        let outcome = purge(&layout, &["op-a".to_owned()], &["op-a".to_owned()])
            .expect("purge with continuing writer");
        let _ = child.kill();
        let _ = child.wait();
        assert_eq!(outcome.removed, vec!["op-a".to_owned()]);
        assert!(outcome.active_writers.contains(&child.id()));
        assert!(!layout.payload_path("op-a").exists());
        assert_eq!(std::fs::read(&sentinel).expect("sentinel"), b"keep");
    }

    #[test]
    fn recovery_inspection_is_read_only_and_approval_is_snapshot_bound() {
        let (dir, layout) = layout();
        let source = dir.path().join("home/cache");
        write_source(&source, 10);
        quarantine(&layout, "op-a", &source, SourceKind::File);
        std::fs::remove_file(layout.payload_path("op-a")).expect("simulate finished delete");
        let mut manifest = load_manifest(&layout).expect("manifest");
        {
            let record = manifest.find_mut("op-a").expect("record");
            record.state = OperationState::RecoveryRequired;
            record.recovery_from = Some(OperationState::Quarantined);
            record.purge_started = true;
            record.message = Some("permanent removal in progress".to_owned());
        }
        manifest.save(&layout, None).expect("save");
        let before = std::fs::read(&layout.manifest_path).expect("manifest bytes");
        let inspection = recover(&layout, 4, &|_| None).expect("inspect");
        assert!(!inspection.changed);
        assert_eq!(inspection.purged.len(), 0);
        assert_eq!(
            std::fs::read(&layout.manifest_path).expect("manifest bytes"),
            before,
            "inspection must not rewrite the manifest"
        );
        let entry = &inspection.unresolved[0];
        assert!(entry.explicit_reconciliation_available);
        assert!(!entry.potentially_recoverable);
        assert!(!entry.known.is_empty() && !entry.unknown.is_empty());
        let stale = entry.snapshot_fingerprint.clone();
        // Change the record after inspection: the old approval is invalid.
        let mut manifest = load_manifest(&layout).expect("manifest");
        manifest.find_mut("op-a").expect("record").message =
            Some("changed after inspection".to_owned());
        manifest.save(&layout, None).expect("save");
        let error = reconcile_recovery(&layout, "op-a", &stale, 5, &|_| None)
            .expect_err("stale snapshot rejected");
        assert!(error.to_string().contains("approval snapshot"), "{error}");
        assert!(
            load_manifest(&layout)
                .expect("manifest")
                .find("op-a")
                .is_some(),
            "rejected approval changes nothing"
        );
        let fresh = recover(&layout, 6, &|_| None).expect("inspect again");
        let fingerprint = fresh.unresolved[0].snapshot_fingerprint.clone();
        assert_ne!(fingerprint, stale);
        let report = reconcile_recovery(&layout, "op-a", &fingerprint, 7, &|_| None)
            .expect("explicitly finalize after verified absence");
        assert_eq!(report.purged, vec!["op-a".to_owned()]);
        assert!(
            load_manifest(&layout)
                .expect("manifest")
                .find("op-a")
                .is_none()
        );
    }

    #[cfg(unix)]
    #[test]
    fn purge_refuses_mount_identity_mismatch() {
        let (dir, layout) = layout();
        let source = dir.path().join("home/cache");
        write_source(&source, 10);
        quarantine(&layout, "op-a", &source, SourceKind::File);
        let mut manifest = load_manifest(&layout).expect("manifest");
        let record = manifest.find_mut("op-a").expect("record");
        let live = crate::platform::current()
            .mount_id(&layout.payload_path("op-a"))
            .unwrap_or(9_999);
        record.mount_id = Some(live.wrapping_add(1));
        manifest.save(&layout, None).expect("save");
        let outcome =
            purge(&layout, &["op-a".to_owned()], &["op-a".to_owned()]).expect("refusal reported");
        assert_eq!(outcome.removed.len(), 0);
        assert!(
            outcome.failures[0].reason.contains("mount"),
            "{}",
            outcome.failures[0].reason
        );
        assert!(layout.payload_path("op-a").exists());
    }

    #[cfg(unix)]
    #[test]
    fn purge_refuses_birth_time_mismatch() {
        let (dir, layout) = layout();
        let source = dir.path().join("home/cache");
        write_source(&source, 10);
        quarantine(&layout, "op-a", &source, SourceKind::File);
        let mut manifest = load_manifest(&layout).expect("manifest");
        let record = manifest.find_mut("op-a").expect("record");
        let live = crate::platform::current()
            .birth_time(&layout.payload_path("op-a"))
            .unwrap_or((1, 0));
        record.birth_time_secs = Some(live.0.wrapping_add(1));
        record.birth_time_nanos = Some(live.1);
        manifest.save(&layout, None).expect("save");
        let outcome =
            purge(&layout, &["op-a".to_owned()], &["op-a".to_owned()]).expect("refusal reported");
        assert_eq!(outcome.removed.len(), 0);
        assert!(
            outcome.failures[0].reason.contains("birth"),
            "{}",
            outcome.failures[0].reason
        );
        assert!(layout.payload_path("op-a").exists());
    }

    #[cfg(unix)]
    #[test]
    fn historical_record_without_extra_identity_metadata_still_purges() {
        let (dir, layout) = layout();
        let source = dir.path().join("home/cache");
        write_source(&source, 10);
        quarantine(&layout, "op-a", &source, SourceKind::File);
        let mut manifest = load_manifest(&layout).expect("manifest");
        let record = manifest.find_mut("op-a").expect("record");
        record.mount_id = None;
        record.birth_time_secs = None;
        record.birth_time_nanos = None;
        manifest.save(&layout, None).expect("save");
        let outcome = purge(&layout, &["op-a".to_owned()], &["op-a".to_owned()])
            .expect("historical record accepted");
        assert_eq!(outcome.removed, vec!["op-a".to_owned()]);
    }

    #[cfg(unix)]
    #[test]
    fn restore_refuses_birth_time_mismatch() {
        let (dir, layout) = layout();
        let source = dir.path().join("home/cache");
        write_source(&source, 10);
        quarantine(&layout, "op-a", &source, SourceKind::File);
        let mut manifest = load_manifest(&layout).expect("manifest");
        let record = manifest.find_mut("op-a").expect("record");
        let live = crate::platform::current()
            .birth_time(&layout.payload_path("op-a"))
            .unwrap_or((1, 0));
        record.birth_time_secs = Some(live.0.wrapping_add(1));
        record.birth_time_nanos = Some(live.1);
        manifest.save(&layout, None).expect("save");
        let error = restore(&layout, "op-a", 5).expect_err("mismatch rejects restore");
        assert!(
            matches!(error, QuarantineError::RecoveryRequired { .. }),
            "{error:?}"
        );
        assert!(error.to_string().contains("birth"), "{error}");
        assert!(layout.payload_path("op-a").exists());
        assert!(!source.exists());
    }

    #[test]
    fn mark_quarantined_records_available_mount_and_birth_identity() {
        let (dir, layout) = layout();
        let source = dir.path().join("home/cache");
        write_source(&source, 842);
        quarantine(&layout, "op-a", &source, SourceKind::File);
        let manifest = load_manifest(&layout).expect("manifest");
        let record = manifest.find("op-a").expect("record");
        let path = layout.payload_path("op-a");
        if let Some(live_mount) = crate::platform::current().mount_id(&path) {
            assert_eq!(record.mount_id, Some(live_mount));
        }
        if let Some((secs, nanos)) = crate::platform::current().birth_time(&path) {
            assert_eq!(record.birth_time_secs, Some(secs));
            assert_eq!(record.birth_time_nanos, Some(nanos));
        }
    }

    #[cfg(unix)]
    #[test]
    fn purge_refuses_a_replaced_operation_dir_and_leaves_replacement_untouched() {
        let (dir, layout) = layout();
        let source = dir.path().join("home/cache");
        write_source(&source, 10);
        quarantine(&layout, "op-a", &source, SourceKind::File);
        let original_dir = layout.operation_dir("op-a");
        let displaced = layout.payload_root.join("op-a-original");
        std::fs::rename(&original_dir, &displaced).expect("displace operation dir");
        std::fs::create_dir_all(layout.operation_dir("op-a")).expect("replacement dir");
        let replacement = layout.payload_path("op-a");
        std::fs::write(&replacement, b"replacement").expect("replacement item");
        let sentinel = dir.path().join("home/sentinel");
        std::fs::write(&sentinel, b"keep").expect("sentinel");
        let outcome =
            purge(&layout, &["op-a".to_owned()], &["op-a".to_owned()]).expect("refusal reported");
        assert_eq!(outcome.removed.len(), 0);
        assert!(
            outcome.failures[0].reason.contains("identity"),
            "{}",
            outcome.failures[0].reason
        );
        assert!(replacement.exists(), "replacement item untouched");
        assert_eq!(std::fs::read(&sentinel).expect("sentinel"), b"keep");
        assert!(
            displaced.join("item").exists(),
            "original displaced operation dir untouched"
        );
    }

    #[test]
    fn batch_purge_approval_is_exact_and_stale_or_tampered_approval_changes_nothing() {
        let (dir, layout) = layout();
        let one = dir.path().join("home/one");
        let two = dir.path().join("home/two");
        write_source(&one, 10);
        write_source(&two, 20);
        quarantine(&layout, "op-a", &one, SourceKind::File);
        quarantine(&layout, "op-b", &two, SourceKind::File);
        let empty = PurgeApproval::from_records(&[]).expect_err("empty rejected");
        assert!(empty.to_string().contains("empty"));
        let approval = approve_purge(&layout, &["op-a".to_owned()]).expect("approval");
        assert_eq!(approval.operation_ids, vec!["op-a".to_owned()]);
        assert_eq!(approval.operation_count, 1);
        assert_eq!(approval.total_apparent_bytes, 10);
        assert_eq!(approval.total_allocated_bytes, None);
        // Tampering totals/snapshots/fingerprint is rejected.
        let mut tampered = approval.clone();
        tampered.total_apparent_bytes = 11;
        assert!(matches!(
            tampered.verify_integrity(),
            Err(QuarantineError::ApprovalConflict(_))
        ));
        let mut changed_ids = approval.clone();
        changed_ids.operation_ids.push("op-b".to_owned());
        assert!(purge_approved(&layout, &changed_ids).is_err());
        assert!(layout.payload_path("op-a").exists());
        assert!(layout.payload_path("op-b").exists());
        // Approval for both, then Process B removes op-b -> A's approval is stale.
        let both = approve_purge(&layout, &["op-a".to_owned(), "op-b".to_owned()]).expect("both");
        let other =
            purge(&layout, &["op-b".to_owned()], &["op-b".to_owned()]).expect("B purges op-b");
        assert_eq!(other.removed, vec!["op-b".to_owned()]);
        let error = purge_approved(&layout, &both).expect_err("stale approval refused");
        assert!(
            matches!(error, QuarantineError::ApprovalConflict(_)),
            "{error:?}"
        );
        assert!(error.to_string().starts_with("CONFLICT:"), "{error}");
        assert!(
            layout.payload_path("op-a").exists(),
            "nothing deleted on stale approval"
        );
        // Approval for X never authorizes Y.
        let x_only = approve_purge(&layout, &["op-a".to_owned()]).expect("x");
        assert!(purge_approved(&layout, &x_only).is_ok());
    }

    #[test]
    fn payload_audit_classifies_synthetic_directories_read_only() {
        let (dir, layout) = layout();
        let source = dir.path().join("home/one");
        write_source(&source, 10);
        quarantine(&layout, "op-matched", &source, SourceKind::File);
        // Orphan directory with valid id.
        std::fs::create_dir_all(layout.operation_dir("op-orphan").join("item")).expect("orphan");
        std::fs::write(layout.operation_dir("op-orphan").join("item/x"), b"abc").expect("x");
        // Incomplete: record exists, item missing.
        let second = dir.path().join("home/two");
        write_source(&second, 5);
        quarantine(&layout, "op-missing", &second, SourceKind::File);
        std::fs::remove_file(layout.payload_path("op-missing")).expect("remove");
        // Ambiguous: matched record plus unexpected top-level entry.
        let third = dir.path().join("home/three");
        write_source(&third, 7);
        quarantine(&layout, "op-ambiguous", &third, SourceKind::File);
        std::fs::write(layout.operation_dir("op-ambiguous").join("extra"), b"x").expect("extra");
        // Unsafe symlink directory.
        #[cfg(unix)]
        std::os::unix::fs::symlink(
            layout.payload_root.join("op-matched"),
            layout.operation_dir("op-link-000"),
        )
        .expect("symlink");
        let manifest_before = std::fs::read(&layout.manifest_path).expect("manifest bytes");
        let report = crate::quarantine::audit_payloads(&layout);
        assert_eq!(
            std::fs::read(&layout.manifest_path).expect("manifest unchanged"),
            manifest_before
        );
        assert_eq!(report.counts.matched, 1, "{report:?}");
        assert_eq!(report.counts.orphaned, 1, "{report:?}");
        assert_eq!(report.counts.incomplete, 1, "{report:?}");
        assert_eq!(report.counts.ambiguous, 1, "{report:?}");
        #[cfg(unix)]
        assert_eq!(report.counts.unsafe_to_inspect, 1, "{report:?}");
        let missing_row = report
            .directories
            .iter()
            .find(|row| row.name == "op-missing")
            .expect("missing row");
        assert!(missing_row.manifest_references_missing_payload);
        assert_eq!(
            missing_row.classification,
            crate::quarantine::PayloadClassification::Incomplete
        );
    }
}

#[cfg(test)]
mod restore_fault_tests {
    use super::{
        Checkpoint, TransactionObserver, mark_quarantined, recover, reserve, restore_inner,
    };
    use crate::quarantine::manifest::{OperationRecord, OperationState, SourceKind};
    use crate::quarantine::{MeasuredPayload, QuarantineError, QuarantineLayout};

    fn quarantine(
        layout: &QuarantineLayout,
        id: &str,
        source: &std::path::Path,
    ) -> OperationRecord {
        let metadata = std::fs::symlink_metadata(source).expect("metadata");
        let identity = crate::platform::file_identity(&metadata).expect("identity");
        let record = OperationRecord {
            operation_id: id.to_owned(),
            candidate_id: "cf-test".to_owned(),
            plan_id: None,
            plan_root: source.parent().map(|parent| parent.display().to_string()),
            original_path: source.to_path_buf(),
            payload_path: layout.payload_path(id),
            device: identity.device,
            inode: identity.inode,
            source_kind: SourceKind::Directory,
            expected_bytes: 1,
            actual_bytes: None,
            actual_allocated_bytes: None,
            actual_files: None,
            actual_directories: None,
            created_at_unix_ms: 1,
            updated_at_unix_ms: 1,
            recovery_from: None,
            purge_started: false,
            mount_id: None,
            birth_time_secs: None,
            birth_time_nanos: None,
            state: OperationState::Prepared,
            message: None,
        };
        reserve(layout, vec![record.clone()]).expect("reserve");
        std::fs::create_dir_all(layout.operation_dir(id)).expect("op dir");
        crate::platform::rename_noreplace(source, &layout.payload_path(id)).expect("move");
        mark_quarantined(
            layout,
            id,
            Some(MeasuredPayload {
                apparent_bytes: 1,
                allocated_bytes: None,
                files: 1,
                directories: 0,
            }),
            2,
        )
        .expect("mark");
        record
    }

    struct FailAt(Checkpoint);

    impl TransactionObserver for FailAt {
        fn checkpoint(&self, point: Checkpoint) -> Result<(), String> {
            if point == self.0 {
                Err(format!("injected fault at {point:?}"))
            } else {
                Ok(())
            }
        }
    }

    fn setup() -> (
        tempfile::TempDir,
        QuarantineLayout,
        String,
        std::path::PathBuf,
    ) {
        let dir = tempfile::tempdir().expect("temp dir");
        let layout = QuarantineLayout::new(dir.path().join("data"));
        std::fs::create_dir_all(&layout.payload_root).expect("payload root");
        let source = dir.path().join("home/cache");
        std::fs::create_dir_all(&source).expect("dirs");
        std::fs::write(source.join("file"), b"payload").expect("write");
        let operation = quarantine(&layout, "op-restore", &source);
        (dir, layout, operation.operation_id, source)
    }

    #[test]
    fn fault_injection_at_every_restore_boundary_is_recoverable() {
        for point in [
            Checkpoint::BeforeRename,
            Checkpoint::AfterRename,
            Checkpoint::AfterSync,
            Checkpoint::BeforeMark,
            Checkpoint::AfterMark,
        ] {
            let (_dir, layout, operation_id, source) = setup();
            let error = restore_inner(&layout, &operation_id, 3_000, &FailAt(point))
                .expect_err("injected fault must abort");
            assert!(matches!(error, QuarantineError::Aborted(_)), "{point:?}");

            let inspection = recover(&layout, 5_000, &|_| None).expect("inspect");
            for entry in &inspection.unresolved {
                if entry.explicit_reconciliation_available {
                    super::reconcile_recovery(
                        &layout,
                        &entry.operation_id,
                        &entry.snapshot_fingerprint,
                        5_001,
                        &|_| None,
                    )
                    .expect("explicit reconciliation");
                }
            }
            let manifest = super::load_manifest(&layout).expect("manifest");
            let state = manifest.find(&operation_id).expect("record").state;

            if point == Checkpoint::BeforeRename {
                assert_eq!(state, OperationState::Quarantined, "{point:?}");
                assert!(!source.exists(), "{point:?}");
                assert!(layout.payload_path(&operation_id).exists(), "{point:?}");
            } else {
                assert_eq!(state, OperationState::Restored, "{point:?}");
                assert!(source.exists(), "{point:?}");
                assert!(source.is_dir(), "{point:?}");
            }
        }
    }

    #[test]
    fn restore_rolls_back_when_the_destination_parent_is_replaced() {
        struct ReplaceParentAfterRename {
            root: std::path::PathBuf,
            displaced: std::path::PathBuf,
        }

        impl TransactionObserver for ReplaceParentAfterRename {
            fn checkpoint(&self, point: Checkpoint) -> Result<(), String> {
                if point == Checkpoint::AfterRename {
                    let parent = self.root.join("home");
                    std::fs::rename(&parent, &self.displaced)
                        .map_err(|error| format!("displace parent: {error}"))?;
                    std::fs::create_dir(&parent)
                        .map_err(|error| format!("recreate parent: {error}"))?;
                }
                Ok(())
            }
        }

        let dir = tempfile::tempdir().expect("temp dir");
        let layout = QuarantineLayout::new(dir.path().join("data"));
        std::fs::create_dir_all(&layout.payload_root).expect("payload root");
        let root = dir.path().join("root");
        let parent = root.join("home");
        let source = parent.join("cache");
        std::fs::create_dir_all(&source).expect("dirs");
        std::fs::write(source.join("file"), b"payload").expect("write");
        let operation = quarantine(&layout, "op-parent-swap", &source);
        let payload = layout.payload_path(&operation.operation_id);
        let displaced = root.join("home-old");

        let observer = ReplaceParentAfterRename {
            root: root.clone(),
            displaced: displaced.clone(),
        };
        let error = restore_inner(&layout, &operation.operation_id, 3_000, &observer)
            .expect_err("changed destination must be reported");
        assert!(matches!(error, QuarantineError::RecoveryRequired { .. }));
        assert!(payload.exists(), "payload rolled back to quarantine");
        assert!(!parent.join("cache").exists());
        assert!(displaced.is_dir(), "displaced parent remains a directory");
        assert!(
            !displaced.join("cache").exists(),
            "rollback removed the payload from the displaced directory"
        );

        let manifest = super::load_manifest(&layout).expect("manifest");
        assert_eq!(
            manifest
                .find(&operation.operation_id)
                .expect("record")
                .state,
            OperationState::Quarantined
        );
    }

    #[test]
    fn restore_rejects_records_without_an_approved_root() {
        let (_dir, layout, operation_id, _source) = setup();
        let mut manifest = super::load_manifest(&layout).expect("manifest");
        if let Some(entry) = manifest.find_mut(&operation_id) {
            entry.plan_root = None;
        }
        manifest.save(&layout, Some(&operation_id)).expect("save");

        let error = super::restore(&layout, &operation_id, 3_000).expect_err("must refuse");
        assert!(
            matches!(error, QuarantineError::Unsupported(_)),
            "{error:?}"
        );
        assert!(layout.payload_path(&operation_id).exists());
    }

    #[test]
    fn interrupted_restore_with_a_mismatched_destination_requires_recovery() {
        let (_dir, layout, operation_id, source) = setup();
        let error = restore_inner(
            &layout,
            &operation_id,
            3_000,
            &FailAt(Checkpoint::AfterRename),
        )
        .expect_err("abort");
        assert!(matches!(error, QuarantineError::Aborted(_)));

        // Replace the restored directory with a file: a deterministic type
        // mismatch. (A recreated directory could reuse the inode.)
        std::fs::remove_dir_all(&source).expect("remove");
        std::fs::write(&source, b"replacement").expect("write");

        let inspection = recover(&layout, 5_000, &|_| None).expect("inspect");
        assert!(!inspection.changed);
        assert_eq!(inspection.unresolved.len(), 1);
        assert!(!inspection.unresolved[0].explicit_reconciliation_available);
        assert!(
            super::reconcile_recovery(
                &layout,
                &operation_id,
                &inspection.unresolved[0].snapshot_fingerprint,
                5_001,
                &|_| None,
            )
            .is_err(),
            "contradictory evidence stays preserved"
        );
        let state = super::load_manifest(&layout)
            .expect("manifest")
            .find(&operation_id)
            .expect("record")
            .state;
        assert_eq!(state, OperationState::Quarantined);
        assert!(source.is_file());
    }
}
