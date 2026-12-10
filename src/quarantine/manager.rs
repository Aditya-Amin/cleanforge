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

/// One operation recovery could not resolve safely.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unresolved {
    /// Operation id.
    pub operation_id: String,
    /// Current state.
    pub state: OperationState,
    /// Why it needs a human.
    pub reason: String,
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
    }
    manifest.save(layout, Some(operation_id))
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

/// Reconcile interrupted operations.
///
/// `measure` is called for payloads that recovery identifies; it must be
/// read-only and may return `None` when measurement is not possible.
///
/// # Errors
///
/// Returns [`QuarantineError`] when the manifest is invalid or cannot be saved.
#[allow(clippy::too_many_lines)] // one linear reconciliation table
pub fn recover(
    layout: &QuarantineLayout,
    now_ms: u64,
    measure: &dyn Fn(&Path) -> Option<MeasuredPayload>,
) -> Result<RecoveryReport, QuarantineError> {
    let mut manifest = Manifest::load(layout)?;
    let mut report = RecoveryReport {
        changed: false,
        reconciled: Vec::new(),
        unresolved: Vec::new(),
        orphans: Vec::new(),
    };

    for operation in &mut manifest.operations {
        if operation.state == OperationState::RecoveryRequired {
            // Re-evaluate only when the evidence is unambiguous. This gives a
            // stuck operation a supported path forward without guessing.
            let payload = observe(&layout.payload_path(&operation.operation_id));
            let source = observe(&operation.original_path);
            let outcome = match operation.recovery_from {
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
            };
            match outcome {
                Some((next, message)) => {
                    let from = operation.state;
                    let previous_recovery_from = operation.recovery_from;
                    operation.state = next;
                    operation.recovery_from = if next == OperationState::RecoveryRequired {
                        previous_recovery_from
                    } else {
                        None
                    };
                    operation.updated_at_unix_ms = now_ms;
                    operation.message = Some(bounded(&message, 240));
                    if next == OperationState::Quarantined
                        && operation.actual_bytes.is_none()
                        && let Ok(measured) =
                            measure(&layout.payload_path(&operation.operation_id)).ok_or(())
                    {
                        operation.actual_bytes = Some(measured.apparent_bytes);
                        operation.actual_allocated_bytes = measured.allocated_bytes;
                        operation.actual_files = Some(measured.files);
                        operation.actual_directories = Some(measured.directories);
                    }
                    report.changed = true;
                    report.reconciled.push(Reconciliation {
                        operation_id: operation.operation_id.clone(),
                        from,
                        to: next,
                        message: Some(message),
                    });
                }
                None => report.unresolved.push(Unresolved {
                    operation_id: operation.operation_id.clone(),
                    state: operation.state,
                    reason: operation
                        .message
                        .clone()
                        .unwrap_or_else(|| "requires inspection".to_owned()),
                }),
            }
            continue;
        }

        let payload = observe(&layout.payload_path(&operation.operation_id));
        let source = observe(&operation.original_path);
        let outcome = match operation.state {
            OperationState::Prepared => {
                Some(resolve_prepared(operation, &payload, &source, layout))
            }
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
            OperationState::RecoveryRequired => None,
        };

        if let Some((next, message)) = outcome {
            let from = operation.state;
            operation.state = next;
            operation.recovery_from = None;
            operation.updated_at_unix_ms = now_ms;
            operation.message = Some(bounded(&message, 240));
            if next == OperationState::Quarantined
                && operation.actual_bytes.is_none()
                && let Ok(measured) =
                    measure(&layout.payload_path(&operation.operation_id)).ok_or(())
            {
                operation.actual_bytes = Some(measured.apparent_bytes);
                operation.actual_allocated_bytes = measured.allocated_bytes;
                operation.actual_files = Some(measured.files);
                operation.actual_directories = Some(measured.directories);
            }
            if next == OperationState::RecoveryRequired {
                operation.recovery_from = Some(from);
            }
            report.changed = true;
            report.reconciled.push(Reconciliation {
                operation_id: operation.operation_id.clone(),
                from,
                to: next,
                message: Some(message),
            });
            if next == OperationState::RecoveryRequired {
                report.unresolved.push(Unresolved {
                    operation_id: operation.operation_id.clone(),
                    state: next,
                    reason: operation
                        .message
                        .clone()
                        .unwrap_or_else(|| "requires inspection".to_owned()),
                });
            }
        }
    }

    report.orphans = find_orphans(layout, &manifest);

    if report.changed {
        manifest.save(layout, None)?;
    }
    Ok(report)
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

fn directory_is_empty(path: &Path) -> Result<bool, String> {
    match std::fs::read_dir(path) {
        Ok(mut entries) => Ok(entries.next().is_none()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(true),
        Err(error) => Err(error.to_string()),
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
                Ok(true) => {
                    remove_dir_if_empty(&layout.operation_dir(&operation.operation_id));
                    (
                        OperationState::Failed,
                        "interrupted before the payload was moved".to_owned(),
                    )
                }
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
        load_manifest, mark_failed, mark_quarantined, mark_recovery_required, recover, reserve,
        restore,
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

        let report = recover(&layout, 5, &|_| {
            Some(MeasuredPayload {
                apparent_bytes: 10,
                allocated_bytes: None,
                files: 1,
                directories: 0,
            })
        })
        .expect("recover");

        assert!(report.changed);
        assert_eq!(report.reconciled[0].to, OperationState::Quarantined);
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

        let report = recover(&layout, 5, &|_| None).expect("recover");
        assert_eq!(report.reconciled[0].to, OperationState::Failed);
        assert!(source.exists());
        assert!(!layout.operation_dir("op-1").exists(), "empty dir removed");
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

        let report = recover(&layout, 5, &|_| None).expect("recover");
        assert_eq!(report.reconciled[0].to, OperationState::RecoveryRequired);
        assert_eq!(report.unresolved.len(), 1);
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

        let report = recover(&layout, 5, &|_| None).expect("recover");
        assert_eq!(report.unresolved.len(), 0);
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

        let report = recover(&layout, 5, &|_| None).expect("recover");
        assert_eq!(report.unresolved.len(), 0);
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

        let report = recover(&layout, 5, &|_| None).expect("recover");
        assert_eq!(report.unresolved.len(), 1);
        let manifest = load_manifest(&layout).expect("manifest");
        assert_eq!(
            manifest.operations[0].state,
            OperationState::RecoveryRequired
        );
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

            recover(&layout, 5_000, &|_| None).expect("recover");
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

        let report = recover(&layout, 5_000, &|_| None).expect("recover");
        assert_eq!(report.unresolved.len(), 1);
        let state = super::load_manifest(&layout)
            .expect("manifest")
            .find(&operation_id)
            .expect("record")
            .state;
        assert_eq!(state, OperationState::RecoveryRequired);
        assert!(source.is_file());
    }
}
