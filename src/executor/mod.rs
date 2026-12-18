//! The only component allowed to mutate target filesystem content.
//!
//! # Safety sequence per operation
//!
//! 1. Open the approved root and resolve the target's parent beneath it with
//!    `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)`, so parent components
//!    are anchored to a descriptor rather than re-resolved by path.
//! 2. `fstatat(AT_SYMLINK_NOFOLLOW)` the final name and compare device, inode,
//!    kind, size and mtime with the identity captured at plan time.
//! 3. Verify the payload root is on the same filesystem.
//! 4. Recompute the directory metadata fingerprint and compare it with the
//!    plan. This detects nested content changes the parent `mtime` cannot see.
//! 5. Re-stat through the anchored descriptor and revalidate identity.
//! 6. Create the operation directory, sync its parent, rename with
//!    `renameat2(RENAME_NOREPLACE)` through descriptors, sync both affected
//!    directories, and verify the moved inode.
//! 7. Record completion only after the durability steps succeed.
//!
//! A failure at any step is reported per candidate; a payload is never moved
//! unless its intent record was already reserved.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::time::Instant;

use crate::core::scan::{CancellationToken, ProgressSink};
use crate::metadata::{History, HistoryEntry, MetadataPaths};
use crate::plan::fingerprint::measure_directory;
use crate::plan::{PlanCandidate, PlanRecord};
use crate::platform::Platform;
use crate::platform::anchored::{DirFd, FileStat};
use crate::platform::split_beneath;
use crate::quarantine::manager;
use crate::quarantine::manifest::{OperationRecord, OperationState, SourceKind};
use crate::quarantine::{
    Checkpoint, MeasuredPayload, NoopTransactionObserver, QuarantineError, QuarantineLayout,
    TransactionObserver,
};
use crate::time;

/// One outcome of a plan execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OperationStatus {
    /// The payload was moved into quarantine.
    Quarantined {
        /// Operation id.
        operation_id: String,
        /// Measured apparent bytes.
        apparent_bytes: Option<u64>,
        /// Measured allocated bytes.
        allocated_bytes: Option<u64>,
        /// Discovery-time size, used when measurement was unavailable.
        expected_bytes: u64,
    },
    /// The operation was not attempted because a safety check failed.
    Skipped {
        /// Why it was skipped.
        reason: String,
    },
    /// The operation was attempted and failed without leaving a payload.
    Failed {
        /// Why it failed.
        reason: String,
    },
    /// The filesystem and manifest need inspection.
    RecoveryRequired {
        /// Operation id, when one was reserved.
        operation_id: String,
        /// Why recovery is required.
        reason: String,
    },
}

/// Execution evidence for one planned candidate (never file contents).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OperationDetail {
    /// Bytes measured when the plan was built.
    pub planned_bytes: u64,
    /// Plan-time content fingerprint (directories only), canonical form.
    pub plan_fingerprint: Option<String>,
    /// Fingerprint measured immediately before execution, when reached.
    pub executor_fingerprint: Option<String>,
    /// Stable reason code for a skip/failure.
    pub reason_code: Option<String>,
    /// Whether the payload rename actually happened.
    pub renamed: bool,
}

/// Result for one planned candidate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperationOutcome {
    /// Candidate id.
    pub candidate_id: String,
    /// Original path.
    pub path: PathBuf,
    /// What happened.
    pub status: OperationStatus,
    /// Exact per-item execution evidence.
    pub detail: OperationDetail,
}

impl OperationOutcome {
    /// Build an outcome for a candidate with plan-time evidence filled in.
    #[must_use]
    pub fn new(
        candidate: &crate::plan::PlanCandidate,
        status: OperationStatus,
        detail: OperationDetail,
    ) -> Self {
        Self {
            candidate_id: candidate.candidate_id.clone(),
            path: PathBuf::from(&candidate.path),
            status,
            detail,
        }
    }
}

fn planned_detail(candidate: &crate::plan::PlanCandidate) -> OperationDetail {
    OperationDetail {
        planned_bytes: candidate.apparent_size,
        plan_fingerprint: candidate
            .fingerprint
            .as_ref()
            .map(crate::plan::DirectoryFingerprint::canonical),
        ..OperationDetail::default()
    }
}

/// Stable code for a human-readable executor reason.
#[must_use]
pub fn reason_code(reason: &str) -> &'static str {
    if reason.contains("contents changed since planning") {
        "fingerprint_changed"
    } else if reason.contains("identity changed") {
        "identity_changed"
    } else if reason.contains("modified since planning") {
        "metadata_changed"
    } else if reason.contains("file size changed") {
        "file_size_changed"
    } else if reason.contains("no longer exists") || reason.contains("disappeared") {
        "missing"
    } else if reason.contains("protected") {
        "protected"
    } else if reason.contains("different filesystems") {
        "cross_filesystem"
    } else if reason.contains("symlink") {
        "symlink"
    } else if reason.contains("cancelled") {
        "cancelled"
    } else {
        "other"
    }
}

/// Result of executing a plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecutionReport {
    /// Plan executed.
    pub plan_id: String,
    /// Per-candidate outcomes.
    pub operations: Vec<OperationOutcome>,
    /// Sum of measured (or expected) quarantined apparent bytes.
    pub quarantined_apparent_bytes: u64,
    /// Sum of measured allocated bytes when every payload reported them.
    pub quarantined_allocated_bytes: Option<u64>,
    /// Operations that failed or need recovery.
    pub failed: u32,
    /// Start timestamp.
    pub started_unix_ms: u64,
    /// Finish timestamp.
    pub finished_unix_ms: u64,
    /// Wall-clock duration.
    pub duration_ms: u64,
}

impl ExecutionReport {
    /// Number of successfully quarantined operations.
    #[must_use]
    pub fn quarantined(&self) -> usize {
        self.operations
            .iter()
            .filter(|outcome| matches!(outcome.status, OperationStatus::Quarantined { .. }))
            .count()
    }

    /// Whether every attempted operation succeeded and nothing was skipped.
    #[must_use]
    pub fn is_complete_success(&self) -> bool {
        self.failed == 0
            && self
                .operations
                .iter()
                .all(|outcome| matches!(outcome.status, OperationStatus::Quarantined { .. }))
    }
}

/// Fatal execution failures.
#[derive(Debug, thiserror::Error)]
pub enum ExecutionError {
    /// The plan expired.
    #[error("plan `{0}` has expired; build a new plan")]
    PlanExpired(String),
    /// The plan was already executed.
    #[error("plan `{0}` has already been executed; build a new plan")]
    PlanExecuted(String),
    /// The plan has no candidates.
    #[error("plan contains no candidates")]
    EmptyPlan,
    /// The plan root is unusable.
    #[error("plan root is invalid: {0}")]
    InvalidRoot(String),
    /// The quarantine layout could not be prepared.
    #[error("quarantine layout is unusable: {0}")]
    Layout(String),
    /// The manifest or a record failed.
    #[error("{0}")]
    Quarantine(#[from] QuarantineError),
    /// Execution aborted at an explicit safety boundary.
    #[error("execution aborted: {0}")]
    Aborted(String),
}

/// Execute a persisted plan.
///
/// # Errors
///
/// Returns [`ExecutionError`] when the plan cannot be executed at all. Per-
/// candidate problems are reported in the returned [`ExecutionReport`].
pub fn execute_plan(
    platform: &dyn Platform,
    paths: &MetadataPaths,
    plan: &PlanRecord,
    now_ms: u64,
    sink: &dyn ProgressSink,
    cancellation: &CancellationToken,
) -> Result<ExecutionReport, ExecutionError> {
    execute_plan_inner(
        platform,
        paths,
        plan,
        now_ms,
        sink,
        cancellation,
        &NoopTransactionObserver,
    )
}

#[allow(clippy::too_many_lines)] // linear, auditable safety sequence
fn execute_plan_inner(
    platform: &dyn Platform,
    paths: &MetadataPaths,
    plan: &PlanRecord,
    now_ms: u64,
    sink: &dyn ProgressSink,
    cancellation: &CancellationToken,
    observer: &dyn TransactionObserver,
) -> Result<ExecutionReport, ExecutionError> {
    let started = Instant::now();
    let started_unix_ms = time::now_unix_millis();

    let layout = crate::quarantine::QuarantineLayout::from_paths(paths);
    let _lock = crate::quarantine::QuarantineLock::acquire(&layout)
        .map_err(|error| ExecutionError::Aborted(error.to_string()))?;
    if plan.candidates.is_empty() {
        return Err(ExecutionError::EmptyPlan);
    }
    if plan.is_executed() {
        return Err(ExecutionError::PlanExecuted(plan.plan_id.clone()));
    }
    if plan.is_expired(now_ms) {
        return Err(ExecutionError::PlanExpired(plan.plan_id.clone()));
    }

    let root_path = plan.root_path();
    if !root_path.is_absolute() {
        return Err(ExecutionError::InvalidRoot(plan.root.clone()));
    }

    paths
        .ensure_layout()
        .map_err(|error| ExecutionError::Layout(error.to_string()))?;
    let layout = QuarantineLayout::from_paths(paths);

    let root = DirFd::open_root(&root_path)
        .map_err(|error| ExecutionError::InvalidRoot(format!("{error}")))?;
    let payload_root = DirFd::open_root(&layout.payload_root)
        .map_err(|error| ExecutionError::Layout(format!("payload root: {error}")))?;

    let manifest = manager::load_manifest(&layout)?;
    let mut used_ids: HashSet<String> = manifest
        .operations
        .iter()
        .map(|operation| operation.operation_id.clone())
        .collect();

    let mut outcomes = Vec::with_capacity(plan.candidates.len());
    let mut accepted: Vec<(usize, OperationRecord)> = Vec::new();

    for (index, candidate) in plan.candidates.iter().enumerate() {
        match validate_identity(&root_path, candidate, &layout) {
            Ok(()) => {
                let operation_id = next_operation_id(&mut used_ids, now_ms);
                let payload_path = layout.payload_path(&operation_id);
                let record = OperationRecord {
                    operation_id,
                    candidate_id: candidate.candidate_id.clone(),
                    plan_id: Some(plan.plan_id.clone()),
                    original_path: PathBuf::from(&candidate.path),
                    payload_path,
                    device: candidate.identity.device,
                    inode: candidate.identity.inode,
                    source_kind: candidate.identity.kind,
                    expected_bytes: candidate.apparent_size,
                    actual_bytes: None,
                    actual_allocated_bytes: None,
                    actual_files: None,
                    actual_directories: None,
                    created_at_unix_ms: now_ms,
                    updated_at_unix_ms: now_ms,
                    recovery_from: None,
                    purge_started: false,
                    mount_id: None,
                    birth_time_secs: None,
                    birth_time_nanos: None,
                    state: OperationState::Prepared,
                    message: None,
                    plan_root: Some(plan.root.clone()),
                };
                accepted.push((index, record));
            }
            Err(reason) => {
                let mut detail = planned_detail(candidate);
                detail.reason_code = Some(reason_code(&reason).to_owned());
                outcomes.push(OperationOutcome::new(
                    candidate,
                    OperationStatus::Skipped { reason },
                    detail,
                ));
            }
        }
    }

    if accepted.is_empty() {
        return Ok(finish_report(
            &plan.plan_id,
            outcomes,
            started,
            started_unix_ms,
        ));
    }

    // Reserve metadata for every accepted operation before moving anything.
    let records: Vec<OperationRecord> = accepted.iter().map(|(_, record)| record.clone()).collect();
    manager::reserve(&layout, records)?;
    checkpoint(observer, Checkpoint::AfterReserve)?;

    let mut cancelled = false;
    for (position, (_, record)) in accepted.iter().enumerate() {
        let candidate = plan
            .candidates
            .iter()
            .find(|candidate| candidate.candidate_id == record.candidate_id);
        let Some(candidate) = candidate else {
            let reason = "planned candidate disappeared from the plan".to_owned();
            let _ignored = manager::mark_failed(&layout, &record.operation_id, &reason, now_ms);
            outcomes.push(OperationOutcome {
                candidate_id: record.candidate_id.clone(),
                path: record.original_path.clone(),
                status: OperationStatus::Failed { reason },
                detail: OperationDetail::default(),
            });
            continue;
        };

        if cancelled || cancellation.is_cancelled() {
            cancelled = true;
            let _ignored = manager::mark_failed(
                &layout,
                &record.operation_id,
                "cancelled before execution",
                now_ms,
            );
            outcomes.push(OperationOutcome {
                candidate_id: record.candidate_id.clone(),
                path: record.original_path.clone(),
                status: OperationStatus::Skipped {
                    reason: "cancelled before execution".to_owned(),
                },
                detail: OperationDetail {
                    planned_bytes: candidate.apparent_size,
                    reason_code: Some("cancelled".to_owned()),
                    ..OperationDetail::default()
                },
            });
            continue;
        }

        let mut detail = planned_detail(candidate);
        let status = quarantine_one(
            platform,
            &layout,
            &root_path,
            &root,
            &payload_root,
            candidate,
            record,
            sink,
            cancellation,
            now_ms,
            observer,
            &mut detail,
        )?;

        if let OperationStatus::Skipped { reason } | OperationStatus::Failed { reason } = &status {
            detail.reason_code = Some(reason_code(reason).to_owned());
        }
        detail.renamed = matches!(status, OperationStatus::Quarantined { .. });

        if matches!(status, OperationStatus::Skipped { .. }) && cancellation.is_cancelled() {
            cancelled = true;
        }

        let stop_after_recovery = matches!(status, OperationStatus::RecoveryRequired { .. });
        if let OperationStatus::Skipped { reason } = &status {
            // The record was reserved before the safety checks. If the target
            // is not moved, close the reservation so recovery does not treat
            // an ordinary skip as interrupted work.
            let _ignored = manager::mark_failed(&layout, &record.operation_id, reason, now_ms);
        }
        outcomes.push(OperationOutcome {
            candidate_id: record.candidate_id.clone(),
            path: record.original_path.clone(),
            status,
            detail,
        });

        if stop_after_recovery {
            // Manifest persistence or durability is no longer trustworthy.
            // Refuse to move more payloads; reserve records for the remaining
            // candidates so recovery can reconcile them.
            for (_, remaining) in accepted.iter().skip(position + 1) {
                let _ignored = manager::mark_failed(
                    &layout,
                    &remaining.operation_id,
                    "execution stopped after a recovery condition",
                    now_ms,
                );
                outcomes.push(OperationOutcome {
                    candidate_id: remaining.candidate_id.clone(),
                    path: remaining.original_path.clone(),
                    status: OperationStatus::Skipped {
                        reason: "execution stopped after a recovery condition".to_owned(),
                    },
                    detail: OperationDetail {
                        reason_code: Some("other".to_owned()),
                        ..OperationDetail::default()
                    },
                });
            }
            break;
        }
    }

    let report = finish_report(&plan.plan_id, outcomes, started, started_unix_ms);
    record_history(paths, plan, &report, now_ms);
    Ok(report)
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn quarantine_one(
    platform: &dyn Platform,
    layout: &QuarantineLayout,
    root_path: &Path,
    root: &DirFd,
    payload_root: &DirFd,
    candidate: &PlanCandidate,
    record: &OperationRecord,
    sink: &dyn ProgressSink,
    cancellation: &CancellationToken,
    now_ms: u64,
    observer: &dyn TransactionObserver,
    detail: &mut OperationDetail,
) -> Result<OperationStatus, ExecutionError> {
    let path = Path::new(&candidate.path);

    let (parent_relative, name) = match split_beneath(root_path, path) {
        Ok(parts) => parts,
        Err(error) => {
            return Ok(OperationStatus::Skipped {
                reason: format!("target is not beneath the approved root: {error}"),
            });
        }
    };

    let parent = match DirFd::open_beneath(root, &parent_relative.0) {
        Ok(parent) => parent,
        Err(error) => {
            return Ok(OperationStatus::Skipped {
                reason: format!("cannot anchor the target parent: {error}"),
            });
        }
    };

    let source = match parent.stat(&name) {
        Ok(stat) => stat,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(OperationStatus::Skipped {
                reason: "source no longer exists".to_owned(),
            });
        }
        Err(error) => {
            return Ok(OperationStatus::Skipped {
                reason: format!("cannot inspect source: {error}"),
            });
        }
    };

    if source.is_symlink() {
        return Ok(OperationStatus::Skipped {
            reason: "source is now a symlink".to_owned(),
        });
    }
    if let Err(reason) = identity_matches_stat(candidate, &source) {
        return Ok(OperationStatus::Skipped { reason });
    }

    let payload_stat = match payload_root.fstat() {
        Ok(stat) => stat,
        Err(error) => {
            return Ok(OperationStatus::Skipped {
                reason: format!("cannot inspect the payload root: {error}"),
            });
        }
    };
    if payload_stat.device != source.device {
        return Ok(OperationStatus::Skipped {
            reason: "source and quarantine are on different filesystems; P3 does not copy across filesystems"
                .to_owned(),
        });
    }

    let measured = match candidate.identity.kind {
        SourceKind::File => {
            if candidate.fingerprint.is_some() {
                return Ok(OperationStatus::Skipped {
                    reason: "file candidate carries a directory fingerprint".to_owned(),
                });
            }
            Some(MeasuredPayload {
                apparent_bytes: source.size,
                allocated_bytes: source.allocated_size,
                files: 1,
                directories: 0,
            })
        }
        SourceKind::Directory => {
            let Some(expected) = &candidate.fingerprint else {
                return Ok(OperationStatus::Skipped {
                    reason: "plan has no directory content verification; rebuild the plan"
                        .to_owned(),
                });
            };

            let measured = match measure_directory(platform, path, sink, cancellation) {
                Ok(measured) => measured,
                Err(reason) => {
                    if cancellation.is_cancelled() {
                        return Ok(OperationStatus::Skipped {
                            reason: "cancelled during content verification".to_owned(),
                        });
                    }
                    return Ok(OperationStatus::Skipped { reason });
                }
            };

            detail.executor_fingerprint = Some(measured.fingerprint.canonical());
            if !expected.matches(&measured.fingerprint) {
                return Ok(OperationStatus::Skipped {
                    reason: "directory contents changed since planning".to_owned(),
                });
            }

            Some(MeasuredPayload {
                apparent_bytes: measured.summary.apparent_bytes,
                allocated_bytes: measured.summary.allocated_bytes,
                files: measured.summary.files,
                directories: measured.summary.directories.saturating_sub(1),
            })
        }
    };

    // Re-stat through the anchored parent: the scan was path based, so confirm
    // the object we are about to move is still the identity we validated.
    match parent.stat(&name) {
        Ok(after) if identity_matches_stat(candidate, &after).is_ok() => {}
        Ok(_) => {
            return Ok(OperationStatus::Skipped {
                reason: "source changed during content verification".to_owned(),
            });
        }
        Err(error) => {
            return Ok(OperationStatus::Skipped {
                reason: format!("source became unavailable: {error}"),
            });
        }
    }

    let operation_name = std::ffi::OsStr::new(&record.operation_id);
    if let Err(error) = payload_root.create_dir(operation_name) {
        let reason = if error.kind() == std::io::ErrorKind::AlreadyExists {
            "operation directory collision".to_owned()
        } else {
            format!("cannot create operation directory: {error}")
        };
        let _ignored = manager::mark_failed(layout, &record.operation_id, &reason, now_ms);
        return Ok(OperationStatus::Failed { reason });
    }

    checkpoint(observer, Checkpoint::AfterMkdir)?;

    if let Err(error) = payload_root.sync() {
        let reason = format!("cannot persist the operation directory: {error}");
        let _discarded = payload_root.remove_empty_dir(operation_name);
        let _ignored = manager::mark_failed(layout, &record.operation_id, &reason, now_ms);
        return Ok(OperationStatus::Failed { reason });
    }

    let operation_dir = match DirFd::open_beneath(payload_root, Path::new(&record.operation_id)) {
        Ok(dir) => dir,
        Err(error) => {
            let reason = format!("cannot open the operation directory: {error}");
            let _discarded = payload_root.remove_empty_dir(operation_name);
            let _ignored = manager::mark_failed(layout, &record.operation_id, &reason, now_ms);
            return Ok(OperationStatus::Failed { reason });
        }
    };

    checkpoint(observer, Checkpoint::BeforeRename)?;

    if let Err(error) = parent.rename_into(&name, &operation_dir, std::ffi::OsStr::new("item")) {
        // A rename can report an error after the kernel already applied it
        // (network filesystems, I/O error on the final durability step). Never
        // mark the operation failed without proving the payload is absent.
        let moved = operation_dir.stat_optional(std::ffi::OsStr::new("item"));
        let source = parent.stat_optional(&name);
        let moved_ok = moved
            .as_ref()
            .ok()
            .and_then(Option::as_ref)
            .is_some_and(|stat| {
                stat.device == record.device
                    && stat.inode == record.inode
                    && kind_of_stat(stat) == Some(record.source_kind)
            });
        let source_absent = matches!(source, Ok(None));
        let source_present = source.as_ref().is_ok_and(Option::is_some);

        if moved_ok && source_absent {
            // The payload is safely in quarantine; continue the normal
            // durability and completion steps below.
        } else if matches!(moved, Ok(None)) && source_present {
            let reason = if error.kind() == std::io::ErrorKind::AlreadyExists {
                "quarantine payload collision".to_owned()
            } else {
                format!("rename failed: {error}")
            };
            let _discarded = payload_root.remove_empty_dir(operation_name);
            let _ignored = manager::mark_failed(layout, &record.operation_id, &reason, now_ms);
            return Ok(OperationStatus::Failed { reason });
        } else {
            let reason =
                format!("rename reported an error and the payload location is ambiguous: {error}");
            let _ignored =
                manager::mark_recovery_required(layout, &record.operation_id, &reason, now_ms);
            return Ok(OperationStatus::RecoveryRequired {
                operation_id: record.operation_id.clone(),
                reason,
            });
        }
    }

    checkpoint(observer, Checkpoint::AfterRename)?;

    // Durability: the removal from the source parent and the new entry in the
    // operation directory must both be on stable storage before success is
    // recorded.
    if let Err(error) = sync_pair(&parent, &operation_dir) {
        let reason = format!("payload moved but directory sync failed: {error}");
        let _ignored =
            manager::mark_recovery_required(layout, &record.operation_id, &reason, now_ms);
        return Ok(OperationStatus::RecoveryRequired {
            operation_id: record.operation_id.clone(),
            reason,
        });
    }

    checkpoint(observer, Checkpoint::AfterSync)?;

    let moved = operation_dir.stat(std::ffi::OsStr::new("item"));
    let identity_ok = moved.as_ref().is_ok_and(|stat| {
        stat.device == record.device
            && stat.inode == record.inode
            && kind_of_stat(stat) == Some(record.source_kind)
    });
    if !identity_ok {
        let reason = "moved payload does not match the recorded identity".to_owned();
        let _ignored =
            manager::mark_recovery_required(layout, &record.operation_id, &reason, now_ms);
        return Ok(OperationStatus::RecoveryRequired {
            operation_id: record.operation_id.clone(),
            reason,
        });
    }

    checkpoint(observer, Checkpoint::BeforeMark)?;

    match manager::mark_quarantined(layout, &record.operation_id, measured, now_ms) {
        Ok(()) => {
            checkpoint(observer, Checkpoint::AfterMark)?;
            Ok(OperationStatus::Quarantined {
                operation_id: record.operation_id.clone(),
                apparent_bytes: measured.map(|measured| measured.apparent_bytes),
                allocated_bytes: measured.and_then(|measured| measured.allocated_bytes),
                expected_bytes: record.expected_bytes,
            })
        }
        Err(error) => {
            let reason = format!("payload moved but completion could not be recorded: {error}");
            Ok(OperationStatus::RecoveryRequired {
                operation_id: record.operation_id.clone(),
                reason,
            })
        }
    }
}

fn checkpoint(observer: &dyn TransactionObserver, point: Checkpoint) -> Result<(), ExecutionError> {
    observer.checkpoint(point).map_err(ExecutionError::Aborted)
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

fn identity_matches_stat(candidate: &PlanCandidate, stat: &FileStat) -> Result<(), String> {
    let kind = kind_of_stat(stat)
        .ok_or_else(|| "source is neither a regular file nor a directory".to_owned())?;
    if kind != candidate.identity.kind {
        return Err("source type changed since planning".to_owned());
    }
    if stat.device != candidate.identity.device || stat.inode != candidate.identity.inode {
        return Err("source identity changed since planning".to_owned());
    }
    if stat.modified_secs != candidate.identity.modified_secs
        || stat.modified_nanos != candidate.identity.modified_nanos
    {
        return Err("source was modified since planning".to_owned());
    }
    if kind == SourceKind::File && Some(stat.size) != candidate.identity.file_size {
        return Err("file size changed since planning".to_owned());
    }
    Ok(())
}

/// Path-based preflight used to decide which operations to reserve.
fn validate_identity(
    root: &Path,
    candidate: &PlanCandidate,
    layout: &QuarantineLayout,
) -> Result<(), String> {
    let path = Path::new(&candidate.path);

    crate::safety::validate(path).map_err(|error| format!("invalid path: {error}"))?;
    if crate::discovery::verify::is_protected_location(path) {
        return Err("path is a protected location".to_owned());
    }
    if path.starts_with(&layout.data_root)
        || path.starts_with(&layout.payload_root)
        || layout.data_root.starts_with(path)
    {
        return Err("path overlaps CleanForge metadata".to_owned());
    }
    crate::platform::validate_parent_chain(root, path).map_err(|error| format!("{error}"))?;

    let metadata = std::fs::symlink_metadata(path).map_err(|error| {
        if error.kind() == std::io::ErrorKind::NotFound {
            "source no longer exists".to_owned()
        } else {
            format!("cannot inspect source: {error}")
        }
    })?;

    if metadata.file_type().is_symlink() {
        return Err("source is now a symlink".to_owned());
    }
    let identity = crate::platform::file_identity(&metadata)
        .ok_or_else(|| "filesystem identity is not supported on this platform".to_owned())?;

    let kind = if metadata.is_dir() {
        SourceKind::Directory
    } else if metadata.is_file() {
        SourceKind::File
    } else {
        return Err("source is neither a regular file nor a directory".to_owned());
    };
    if kind != candidate.identity.kind {
        return Err("source type changed since planning".to_owned());
    }
    if identity.device != candidate.identity.device || identity.inode != candidate.identity.inode {
        return Err("source identity changed since planning".to_owned());
    }
    if identity.modified_secs != candidate.identity.modified_secs
        || identity.modified_nanos != candidate.identity.modified_nanos
    {
        return Err("source was modified since planning".to_owned());
    }
    if kind == SourceKind::File && Some(metadata.len()) != candidate.identity.file_size {
        return Err("file size changed since planning".to_owned());
    }

    let payload_root = std::fs::symlink_metadata(&layout.payload_root)
        .map_err(|error| format!("quarantine payload root is unavailable: {error}"))?;
    if crate::platform::same_device(&payload_root, &metadata) != Some(true) {
        return Err(
            "source and quarantine are on different filesystems; P3 does not copy across filesystems"
                .to_owned(),
        );
    }
    Ok(())
}

fn finish_report(
    plan_id: &str,
    operations: Vec<OperationOutcome>,
    started: Instant,
    started_unix_ms: u64,
) -> ExecutionReport {
    let mut quarantined_apparent_bytes = 0_u64;
    let mut allocated: Option<u64> = Some(0);
    let mut failed = 0_u32;

    for outcome in &operations {
        match &outcome.status {
            OperationStatus::Quarantined {
                apparent_bytes,
                allocated_bytes,
                expected_bytes,
                ..
            } => {
                quarantined_apparent_bytes = quarantined_apparent_bytes
                    .saturating_add(apparent_bytes.unwrap_or(*expected_bytes));
                allocated = match (allocated, allocated_bytes) {
                    (Some(total), Some(size)) => Some(total.saturating_add(*size)),
                    _ => None,
                };
            }
            OperationStatus::Failed { .. } | OperationStatus::RecoveryRequired { .. } => {
                failed = failed.saturating_add(1);
            }
            OperationStatus::Skipped { .. } => {}
        }
    }

    ExecutionReport {
        plan_id: plan_id.to_owned(),
        operations,
        quarantined_apparent_bytes,
        quarantined_allocated_bytes: allocated,
        failed,
        started_unix_ms,
        finished_unix_ms: time::now_unix_millis(),
        duration_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
    }
}

fn record_history(paths: &MetadataPaths, plan: &PlanRecord, report: &ExecutionReport, now_ms: u64) {
    let _lock = match crate::metadata::storage::MetadataLock::acquire(paths.root()) {
        Ok(lock) => lock,
        Err(error) => {
            tracing::warn!(%error, "cannot lock metadata; cleanup history not appended");
            return;
        }
    };
    let mut history = match History::load(&paths.history()) {
        Ok(history) => history,
        Err(error) => {
            // The corrupt file is evidence. Never replace it with a fresh
            // history document; the manifest remains the authoritative record
            // for this execution.
            tracing::warn!(
                %error,
                "cleanup history is corrupt; leaving it untouched and not appending this run"
            );
            return;
        }
    };

    history.push(HistoryEntry {
        id: plan.plan_id.clone(),
        at_unix_ms: now_ms,
        source: "quarantine".to_owned(),
        items: u32::try_from(report.quarantined()).unwrap_or(u32::MAX),
        bytes_deleted: 0,
        bytes_quarantined: report.quarantined_apparent_bytes,
        bytes_quarantined_allocated: report.quarantined_allocated_bytes,
        // Quarantined data still occupies the filesystem: never claim recovery.
        bytes_recovered: 0,
        failures: report.failed,
        restores: 0,
    });

    if let Err(error) = history.save(&paths.history()) {
        tracing::warn!(%error, "cannot append cleanup history");
    }
}

fn next_operation_id(existing: &mut HashSet<String>, now_ms: u64) -> String {
    for sequence in 0..1_000_u32 {
        let candidate = format!("op-{now_ms}-{sequence:03}");
        if existing.insert(candidate.clone()) {
            return candidate;
        }
    }
    let fallback = format!("op-{now_ms}-{}", existing.len());
    let _inserted = existing.insert(fallback.clone());
    fallback
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use super::{Checkpoint, ExecutionError, TransactionObserver, execute_plan_inner};
    use crate::core::candidate::{
        Candidate, CandidateCategory, CandidateConfidence, CandidateDraft, CandidateRisk,
        CandidateSource, CleanupEligibility, Evidence, EvidenceKind,
    };
    use crate::core::scan::{CancellationToken, NoopSink};
    use crate::metadata::MetadataPaths;
    use crate::plan::PlanRecord;
    use crate::quarantine::manager;
    use crate::quarantine::{OperationState, QuarantineLayout};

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

    struct Fixture {
        _base: tempfile::TempDir,
        paths: MetadataPaths,
        plan: PlanRecord,
        source: PathBuf,
    }

    impl Fixture {
        fn new() -> Self {
            let base = tempfile::tempdir().expect("temp dir");
            let paths = MetadataPaths::new(base.path().join("data")).expect("paths");
            paths.ensure_layout().expect("layout");
            let root = base.path().join("home");
            let source = root.join("cache");
            std::fs::create_dir_all(&source).expect("dirs");
            std::fs::write(source.join("content"), b"payload").expect("write");

            let (bytes, files, directories) = stats(&source);
            let candidate = Candidate::build(CandidateDraft {
                path: source.clone(),
                category: CandidateCategory::NpmCache,
                source: CandidateSource::NpmCache,
                apparent_size: bytes,
                allocated_size: None,
                file_count: Some(files),
                directory_count: Some(directories),
                description: "test".to_owned(),
                evidence: vec![Evidence::new(EvidenceKind::Structure, "cache")],
                risk: CandidateRisk::Low,
                confidence: CandidateConfidence::High,
                eligibility: CleanupEligibility::PlanningEligible,
            })
            .expect("candidate");

            let plan = crate::plan::build_plan(
                &root,
                paths.root(),
                crate::platform::current().as_ref(),
                &NoopSink,
                &[candidate],
                None,
                1_000,
                "plan-inject".to_owned(),
            )
            .expect("plan")
            .plan
            .expect("planned");

            Self {
                _base: base,
                paths,
                plan,
                source,
            }
        }

        fn layout(&self) -> QuarantineLayout {
            QuarantineLayout::from_paths(&self.paths)
        }

        fn execute(
            &self,
            observer: &dyn TransactionObserver,
        ) -> Result<super::ExecutionReport, ExecutionError> {
            execute_plan_inner(
                crate::platform::current().as_ref(),
                &self.paths,
                &self.plan,
                2_000,
                &NoopSink,
                &CancellationToken::new(),
                observer,
            )
        }

        fn recover(&self) {
            let inspection = manager::recover(&self.layout(), 5_000, &|_| None).expect("inspect");
            assert!(!inspection.changed, "inspection must be read-only");
            for entry in &inspection.unresolved {
                if entry.explicit_reconciliation_available {
                    manager::reconcile_recovery(
                        &self.layout(),
                        &entry.operation_id,
                        &entry.snapshot_fingerprint,
                        5_001,
                        &|_| None,
                    )
                    .expect("explicit reconciliation");
                }
            }
        }

        fn state(&self) -> OperationState {
            manager::load_manifest(&self.layout())
                .expect("manifest")
                .operations[0]
                .state
        }

        fn payload(&self) -> PathBuf {
            let manifest = manager::load_manifest(&self.layout()).expect("manifest");
            self.layout()
                .payload_path(&manifest.operations[0].operation_id)
        }
    }

    fn stats(path: &Path) -> (u64, u64, u64) {
        let (mut bytes, mut files, mut directories) = (0_u64, 0_u64, 0_u64);
        let mut stack = vec![path.to_path_buf()];
        while let Some(directory) = stack.pop() {
            let Ok(entries) = std::fs::read_dir(&directory) else {
                continue;
            };
            for entry in entries.flatten() {
                let Ok(metadata) = entry.metadata() else {
                    continue;
                };
                if metadata.is_dir() {
                    directories += 1;
                    stack.push(entry.path());
                } else {
                    files += 1;
                    bytes += metadata.len();
                }
            }
        }
        (bytes, files, directories)
    }

    #[test]
    fn a_recovery_condition_stops_before_moving_later_candidates() {
        let base = tempfile::tempdir().expect("temp dir");
        let paths = MetadataPaths::new(base.path().join("data")).expect("paths");
        paths.ensure_layout().expect("layout");
        let root = base.path().join("home");
        let mut candidates = Vec::new();
        for name in ["a-cache", "b-cache"] {
            let source = root.join(name);
            std::fs::create_dir_all(&source).expect("dirs");
            std::fs::write(source.join("content"), b"payload").expect("write");
            let (bytes, files, directories) = stats(&source);
            candidates.push(
                Candidate::build(CandidateDraft {
                    path: source,
                    category: CandidateCategory::NpmCache,
                    source: CandidateSource::NpmCache,
                    apparent_size: bytes,
                    allocated_size: None,
                    file_count: Some(files),
                    directory_count: Some(directories),
                    description: "test".to_owned(),
                    evidence: vec![Evidence::new(EvidenceKind::Structure, "cache")],
                    risk: CandidateRisk::Low,
                    confidence: CandidateConfidence::High,
                    eligibility: CleanupEligibility::PlanningEligible,
                })
                .expect("candidate"),
            );
        }
        let plan = crate::plan::build_plan(
            &root,
            paths.root(),
            crate::platform::current().as_ref(),
            &NoopSink,
            &candidates,
            None,
            1_000,
            "plan-stop".to_owned(),
        )
        .expect("plan")
        .plan
        .expect("planned");

        let error = execute_plan_inner(
            crate::platform::current().as_ref(),
            &paths,
            &plan,
            2_000,
            &NoopSink,
            &CancellationToken::new(),
            &FailAt(Checkpoint::AfterSync),
        )
        .expect_err("fault must abort");
        assert!(matches!(error, ExecutionError::Aborted(_)));

        assert!(!root.join("a-cache").exists(), "first payload moved");
        assert!(
            root.join("b-cache").exists(),
            "later candidate must not move after a durability failure"
        );
        let layout = QuarantineLayout::from_paths(&paths);
        let manifest = manager::load_manifest(&layout).expect("manifest");
        assert_eq!(manifest.operations.len(), 2);

        let inspection = manager::recover(&layout, 5_000, &|_| None).expect("inspect");
        assert!(!inspection.changed, "inspection is read-only");
        for entry in &inspection.unresolved {
            if entry.explicit_reconciliation_available {
                manager::reconcile_recovery(
                    &layout,
                    &entry.operation_id,
                    &entry.snapshot_fingerprint,
                    5_001,
                    &|_| None,
                )
                .expect("explicit reconciliation");
            }
        }
        let manifest = manager::load_manifest(&layout).expect("manifest");
        let states: Vec<OperationState> = manifest
            .operations
            .iter()
            .map(|operation| operation.state)
            .collect();
        assert!(states.contains(&OperationState::Quarantined));
        assert!(states.contains(&OperationState::Failed));
    }

    #[test]
    fn fault_injection_at_every_quarantine_boundary_is_recoverable() {
        let checkpoints = [
            Checkpoint::AfterReserve,
            Checkpoint::AfterMkdir,
            Checkpoint::BeforeRename,
            Checkpoint::AfterRename,
            Checkpoint::AfterSync,
            Checkpoint::BeforeMark,
            Checkpoint::AfterMark,
        ];

        for point in checkpoints {
            let fixture = Fixture::new();
            let error = fixture
                .execute(&FailAt(point))
                .expect_err("injected fault must abort");
            assert!(matches!(error, ExecutionError::Aborted(_)), "{point:?}");

            let manifest = manager::load_manifest(&fixture.layout()).expect("manifest");
            assert_eq!(manifest.operations.len(), 1, "{point:?}");
            let payload_exists = fixture.payload().exists();
            let source_exists = fixture.source.exists();

            fixture.recover();

            match point {
                Checkpoint::AfterMark => {
                    assert_eq!(fixture.state(), OperationState::Quarantined, "{point:?}");
                    assert!(payload_exists);
                    assert!(!source_exists);
                }
                Checkpoint::AfterReserve | Checkpoint::AfterMkdir | Checkpoint::BeforeRename => {
                    assert_eq!(fixture.state(), OperationState::Failed, "{point:?}");
                    assert!(!payload_exists, "{point:?}");
                    assert!(source_exists, "{point:?}");
                }
                Checkpoint::AfterRename | Checkpoint::AfterSync | Checkpoint::BeforeMark => {
                    assert_eq!(fixture.state(), OperationState::Quarantined, "{point:?}");
                    assert!(payload_exists, "{point:?}");
                    assert!(!source_exists, "{point:?}");
                }
            }
        }
    }
}
