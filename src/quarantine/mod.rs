//! Quarantine: the only cleanup action in P3.
//!
//! Quarantine moves a verified target into a CleanForge-owned payload directory
//! on the **same filesystem** using an atomic, no-overwrite rename. Cross-
//! filesystem targets are rejected rather than copied: copy-then-delete has
//! crash-consistency risks that this milestone does not take on.
//!
//! The manifest is the source of truth. Every payload is recorded before it is
//! moved, and a payload that cannot be recorded must not be moved.

pub mod audit;
pub mod lock;
pub mod manager;
pub mod manifest;
pub mod metadata_guard;
pub mod reservation;
pub mod reservation_retention;

use std::path::{Path, PathBuf};

pub use audit::{
    AuditCounts, MissingPayloadAudit, PayloadAuditReport, PayloadClassification,
    PayloadDirectoryAudit, audit_payloads,
};
pub use lock::QuarantineLock;
pub use manager::{
    PurgeApproval, PurgeFailure, PurgeOutcome, PurgeReconciliation, PurgeSnapshot, Reconciliation,
    RecoveryReport, RecoverySnapshot, RestoreOutcome, Unresolved, approve_purge, inspect, list,
    load_manifest, mark_failed, mark_quarantined, mark_recovery_required, purge, purge_approved,
    reconcile_recovery, recover, reserve, restore, snapshot_operation,
};
pub use manifest::{
    MANIFEST_SCHEMA_VERSION, MAX_OPERATIONS, Manifest, OperationRecord, OperationState, SourceKind,
};
pub use metadata_guard::{
    METADATA_SECURITY_BOUNDARY, MetadataPermissionCheck, MetadataPermissionReport,
    inspect_metadata_permissions,
};
pub use reservation::{
    Reservation, ReservationApproval, ReservationCheck, ReservationOperation, ReservationState,
    ReservationType, check_mutation, current_session_id, list_reservations, release_reservation,
    release_reservation_for_session, request_reservation_recovery, reserve_operations,
    reserve_operations_for_session, resolve_reservation_recovery,
};
pub use reservation_retention::{
    RESERVATION_ARCHIVE_MAX_BYTES, RESERVATION_ARCHIVE_MAX_ENTRIES,
    RESERVATION_INTEGRITY_MECHANISM, RESERVATION_RETENTION_POLICY, ReservationArchiveEntry,
    ReservationCompactionOutcome, ReservationCompactionPlan, ReservationLedgerReport,
    ReservationMetadataStatus, ReservationPlatformStatus, ReservationRetentionPolicy,
    ReservationSummary, apply_reservation_compaction, inspect_reservation_ledger,
    preview_reservation_compaction, reservation_archive_summary,
};

/// Filesystem layout owned by quarantine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuarantineLayout {
    /// CleanForge metadata root.
    pub data_root: PathBuf,
    /// Directory holding one subdirectory per operation.
    pub payload_root: PathBuf,
    /// Path of the quarantine manifest.
    pub manifest_path: PathBuf,
}

impl QuarantineLayout {
    /// Derive the layout from a metadata root.
    #[must_use]
    pub fn new(data_root: impl Into<PathBuf>) -> Self {
        let data_root = data_root.into();
        let quarantine = data_root.join("quarantine");
        Self {
            payload_root: quarantine.join("payloads"),
            manifest_path: quarantine.join("manifest.json"),
            data_root,
        }
    }

    /// Derive the layout from the existing metadata paths.
    #[must_use]
    pub fn from_paths(paths: &crate::metadata::MetadataPaths) -> Self {
        Self {
            data_root: paths.root().to_path_buf(),
            payload_root: paths.payload_root(),
            manifest_path: paths.manifest(),
        }
    }

    /// Directory holding one operation's payload.
    #[must_use]
    pub fn operation_dir(&self, operation_id: &str) -> PathBuf {
        self.payload_root.join(operation_id)
    }

    /// Derived payload path for an operation.
    ///
    /// The path is always derived from the operation id; it is never read from
    /// user-controlled data.
    #[must_use]
    pub fn payload_path(&self, operation_id: &str) -> PathBuf {
        self.operation_dir(operation_id).join("item")
    }

    /// Whether a path is inside the quarantine payload root.
    #[must_use]
    pub fn contains_payload(&self, path: &Path) -> bool {
        path.starts_with(&self.payload_root)
    }
}

/// A boundary in a quarantine or restore transaction where tests can inject a
/// failure. Production uses [`NoopTransactionObserver`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Checkpoint {
    /// Intent records are reserved and durable.
    AfterReserve,
    /// The operation directory exists.
    AfterMkdir,
    /// Immediately before the rename.
    BeforeRename,
    /// The rename succeeded but directories are not synced.
    AfterRename,
    /// The affected directories are synced.
    AfterSync,
    /// Immediately before the completion record is written.
    BeforeMark,
    /// The completion record is durable.
    AfterMark,
}

/// Failure-injection seam shared by the executor and restore.
pub(crate) trait TransactionObserver: Send + Sync {
    fn checkpoint(&self, point: Checkpoint) -> Result<(), String>;
}

/// Observer used in production.
pub(crate) struct NoopTransactionObserver;

impl TransactionObserver for NoopTransactionObserver {
    fn checkpoint(&self, _point: Checkpoint) -> Result<(), String> {
        Ok(())
    }
}

/// Payload measurements taken after a successful move.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MeasuredPayload {
    /// Apparent bytes.
    pub apparent_bytes: u64,
    /// Allocated bytes when available.
    pub allocated_bytes: Option<u64>,
    /// Regular files.
    pub files: u64,
    /// Directories below the payload root.
    pub directories: u64,
}

/// Failures raised by quarantine and restore.
#[derive(Debug, thiserror::Error)]
pub enum QuarantineError {
    /// An I/O operation failed.
    #[error("i/o error for {path}: {source}")]
    Io {
        /// Path the operation was working on.
        path: PathBuf,
        /// Underlying error.
        #[source]
        source: std::io::Error,
    },

    /// The manifest is structurally invalid.
    #[error("quarantine manifest is invalid: {0}")]
    Corrupt(String),

    /// The manifest would exceed its budget.
    #[error(
        "quarantine metadata capacity exhausted ({file}); restore or resolve existing operations first"
    )]
    BudgetExceeded {
        /// File that could not be written.
        file: &'static str,
    },

    /// The operation does not exist.
    #[error("operation `{0}` was not found")]
    NotFound(String),

    /// The requested operation was rejected before any filesystem change.
    #[error("rejected: {0}")]
    Rejected(String),

    /// The operation is in a state that does not allow the requested action.
    #[error("operation `{id}` is `{state}` and cannot be {action}")]
    InvalidState {
        /// Operation id.
        id: String,
        /// Current state.
        state: &'static str,
        /// Requested action.
        action: &'static str,
    },

    /// A destination is occupied or otherwise unusable.
    #[error("restore conflict for {path}: {reason}")]
    Conflict {
        /// Original path.
        path: PathBuf,
        /// Why restore is not possible.
        reason: String,
    },

    /// A payload or its metadata is inconsistent and needs inspection.
    #[error("operation `{id}` requires recovery: {reason}")]
    RecoveryRequired {
        /// Operation id.
        id: String,
        /// Why recovery is required.
        reason: String,
    },

    /// Another live process or session owns the quarantine mutation lock.
    #[error("BUSY: {0}")]
    Busy(String),

    /// The mutation lock or its directory/file could not be established.
    #[error("LOCK_ERROR: {0}")]
    LockError(String),

    /// Explicit approval, snapshot or allowlist does not match current state.
    #[error("CONFLICT: {0}")]
    ApprovalConflict(String),

    /// An active operation reservation owned by another session/type blocks
    /// this mutation.
    #[error("RESERVATION_CONFLICT: {0}")]
    ReservationConflict(String),

    /// Reservation ledger unreadable/corrupt/inconsistent; fail closed.
    #[error("RESERVATION_ERROR: {0}")]
    ReservationError(String),

    /// The host does not support the operation.
    #[error("unsupported: {0}")]
    Unsupported(String),

    /// The transaction was aborted at an explicit safety boundary.
    #[error("operation aborted: {0}")]
    Aborted(String),
}

impl QuarantineError {
    /// Build an I/O error with its path.
    pub(crate) fn io(path: impl Into<PathBuf>, source: std::io::Error) -> Self {
        Self::Io {
            path: path.into(),
            source,
        }
    }
}

/// Validate an operation id: `op-` followed by ASCII letters, digits or dashes.
#[must_use]
pub fn is_valid_operation_id(id: &str) -> bool {
    if !id.starts_with("op-") || id.len() > 64 || id.len() <= 3 {
        return false;
    }
    id.bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
}

#[cfg(test)]
mod tests {
    use super::{QuarantineLayout, is_valid_operation_id};

    #[test]
    fn layout_derives_paths_under_the_data_root() {
        let layout = QuarantineLayout::new("/home/dev/.local/share/cleanforge");
        assert_eq!(
            layout.payload_root,
            std::path::Path::new("/home/dev/.local/share/cleanforge/quarantine/payloads")
        );
        assert_eq!(
            layout.payload_path("op-1"),
            std::path::Path::new("/home/dev/.local/share/cleanforge/quarantine/payloads/op-1/item")
        );
        assert!(layout.contains_payload(&layout.payload_path("op-1")));
        assert!(!layout.contains_payload(std::path::Path::new("/home/dev/.npm")));
    }

    #[test]
    fn operation_ids_are_restricted() {
        assert!(is_valid_operation_id("op-1700000000000-000"));
        assert!(is_valid_operation_id("op-abc-DEF-123"));
        assert!(!is_valid_operation_id("op-"));
        assert!(!is_valid_operation_id("operation-1"));
        assert!(!is_valid_operation_id("op-../escape"));
        assert!(!is_valid_operation_id(
            "op-1234567890123456789012345678901234567890123456789012345678901234"
        ));
    }
}
