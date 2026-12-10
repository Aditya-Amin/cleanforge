//! Bounded SQLite operation metadata and read-only recovery reporting.

use std::path::Path;
use std::time::Duration;

use rusqlite::{Connection, OpenFlags};
use serde::{Deserialize, Serialize};

use super::backup::{BackupVerification, verify_backup};
use super::{SqliteError, verify_connection};
use crate::metadata::limits::SQLITE_MAX;
use crate::metadata::{MetadataFile, MetadataPaths, storage};

/// Durable phase of one SQLite maintenance operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OperationPhase {
    /// Plan validated and recorded; no backup yet.
    Planned,
    /// Backup created and verified.
    BackupVerified,
    /// Logical deletion committed.
    CleanupCommitted,
    /// WAL checkpoint completed.
    Checkpointed,
    /// VACUUM completed.
    Vacuumed,
    /// Operation fully verified.
    Completed,
    /// Operation failed; backup and state retained.
    Failed,
}

impl OperationPhase {
    /// Human-readable label.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::Planned => "planned",
            Self::BackupVerified => "backup_verified",
            Self::CleanupCommitted => "cleanup_committed",
            Self::Checkpointed => "checkpointed",
            Self::Vacuumed => "vacuumed",
            Self::Completed => "completed",
            Self::Failed => "failed",
        }
    }

    fn is_prunable(self) -> bool {
        matches!(self, Self::Completed | Self::Failed)
    }

    fn rank(self) -> u8 {
        match self {
            Self::Planned => 0,
            Self::BackupVerified => 1,
            Self::CleanupCommitted => 2,
            Self::Checkpointed => 3,
            Self::Vacuumed => 4,
            Self::Completed | Self::Failed => 5,
        }
    }
}

/// One bounded operation record. No database contents or secrets are stored.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperationRecord {
    /// Operation id.
    pub operation_id: String,
    /// Database path.
    pub database_path: String,
    /// Database device id at planning.
    pub database_device: u64,
    /// Database inode at planning.
    pub database_inode: u64,
    /// Database size at planning.
    pub database_size_before: u64,
    /// WAL size at planning.
    pub wal_size_before: u64,
    /// Approved session ids.
    pub selected_sessions: Vec<String>,
    /// Expected row deletions by table.
    pub expected_rows: Vec<(String, u64)>,
    /// Estimated payload bytes of deleted rows.
    pub estimated_payload_bytes: u64,
    /// Backup path, once created.
    pub backup_path: Option<String>,
    /// Backup bytes.
    pub backup_bytes: u64,
    /// Whether the backup was verified.
    pub backup_verified: bool,
    /// Current phase.
    pub phase: OperationPhase,
    /// Start timestamp.
    pub started_at_unix_ms: u64,
    /// Last update timestamp.
    pub updated_at_unix_ms: u64,
    /// Optional human-readable detail.
    pub message: Option<String>,
    /// Checkpoint busy status when available.
    pub checkpoint_busy: Option<u32>,
    /// WAL bytes after checkpoint.
    pub wal_bytes_after: Option<u64>,
    /// Database bytes after maintenance.
    pub database_size_after: Option<u64>,
    /// Free bytes before maintenance.
    pub free_bytes_before: Option<u64>,
    /// Free bytes after maintenance.
    pub free_bytes_after: Option<u64>,
    /// Whether VACUUM completed.
    pub vacuumed: bool,
}

/// Persisted operation document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperationStore {
    /// Schema version.
    pub schema_version: u32,
    /// Recent operations, oldest first.
    pub operations: Vec<OperationRecord>,
}

impl Default for OperationStore {
    fn default() -> Self {
        Self {
            schema_version: 1,
            operations: Vec::new(),
        }
    }
}

const MAX_OPERATIONS: usize = 8;

fn encode(store: &OperationStore) -> Result<Vec<u8>, SqliteError> {
    serde_json::to_vec(store)
        .map_err(|error| SqliteError::Metadata(format!("cannot encode operations: {error}")))
}

impl OperationStore {
    /// Load the bounded store.
    ///
    /// # Errors
    ///
    /// Returns [`SqliteError::Metadata`] when the file is unreadable, corrupt or
    /// over budget.
    pub fn load(paths: &MetadataPaths) -> Result<Self, SqliteError> {
        let Some(bytes) = storage::read_bounded(
            &paths.sqlite_operations(),
            SQLITE_MAX,
            "sqlite-operations.json",
        )
        .map_err(|error| SqliteError::Metadata(error.to_string()))?
        else {
            return Ok(Self::default());
        };
        let store: Self = serde_json::from_slice(&bytes)
            .map_err(|error| SqliteError::Metadata(format!("cannot parse operations: {error}")))?;
        if store.operations.len() > MAX_OPERATIONS {
            return Err(SqliteError::Metadata(format!(
                "sqlite operation store has {} records, above the {MAX_OPERATIONS}-record limit",
                store.operations.len()
            )));
        }
        if store.schema_version != 1 {
            return Err(SqliteError::Metadata(format!(
                "unsupported sqlite operation schema version {}",
                store.schema_version
            )));
        }
        let mut seen = std::collections::HashSet::new();
        for operation in &store.operations {
            if !seen.insert(operation.operation_id.as_str()) {
                return Err(SqliteError::Metadata(format!(
                    "duplicate sqlite operation id `{}`",
                    operation.operation_id
                )));
            }
        }
        Ok(store)
    }

    /// Save the bounded store.
    ///
    /// # Errors
    ///
    /// Returns [`SqliteError::Metadata`] when serialization or the write fails.
    pub fn save(&mut self, paths: &MetadataPaths) -> Result<(), SqliteError> {
        // Keep the newest records that fit the declared budget. Only completed
        // or failed operations may be evicted; an in-flight record is the only
        // pointer to a backup or a partially committed cleanup.
        let mut bytes = encode(self)?;
        while bytes.len() as u64 > SQLITE_MAX || self.operations.len() > MAX_OPERATIONS {
            let Some(index) = self
                .operations
                .iter()
                .position(|operation| operation.phase.is_prunable())
            else {
                return Err(SqliteError::Metadata(
                    "sqlite operation metadata is full of unresolved records; inspect and resolve them before starting another cleanup"
                        .to_owned(),
                ));
            };
            let _removed = self.operations.remove(index);
            bytes = encode(self)?;
        }
        storage::write_atomic(
            &paths.sqlite_operations(),
            &bytes,
            SQLITE_MAX,
            "sqlite-operations.json",
        )
        .map_err(|error| SqliteError::Metadata(error.to_string()))
    }

    /// Insert or replace one operation.
    ///
    /// # Errors
    ///
    /// Returns [`SqliteError::Metadata`] when the write fails.
    pub fn upsert(
        &mut self,
        paths: &MetadataPaths,
        record: OperationRecord,
    ) -> Result<(), SqliteError> {
        if let Some(existing) = self
            .operations
            .iter_mut()
            .find(|entry| entry.operation_id == record.operation_id)
        {
            *existing = record;
        } else {
            self.operations.push(record);
        }
        self.save(paths)
    }
}

/// Read-only recovery interpretation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RecoveryState {
    /// Original database intact; no logical cleanup committed.
    OriginalIntact,
    /// Cleanup committed.
    CleanupCommitted,
    /// Cleanup and checkpoint completed.
    CheckpointCompleted,
    /// Cleanup, checkpoint and VACUUM completed.
    VacuumCompleted,
    /// Operation completed successfully.
    Completed,
    /// The observed state cannot be explained safely.
    ManualRecoveryRequired,
    /// Operation failed; backup retained.
    Failed,
}

/// Status for one operation.
#[derive(Debug, Clone, Serialize)]
pub struct OperationStatus {
    /// Operation id.
    pub operation_id: String,
    /// Recorded phase.
    pub phase: OperationPhase,
    /// Recovery interpretation.
    pub recovery: RecoveryState,
    /// Backup verification.
    pub backup: Option<BackupVerification>,
    /// Whether the database exists.
    pub database_exists: bool,
    /// Database integrity status.
    pub database_integrity: Option<String>,
    /// Selected sessions still present.
    pub selected_sessions_remaining: Option<u64>,
    /// Recorded detail.
    pub message: Option<String>,
}

/// Reconcile all recorded operations with actual filesystem state.
///
/// This function is read-only. It never restores or overwrites a database.
///
/// # Errors
///
/// Returns [`SqliteError::Metadata`] when the operation store is corrupt,
/// oversized or written by an unsupported schema. An unreadable store is never
/// reported as "no operations".
pub fn status(paths: &MetadataPaths) -> Result<Vec<OperationStatus>, SqliteError> {
    let store = OperationStore::load(paths)?;
    Ok(store.operations.iter().map(status_one).collect())
}

fn status_one(record: &OperationRecord) -> OperationStatus {
    use std::os::unix::fs::MetadataExt;

    let database = Path::new(&record.database_path);
    let identity_ok = std::fs::symlink_metadata(database).is_ok_and(|metadata| {
        !metadata.file_type().is_symlink()
            && metadata.is_file()
            && metadata.dev() == record.database_device
            && metadata.ino() == record.database_inode
    });
    let exists = identity_ok;
    let backup = record
        .backup_path
        .as_deref()
        .map(Path::new)
        .and_then(|path| verify_backup(path).ok());
    let mut integrity = None;
    let mut remaining = None;
    if exists
        && let Ok(connection) =
            Connection::open_with_flags(database, OpenFlags::SQLITE_OPEN_READ_ONLY)
    {
        let _ = connection.busy_timeout(Duration::from_secs(3));
        let _ = connection.execute_batch("PRAGMA query_only=ON");
        integrity = verify_connection(&connection)
            .ok()
            .map(|report| report.status);
        remaining = count_selected(&connection, &record.selected_sessions).ok();
    }

    let recovery = if record.phase == OperationPhase::Failed {
        RecoveryState::Failed
    } else if !identity_ok {
        RecoveryState::ManualRecoveryRequired
    } else if record.phase.rank() < OperationPhase::CleanupCommitted.rank() {
        match remaining {
            Some(0) | None => RecoveryState::ManualRecoveryRequired,
            Some(_) => RecoveryState::OriginalIntact,
        }
    } else {
        match remaining {
            Some(0) => match record.phase {
                OperationPhase::Completed => RecoveryState::Completed,
                OperationPhase::Vacuumed => RecoveryState::VacuumCompleted,
                OperationPhase::Checkpointed => RecoveryState::CheckpointCompleted,
                _ => RecoveryState::CleanupCommitted,
            },
            Some(_) | None => RecoveryState::ManualRecoveryRequired,
        }
    };

    OperationStatus {
        operation_id: record.operation_id.clone(),
        phase: record.phase,
        recovery,
        backup,
        database_exists: exists,
        database_integrity: integrity,
        selected_sessions_remaining: remaining,
        message: record.message.clone(),
    }
}

fn count_selected(connection: &Connection, sessions: &[String]) -> Result<u64, SqliteError> {
    if sessions.is_empty() {
        return Ok(0);
    }
    let placeholders = std::iter::repeat_n("?", sessions.len())
        .collect::<Vec<_>>()
        .join(",");
    let sql = format!("SELECT COUNT(*) FROM session_v2 WHERE id IN ({placeholders})");
    let params = sessions.iter().map(String::as_str).collect::<Vec<_>>();
    let count: i64 =
        connection.query_row(&sql, rusqlite::params_from_iter(params), |row| row.get(0))?;
    Ok(u64::try_from(count).unwrap_or(0))
}

/// Cap used by the metadata file.
pub const OPERATION_FILE_CAP: u64 = SQLITE_MAX;

/// Budgeted metadata slot.
pub const OPERATION_METADATA_FILE: MetadataFile = MetadataFile::Sqlite;

#[cfg(test)]
mod tests {
    use super::{OperationPhase, OperationRecord, OperationStore};
    use crate::metadata::MetadataPaths;

    fn record(id: &str, phase: OperationPhase) -> OperationRecord {
        OperationRecord {
            operation_id: id.to_owned(),
            database_path: "/tmp/opencode.db".to_owned(),
            database_device: 1,
            database_inode: 2,
            database_size_before: 1,
            wal_size_before: 0,
            selected_sessions: Vec::new(),
            expected_rows: Vec::new(),
            estimated_payload_bytes: 0,
            backup_path: None,
            backup_bytes: 0,
            backup_verified: false,
            phase,
            started_at_unix_ms: 1,
            updated_at_unix_ms: 1,
            message: None,
            checkpoint_busy: None,
            wal_bytes_after: None,
            database_size_after: None,
            free_bytes_before: None,
            free_bytes_after: None,
            vacuumed: false,
        }
    }

    #[test]
    fn phase_labels_are_stable() {
        assert_eq!(OperationPhase::Planned.label(), "planned");
        assert_eq!(
            OperationPhase::CleanupCommitted.label(),
            "cleanup_committed"
        );
        assert_eq!(OperationPhase::Completed.label(), "completed");
    }

    #[test]
    fn default_store_is_empty() {
        let store = OperationStore::default();
        assert_eq!(store.operations, []);
        assert_eq!(store.schema_version, 1);
    }

    #[test]
    fn unresolved_records_are_never_evicted() {
        let temp = tempfile::tempdir().expect("temp dir");
        let paths = MetadataPaths::new(temp.path()).expect("paths");
        let mut store = OperationStore::default();
        for index in 0..9 {
            store.operations.push(record(
                &format!("op-{index}"),
                OperationPhase::CleanupCommitted,
            ));
        }
        let error = store
            .save(&paths)
            .expect_err("must not evict unresolved work");
        assert!(error.to_string().contains("unresolved"));
        assert!(!paths.sqlite_operations().exists());
    }

    #[test]
    fn completed_records_are_evicted_before_unresolved_ones() {
        let temp = tempfile::tempdir().expect("temp dir");
        let paths = MetadataPaths::new(temp.path()).expect("paths");
        let mut store = OperationStore::default();
        store
            .operations
            .push(record("op-done", OperationPhase::Completed));
        for index in 0..8 {
            store.operations.push(record(
                &format!("op-live-{index}"),
                OperationPhase::BackupVerified,
            ));
        }
        store.save(&paths).expect("completed record can be evicted");
        assert!(
            store
                .operations
                .iter()
                .all(|entry| entry.operation_id != "op-done")
        );
        assert_eq!(store.operations.len(), 8);
    }
}
