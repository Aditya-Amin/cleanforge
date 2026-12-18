//! Optional Linux-only SQLite maintenance for the verified `OpenCode` schema.
//!
//! Normal filesystem cleanup never depends on this module. The CLI exposes
//! `sqlite` commands only when the `sqlite` Cargo feature is enabled; otherwise
//! they return an explicit unsupported-feature message.

pub mod backup;
pub mod inspect;
pub mod maintain;
pub mod proc;
pub mod schema;
pub mod state;

use std::path::{Path, PathBuf};

use thiserror::Error;

pub use backup::{
    BackupInfo, BackupVerification, create_backup, same_disk_warning, same_physical_disk,
    verify_backup,
};
pub use inspect::{Inspection, SafetyStatus, inspect};
pub use maintain::{
    CleanupOutcome, CleanupPlan, CleanupRequest, ProjectAnalysis, ProjectInfo, SessionInfo,
    analyze_projects, cleanup, plan_cleanup,
};
pub use proc::{
    AUDITED_OPENCODE_VERSION, AccessReport, ProcessInfo, SafetyProbe, ShutdownOutcome, SystemProbe,
    check_opencode_cli_version, shutdown_opencode,
};
pub use state::{
    OperationPhase, OperationRecord, OperationStatus, OperationStore, RecoveryState, status,
};

/// Database file name inside the `OpenCode` data root.
pub const DATABASE_FILE: &str = "opencode.db";

/// Errors from SQLite inspection or maintenance.
#[derive(Debug, Error)]
pub enum SqliteError {
    /// The database or a required file is missing.
    #[error("database file is missing: {0}")]
    Missing(PathBuf),
    /// An I/O operation failed.
    #[error("i/o error for {path}: {source}")]
    Io {
        /// Path involved.
        path: PathBuf,
        /// Underlying error.
        #[source]
        source: std::io::Error,
    },
    /// SQLite returned an error.
    #[error("sqlite error: {0}")]
    Database(#[from] rusqlite::Error),
    /// The schema is not the supported `OpenCode` layout.
    #[error("unsupported OpenCode schema: {0}")]
    Schema(String),
    /// The application is active, a handle is open or a lock is held.
    #[error("database is in use: {0}")]
    InUse(String),
    /// The database failed an integrity or foreign-key check.
    #[error("database verification failed: {0}")]
    Verification(String),
    /// Backup creation or verification failed.
    #[error("backup failed: {0}")]
    Backup(String),
    /// The requested cleanup scope is invalid or changed.
    #[error("cleanup rejected: {0}")]
    Rejected(String),
    /// Metadata could not be persisted.
    #[error("sqlite operation metadata failed: {0}")]
    Metadata(String),
    /// The operation requires explicit recovery.
    #[error("manual recovery required: {0}")]
    Recovery(String),
}

impl SqliteError {
    /// Stable error kind for JSON output.
    #[must_use]
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Missing(_) => "missing",
            Self::Io { .. } => "io",
            Self::Database(_) => "sqlite",
            Self::Schema(_) => "schema",
            Self::InUse(_) => "in_use",
            Self::Verification(_) => "verification",
            Self::Backup(_) => "backup",
            Self::Rejected(_) => "rejected",
            Self::Metadata(_) => "metadata",
            Self::Recovery(_) => "recovery",
        }
    }
}

/// Resolve the `OpenCode` database path from its XDG data root.
#[must_use]
pub fn database_path(data_root: &Path) -> PathBuf {
    data_root.join(DATABASE_FILE)
}

/// Sidecar paths for one database.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DatabaseFiles {
    /// Main database.
    pub database: PathBuf,
    /// Write-ahead log.
    pub wal: PathBuf,
    /// Shared-memory file.
    pub shm: PathBuf,
    /// Rollback journal, if present.
    pub journal: PathBuf,
}

impl DatabaseFiles {
    /// Derive sidecar paths.
    #[must_use]
    pub fn new(database: PathBuf) -> Self {
        let wal = sidecar(&database, "-wal");
        let shm = sidecar(&database, "-shm");
        let journal = sidecar(&database, "-journal");
        Self {
            database,
            wal,
            shm,
            journal,
        }
    }

    /// File size, or zero when absent.
    #[must_use]
    pub fn size(path: &Path) -> u64 {
        std::fs::symlink_metadata(path).map_or(0, |metadata| metadata.len())
    }
}

fn sidecar(database: &Path, suffix: &str) -> PathBuf {
    let mut value = database.as_os_str().to_os_string();
    value.push(suffix);
    PathBuf::from(value)
}

/// Read-only integrity check result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntegrityReport {
    /// `quick_check` or `integrity_check` result.
    pub status: String,
    /// Whether the status is `ok`.
    pub ok: bool,
    /// Foreign-key violation count (bounded).
    pub foreign_key_violations: u64,
    /// Whether the foreign-key scan was capped.
    pub foreign_key_scan_truncated: bool,
}

/// Run a bounded integrity and foreign-key check.
///
/// # Errors
///
/// Returns [`SqliteError`] when the queries cannot run.
pub fn verify_connection(conn: &rusqlite::Connection) -> Result<IntegrityReport, SqliteError> {
    let status: String = conn
        .query_row("PRAGMA quick_check(1)", [], |row| row.get(0))
        .map_err(SqliteError::Database)?;
    let mut violations = 0_u64;
    let mut truncated = false;
    {
        let mut statement = conn
            .prepare("PRAGMA foreign_key_check")
            .map_err(SqliteError::Database)?;
        let mut rows = statement.query([]).map_err(SqliteError::Database)?;
        while let Some(row) = rows.next().map_err(SqliteError::Database)? {
            let _ = row;
            violations = violations.saturating_add(1);
            if violations >= 100 {
                truncated = true;
                break;
            }
        }
    }
    Ok(IntegrityReport {
        ok: status.eq_ignore_ascii_case("ok"),
        status,
        foreign_key_violations: violations,
        foreign_key_scan_truncated: truncated,
    })
}
