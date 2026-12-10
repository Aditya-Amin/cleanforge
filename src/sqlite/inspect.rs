//! Read-only `OpenCode` database inspection.

use std::path::Path;
use std::time::Duration;

use rusqlite::{Connection, OpenFlags};
use serde::Serialize;

use super::proc::{AccessReport, SafetyProbe};
use super::{DatabaseFiles, IntegrityReport, SqliteError, schema, verify_connection};

/// Safety status for mutation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SafetyStatus {
    /// Supported schema, verified integrity, no active access.
    SafeToMutate,
    /// The schema is not the exact supported `OpenCode` layout.
    UnsupportedSchema,
    /// `OpenCode` is running, a handle is open or a lock is held.
    Active,
    /// Integrity or foreign-key verification failed.
    VerificationFailed,
    /// The database path or files are unsafe.
    Unsafe,
}

/// One table and its bounded row count.
#[derive(Debug, Clone, Serialize)]
pub struct TableInfo {
    /// Table name.
    pub name: String,
    /// Row count, or `null` when the count could not be read.
    pub rows: Option<u64>,
}

/// Read-only inspection document.
#[derive(Debug, Clone, Serialize)]
pub struct Inspection {
    /// Application identity.
    pub application: &'static str,
    /// Database path.
    pub database_path: String,
    /// Database file bytes.
    pub database_bytes: u64,
    /// WAL bytes.
    pub wal_bytes: u64,
    /// SHM bytes.
    pub shm_bytes: u64,
    /// Rollback journal bytes.
    pub journal_bytes: u64,
    /// SQLite library version.
    pub sqlite_version: String,
    /// Journal mode.
    pub journal_mode: String,
    /// Page size.
    pub page_size: u64,
    /// Page count.
    pub page_count: u64,
    /// Freelist page count.
    pub freelist_count: u64,
    /// Estimated reclaimable bytes from freelist pages, not actual recovery.
    pub estimated_reclaimable_bytes: u64,
    /// Whether the exact supported schema is present.
    pub schema_supported: bool,
    /// `user_version`.
    pub user_version: Option<i64>,
    /// `application_id`.
    pub application_id: Option<i64>,
    /// Migration count.
    pub migration_count: Option<usize>,
    /// Latest migration identifier.
    pub latest_migration: Option<String>,
    /// Schema error, when unsupported.
    pub schema_error: Option<String>,
    /// `quick_check` status.
    pub integrity_status: String,
    /// Whether integrity passed.
    pub integrity_ok: bool,
    /// Foreign-key violation count.
    pub foreign_key_violations: u64,
    /// Whether the foreign-key scan was capped.
    pub foreign_key_scan_truncated: bool,
    /// Tables and row counts, bounded.
    pub tables: Vec<TableInfo>,
    /// Active process/open-handle/lock report.
    pub access: AccessReport,
    /// Overall mutation safety.
    pub safety: SafetyStatus,
}

/// Inspect an `OpenCode` database without mutating it.
///
/// # Errors
///
/// Returns [`SqliteError`] when the database is missing or cannot be opened.
pub fn inspect(db_path: &Path, probe: &dyn SafetyProbe) -> Result<Inspection, SqliteError> {
    if db_path.to_str().is_none() {
        return Err(SqliteError::Rejected(
            "database path must be valid UTF-8 for inspection output".to_owned(),
        ));
    }
    let files = DatabaseFiles::new(db_path.to_path_buf());
    if !files.database.is_file() {
        return Err(SqliteError::Missing(files.database));
    }
    let access = probe.check(&files.database);
    let connection =
        Connection::open_with_flags(&files.database, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    connection.busy_timeout(Duration::from_secs(5))?;
    connection.execute_batch("PRAGMA query_only=ON")?;

    let sqlite_version: String =
        connection.query_row("SELECT sqlite_version()", [], |row| row.get(0))?;
    let journal_mode: String = connection.query_row("PRAGMA journal_mode", [], |row| row.get(0))?;
    let page_size: i64 = connection.query_row("PRAGMA page_size", [], |row| row.get(0))?;
    let page_count: i64 = connection.query_row("PRAGMA page_count", [], |row| row.get(0))?;
    let freelist_count: i64 =
        connection.query_row("PRAGMA freelist_count", [], |row| row.get(0))?;

    let schema_result = schema::validate(&connection);
    let (schema_supported, schema_error, user_version, application_id, migration_count, latest) =
        match &schema_result {
            Ok(info) => (
                true,
                None,
                Some(info.user_version),
                Some(info.application_id),
                Some(info.migration_count),
                info.latest_migration.clone(),
            ),
            Err(error) => (
                false,
                Some(error.clone()),
                connection
                    .query_row("PRAGMA user_version", [], |row| row.get(0))
                    .ok(),
                connection
                    .query_row("PRAGMA application_id", [], |row| row.get(0))
                    .ok(),
                None,
                None,
            ),
        };

    let integrity = verify_connection(&connection).unwrap_or_else(|error| IntegrityReport {
        status: format!("not verified: {error}"),
        ok: false,
        foreign_key_violations: 0,
        foreign_key_scan_truncated: false,
    });

    let tables = count_tables(&connection);

    let estimated_reclaimable_bytes = u64::try_from(freelist_count.max(0))
        .unwrap_or(0)
        .saturating_mul(u64::try_from(page_size.max(0)).unwrap_or(0));

    let safety = if !schema_supported {
        SafetyStatus::UnsupportedSchema
    } else if access.active || access.incomplete || access.journal_present {
        SafetyStatus::Active
    } else if !integrity.ok || integrity.foreign_key_violations > 0 {
        SafetyStatus::VerificationFailed
    } else {
        SafetyStatus::SafeToMutate
    };

    Ok(Inspection {
        application: schema::APPLICATION,
        database_path: files.database.display().to_string(),
        database_bytes: DatabaseFiles::size(&files.database),
        wal_bytes: DatabaseFiles::size(&files.wal),
        shm_bytes: DatabaseFiles::size(&files.shm),
        journal_bytes: DatabaseFiles::size(&files.journal),
        sqlite_version,
        journal_mode,
        page_size: u64::try_from(page_size.max(0)).unwrap_or(0),
        page_count: u64::try_from(page_count.max(0)).unwrap_or(0),
        freelist_count: u64::try_from(freelist_count.max(0)).unwrap_or(0),
        estimated_reclaimable_bytes,
        schema_supported,
        user_version,
        application_id,
        migration_count,
        latest_migration: latest,
        schema_error,
        integrity_status: integrity.status,
        integrity_ok: integrity.ok,
        foreign_key_violations: integrity.foreign_key_violations,
        foreign_key_scan_truncated: integrity.foreign_key_scan_truncated,
        tables,
        access,
        safety,
    })
}

fn count_tables(connection: &Connection) -> Vec<TableInfo> {
    let mut names = Vec::new();
    if let Ok(mut statement) = connection.prepare(
        "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name LIMIT 64",
    ) && let Ok(rows) = statement.query_map([], |row| row.get::<_, String>(0))
    {
        for row in rows.flatten() {
            names.push(row);
        }
    }
    let mut tables = Vec::with_capacity(names.len());
    for name in names {
        let quoted = name.replace('"', "\"\"");
        let rows = connection
            .query_row(&format!("SELECT COUNT(*) FROM \"{quoted}\""), [], |row| {
                row.get::<_, i64>(0)
            })
            .ok()
            .and_then(|count| u64::try_from(count).ok());
        tables.push(TableInfo { name, rows });
    }
    tables
}
