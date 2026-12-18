//! Transactional `OpenCode` session cleanup with verified backup and checkpoint.

use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use rusqlite::{Connection, OpenFlags, TransactionBehavior, params_from_iter};
use serde::Serialize;

use super::backup::{BackupInfo, create_backup, free_bytes};
use super::proc::{AccessReport, SafetyProbe};
use super::state::{OperationPhase, OperationRecord, OperationStore};
use super::{DatabaseFiles, SqliteError, schema, verify_connection};
use crate::metadata::MetadataPaths;

/// Maximum sessions in one cleanup operation.
pub const MAX_SESSIONS: usize = 50;

/// Tables whose selected-specific row counts are reported and verified.
const COUNTED_TABLES: &[&str] = &[
    "session_v2",
    "session_message",
    "session_part",
    "blob_ref",
    "instruction_entry",
    "instruction_state",
    "session_inbox",
    "session",
    "message",
    "part",
    "todo",
    "session_share",
    "event",
    "event_sequence",
];

/// Read-only cleanup plan.
#[derive(Debug, Clone, Serialize)]
pub struct CleanupPlan {
    /// Database path.
    pub database_path: String,
    /// Sorted, unique session ids.
    pub sessions: Vec<String>,
    /// Selected-specific counts by table.
    pub counts: Vec<(String, u64)>,
    /// Estimated payload bytes of rows that would be deleted.
    pub estimated_payload_bytes: u64,
    /// Freelist bytes before cleanup.
    pub freelist_bytes: u64,
    /// Database bytes.
    pub database_bytes: u64,
    /// WAL bytes.
    pub wal_bytes: u64,
    /// SHM bytes.
    pub shm_bytes: u64,
    /// Reasons cleanup is blocked.
    pub blocked_reasons: Vec<String>,
    /// Access report at planning time.
    pub access: AccessReport,
}

/// Approved cleanup request.
#[derive(Debug, Clone)]
pub struct CleanupRequest {
    /// Database path.
    pub database_path: PathBuf,
    /// Requested sessions.
    pub session_ids: Vec<String>,
    /// Exact approved sessions; must equal the sorted requested set.
    pub approved_sessions: Vec<String>,
    /// Backup directory outside the database directory.
    pub backup_dir: PathBuf,
    /// Run VACUUM after checkpoint.
    pub vacuum: bool,
}

/// Result of one cleanup operation.
#[derive(Debug, Clone, Serialize)]
pub struct CleanupOutcome {
    /// Operation id.
    pub operation_id: String,
    /// Whether cleanup, checkpoint and optional VACUUM completed.
    pub completed: bool,
    /// Final recorded phase.
    pub phase: OperationPhase,
    /// Backup details.
    pub backup: BackupInfo,
    /// Deleted row counts by table.
    pub deleted_rows: Vec<(String, u64)>,
    /// Estimated payload bytes before cleanup.
    pub estimated_payload_bytes: u64,
    /// Database bytes before.
    pub database_bytes_before: u64,
    /// Database bytes after.
    pub database_bytes_after: u64,
    /// WAL bytes before.
    pub wal_bytes_before: u64,
    /// WAL bytes after.
    pub wal_bytes_after: u64,
    /// SHM bytes after.
    pub shm_bytes_after: u64,
    /// Free bytes before.
    pub free_bytes_before: u64,
    /// Free bytes after.
    pub free_bytes_after: u64,
    /// Signed filesystem free-space delta. Negative is possible because the
    /// verified backup remains on disk.
    pub free_space_delta_bytes: i64,
    /// Database-size reduction.
    pub database_reduction_bytes: u64,
    /// Checkpoint busy status.
    pub checkpoint_busy: u32,
    /// Checkpointed WAL frames.
    pub checkpointed_frames: u32,
    /// Integrity status after maintenance.
    pub integrity_after: String,
    /// Foreign-key violations after maintenance.
    pub foreign_key_violations_after: u64,
    /// Whether VACUUM ran.
    pub vacuumed: bool,
    /// Human-readable recovery/limitation note.
    pub note: String,
}

/// One conversation/session in the read-only project analysis.
#[derive(Debug, Clone, Serialize)]
pub struct SessionInfo {
    /// Session id.
    pub id: String,
    /// Human-readable title.
    pub title: String,
    /// Last activity timestamp in milliseconds, when available.
    pub last_activity_unix_ms: i64,
    /// Evidence-backed payload bytes for this session.
    pub potential_bytes: u64,
    /// Whether the existing relationship rules allow cleanup.
    pub eligible: bool,
    /// Why the session is not selectable.
    pub reason: Option<String>,
    /// Child/fork sessions removed together with this one (native
    /// OpenCode deletes the whole family). Empty for a leaf session.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub child_ids: Vec<String>,
}

/// One project and its conversations.
#[derive(Debug, Clone, Serialize)]
pub struct ProjectInfo {
    /// Project id.
    pub id: String,
    /// Project name.
    pub name: String,
    /// Sessions in this project.
    pub sessions: Vec<SessionInfo>,
    /// Eligible sessions.
    pub eligible_sessions: usize,
    /// Evidence-backed bytes of eligible sessions.
    pub potential_bytes: u64,
}

/// Read-only project analysis.
#[derive(Debug, Clone, Serialize)]
pub struct ProjectAnalysis {
    /// Database path.
    pub database_path: String,
    /// Access/safety probe at analysis time.
    pub access: AccessReport,
    /// Database file bytes.
    pub database_bytes: u64,
    /// WAL sidecar bytes (0 when absent).
    pub wal_bytes: u64,
    /// SHM sidecar bytes (0 when absent).
    pub shm_bytes: u64,
    /// Freelist bytes reclaimable by VACUUM (measured when the
    /// database could be introspected read-only; 0 otherwise).
    pub freelist_bytes: u64,
    /// Projects with sessions.
    pub projects: Vec<ProjectInfo>,
    /// Total sessions considered.
    pub sessions: usize,
    /// Total sessions present, when read-only introspection succeeded
    /// (populated even when mutation is unsafe; 0 when unavailable).
    pub sessions_total: usize,
}

/// Freelist bytes (freelist pages × page size) on an open connection.
fn freelist_bytes(connection: &Connection) -> u64 {
    let page_size: i64 = connection
        .query_row("PRAGMA page_size", [], |row| row.get(0))
        .unwrap_or(0);
    let freelist: i64 = connection
        .query_row("PRAGMA freelist_count", [], |row| row.get(0))
        .unwrap_or(0);
    u64::try_from(freelist.max(0))
        .unwrap_or(0)
        .saturating_mul(u64::try_from(page_size.max(0)).unwrap_or(0))
}

/// Best-effort read-only counts (freelist bytes, session total) for a
/// database that must not be mutated right now. Any failure yields
/// zeros — unknown is reported as unavailable, never invented.
fn introspect_counts(database: &Path) -> (u64, usize) {
    let Ok(connection) = open_readonly(database) else {
        return (0, 0);
    };
    let freelist = freelist_bytes(&connection);
    let has_sessions_table = connection
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'session_v2'",
            [],
            |row| row.get::<_, i64>(0),
        )
        .is_ok_and(|count| count > 0);
    let sessions_total = if has_sessions_table {
        connection
            .query_row("SELECT COUNT(*) FROM session_v2", [], |row| {
                row.get::<_, i64>(0)
            })
            .ok()
            .and_then(|count| usize::try_from(count.max(0)).ok())
            .unwrap_or(0)
    } else {
        0
    };
    (freelist, sessions_total)
}

/// Raw session row used while building the analysis (module level so
/// the function body starts with statements).
#[derive(Debug)]
struct RawSession {
    id: String,
    project_id: String,
    title: String,
    last_activity: i64,
    parent_id: Option<String>,
    fork_session_id: Option<String>,
}

/// Read-only project/session analysis for the guided `OpenCode` cleanup flow.
///
/// # Errors
///
/// Returns [`SqliteError`] when the database is missing, unsupported, corrupt,
/// or cannot be read safely.
#[allow(clippy::too_many_lines)] // one ordered read-only analysis
pub fn analyze_projects(
    database: &Path,
    probe: &dyn SafetyProbe,
) -> Result<ProjectAnalysis, SqliteError> {
    let files = DatabaseFiles::new(database.to_path_buf());
    if !files.database.is_file() {
        return Err(SqliteError::Missing(files.database));
    }
    let metadata =
        std::fs::symlink_metadata(&files.database).map_err(|source| SqliteError::Io {
            path: files.database.clone(),
            source,
        })?;
    if metadata.file_type().is_symlink() {
        return Err(SqliteError::Rejected(
            "database path is a symlink; refusing to inspect it".to_owned(),
        ));
    }
    let access = probe.check(&files.database);
    if !access.safe_for_mutation() {
        // Still explain the storage honestly: sidecar sizes, freelist
        // and session totals via best-effort read-only introspection
        // (no mutation, no project listing).
        let (freelist_bytes, sessions_total) = introspect_counts(&files.database);
        return Ok(ProjectAnalysis {
            database_path: files.database.display().to_string(),
            access,
            database_bytes: DatabaseFiles::size(&files.database),
            wal_bytes: DatabaseFiles::size(&files.wal),
            shm_bytes: DatabaseFiles::size(&files.shm),
            freelist_bytes,
            projects: Vec::new(),
            sessions: 0,
            sessions_total,
        });
    }
    let connection = open_readonly(&files.database)?;
    schema::validate(&connection).map_err(SqliteError::Schema)?;
    let integrity = verify_connection(&connection)?;
    if !integrity.ok {
        return Err(SqliteError::Verification(format!(
            "database integrity check failed: {}",
            integrity.status
        )));
    }
    if integrity.foreign_key_violations > 0 {
        return Err(SqliteError::Verification(format!(
            "database has {} foreign-key violation(s)",
            integrity.foreign_key_violations
        )));
    }

    let mut sizes: std::collections::BTreeMap<String, u64> = std::collections::BTreeMap::new();
    for table in ["session_message", "session_part"] {
        let sql = format!(
            "SELECT session_id, COALESCE(SUM(LENGTH(data)), 0) FROM {table} \
             WHERE session_id IS NOT NULL GROUP BY session_id"
        );
        let mut statement = connection.prepare(&sql)?;
        let rows = statement.query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
        })?;
        for row in rows {
            let (id, bytes) = row?;
            let entry = sizes.entry(id).or_insert(0);
            *entry = entry.saturating_add(u64::try_from(bytes.max(0)).unwrap_or(0));
        }
    }

    let mut project_names: std::collections::BTreeMap<String, String> =
        std::collections::BTreeMap::new();
    {
        let mut statement = connection
            .prepare("SELECT id, COALESCE(NULLIF(name, ''), worktree, 'Project') FROM project")?;
        let rows = statement.query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?;
        for row in rows {
            let (id, name) = row?;
            project_names.insert(id, name);
        }
    }

    let mut raw: Vec<RawSession> = Vec::new();
    {
        let mut statement = connection.prepare(
            "SELECT id, project_id, COALESCE(NULLIF(title, ''), 'Conversation'), \
             COALESCE(time_updated, 0), parent_id, fork_session_id FROM session_v2",
        )?;
        let rows = statement.query_map([], |row| {
            Ok(RawSession {
                id: row.get(0)?,
                project_id: row.get(1)?,
                title: row.get(2)?,
                last_activity: row.get(3)?,
                parent_id: row.get(4)?,
                fork_session_id: row.get(5)?,
            })
        })?;
        for row in rows {
            raw.push(row?);
        }
    }
    // Children/fork descendants per session, so a preview can show what a
    // family deletion removes and evaluation can treat them as approved
    // together (native OpenCode deletes the whole family).
    let mut descendants: std::collections::BTreeMap<String, Vec<String>> =
        std::collections::BTreeMap::new();
    for parent in raw.iter().filter_map(|session| {
        session
            .parent_id
            .clone()
            .or(session.fork_session_id.clone())
    }) {
        descendants.entry(parent).or_default();
    }
    for session in &raw {
        let parent = session
            .parent_id
            .clone()
            .or_else(|| session.fork_session_id.clone());
        if let Some(parent) = parent {
            descendants
                .entry(parent)
                .or_default()
                .push(session.id.clone());
        }
    }
    let family_of = |id: &str| -> Vec<String> {
        let mut seen = std::collections::BTreeSet::new();
        let mut stack = vec![id.to_owned()];
        while let Some(current) = stack.pop() {
            if let Some(children) = descendants.get(&current) {
                for child in children {
                    if seen.insert(child.clone()) {
                        stack.push(child.clone());
                    }
                }
            }
        }
        seen.into_iter().collect()
    };
    let sizes_by_id: std::collections::BTreeMap<&str, u64> = sizes
        .iter()
        .map(|(id, bytes)| (id.as_str(), *bytes))
        .collect();

    let mut projects: std::collections::BTreeMap<String, Vec<SessionInfo>> =
        std::collections::BTreeMap::new();
    let mut total_sessions = 0_usize;
    for session in &raw {
        total_sessions = total_sessions.saturating_add(1);
        let child_ids = family_of(&session.id);
        let mut allowed = child_ids.clone();
        allowed.push(session.id.clone());
        let blocks = relationship_blocks(&connection, std::slice::from_ref(&session.id), &allowed)?;
        let eligible = blocks.is_empty();
        let reason = if eligible {
            None
        } else {
            Some(blocks.join(" "))
        };
        // Own payload only; the UI adds children so a selected family is
        // never double-counted.
        let potential_bytes = sizes_by_id.get(session.id.as_str()).copied().unwrap_or(0);
        projects
            .entry(session.project_id.clone())
            .or_default()
            .push(SessionInfo {
                potential_bytes,
                id: session.id.clone(),
                title: session.title.clone(),
                last_activity_unix_ms: session.last_activity,
                eligible,
                reason,
                child_ids,
            });
    }

    let mut result = Vec::new();
    for (project_id, mut sessions) in projects {
        sessions.sort_by(|left, right| {
            right
                .potential_bytes
                .cmp(&left.potential_bytes)
                .then_with(|| right.last_activity_unix_ms.cmp(&left.last_activity_unix_ms))
        });
        let eligible_sessions = sessions.iter().filter(|session| session.eligible).count();
        let potential_bytes = sessions
            .iter()
            .filter(|session| session.eligible)
            .map(|session| session.potential_bytes)
            .sum();
        result.push(ProjectInfo {
            name: project_names
                .get(&project_id)
                .cloned()
                .unwrap_or_else(|| "Other projects".to_owned()),
            id: project_id,
            sessions,
            eligible_sessions,
            potential_bytes,
        });
    }
    result.sort_by_key(|project| std::cmp::Reverse(project.potential_bytes));

    Ok(ProjectAnalysis {
        database_path: files.database.display().to_string(),
        access,
        database_bytes: DatabaseFiles::size(&files.database),
        wal_bytes: DatabaseFiles::size(&files.wal),
        shm_bytes: DatabaseFiles::size(&files.shm),
        freelist_bytes: freelist_bytes(&connection),
        sessions_total: total_sessions,
        projects: result,
        sessions: total_sessions,
    })
}

/// Build a read-only plan for the requested sessions.
///
/// # Errors
///
/// Returns [`SqliteError`] when the database is missing, unsupported,
/// corrupt or the session list is invalid.
pub fn plan_cleanup(
    database: &Path,
    session_ids: &[String],
    probe: &dyn SafetyProbe,
) -> Result<CleanupPlan, SqliteError> {
    let sessions = validate_sessions(session_ids)?;
    if database.to_str().is_none() {
        return Err(SqliteError::Rejected(
            "database path must be valid UTF-8 for recovery metadata".to_owned(),
        ));
    }
    let files = DatabaseFiles::new(database.to_path_buf());
    if !files.database.is_file() {
        return Err(SqliteError::Missing(files.database));
    }
    let metadata =
        std::fs::symlink_metadata(&files.database).map_err(|source| SqliteError::Io {
            path: files.database.clone(),
            source,
        })?;
    if metadata.file_type().is_symlink() {
        return Err(SqliteError::Rejected(
            "database path is a symlink; refusing to inspect it".to_owned(),
        ));
    }
    let access = probe.check(&files.database);
    let connection = open_readonly(&files.database)?;
    schema::validate(&connection).map_err(SqliteError::Schema)?;
    let integrity = verify_connection(&connection)?;
    if !integrity.ok {
        return Err(SqliteError::Verification(format!(
            "database integrity check failed: {}",
            integrity.status
        )));
    }
    if integrity.foreign_key_violations > 0 {
        return Err(SqliteError::Verification(format!(
            "database has {} foreign-key violation(s)",
            integrity.foreign_key_violations
        )));
    }

    let (counts, estimated_payload_bytes, blocked_reasons) = if sessions.is_empty() {
        (
            COUNTED_TABLES
                .iter()
                .map(|table| ((*table).to_owned(), 0))
                .collect::<Vec<(String, u64)>>(),
            0,
            Vec::new(),
        )
    } else {
        let existing = selected_existing(&connection, &sessions)?;
        if existing != u64::try_from(sessions.len()).unwrap_or(u64::MAX) {
            return Err(SqliteError::Rejected(
                "one or more selected sessions do not exist in session_v2".to_owned(),
            ));
        }
        (
            selected_counts(&connection, &sessions)?,
            payload_bytes(&connection, &sessions)?,
            relationship_blocks(&connection, &sessions, &sessions)?,
        )
    };
    let page_size: i64 = connection
        .query_row("PRAGMA page_size", [], |row| row.get(0))
        .unwrap_or(0);
    let freelist: i64 = connection
        .query_row("PRAGMA freelist_count", [], |row| row.get(0))
        .unwrap_or(0);

    Ok(CleanupPlan {
        database_path: files.database.display().to_string(),
        sessions,
        counts,
        estimated_payload_bytes,
        freelist_bytes: u64::try_from(freelist.max(0))
            .unwrap_or(0)
            .saturating_mul(u64::try_from(page_size.max(0)).unwrap_or(0)),
        database_bytes: DatabaseFiles::size(&files.database),
        wal_bytes: DatabaseFiles::size(&files.wal),
        shm_bytes: DatabaseFiles::size(&files.shm),
        blocked_reasons,
        access,
    })
}

/// Execute an approved cleanup.
///
/// # Errors
///
/// Returns [`SqliteError`] when approval, safety, backup, transaction,
/// checkpoint or verification fails. A verified backup is retained on failure.
#[allow(clippy::too_many_lines)] // explicit ordered maintenance phases
pub fn cleanup(
    probe: &dyn SafetyProbe,
    paths: &MetadataPaths,
    request: &CleanupRequest,
) -> Result<CleanupOutcome, SqliteError> {
    let sessions = validate_sessions(&request.session_ids)?;
    let mut approved = request.approved_sessions.clone();
    approved.sort();
    approved.dedup();
    if approved != sessions {
        return Err(SqliteError::Rejected(
            "explicit approval does not exactly match the requested sessions".to_owned(),
        ));
    }

    if sessions.is_empty() && !request.vacuum {
        return Err(SqliteError::Rejected(
            "select at least one session, or enable database optimisation".to_owned(),
        ));
    }
    let plan = plan_cleanup(&request.database_path, &sessions, probe)?;
    if !plan.blocked_reasons.is_empty() {
        return Err(SqliteError::Rejected(plan.blocked_reasons.join("; ")));
    }
    if !plan.access.safe_for_mutation() {
        return Err(SqliteError::InUse(describe_access(&plan.access)));
    }
    let files = DatabaseFiles::new(request.database_path.clone());
    let identity = capture_identity(&files.database)?;
    let free_before = free_bytes(&files.database).ok_or_else(|| SqliteError::Io {
        path: files.database.clone(),
        source: std::io::Error::other("cannot measure free space"),
    })?;

    let operation_id = format!(
        "sqlite-{}-{}",
        crate::time::now_unix_millis(),
        std::process::id()
    );
    let mut store = OperationStore::load(paths)?;
    let mut record = OperationRecord {
        operation_id: operation_id.clone(),
        database_path: files.database.display().to_string(),
        database_device: identity.device,
        database_inode: identity.inode,
        database_size_before: plan.database_bytes,
        wal_size_before: plan.wal_bytes,
        selected_sessions: sessions.clone(),
        expected_rows: plan.counts.clone(),
        estimated_payload_bytes: plan.estimated_payload_bytes,
        backup_path: None,
        backup_bytes: 0,
        backup_verified: false,
        phase: OperationPhase::Planned,
        started_at_unix_ms: crate::time::now_unix_millis(),
        updated_at_unix_ms: crate::time::now_unix_millis(),
        message: None,
        checkpoint_busy: None,
        wal_bytes_after: None,
        database_size_after: None,
        free_bytes_before: Some(free_before),
        free_bytes_after: None,
        vacuumed: false,
    };
    store.upsert(paths, record.clone())?;

    let backup = match create_backup(&files.database, &request.backup_dir, &operation_id) {
        Ok(backup) => backup,
        Err(error) => {
            record.phase = OperationPhase::Failed;
            record.message = Some(error.to_string());
            record.updated_at_unix_ms = crate::time::now_unix_millis();
            let _ = store.upsert(paths, record);
            return Err(error);
        }
    };
    record.backup_path = Some(backup.path.clone());
    record.backup_bytes = backup.bytes;
    record.backup_verified = true;
    record.phase = OperationPhase::BackupVerified;
    record.updated_at_unix_ms = crate::time::now_unix_millis();
    store.upsert(paths, record.clone())?;

    let mut connection = open_readwrite(&files.database)?;
    connection.execute_batch("PRAGMA foreign_keys=ON; PRAGMA busy_timeout=5000;")?;
    schema::validate(&connection).map_err(SqliteError::Schema)?;
    let current_plan = plan_cleanup(&files.database, &sessions, probe)?;
    if current_plan.counts != plan.counts || !current_plan.blocked_reasons.is_empty() {
        record.message = Some("cleanup scope changed after planning".to_owned());
        record.updated_at_unix_ms = crate::time::now_unix_millis();
        let _ = store.upsert(paths, record);
        return Err(SqliteError::Rejected(
            "cleanup scope changed after planning; rebuild the approval".to_owned(),
        ));
    }

    // Re-check access and identity at the last possible moment, immediately
    // before the write transaction. Planning above can take time on a large
    // database, so an earlier check alone would leave a window.
    let final_access = probe.check(&files.database);
    let final_identity = capture_identity(&files.database)?;
    if !final_access.safe_for_mutation()
        || final_identity.device != identity.device
        || final_identity.inode != identity.inode
        || final_identity.size != identity.size
        || final_identity.modified_secs != identity.modified_secs
        || final_identity.modified_nanos != identity.modified_nanos
    {
        record.message = Some("database changed after backup; cleanup aborted".to_owned());
        record.updated_at_unix_ms = crate::time::now_unix_millis();
        let _ = store.upsert(paths, record);
        return Err(SqliteError::Rejected(
            "database changed after backup; cleanup aborted".to_owned(),
        ));
    }

    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|error| {
            if is_busy(&error) {
                SqliteError::InUse("database is locked by another connection".to_owned())
            } else {
                SqliteError::Database(error)
            }
        })?;
    let delete_result = delete_selected(&transaction, &sessions);
    if let Err(error) = delete_result {
        let _ = transaction.rollback();
        record.phase = OperationPhase::Failed;
        record.message = Some(error.to_string());
        record.updated_at_unix_ms = crate::time::now_unix_millis();
        let _ = store.upsert(paths, record);
        return Err(error);
    }
    let verify_result = verify_after_delete(&transaction, &sessions, &plan.counts);
    if let Err(error) = verify_result {
        let _ = transaction.rollback();
        record.phase = OperationPhase::Failed;
        record.message = Some(error.to_string());
        record.updated_at_unix_ms = crate::time::now_unix_millis();
        let _ = store.upsert(paths, record);
        return Err(error);
    }
    if let Err(error) = transaction.commit() {
        record.phase = OperationPhase::Failed;
        record.message = Some(format!("commit failed: {error}"));
        record.updated_at_unix_ms = crate::time::now_unix_millis();
        let _ = store.upsert(paths, record);
        return Err(SqliteError::Database(error));
    }

    record.phase = OperationPhase::CleanupCommitted;
    record.updated_at_unix_ms = crate::time::now_unix_millis();
    store.upsert(paths, record.clone())?;

    let checkpoint_result = checkpoint(&mut connection, &files.wal);
    let (mut checkpoint_busy, mut checkpointed_frames, wal_after) = match checkpoint_result {
        Ok(result) => result,
        Err(error) => {
            record.message = Some(format!(
                "cleanup committed but checkpoint did not complete: {error}"
            ));
            record.updated_at_unix_ms = crate::time::now_unix_millis();
            let _ = store.upsert(paths, record);
            return Err(error);
        }
    };
    record.checkpoint_busy = Some(checkpoint_busy);
    record.wal_bytes_after = Some(wal_after);
    if checkpoint_busy != 0 {
        record.phase = OperationPhase::CleanupCommitted;
        record.message = Some("cleanup committed but WAL checkpoint is busy".to_owned());
        record.updated_at_unix_ms = crate::time::now_unix_millis();
        let _ = store.upsert(paths, record);
        return Err(SqliteError::InUse(
            "cleanup committed, but the WAL checkpoint is busy; backup retained".to_owned(),
        ));
    }
    record.phase = OperationPhase::Checkpointed;
    record.updated_at_unix_ms = crate::time::now_unix_millis();
    store.upsert(paths, record.clone())?;

    let mut vacuumed = false;
    let mut checkpoint_note: Option<String> = None;
    if request.vacuum {
        let free_now = free_bytes(&files.database).ok_or_else(|| SqliteError::Io {
            path: files.database.clone(),
            source: std::io::Error::other("cannot measure free space"),
        })?;
        let db_now = DatabaseFiles::size(&files.database);
        if free_now < db_now.saturating_add(16 * 1024 * 1024) {
            record.message = Some(
                "cleanup committed; VACUUM skipped because free space is insufficient".to_owned(),
            );
            record.phase = OperationPhase::Checkpointed;
            record.updated_at_unix_ms = crate::time::now_unix_millis();
            let _ = store.upsert(paths, record);
            return Err(SqliteError::Backup(
                "cleanup committed; insufficient free space for VACUUM; backup retained".to_owned(),
            ));
        }
        if let Err(error) = connection.execute_batch("VACUUM") {
            record.message = Some(format!(
                "cleanup and checkpoint completed; VACUUM failed: {error}"
            ));
            record.phase = OperationPhase::Checkpointed;
            record.updated_at_unix_ms = crate::time::now_unix_millis();
            let _ = store.upsert(paths, record);
            return Err(SqliteError::Database(error));
        }
        let integrity = verify_connection(&connection)?;
        if !integrity.ok || integrity.foreign_key_violations > 0 {
            record.message = Some("VACUUM completed but verification failed".to_owned());
            record.phase = OperationPhase::Vacuumed;
            record.updated_at_unix_ms = crate::time::now_unix_millis();
            let _ = store.upsert(paths, record);
            return Err(SqliteError::Verification(format!(
                "post-VACUUM verification failed: {} / {} foreign-key violation(s)",
                integrity.status, integrity.foreign_key_violations
            )));
        }
        vacuumed = true;
        record.vacuumed = true;
        record.phase = OperationPhase::Vacuumed;
        record.updated_at_unix_ms = crate::time::now_unix_millis();
        store.upsert(paths, record.clone())?;

        // VACUUM can write through the WAL. Truncate it again so the reported
        // sizes and free-space delta reflect the physical result. A busy or
        // failed checkpoint is reported, not hidden, but does not invalidate
        // the already verified VACUUM.
        match checkpoint(&mut connection, &files.wal) {
            Ok((busy, frames, wal)) => {
                checkpoint_busy = busy;
                checkpointed_frames = frames;
                record.checkpoint_busy = Some(busy);
                record.wal_bytes_after = Some(wal);
            }
            Err(error) => {
                checkpoint_note = Some(format!(
                    "VACUUM completed, but the post-VACUUM checkpoint failed: {error}"
                ));
                record.message.clone_from(&checkpoint_note);
            }
        }
    }

    let integrity = verify_connection(&connection)?;
    let database_after = DatabaseFiles::size(&files.database);
    let wal_after_final = DatabaseFiles::size(&files.wal);
    let shm_after = DatabaseFiles::size(&files.shm);
    let free_after = free_bytes(&files.database).unwrap_or(free_before);
    record.phase = OperationPhase::Completed;
    record.database_size_after = Some(database_after);
    record.wal_bytes_after = Some(wal_after_final);
    record.free_bytes_after = Some(free_after);
    record.updated_at_unix_ms = crate::time::now_unix_millis();
    record.message = Some(if vacuumed {
        "cleanup, checkpoint and VACUUM completed; backup retained".to_owned()
    } else {
        "cleanup and checkpoint completed; backup retained".to_owned()
    });
    store.upsert(paths, record)?;

    let free_delta = i64::try_from(free_after)
        .unwrap_or(i64::MAX)
        .saturating_sub(i64::try_from(free_before).unwrap_or(i64::MAX));
    Ok(CleanupOutcome {
        operation_id,
        completed: true,
        phase: if vacuumed {
            OperationPhase::Vacuumed
        } else {
            OperationPhase::Completed
        },
        backup,
        deleted_rows: plan.counts,
        estimated_payload_bytes: plan.estimated_payload_bytes,
        database_bytes_before: plan.database_bytes,
        database_bytes_after: database_after,
        wal_bytes_before: plan.wal_bytes,
        wal_bytes_after: wal_after_final,
        shm_bytes_after: shm_after,
        free_bytes_before: free_before,
        free_bytes_after: free_after,
        free_space_delta_bytes: free_delta,
        database_reduction_bytes: plan.database_bytes.saturating_sub(database_after),
        checkpoint_busy,
        checkpointed_frames,
        integrity_after: integrity.status,
        foreign_key_violations_after: integrity.foreign_key_violations,
        vacuumed,
        note: format!(
            "The verified backup remains on disk; free-space delta includes it and is not a claim of recovered user data.{}",
            if checkpoint_note.is_some() {
                " The post-VACUUM WAL checkpoint failed; the WAL may be larger than reported."
            } else {
                ""
            }
        ),
    })
}

fn validate_sessions(session_ids: &[String]) -> Result<Vec<String>, SqliteError> {
    // Empty is valid only for VACUUM-only optimisation; `cleanup`
    // rejects empty-without-vacuum before doing any work.
    if session_ids.len() > MAX_SESSIONS {
        return Err(SqliteError::Rejected(format!(
            "at most {MAX_SESSIONS} sessions may be cleaned in one operation"
        )));
    }
    let mut sessions = session_ids.to_vec();
    sessions.sort();
    sessions.dedup();
    if sessions.len() != session_ids.len() {
        return Err(SqliteError::Rejected(
            "duplicate session ids are not allowed".to_owned(),
        ));
    }
    if sessions
        .iter()
        .any(|session| session.is_empty() || session.len() > 128)
    {
        return Err(SqliteError::Rejected(
            "invalid session id (maximum 128 bytes)".to_owned(),
        ));
    }
    let total_id_bytes: usize = sessions.iter().map(String::len).sum();
    if total_id_bytes > 8 * 1024 {
        return Err(SqliteError::Rejected(
            "session ids exceed the bounded operation record".to_owned(),
        ));
    }
    Ok(sessions)
}

fn open_readonly(path: &Path) -> Result<Connection, SqliteError> {
    let connection = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    connection.busy_timeout(Duration::from_secs(5))?;
    connection.execute_batch("PRAGMA query_only=ON")?;
    Ok(connection)
}

fn open_readwrite(path: &Path) -> Result<Connection, SqliteError> {
    let connection = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
    connection.busy_timeout(Duration::from_secs(5))?;
    Ok(connection)
}

fn placeholders(count: usize) -> String {
    std::iter::repeat_n("?", count)
        .collect::<Vec<_>>()
        .join(",")
}

fn selected_existing(connection: &Connection, sessions: &[String]) -> Result<u64, SqliteError> {
    let sql = format!(
        "SELECT COUNT(*) FROM session_v2 WHERE id IN ({})",
        placeholders(sessions.len())
    );
    let params = sessions.iter().map(String::as_str).collect::<Vec<_>>();
    let count: i64 = connection.query_row(&sql, params_from_iter(params), |row| row.get(0))?;
    Ok(u64::try_from(count).unwrap_or(0))
}

fn count_where(
    connection: &Connection,
    table: &str,
    column: &str,
    sessions: &[String],
) -> Result<u64, SqliteError> {
    let sql = format!(
        "SELECT COUNT(*) FROM \"{table}\" WHERE \"{column}\" IN ({})",
        placeholders(sessions.len())
    );
    let params = sessions.iter().map(String::as_str).collect::<Vec<_>>();
    let count: i64 = connection.query_row(&sql, params_from_iter(params), |row| row.get(0))?;
    Ok(u64::try_from(count).unwrap_or(0))
}

fn selected_counts(
    connection: &Connection,
    sessions: &[String],
) -> Result<Vec<(String, u64)>, SqliteError> {
    let mut counts = Vec::with_capacity(COUNTED_TABLES.len());
    for table in COUNTED_TABLES {
        let (table, column) = match *table {
            "event" | "event_sequence" => (*table, "aggregate_id"),
            "session_v2" | "session" => (*table, "id"),
            "message" | "part" | "todo" | "session_share" | "session_message" | "session_part"
            | "blob_ref" | "instruction_entry" | "instruction_state" | "session_inbox" => {
                (*table, "session_id")
            }
            other => (other, "session_id"),
        };
        counts.push((
            (*table).to_owned(),
            count_where(connection, table, column, sessions)?,
        ));
    }
    Ok(counts)
}

fn payload_bytes(connection: &Connection, sessions: &[String]) -> Result<u64, SqliteError> {
    let tables = [
        ("session_message", "session_id", "data"),
        ("session_part", "session_id", "data"),
        ("event", "aggregate_id", "data"),
        ("message", "session_id", "data"),
        ("part", "session_id", "data"),
    ];
    let mut total = 0_u64;
    for (table, column, data) in tables {
        let sql = format!(
            "SELECT COALESCE(SUM(LENGTH(\"{data}\")),0) FROM \"{table}\" WHERE \"{column}\" IN ({})",
            placeholders(sessions.len())
        );
        let params = sessions.iter().map(String::as_str).collect::<Vec<_>>();
        let bytes: i64 = connection.query_row(&sql, params_from_iter(params), |row| row.get(0))?;
        total = total.saturating_add(u64::try_from(bytes.max(0)).unwrap_or(0));
    }
    Ok(total)
}

/// Relationships that block deleting `sessions`.
///
/// `allowed` is the complete set that will be removed together with them
/// (the selected sessions plus every descendant that native OpenCode
/// would also delete). Children inside `allowed` are not a block; a
/// child outside it is. External references (automation, jobs) always
/// block.
fn relationship_blocks(
    connection: &Connection,
    sessions: &[String],
    allowed: &[String],
) -> Result<Vec<String>, SqliteError> {
    let mut blocks = Vec::new();
    let marks = placeholders(sessions.len());
    let allowed_marks = placeholders(allowed.len());
    let repeated = |times: usize| {
        let mut values = Vec::with_capacity(sessions.len() * times);
        for _ in 0..times {
            values.extend(sessions.iter().map(String::as_str));
        }
        values
    };

    let v2_children: i64 = connection.query_row(
        &format!(
            "SELECT COUNT(*) FROM session_v2 WHERE \
             (parent_id IN ({marks}) OR fork_session_id IN ({marks})) \
             AND id NOT IN ({allowed_marks})"
        ),
        params_from_iter(
            repeated(2)
                .into_iter()
                .chain(allowed.iter().map(String::as_str)),
        ),
        |row| row.get(0),
    )?;
    if v2_children > 0 {
        blocks.push(format!(
            "{v2_children} child session(s) outside the approved set reference a selected session; \
             select them too so a family is removed completely"
        ));
    }

    let v1_children: i64 = connection.query_row(
        &format!(
            "SELECT COUNT(*) FROM session WHERE parent_id IN ({marks}) AND id NOT IN ({allowed_marks})"
        ),
        params_from_iter(repeated(1).into_iter().chain(allowed.iter().map(String::as_str))),
        |row| row.get(0),
    )?;
    if v1_children > 0 {
        blocks.push(format!(
            "{v1_children} legacy child session(s) outside the approved set reference a selected session"
        ));
    }

    let automation: i64 = connection.query_row(
        &format!("SELECT COUNT(*) FROM automation WHERE session_id IN ({marks})"),
        params_from_iter(repeated(1)),
        |row| row.get(0),
    )?;
    if automation > 0 {
        blocks.push(format!(
            "{automation} automation record(s) reference a selected session"
        ));
    }

    let automation_messages: i64 = connection.query_row(
        &format!(
            "SELECT COUNT(*) FROM automation WHERE last_message_id IN \
             (SELECT id FROM message WHERE session_id IN ({marks})) \
             OR last_message_id IN \
             (SELECT id FROM session_message WHERE session_id IN ({marks}))"
        ),
        params_from_iter(repeated(2)),
        |row| row.get(0),
    )?;
    if automation_messages > 0 {
        blocks.push(format!(
            "{automation_messages} automation record(s) reference a message in a selected session"
        ));
    }

    let jobs: i64 = connection.query_row(
        &format!(
            "SELECT COUNT(*) FROM job WHERE session_id IN ({marks}) OR child_session_id IN ({marks})"
        ),
        params_from_iter(repeated(2)),
        |row| row.get(0),
    )?;
    if jobs > 0 {
        blocks.push(format!("{jobs} job record(s) reference a selected session"));
    }
    Ok(blocks)
}

fn delete_selected(
    transaction: &rusqlite::Transaction<'_>,
    sessions: &[String],
) -> Result<(), SqliteError> {
    for session in sessions {
        transaction.execute("DELETE FROM event WHERE aggregate_id = ?1", [session])?;
        transaction.execute(
            "DELETE FROM event_sequence WHERE aggregate_id = ?1",
            [session],
        )?;
        transaction.execute("DELETE FROM session WHERE id = ?1", [session])?;
        transaction.execute("DELETE FROM session_v2 WHERE id = ?1", [session])?;
    }
    // Blob payloads are content-addressed and may be shared by several
    // sessions. Deleting `blob_ref` rows (cascade) leaves the payload
    // behind, so the database never shrinks by the measured file/image
    // bytes. Collect blobs that no remaining reference can reach, which
    // is exactly what OpenCode's native session delete does. Shared
    // blobs referenced by surviving sessions are never touched.
    transaction.execute(
        "DELETE FROM blob WHERE hash NOT IN (SELECT DISTINCT hash FROM blob_ref)",
        [],
    )?;
    Ok(())
}

/// Blobs that no `blob_ref` reaches. Must be zero after a committed
/// cleanup: an unreachable blob is wasted space this operation promised
/// to reclaim.
fn orphan_blob_count(connection: &Connection) -> Result<u64, SqliteError> {
    let count: i64 = connection.query_row(
        "SELECT COUNT(*) FROM blob WHERE hash NOT IN (SELECT DISTINCT hash FROM blob_ref)",
        [],
        |row| row.get(0),
    )?;
    Ok(u64::try_from(count.max(0)).unwrap_or(0))
}

fn verify_after_delete(
    transaction: &rusqlite::Transaction<'_>,
    sessions: &[String],
    expected: &[(String, u64)],
) -> Result<(), SqliteError> {
    let actual = selected_counts(transaction, sessions)?;
    for ((table, expected_count), (actual_table, actual_count)) in
        expected.iter().zip(actual.iter())
    {
        if table != actual_table {
            return Err(SqliteError::Verification(format!(
                "row-count table mismatch: expected {table}, observed {actual_table}"
            )));
        }
        if *actual_count != 0 {
            return Err(SqliteError::Verification(format!(
                "rows remain for selected sessions in {table}: expected 0, observed {actual_count} (planned {expected_count})"
            )));
        }
    }
    let v2_remaining = selected_existing(transaction, sessions)?;
    if v2_remaining != 0 {
        return Err(SqliteError::Verification(
            "selected sessions remain after cleanup".to_owned(),
        ));
    }
    let orphans = orphan_blob_count(transaction)?;
    if orphans != 0 {
        return Err(SqliteError::Verification(format!(
            "{orphans} unreachable blob payload(s) remain after cleanup"
        )));
    }
    let integrity = verify_connection(transaction)?;
    if !integrity.ok {
        return Err(SqliteError::Verification(format!(
            "integrity check failed after cleanup: {}",
            integrity.status
        )));
    }
    if integrity.foreign_key_violations > 0 {
        return Err(SqliteError::Verification(format!(
            "{} foreign-key violation(s) after cleanup",
            integrity.foreign_key_violations
        )));
    }
    Ok(())
}

fn checkpoint(
    connection: &mut Connection,
    wal_path: &Path,
) -> Result<(u32, u32, u64), SqliteError> {
    // SQLite reports -1 for the log/checkpointed frame counts when the
    // database is not in WAL mode or has no WAL file. Those are not errors.
    let (busy, log, checkpointed): (i64, i64, i64) =
        connection.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| {
            Ok((row.get(0)?, row.get(1)?, row.get(2)?))
        })?;
    let busy = u32::try_from(busy.max(0)).unwrap_or(u32::MAX);
    let log = u32::try_from(log.max(0)).unwrap_or(0);
    let checkpointed = u32::try_from(checkpointed.max(0)).unwrap_or(0);
    Ok((busy, checkpointed.min(log), DatabaseFiles::size(wal_path)))
}

fn capture_identity(path: &Path) -> Result<DatabaseIdentity, SqliteError> {
    let metadata = std::fs::symlink_metadata(path).map_err(|source| SqliteError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    Ok(DatabaseIdentity {
        device: metadata.dev(),
        inode: metadata.ino(),
        size: metadata.len(),
        modified_secs: metadata.mtime(),
        modified_nanos: metadata.mtime_nsec(),
    })
}

#[derive(Debug, Clone, Copy)]
struct DatabaseIdentity {
    device: u64,
    inode: u64,
    size: u64,
    modified_secs: i64,
    modified_nanos: i64,
}

fn is_busy(error: &rusqlite::Error) -> bool {
    matches!(
        error,
        rusqlite::Error::SqliteFailure(code, _) if code.code == rusqlite::ErrorCode::DatabaseBusy
    )
}

fn describe_access(access: &AccessReport) -> String {
    if access.reasons.is_empty() {
        "database access is active or could not be verified".to_owned()
    } else {
        access.reasons.join("; ")
    }
}
