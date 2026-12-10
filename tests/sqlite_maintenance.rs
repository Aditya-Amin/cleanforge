//! Synthetic `OpenCode` SQLite fixtures and safety-focused maintenance tests.
//!
//! Every test runs against a temporary database built from the observed
//! `OpenCode` DDL. The real `OpenCode` database is never opened for mutation.

#![cfg(all(target_os = "linux", feature = "sqlite"))]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::{Path, PathBuf};

use cleanforge::metadata::MetadataPaths;
use cleanforge::sqlite::{
    self, AccessReport, CleanupRequest, OperationPhase, OperationRecord, OperationStore,
    SafetyProbe, schema,
};
use rusqlite::{Connection, params};

const SCHEMA_SQL: &str = include_str!("fixtures/opencode_schema.sql");

struct InactiveProbe;

impl SafetyProbe for InactiveProbe {
    fn check(&self, _db_path: &Path) -> AccessReport {
        AccessReport::default()
    }
}

struct ActiveProbe;

impl SafetyProbe for ActiveProbe {
    fn check(&self, _db_path: &Path) -> AccessReport {
        AccessReport {
            active: true,
            reasons: vec!["OpenCode process 1234 (opencode) is running".to_owned()],
            ..AccessReport::default()
        }
    }
}

struct Fixture {
    _temp: tempfile::TempDir,
    database: PathBuf,
    database_dir: PathBuf,
    backup_dir: PathBuf,
    metadata: MetadataPaths,
}

impl Fixture {
    fn new() -> Self {
        let temp = tempfile::tempdir().expect("temp dir");
        let database_dir = temp.path().join("opencode");
        let backup_dir = temp.path().join("backups");
        let metadata_dir = temp.path().join("metadata");
        std::fs::create_dir_all(&database_dir).expect("db dir");
        std::fs::create_dir_all(&backup_dir).expect("backup dir");
        std::fs::create_dir_all(&metadata_dir).expect("metadata dir");
        let database = database_dir.join("opencode.db");
        let metadata = MetadataPaths::new(&metadata_dir).expect("metadata paths");
        let fixture = Self {
            _temp: temp,
            database,
            database_dir,
            backup_dir,
            metadata,
        };
        fixture.build();
        fixture
    }

    fn build(&self) {
        let connection = Connection::open(&self.database).expect("open fixture db");
        connection
            .execute_batch(SCHEMA_SQL)
            .expect("apply observed schema");
        for migration in schema::SUPPORTED_MIGRATIONS {
            connection
                .execute(
                    "INSERT INTO migration (id, time_completed) VALUES (?1, 1)",
                    [migration],
                )
                .expect("insert migration");
        }
        connection
            .execute(
                "INSERT INTO project (id, worktree, time_created, time_updated, sandboxes) \
                 VALUES ('p1', '/work', 1, 1, '[]')",
                [],
            )
            .expect("project");

        for session in ["s1", "s2"] {
            insert_v1_session(&connection, session);
            insert_v2_session(&connection, session, None);
            insert_session_payload(&connection, session, 1);
        }
        // A second event aggregate that is not a session must survive cleanup.
        connection
            .execute(
                "INSERT INTO event_sequence (aggregate_id, seq) VALUES ('agg-other', 5)",
                [],
            )
            .expect("other sequence");
        connection
            .execute(
                "INSERT INTO event (id, aggregate_id, seq, type, data, created) \
                 VALUES ('e-other', 'agg-other', 5, 'test', 'keep me', 1)",
                [],
            )
            .expect("other event");
    }

    fn request(&self, session: &str, approved: &[&str], vacuum: bool) -> CleanupRequest {
        CleanupRequest {
            database_path: self.database.clone(),
            session_ids: vec![session.to_owned()],
            approved_sessions: approved.iter().map(|id| (*id).to_owned()).collect(),
            backup_dir: self.backup_dir.clone(),
            vacuum,
        }
    }

    fn count(&self, sql: &str) -> i64 {
        let connection = Connection::open(&self.database).expect("open");
        connection
            .query_row(sql, [], |row| row.get(0))
            .expect("count")
    }
}

fn insert_v1_session(connection: &Connection, id: &str) {
    connection
        .execute(
            "INSERT INTO session (id, project_id, slug, directory, title, version, \
             time_created, time_updated) VALUES (?1, 'p1', ?1, '/work', 'title', '1.0', 1, 1)",
            [id],
        )
        .expect("v1 session");
}

fn insert_v2_session(connection: &Connection, id: &str, parent: Option<&str>) {
    connection
        .execute(
            "INSERT INTO session_v2 (id, project_id, parent_id, slug, directory, version, \
             time_created, time_updated) VALUES (?1, 'p1', ?2, ?1, '/work', '1.0', 1, 1)",
            params![id, parent],
        )
        .expect("v2 session");
}

fn insert_session_payload(connection: &Connection, session: &str, ordinal: i64) {
    let message_id = format!("{session}-msg");
    connection
        .execute(
            "INSERT INTO message (id, session_id, time_created, time_updated, data) \
             VALUES (?1, ?2, 1, 1, 'secret message body')",
            params![message_id, session],
        )
        .expect("message");
    connection
        .execute(
            "INSERT INTO part (id, message_id, session_id, time_created, time_updated, data) \
             VALUES (?1, ?2, ?3, 1, 1, 'secret part body')",
            params![format!("{session}-part"), message_id, session],
        )
        .expect("part");
    connection
        .execute(
            "INSERT INTO session_message (id, session_id, type, seq, time_created, time_updated, data) \
             VALUES (?1, ?2, 'message', ?3, 1, 1, 'secret v2 body')",
            params![format!("{session}-sm"), session, ordinal],
        )
        .expect("session message");
    connection
        .execute(
            "INSERT INTO session_part (message_id, session_id, ordinal, type, time_created, time_updated, data) \
             VALUES (?1, ?2, 0, 'text', 1, 1, 'secret v2 part')",
            params![format!("{session}-sm"), session],
        )
        .expect("session part");
    connection
        .execute(
            "INSERT INTO blob (hash, mime, bytes, data, time_created) \
             VALUES (?1, 'text/plain', 1, x'00', 1)",
            [format!("hash-{session}")],
        )
        .expect("blob");
    connection
        .execute(
            "INSERT INTO blob_ref (session_id, message_id, hash, seq) VALUES (?1, ?2, ?3, 0)",
            params![session, format!("{session}-sm"), format!("hash-{session}")],
        )
        .expect("blob ref");
    connection
        .execute(
            "INSERT INTO instruction_entry (session_id, key, value, time_created, time_updated) \
             VALUES (?1, 'k', 'v', 1, 1)",
            [session],
        )
        .expect("instruction entry");
    connection
        .execute(
            "INSERT INTO instruction_state (session_id, epoch_start, through_seq, initial_values, current_values) \
             VALUES (?1, 0, 1, '[]', '[]')",
            [session],
        )
        .expect("instruction state");
    connection
        .execute(
            "INSERT INTO session_inbox (id, session_id, type, payload, delivery, enqueued_seq, time_created) \
             VALUES (?1, ?2, 'input', '{}', '{}', 1, 1)",
            params![format!("{session}-inbox"), session],
        )
        .expect("inbox");
    connection
        .execute(
            "INSERT INTO todo (session_id, content, status, priority, position, time_created, time_updated) \
             VALUES (?1, 'task', 'pending', 'high', 0, 1, 1)",
            [session],
        )
        .expect("todo");
    connection
        .execute(
            "INSERT INTO session_share (session_id, id, secret, url, time_created, time_updated) \
             VALUES (?1, ?2, 's', 'u', 1, 1)",
            params![session, format!("{session}-share")],
        )
        .expect("share");
    connection
        .execute(
            "INSERT INTO event_sequence (aggregate_id, seq) VALUES (?1, 1)",
            [session],
        )
        .expect("event sequence");
    connection
        .execute(
            "INSERT INTO event (id, aggregate_id, seq, type, data, created) \
             VALUES (?1, ?2, 1, 'test', 'secret event body', 1)",
            params![format!("{session}-event"), session],
        )
        .expect("event");
}

#[test]
fn supported_schema_validates() {
    let fixture = Fixture::new();
    let connection = Connection::open(&fixture.database).expect("open");
    let info = schema::validate(&connection).expect("supported");
    assert_eq!(info.migration_count, schema::SUPPORTED_MIGRATIONS.len());
    assert_eq!(
        info.latest_migration.as_deref(),
        schema::SUPPORTED_MIGRATIONS.last().copied()
    );
}

#[test]
fn schema_fails_closed_on_a_missing_migration() {
    let fixture = Fixture::new();
    let connection = Connection::open(&fixture.database).expect("open");
    connection
        .execute(
            "DELETE FROM migration WHERE id = ?1",
            [schema::SUPPORTED_MIGRATIONS[0]],
        )
        .expect("delete migration");
    assert!(schema::validate(&connection).is_err());
}

#[test]
fn schema_fails_closed_on_a_trigger() {
    let fixture = Fixture::new();
    let connection = Connection::open(&fixture.database).expect("open");
    connection
        .execute_batch("CREATE TRIGGER unexpected AFTER DELETE ON session_v2 BEGIN SELECT 1; END;")
        .expect("trigger");
    let error = schema::validate(&connection).expect_err("must reject");
    assert!(error.contains("trigger"));
}

#[test]
fn inspection_is_read_only_and_never_serializes_content() {
    let fixture = Fixture::new();
    let before = std::fs::metadata(&fixture.database)
        .expect("metadata")
        .len();
    let inspection = sqlite::inspect(&fixture.database, &InactiveProbe).expect("inspect");
    let after = std::fs::metadata(&fixture.database)
        .expect("metadata")
        .len();

    assert_eq!(before, after);
    assert!(inspection.schema_supported);
    assert!(inspection.integrity_ok);
    assert_eq!(inspection.foreign_key_violations, 0);
    assert_eq!(inspection.safety, sqlite::SafetyStatus::SafeToMutate);
    assert_eq!(
        inspection
            .tables
            .iter()
            .find(|table| table.name == "session_v2")
            .and_then(|table| table.rows),
        Some(2)
    );

    let document = serde_json::to_string(&inspection).expect("serialize");
    assert!(!document.contains("secret message body"));
    assert!(!document.contains("secret part body"));
    assert!(!document.contains("secret v2 body"));
    assert!(!document.contains("secret event body"));
}

#[test]
fn inspection_reports_foreign_key_damage() {
    let fixture = Fixture::new();
    let connection = Connection::open(&fixture.database).expect("open");
    connection
        .execute_batch("PRAGMA foreign_keys=OFF;")
        .expect("disable fk");
    connection
        .execute(
            "INSERT INTO session_message (id, session_id, type, seq, time_created, time_updated, data) \
             VALUES ('orphan', 'missing', 'message', 9, 1, 1, 'x')",
            [],
        )
        .expect("orphan");
    drop(connection);

    let inspection = sqlite::inspect(&fixture.database, &InactiveProbe).expect("inspect");
    assert!(inspection.foreign_key_violations > 0);
    assert_eq!(inspection.safety, sqlite::SafetyStatus::VerificationFailed);
}

#[test]
fn backup_is_consistent_verified_and_outside_the_database_directory() {
    let fixture = Fixture::new();
    let backup =
        sqlite::create_backup(&fixture.database, &fixture.backup_dir, "test").expect("backup");
    assert!(
        Path::new(&backup.path).starts_with(&fixture.backup_dir),
        "backup must be outside the database directory"
    );
    assert!(!Path::new(&backup.path).starts_with(&fixture.database_dir));
    assert!(backup.integrity_ok);
    assert!(backup.schema_supported);

    let verification = sqlite::verify_backup(Path::new(&backup.path)).expect("verify");
    assert!(verification.is_valid());
    assert!(verification.bytes > 0);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&backup.path)
            .expect("backup metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "backups must not be group/world readable");
    }
}

#[test]
fn backup_destination_inside_the_database_directory_is_rejected() {
    let fixture = Fixture::new();
    let result = sqlite::create_backup(&fixture.database, &fixture.database_dir, "test");
    assert!(matches!(result, Err(sqlite::SqliteError::Backup(_))));
}

#[test]
fn cleanup_deletes_only_the_approved_session() {
    let fixture = Fixture::new();
    let plan =
        sqlite::plan_cleanup(&fixture.database, &["s1".to_owned()], &InactiveProbe).expect("plan");
    assert_eq!(plan.blocked_reasons, Vec::<String>::new());
    assert_eq!(
        plan.counts
            .iter()
            .find(|(table, _)| table == "session_v2")
            .map(|(_, count)| *count),
        Some(1)
    );

    let outcome = sqlite::cleanup(
        &InactiveProbe,
        &fixture.metadata,
        &fixture.request("s1", &["s1"], false),
    )
    .expect("cleanup");

    assert!(outcome.completed);
    assert_eq!(outcome.integrity_after, "ok");
    assert_eq!(outcome.foreign_key_violations_after, 0);
    assert_eq!(
        fixture.count("SELECT COUNT(*) FROM session_v2 WHERE id = 's1'"),
        0
    );
    assert_eq!(
        fixture.count("SELECT COUNT(*) FROM session_v2 WHERE id = 's2'"),
        1
    );
    assert_eq!(
        fixture.count("SELECT COUNT(*) FROM session_message WHERE session_id = 's1'"),
        0
    );
    assert_eq!(
        fixture.count("SELECT COUNT(*) FROM session_message WHERE session_id = 's2'"),
        1
    );
    assert_eq!(
        fixture.count("SELECT COUNT(*) FROM session WHERE id = 's1'"),
        0
    );
    assert_eq!(
        fixture.count("SELECT COUNT(*) FROM session WHERE id = 's2'"),
        1
    );
    assert_eq!(
        fixture.count("SELECT COUNT(*) FROM message WHERE session_id = 's1'"),
        0
    );
    assert_eq!(
        fixture.count("SELECT COUNT(*) FROM message WHERE session_id = 's2'"),
        1
    );
    assert_eq!(
        fixture.count("SELECT COUNT(*) FROM event WHERE aggregate_id = 's1'"),
        0
    );
    assert_eq!(
        fixture.count("SELECT COUNT(*) FROM event WHERE aggregate_id = 'agg-other'"),
        1
    );
    assert_eq!(
        fixture.count("SELECT COUNT(*) FROM event_sequence WHERE aggregate_id = 's1'"),
        0
    );
    assert_eq!(
        fixture.count("SELECT COUNT(*) FROM event_sequence WHERE aggregate_id = 'agg-other'"),
        1
    );

    // The backup still contains the removed session.
    let backup = Connection::open(&outcome.backup.path).expect("backup open");
    let remaining: i64 = backup
        .query_row(
            "SELECT COUNT(*) FROM session_v2 WHERE id = 's1'",
            [],
            |row| row.get(0),
        )
        .expect("backup count");
    assert_eq!(remaining, 1);

    let statuses = sqlite::status(&fixture.metadata).expect("status");
    assert_eq!(statuses.len(), 1);
    assert_eq!(statuses[0].phase, OperationPhase::Completed);
    assert_eq!(statuses[0].recovery, sqlite::RecoveryState::Completed);
    assert_eq!(statuses[0].selected_sessions_remaining, Some(0));
}

#[test]
fn cleanup_requires_exact_scope_approval() {
    let fixture = Fixture::new();

    let missing = sqlite::cleanup(
        &InactiveProbe,
        &fixture.metadata,
        &fixture.request("s1", &[], false),
    );
    assert!(matches!(missing, Err(sqlite::SqliteError::Rejected(_))));

    let extra = sqlite::cleanup(
        &InactiveProbe,
        &fixture.metadata,
        &fixture.request("s1", &["s1", "s2"], false),
    );
    assert!(matches!(extra, Err(sqlite::SqliteError::Rejected(_))));
    assert_eq!(fixture.count("SELECT COUNT(*) FROM session_v2"), 2);
}

#[test]
fn cleanup_refuses_a_child_session_outside_the_approved_set() {
    let fixture = Fixture::new();
    let connection = Connection::open(&fixture.database).expect("open");
    insert_v2_session(&connection, "child", Some("s1"));
    drop(connection);

    let plan =
        sqlite::plan_cleanup(&fixture.database, &["s1".to_owned()], &InactiveProbe).expect("plan");
    assert_ne!(plan.blocked_reasons, Vec::<String>::new());

    let result = sqlite::cleanup(
        &InactiveProbe,
        &fixture.metadata,
        &fixture.request("s1", &["s1"], false),
    );
    assert!(matches!(result, Err(sqlite::SqliteError::Rejected(_))));
    assert_eq!(fixture.count("SELECT COUNT(*) FROM session_v2"), 3);
    assert_eq!(
        fixture.count("SELECT COUNT(*) FROM event WHERE aggregate_id = 's1'"),
        1
    );
}

#[test]
fn cleanup_refuses_active_access_and_changes_nothing() {
    let fixture = Fixture::new();
    let result = sqlite::cleanup(
        &ActiveProbe,
        &fixture.metadata,
        &fixture.request("s1", &["s1"], false),
    );
    assert!(matches!(result, Err(sqlite::SqliteError::InUse(_))));
    assert_eq!(fixture.count("SELECT COUNT(*) FROM session_v2"), 2);
}

#[test]
fn cleanup_refuses_a_symlinked_database() {
    let fixture = Fixture::new();
    let link = fixture.database_dir.join("linked.db");
    std::os::unix::fs::symlink(&fixture.database, &link).expect("symlink");
    let result = sqlite::plan_cleanup(&link, &["s1".to_owned()], &InactiveProbe);
    assert!(matches!(result, Err(sqlite::SqliteError::Rejected(_))));
}

#[test]
fn vacuum_shrinks_the_database_after_checkpoint() {
    let fixture = Fixture::new();
    // Add enough large sibling rows that VACUUM has free pages to reclaim.
    let connection = Connection::open(&fixture.database).expect("open");
    let payload = "x".repeat(16 * 1024);
    for index in 0..256 {
        connection
            .execute(
                "INSERT INTO session_message (id, session_id, type, seq, time_created, time_updated, data) \
                 VALUES (?1, 's1', 'message', ?2, 1, 1, ?3)",
                params![format!("bulk-{index}"), index + 100, payload],
            )
            .expect("bulk row");
    }
    drop(connection);

    let before = std::fs::metadata(&fixture.database)
        .expect("metadata")
        .len();
    let outcome = sqlite::cleanup(
        &InactiveProbe,
        &fixture.metadata,
        &fixture.request("s1", &["s1"], true),
    )
    .expect("cleanup with vacuum");

    assert!(outcome.vacuumed);
    assert!(outcome.completed);
    assert_eq!(outcome.integrity_after, "ok");
    assert!(outcome.database_bytes_after <= before);
    assert_eq!(outcome.checkpoint_busy, 0);
}

#[test]
fn failed_operation_is_reported_without_restoring_anything() {
    let fixture = Fixture::new();
    let backup =
        sqlite::create_backup(&fixture.database, &fixture.backup_dir, "failed").expect("backup");
    let before = std::fs::read(&fixture.database).expect("read db");

    let mut store = OperationStore::default();
    let identity = {
        use std::os::unix::fs::MetadataExt;
        let metadata = std::fs::symlink_metadata(&fixture.database).expect("identity");
        (metadata.dev(), metadata.ino())
    };
    let record = OperationRecord {
        operation_id: "op-failed".to_owned(),
        database_path: fixture.database.display().to_string(),
        database_device: identity.0,
        database_inode: identity.1,
        database_size_before: before.len() as u64,
        wal_size_before: 0,
        selected_sessions: vec!["s1".to_owned()],
        expected_rows: Vec::new(),
        estimated_payload_bytes: 0,
        backup_path: Some(backup.path.clone()),
        backup_bytes: backup.bytes,
        backup_verified: true,
        phase: OperationPhase::Failed,
        started_at_unix_ms: 1,
        updated_at_unix_ms: 1,
        message: Some("simulated failure".to_owned()),
        checkpoint_busy: None,
        wal_bytes_after: None,
        database_size_after: None,
        free_bytes_before: None,
        free_bytes_after: None,
        vacuumed: false,
    };
    store
        .upsert(&fixture.metadata, record)
        .expect("record operation");

    let statuses = sqlite::status(&fixture.metadata).expect("status");
    assert_eq!(statuses.len(), 1);
    assert_eq!(statuses[0].phase, OperationPhase::Failed);
    assert_eq!(statuses[0].recovery, sqlite::RecoveryState::Failed);
    assert!(
        statuses[0]
            .backup
            .as_ref()
            .is_some_and(cleanforge::sqlite::BackupVerification::is_valid)
    );
    assert_eq!(statuses[0].selected_sessions_remaining, Some(1));
    assert!(statuses[0].database_exists);

    let after = std::fs::read(&fixture.database).expect("read db");
    assert_eq!(
        before, after,
        "recovery reporting must not modify the database"
    );
    assert_eq!(fixture.count("SELECT COUNT(*) FROM session_v2"), 2);
}

#[test]
fn unrecorded_operations_are_empty() {
    let fixture = Fixture::new();
    assert!(
        sqlite::status(&fixture.metadata)
            .expect("status")
            .is_empty()
    );
}

#[test]
fn cleanup_is_bounded_and_rejects_too_many_sessions() {
    let fixture = Fixture::new();
    let sessions: Vec<String> = (0..=sqlite::maintain::MAX_SESSIONS)
        .map(|index| format!("session-{index}"))
        .collect();
    let request = CleanupRequest {
        database_path: fixture.database.clone(),
        session_ids: sessions.clone(),
        approved_sessions: sessions,
        backup_dir: fixture.backup_dir.clone(),
        vacuum: false,
    };
    let result = sqlite::cleanup(&InactiveProbe, &fixture.metadata, &request);
    assert!(matches!(result, Err(sqlite::SqliteError::Rejected(_))));
}

#[test]
fn metadata_budget_includes_the_sqlite_slot() {
    assert!(
        cleanforge::metadata::limits::declared_total() <= cleanforge::metadata::METADATA_TOTAL_MAX
    );
}

#[test]
fn corrupt_or_future_operation_store_is_an_error_not_empty_status() {
    let fixture = Fixture::new();
    let path = fixture.metadata.sqlite_operations();
    std::fs::create_dir_all(path.parent().expect("parent")).expect("dirs");

    std::fs::write(&path, b"{not json").expect("write");
    assert!(sqlite::status(&fixture.metadata).is_err());

    std::fs::write(&path, br#"{"schema_version":2,"operations":[]}"#).expect("write");
    assert!(sqlite::status(&fixture.metadata).is_err());
}

#[test]
fn status_rejects_a_database_whose_identity_changed() {
    let fixture = Fixture::new();
    let mut store = OperationStore::default();
    store
        .upsert(
            &fixture.metadata,
            OperationRecord {
                operation_id: "op-wrong-db".to_owned(),
                database_path: fixture.database.display().to_string(),
                database_device: 0,
                database_inode: 0,
                database_size_before: 1,
                wal_size_before: 0,
                selected_sessions: Vec::new(),
                expected_rows: Vec::new(),
                estimated_payload_bytes: 0,
                backup_path: None,
                backup_bytes: 0,
                backup_verified: false,
                phase: OperationPhase::Completed,
                started_at_unix_ms: 1,
                updated_at_unix_ms: 1,
                message: None,
                checkpoint_busy: None,
                wal_bytes_after: None,
                database_size_after: None,
                free_bytes_before: None,
                free_bytes_after: None,
                vacuumed: false,
            },
        )
        .expect("record");
    let statuses = sqlite::status(&fixture.metadata).expect("status");
    assert_eq!(
        statuses[0].recovery,
        sqlite::RecoveryState::ManualRecoveryRequired
    );
    assert!(!statuses[0].database_exists);
}

#[test]
fn failed_backup_leaves_no_final_or_temporary_file() {
    let temp = tempfile::tempdir().expect("temp dir");
    let database_dir = temp.path().join("db");
    let backup_dir = temp.path().join("backups");
    std::fs::create_dir_all(&database_dir).expect("db dir");
    std::fs::create_dir_all(&backup_dir).expect("backup dir");
    let database = database_dir.join("opencode.db");
    std::fs::write(&database, b"this is not a sqlite database").expect("write");

    let error = sqlite::create_backup(&database, &backup_dir, "broken");
    assert!(error.is_err());
    let entries = std::fs::read_dir(&backup_dir)
        .expect("read backup dir")
        .count();
    assert_eq!(entries, 0, "no partial backup may remain");
}

#[cfg(unix)]
#[test]
fn non_utf8_database_paths_are_rejected_instead_of_misreported() {
    use std::ffi::OsString;
    use std::os::unix::ffi::OsStringExt;

    let fixture = Fixture::new();
    let name = OsString::from_vec(b"opencode-\xff.db".to_vec());
    let path = fixture.database_dir.join(name);
    let error = sqlite::inspect(&path, &InactiveProbe).expect_err("must reject");
    assert!(matches!(error, sqlite::SqliteError::Rejected(_)));
}
