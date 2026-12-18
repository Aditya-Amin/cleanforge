//! Exact `OpenCode` schema support for P5.
//!
//! Supported layout: `OpenCode` v2.4.2, `user_version = 0`, `application_id = 0`
//! and the exact 64-migration set below. Any missing or extra migration is
//! unsupported and fails closed. Required tables, columns and indexes are
//! checked explicitly; triggers are rejected; unknown tables may not hold
//! foreign keys into maintained tables.

use rusqlite::Connection;

/// Maximum number of non-system tables accepted during validation.
const MAX_TABLES: usize = 256;

/// `OpenCode` application identity reported by P5.
pub const APPLICATION: &str = "opencode";

/// Exact migration identifiers observed in the supported schema.
pub const SUPPORTED_MIGRATIONS: &[&str] = &[
    "20260127222353_familiar_lady_ursula",
    "20260211171708_add_project_commands",
    "20260213144116_wakeful_the_professor",
    "20260225215848_workspace",
    "20260227213759_add_session_workspace_id",
    "20260228203230_blue_harpoon",
    "20260303231226_add_workspace_fields",
    "20260309230000_move_org_to_state",
    "20260312043431_session_message_cursor",
    "20260323234822_events",
    "20260410174513_workspace-name",
    "20260413175956_chief_energizer",
    "20260423070820_add_icon_url_override",
    "20260427172553_slow_nightmare",
    "20260428004200_add_session_path",
    "20260501142318_next_venus",
    "20260504145000_add_sync_owner",
    "20260507164347_add_workspace_time",
    "20260510033149_session_usage",
    "20260511000411_data_migration_state",
    "20260511173437_session-metadata",
    "20260601010001_normalize_storage_paths",
    "20260601202201_amazing_prowler",
    "20260602002951_lowly_union_jack",
    "20260602182828_add_project_directories",
    "20260603001617_session_message_projection_indexes",
    "20260603040000_session_message_projection_order",
    "20260603141458_session_input_inbox",
    "20260603160727_jittery_ezekiel_stane",
    "20260604172448_event_sourced_session_input",
    "20260605003541_add_session_context_snapshot",
    "20260605042240_add_context_epoch_agent",
    "20260611035744_credential",
    "20260611192811_lush_chimera",
    "20260612174303_project_dir_strategy",
    "20260622142730_simplify_session_context_epoch",
    "20260622170816_reset_v2_session_state",
    "20260622202450_simplify_session_input",
    "20260804233008_loose_psylocke",
    "20260805200742_import_legacy_credentials",
    "20260808023530_workspace_domain",
    "20260811161259_execution_claim_attempts",
    "20260812181746_session_inbox",
    "20260812213948_worktree",
    "20260819222447_session_viewed_state",
    "20260823191254_nullable_workspace_binding",
    "20260910120000_clear_v1_session_permission",
    "20260923013825_project_time_active",
    "20261007190000_azure_cli_external_credential",
    "20261010180456_project_time_archived",
    "20261024002554_session_allowance",
    "20261024175301_drop_session_allowance",
    "20261025123711_blob",
    "20261025154125_drop_session_pending",
    "20261026223005_schedule",
    "20261029002625_session_part",
    "20261029073502_session_time_busy",
    "20261029165540_schedule_checks",
    "20261030054400_job",
    "20261116043204_automation",
    "20261116181958_automation_event_position",
    "20261116213417_automation_active_index",
    "20261119211416_machine",
    "20261120004954_machine-key",
];

/// Tables whose relationships P5 understands and may query or delete from.
pub const MAINTAINED_TABLES: &[&str] = &[
    "project",
    "session",
    "session_v2",
    "message",
    "part",
    "session_message",
    "session_part",
    "blob",
    "blob_ref",
    "event",
    "event_sequence",
    "instruction_entry",
    "instruction_state",
    "session_inbox",
    "todo",
    "session_share",
    "automation",
    "job",
];

/// Tables whose rows P5 can delete, directly or through cascades. Unknown
/// tables may not hold foreign keys into these tables; foreign keys into
/// preserved tables (project, blob, automation, job) are safe because P5 never
/// deletes the referenced rows.
pub const DELETED_TABLES: &[&str] = &[
    "session",
    "session_v2",
    "message",
    "part",
    "session_message",
    "session_part",
    "blob_ref",
    "event",
    "event_sequence",
    "instruction_entry",
    "instruction_state",
    "session_inbox",
    "todo",
    "session_share",
];

/// Required columns for maintained tables.
pub const REQUIRED_COLUMNS: &[(&str, &[&str])] = &[
    ("project", &["id"]),
    (
        "session",
        &[
            "id",
            "project_id",
            "parent_id",
            "time_created",
            "time_updated",
        ],
    ),
    (
        "session_v2",
        &[
            "id",
            "project_id",
            "parent_id",
            "fork_session_id",
            "time_created",
            "time_updated",
        ],
    ),
    ("message", &["id", "session_id"]),
    ("part", &["id", "message_id", "session_id"]),
    (
        "session_message",
        &["id", "session_id", "type", "seq", "time_created"],
    ),
    ("session_part", &["message_id", "session_id", "ordinal"]),
    ("blob", &["hash", "bytes"]),
    ("blob_ref", &["session_id", "message_id", "hash", "seq"]),
    ("event", &["id", "aggregate_id", "seq", "created"]),
    ("event_sequence", &["aggregate_id", "seq"]),
    ("instruction_entry", &["session_id"]),
    ("instruction_state", &["session_id"]),
    ("session_inbox", &["id", "session_id"]),
    ("todo", &["session_id", "position"]),
    ("session_share", &["session_id", "id"]),
    ("automation", &["id", "project_id", "session_id"]),
    (
        "job",
        &["notification_id", "session_id", "child_session_id"],
    ),
];

/// Required indexes for maintained tables.
pub const REQUIRED_INDEXES: &[&str] = &[
    "session_parent_idx",
    "session_project_idx",
    "session_workspace_idx",
    "session_v2_parent_idx",
    "session_v2_project_idx",
    "session_v2_workspace_idx",
    "session_v2_time_suspended_idx",
    "session_message_session_seq_idx",
    "session_message_session_time_created_id_idx",
    "session_message_session_type_seq_idx",
    "session_message_time_created_idx",
    "session_part_session_message_idx",
    "blob_ref_hash_idx",
    "blob_ref_session_seq_idx",
    "event_aggregate_seq_idx",
    "event_aggregate_type_seq_idx",
    "message_session_time_created_id_idx",
    "part_message_id_id_idx",
    "part_session_idx",
    "todo_session_idx",
    "session_inbox_session_delivery_seq_idx",
    "session_inbox_session_enqueued_seq_idx",
    "automation_session_idx",
    "automation_project_idx",
    "automation_active_idx",
    "job_session_idx",
    "job_child_session_idx",
    "job_id_idx",
];

/// Validated schema metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SchemaInfo {
    /// `PRAGMA user_version`.
    pub user_version: i64,
    /// `PRAGMA application_id`.
    pub application_id: i64,
    /// Number of migration rows.
    pub migration_count: usize,
    /// Latest migration identifier, if any.
    pub latest_migration: Option<String>,
}

/// Validate the exact supported schema.
///
/// # Errors
///
/// Returns a human-readable reason when the schema is missing, altered,
/// contains triggers or has unknown foreign-key relationships into maintained
/// tables.
#[allow(clippy::too_many_lines)] // explicit ordered schema checks
pub fn validate(conn: &Connection) -> Result<SchemaInfo, String> {
    let user_version: i64 = conn
        .query_row("PRAGMA user_version", [], |row| row.get(0))
        .map_err(|error| format!("cannot read user_version: {error}"))?;
    let application_id: i64 = conn
        .query_row("PRAGMA application_id", [], |row| row.get(0))
        .map_err(|error| format!("cannot read application_id: {error}"))?;
    if user_version != 0 || application_id != 0 {
        return Err(format!(
            "unsupported database header: user_version={user_version}, application_id={application_id}"
        ));
    }

    let mut migrations = Vec::new();
    {
        let limit = SUPPORTED_MIGRATIONS.len().saturating_add(1);
        let mut statement = conn
            .prepare(&format!(
                "SELECT id FROM migration ORDER BY id LIMIT {limit}"
            ))
            .map_err(|error| format!("migration table is missing: {error}"))?;
        let rows = statement
            .query_map([], |row| row.get::<_, String>(0))
            .map_err(|error| format!("cannot read migrations: {error}"))?;
        for row in rows {
            migrations.push(row.map_err(|error| format!("cannot read migration: {error}"))?);
        }
    }
    if migrations.len() != SUPPORTED_MIGRATIONS.len()
        || migrations
            .iter()
            .zip(SUPPORTED_MIGRATIONS)
            .any(|(actual, expected)| actual != expected)
    {
        // Fail closed with a message a non-technical owner can act on.
        // A newer OpenCode may have changed how data is stored; deleting
        // rows with an old map is exactly the kind of invention this
        // project refuses.
        return Err(format!(
            "This OpenCode database was created by a different OpenCode \
             version than CleanForge has been audited for. Supported: \
             OpenCode 2.4.2 (migrations up to 20261120004954_machine-key); \
             found {} migration(s) with latest {}. Update CleanForge or \
             use an OpenCode version CleanForge supports. Nothing was changed.",
            migrations.len(),
            migrations.last().map_or("none", String::as_str)
        ));
    }

    for table in MAINTAINED_TABLES {
        let exists: Option<String> = conn
            .query_row(
                "SELECT name FROM sqlite_master WHERE type='table' AND name=?1",
                [table],
                |row| row.get(0),
            )
            .optional()
            .map_err(|error| format!("cannot inspect table {table}: {error}"))?;
        if exists.is_none() {
            return Err(format!("required table is missing: {table}"));
        }
    }

    for (table, columns) in REQUIRED_COLUMNS {
        let mut present = Vec::new();
        {
            let mut statement = conn
                .prepare(&format!("PRAGMA table_info(\"{table}\")"))
                .map_err(|error| format!("cannot inspect columns of {table}: {error}"))?;
            let rows = statement
                .query_map([], |row| row.get::<_, String>(1))
                .map_err(|error| format!("cannot read columns of {table}: {error}"))?;
            for row in rows {
                present.push(row.map_err(|error| format!("cannot read column: {error}"))?);
            }
        }
        for column in *columns {
            if !present.iter().any(|name| name == column) {
                return Err(format!("required column is missing: {table}.{column}"));
            }
        }
    }

    for index in REQUIRED_INDEXES {
        let exists: Option<String> = conn
            .query_row(
                "SELECT name FROM sqlite_master WHERE type='index' AND name=?1",
                [index],
                |row| row.get(0),
            )
            .optional()
            .map_err(|error| format!("cannot inspect index {index}: {error}"))?;
        if exists.is_none() {
            return Err(format!("required index is missing: {index}"));
        }
    }

    {
        let mut statement = conn
            .prepare("SELECT name, tbl_name FROM sqlite_master WHERE type='trigger'")
            .map_err(|error| format!("cannot inspect triggers: {error}"))?;
        let mut rows = statement
            .query_map([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })
            .map_err(|error| format!("cannot read triggers: {error}"))?;
        if let Some(row) = rows.next() {
            let (name, table) = row.map_err(|error| format!("cannot read trigger: {error}"))?;
            return Err(format!(
                "unsupported trigger {name} on {table}; triggers could alter deletion semantics"
            ));
        }
    }

    // Unknown tables are allowed only if they do not hold foreign keys into a
    // table P5 deletes from. This keeps unrelated application tables safe while
    // refusing a schema whose unknown relationships could block or cascade.
    let mut tables = Vec::new();
    {
        let mut statement = conn
            .prepare(&format!(
                "SELECT name FROM sqlite_master WHERE type='table' LIMIT {}",
                MAX_TABLES.saturating_add(1)
            ))
            .map_err(|error| format!("cannot inspect tables: {error}"))?;
        let rows = statement
            .query_map([], |row| row.get::<_, String>(0))
            .map_err(|error| format!("cannot read tables: {error}"))?;
        for row in rows {
            let name = row.map_err(|error| format!("cannot read table: {error}"))?;
            if !name.starts_with("sqlite_") {
                tables.push(name);
            }
        }
    }
    if tables.len() > MAX_TABLES {
        return Err(format!("database has more than {MAX_TABLES} tables"));
    }
    for table in &tables {
        if MAINTAINED_TABLES.contains(&table.as_str()) || table == "migration" {
            continue;
        }
        let quoted = table.replace('"', "\"\"");
        let mut statement = conn
            .prepare(&format!("PRAGMA foreign_key_list(\"{quoted}\")"))
            .map_err(|error| format!("cannot inspect foreign keys of {table}: {error}"))?;
        let rows = statement
            .query_map([], |row| row.get::<_, String>(2))
            .map_err(|error| format!("cannot read foreign keys of {table}: {error}"))?;
        for row in rows {
            let referenced = row.map_err(|error| format!("cannot read foreign key: {error}"))?;
            if DELETED_TABLES.contains(&referenced.as_str()) {
                return Err(format!(
                    "unknown table {table} has a foreign key into deleted table {referenced}"
                ));
            }
        }
    }

    Ok(SchemaInfo {
        user_version,
        application_id,
        migration_count: migrations.len(),
        latest_migration: migrations.last().cloned(),
    })
}

use rusqlite::OptionalExtension;

#[cfg(test)]
mod tests {
    use super::{SUPPORTED_MIGRATIONS, validate};
    use rusqlite::Connection;

    #[test]
    fn migration_list_is_unique_and_sorted() {
        let mut sorted = SUPPORTED_MIGRATIONS.to_vec();
        sorted.sort_unstable();
        assert_eq!(sorted, SUPPORTED_MIGRATIONS.to_vec());
        let mut deduped = sorted;
        deduped.dedup();
        assert_eq!(deduped.len(), SUPPORTED_MIGRATIONS.len());
    }

    fn supported_base(connection: &rusqlite::Connection) {
        let script = include_str!("../../tests/fixtures/opencode_schema.sql");
        connection.execute_batch(script).expect("schema");
        let mut statement = connection
            .prepare("INSERT INTO migration (id, time_completed) VALUES (?1, 1)")
            .expect("insert");
        for migration in SUPPORTED_MIGRATIONS {
            statement.execute([migration]).expect("migration row");
        }
    }

    #[test]
    fn unknown_tables_may_reference_preserved_tables() {
        let connection = Connection::open_in_memory().expect("db");
        supported_base(&connection);
        connection
            .execute_batch(
                "CREATE TABLE permission (id text PRIMARY KEY, project_id text REFERENCES project(id));",
            )
            .expect("unknown safe table");
        assert!(validate(&connection).is_ok());
    }

    #[test]
    fn unknown_tables_may_not_reference_deleted_tables() {
        let connection = Connection::open_in_memory().expect("db");
        supported_base(&connection);
        connection
            .execute_batch(
                "CREATE TABLE extra (id text PRIMARY KEY, session_id text REFERENCES session_v2(id));",
            )
            .expect("unknown unsafe table");
        let error = validate(&connection).expect_err("must reject");
        assert!(error.contains("deleted table"));
    }

    #[test]
    fn an_empty_database_is_unsupported() {
        let connection = Connection::open_in_memory().expect("db");
        assert!(validate(&connection).is_err());
    }
}
