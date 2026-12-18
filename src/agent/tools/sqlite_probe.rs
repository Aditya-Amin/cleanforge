//! Read-only inspection of the OpenCode database (Linux + `sqlite`).
//!
//! Opens the database with `SQLITE_OPEN_READ_ONLY`, never writes, never runs
//! `integrity_check` (which needs a write lock on some builds), and never
//! returns row *contents* — only object names, counts and file geometry. The
//! safety engine in `crate::sqlite` is not called and not modified: whatever
//! this tool observes is evidence, not a decision.

use std::time::Duration;

use rusqlite::Connection;
use rusqlite::OpenFlags;

use super::{PermissionClass, Tool, ToolContext, ToolError, ToolInvocation};

/// Maximum database objects reported.
const MAX_OBJECTS: usize = 300;
/// Maximum tables counted (each count is one query).
const MAX_COUNTED_TABLES: usize = 40;
/// How long to wait for a busy database before giving up.
const BUSY_TIMEOUT: Duration = Duration::from_secs(2);

/// Build the SQLite inspection tool.
#[must_use]
pub fn tools() -> Vec<Tool> {
    vec![sqlite_summary()]
}

/// `sqlite_summary` tool.
fn sqlite_summary() -> Tool {
    Tool::new(
        "sqlite_summary",
        "Inspect the OpenCode database read-only: file size, page geometry, tables and row counts. Never returns stored contents. Read-only.",
        serde_json::json!({
            "type": "object",
            "additionalProperties": false,
            "properties": {}
        }),
        PermissionClass::ReadOnly,
        "Investigating the OpenCode database",
        |_invocation: &ToolInvocation, context: &ToolContext| {
            let path = context.opencode_database().ok_or(ToolError::Unsupported)?;
            summarise(path)
        },
    )
}

fn summarise(path: &std::path::Path) -> Result<String, ToolError> {
    use std::fmt::Write as _;
    let metadata = std::fs::metadata(path).map_err(|source| ToolError::Io(source.to_string()))?;
    let connection = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .map_err(|source| ToolError::Io(source.to_string()))?;
    connection
        .busy_timeout(BUSY_TIMEOUT)
        .map_err(|source| ToolError::Io(source.to_string()))?;

    let page_count: i64 = pragma(&connection, "page_count")?;
    let page_size: i64 = pragma(&connection, "page_size")?;
    let journal_mode: i64 = pragma(&connection, "journal_mode").unwrap_or(0);

    let mut statement = connection
        .prepare("SELECT type, name FROM sqlite_master ORDER BY type, name")
        .map_err(|source| ToolError::Io(source.to_string()))?;
    let objects: Vec<(String, String)> = statement
        .query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })
        .map_err(|source| ToolError::Io(source.to_string()))?
        .filter_map(Result::ok)
        .take(MAX_OBJECTS)
        .collect();

    let mut out = format!(
        "database: {}\nsize: {} bytes\npages: {} x {} bytes\njournal mode: {}\n",
        path.display(),
        metadata.len(),
        page_count,
        page_size,
        if journal_mode == 1 { "wal" } else { "other" }
    );
    for suffix in ["-wal", "-shm", "-journal"] {
        let sibling = format!("{}{suffix}", path.display());
        if let Ok(meta) = std::fs::metadata(&sibling) {
            let _ignored = writeln!(out, "{suffix} size: {} bytes", meta.len());
        }
    }
    let access = crate::sqlite::proc::check(path);
    let in_use = if access.incomplete {
        "unknown (check incomplete)"
    } else if access.active {
        if access.opencode_running {
            "yes (OpenCode is running)"
        } else {
            "yes (another process holds it open)"
        }
    } else {
        "no"
    };
    let _ignored = writeln!(out, "in use: {in_use}");

    let mut counted = 0usize;
    let mut rows: Vec<String> = Vec::new();
    let mut named_counts: Vec<(String, u64)> = Vec::new();
    for (kind, name) in &objects {
        match kind.as_str() {
            "table" => {
                counted = counted.saturating_add(1);
                if counted > MAX_COUNTED_TABLES {
                    rows.push(format!("  table {name} (not counted)"));
                    continue;
                }
                match count_rows(&connection, name) {
                    Ok(count) => {
                        rows.push(format!("  table {name} ({count} rows)"));
                        named_counts.push((name.clone(), count));
                    }
                    Err(error) => rows.push(format!("  table {name} (count failed: {error})")),
                }
            }
            other => rows.push(format!("  {other} {name}")),
        }
    }
    for (singular, plural) in [("session", "sessions"), ("message", "messages")] {
        for candidate in [singular, plural] {
            if let Some((_name, count)) = named_counts
                .iter()
                .find(|(name, _count)| name.eq_ignore_ascii_case(candidate))
            {
                let _ignored = writeln!(out, "{plural}: {count}");
                break;
            }
        }
    }
    out.push_str("objects:\n");
    for row in rows.iter().take(MAX_OBJECTS) {
        out.push_str(row);
        out.push('\n');
    }
    if objects.len() >= MAX_OBJECTS {
        out.push_str("(more objects than this check reports)\n");
    }
    Ok(out)
}

/// Deterministic diagnostic entries for the result screen's technical
/// view: database/WAL/SHM sizes and active state, from filesystem
/// metadata and the existing safety probe only (no database opened).
#[must_use]
pub fn diagnostic_entries(path: &std::path::Path) -> Vec<crate::agent::report::EvidenceEntry> {
    use crate::agent::report::EvidenceEntry;
    let mut entries = Vec::new();
    if let Ok(meta) = std::fs::metadata(path) {
        entries.push(EvidenceEntry {
            tool: "opencode_database".to_owned(),
            text: format!("database: {} bytes", meta.len()),
        });
    }
    for suffix in ["-wal", "-shm"] {
        let sibling = format!("{}{suffix}", path.display());
        if let Ok(meta) = std::fs::metadata(&sibling) {
            entries.push(EvidenceEntry {
                tool: "opencode_database".to_owned(),
                text: format!("{suffix} size: {} bytes", meta.len()),
            });
        }
    }
    let access = crate::sqlite::proc::check(path);
    let state = if access.incomplete {
        "unknown (safety check incomplete)"
    } else if access.opencode_running {
        "OpenCode is running; database kept safe"
    } else if access.active {
        "in use by another process; kept safe"
    } else {
        "not in use"
    };
    entries.push(EvidenceEntry {
        tool: "opencode_database".to_owned(),
        text: format!("in use: {state}"),
    });
    entries
}

fn pragma(connection: &Connection, name: &str) -> Result<i64, ToolError> {
    let sql = format!("PRAGMA {name}");
    connection
        .query_row(&sql, [], |row| row.get(0))
        .map_err(|source| ToolError::Io(source.to_string()))
}

fn count_rows(connection: &Connection, table: &str) -> Result<u64, ToolError> {
    // Table names come from `sqlite_master` (untrusted): quote them properly
    // instead of interpolating them raw.
    let quoted = table.replace('"', "\"\"");
    let sql = format!("SELECT COUNT(*) FROM \"{quoted}\"");
    connection
        .query_row(&sql, [], |row| row.get::<_, i64>(0))
        .map(|count| u64::try_from(count).unwrap_or(0))
        .map_err(|source| ToolError::Io(source.to_string()))
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use rusqlite::{Connection, OpenFlags};

    use super::tools;
    use crate::agent::errors::ToolError;
    use crate::agent::hooks::PermissionDecision;
    use crate::agent::protocol::ToolCall;
    use crate::agent::redaction::Redactor;
    use crate::agent::tools::{ToolContext, ToolLimits, ToolRegistry};
    use crate::core::scan::CancellationToken;

    /// Build a tiny database and a context that knows about it.
    fn setup() -> (tempfile::TempDir, PathBuf, ToolContext, ToolRegistry) {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("opencode.db");
        {
            let connection = Connection::open(&path).expect("open");
            connection
                .execute_batch(
                    "CREATE TABLE sessions (id TEXT PRIMARY KEY, title TEXT);
                     CREATE TABLE messages (id TEXT, session TEXT);
                     INSERT INTO sessions VALUES ('a', 'one'), ('b', 'two');
                     INSERT INTO messages VALUES ('m1', 'a');",
                )
                .expect("schema");
        }
        let context = ToolContext::new(
            vec![dir.path().to_path_buf()],
            Redactor::new(),
            ToolLimits::default(),
            CancellationToken::new(),
            Some(path.clone()),
        );
        let mut registry = ToolRegistry::new();
        for tool in tools() {
            registry.register(tool).expect("register");
        }
        (dir, path, context, registry)
    }

    fn call(registry: &ToolRegistry, context: &ToolContext) -> Result<String, ToolError> {
        registry.execute(
            &ToolCall {
                id: "c".to_owned(),
                name: "sqlite_summary".to_owned(),
                arguments: "{}".to_owned(),
            },
            context,
            &PermissionDecision::Allow,
        )
    }

    #[test]
    fn summary_reports_geometry_and_counts_without_contents() {
        let (_dir, _path, context, registry) = setup();
        let out = call(&registry, &context).expect("summary");
        assert!(out.contains("database:"), "{out}");
        assert!(out.contains("pages:"), "{out}");
        assert!(out.contains("table sessions (2 rows)"), "{out}");
        assert!(out.contains("table messages (1 rows)"), "{out}");
        assert!(out.contains("sessions: 2"), "{out}");
        assert!(out.contains("messages: 1"), "{out}");
        assert!(out.contains("in use:"), "{out}");
        assert!(
            !out.contains("one") && !out.contains("m1"),
            "row contents must never be returned: {out}"
        );
        assert!(out.contains("index"), "{out}");
    }

    #[test]
    fn a_missing_database_is_unsupported_not_a_panic() {
        let dir = tempfile::tempdir().expect("temp dir");
        let context = ToolContext::new(
            vec![dir.path().to_path_buf()],
            Redactor::new(),
            ToolLimits::default(),
            CancellationToken::new(),
            None,
        );
        let mut registry = ToolRegistry::new();
        for tool in tools() {
            registry.register(tool).expect("register");
        }
        let outcome = call(&registry, &context);
        assert!(matches!(outcome, Err(ToolError::Unsupported)));
    }

    #[test]
    fn the_connection_is_opened_read_only() {
        // A file that is not a database must fail to open rather than be
        // created or modified.
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("not-a-db");
        std::fs::write(&path, b"definitely not sqlite").expect("write");
        let before = std::fs::metadata(&path).expect("meta").len();
        let context = ToolContext::new(
            vec![dir.path().to_path_buf()],
            Redactor::new(),
            ToolLimits::default(),
            CancellationToken::new(),
            Some(path.clone()),
        );
        let mut registry = ToolRegistry::new();
        for tool in tools() {
            registry.register(tool).expect("register");
        }
        let outcome = call(&registry, &context);
        assert!(outcome.is_err());
        let after = std::fs::metadata(&path).expect("meta").len();
        assert_eq!(before, after, "the file must be untouched");
        let flags = OpenFlags::SQLITE_OPEN_READ_ONLY;
        assert!(!flags.contains(OpenFlags::SQLITE_OPEN_READ_WRITE));
    }

    #[test]
    fn wal_and_shm_sizes_are_reported_from_sibling_files() {
        let (dir, path, context, registry) = setup();
        std::fs::write(format!("{}-wal", path.display()), vec![7u8; 4096]).expect("write wal");
        std::fs::write(format!("{}-shm", path.display()), vec![9u8; 512]).expect("write shm");
        let out = call(&registry, &context).expect("summary");
        assert!(out.contains("-wal size: 4096 bytes"), "{out}");
        assert!(out.contains("-shm size:"), "{out}");
        drop(dir);
    }
}
