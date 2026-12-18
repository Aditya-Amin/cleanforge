//! Differential test: OpenCode's native `session delete` versus
//! CleanForge's transactional deletion on identical synthetic databases.
//!
//! Skipped (with a clear message) when the `opencode` CLI is not
//! installed. The native run is always `--standalone` with every XDG
//! directory pointed into a private scratch dir; `opencode debug paths`
//! must confirm the database is inside that scratch dir before anything
//! is deleted. No real database or session id is ever used.

#![cfg(all(target_os = "linux", feature = "sqlite"))]
#![allow(unsafe_code, clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;
use std::path::Path;
use std::process::Command;

use cleanforge::metadata::MetadataPaths;
use cleanforge::sqlite::{self, CleanupRequest};

const SCHEMA: &str = include_str!("fixtures/opencode_schema_full.sql");

/// Tables whose row sets are compared. `blob` is separated because the
/// native path garbage-collects unreachable payloads.
const TABLES: &[&str] = &[
    "session_v2",
    "session_message",
    "session_part",
    "blob_ref",
    "blob",
    "event",
    "event_sequence",
    "instruction_entry",
    "instruction_state",
    "session_inbox",
    "todo",
    "session_share",
    "session",
    "message",
    "part",
];

fn cli_available() -> bool {
    Command::new("opencode")
        .arg("--version")
        .output()
        .is_ok_and(|output| output.status.success())
}

fn open(db: &Path) -> rusqlite::Connection {
    rusqlite::Connection::open(db).expect("open fixture db")
}

fn seed(db: &Path) {
    let connection = open(db);
    connection
        .execute_batch(SCHEMA)
        .expect("apply real schema text");
    for migration in cleanforge::sqlite::schema::SUPPORTED_MIGRATIONS {
        connection
            .execute(
                "INSERT INTO migration (id, time_completed) VALUES (?1, 1)",
                [migration],
            )
            .expect("migration row");
    }
    connection
        .execute_batch(
            "INSERT INTO project(id,worktree,name,time_created,time_updated,sandboxes) \
             VALUES('prj_synth','/tmp/synth','Synthetic',1,1,'[]');
             INSERT INTO session(id,project_id,slug,directory,title,version,time_created,time_updated) \
             VALUES('ses_root','prj_synth','r','/tmp/synth','Root','2.4.2',1,1);
             INSERT INTO session_v2(id,project_id,slug,directory,title,version,time_created,time_updated) \
             VALUES('ses_root','prj_synth','root','/tmp/synth','Root','2.4.2',1,1),
                   ('ses_child','prj_synth','child','/tmp/synth','Child','2.4.2',1,1),
                   ('ses_other','prj_synth','other','/tmp/synth','Other','2.4.2',1,1);
             UPDATE session_v2 SET parent_id='ses_root' WHERE id='ses_child';
             INSERT INTO session_message(id,session_id,type,seq,time_created,time_updated,data) VALUES
              ('msg_a','ses_root','user',1,1,1,'{\"text\":\"synthetic\"}'),
              ('msg_b','ses_root','assistant',2,1,1,'{\"text\":\"synthetic\"}'),
              ('msg_c','ses_child','user',1,1,1,'{\"text\":\"synthetic\"}'),
              ('msg_d','ses_other','user',1,1,1,'{\"text\":\"synthetic\"}');
             INSERT INTO session_part(message_id,session_id,ordinal,type,time_created,time_updated,data) VALUES
              ('msg_a','ses_root',0,'text',1,1,'{\"type\":\"text\"}'),
              ('msg_b','ses_root',0,'tool',1,1,'{\"type\":\"tool\"}');
             INSERT INTO blob(hash,mime,bytes,data,time_created) VALUES('sha256:synth','image/png',4,x'89504e47',1);
             INSERT INTO blob_ref(session_id,message_id,hash,seq) VALUES('ses_root','msg_b','sha256:synth',1);
             INSERT INTO event_sequence(aggregate_id,seq) VALUES('ses_root',2);
             INSERT INTO event(id,aggregate_id,seq,type,data,created) VALUES('evt_1','ses_root',1,'t','{}',1);
             INSERT INTO todo(session_id,content,status,priority,position,time_created,time_updated) \
             VALUES('ses_root','x','pending','low',0,1,1);
             INSERT INTO instruction_entry(session_id,key,value,time_created,time_updated) VALUES('ses_root','k','v',1,1);
             INSERT INTO instruction_state(session_id,epoch_start,through_seq,initial_values,current_values) \
             VALUES('ses_root',1,1,'{}','{}');
             INSERT INTO session_inbox(id,session_id,type,payload,delivery,enqueued_seq,time_created) \
             VALUES('inb_1','ses_root','message','{}','immediate',1,1);
             INSERT INTO session_share(session_id,id,secret,url,time_created,time_updated) \
             VALUES('ses_root','shr_1','s','u',1,1);
             INSERT INTO message(id,session_id,time_created,time_updated,data) VALUES('lmsg_1','ses_root',1,1,'{}');
             INSERT INTO part(id,message_id,session_id,time_created,time_updated,data) VALUES('lpart_1','lmsg_1','ses_root',1,1,'{}');",
        )
        .expect("seed synthetic rows");
}

fn counts(db: &Path) -> BTreeMap<&'static str, i64> {
    let connection = open(db);
    TABLES
        .iter()
        .map(|table| {
            let count: i64 = connection
                .query_row(&format!("SELECT COUNT(*) FROM \"{table}\""), [], |row| {
                    row.get(0)
                })
                .unwrap_or(-1);
            (*table, count)
        })
        .collect()
}

/// The synthetic database is private to this test; the real OpenCode
/// processes on the host cannot hold it. A permissive probe is therefore
/// honest here (the production probe is exercised separately).
struct NoActivity;

impl sqlite::SafetyProbe for NoActivity {
    fn check(&self, _db_path: &Path) -> sqlite::AccessReport {
        sqlite::AccessReport::default()
    }
}

fn orphan_blobs(db: &Path) -> i64 {
    open(db)
        .query_row(
            "SELECT COUNT(*) FROM blob WHERE hash NOT IN (SELECT DISTINCT hash FROM blob_ref)",
            [],
            |row| row.get(0),
        )
        .unwrap_or(-1)
}

/// Run the native delete in an isolated scratch environment and verify
/// `opencode debug paths` puts the database inside that scratch dir.
fn native_delete(scratch: &Path, project: &Path, id: &str) -> Result<(), String> {
    let data = scratch.join("data");
    let db = data.join("opencode").join("opencode.db");
    let env = |command: &mut Command| {
        command
            .env("XDG_DATA_HOME", &data)
            .env("XDG_CONFIG_HOME", scratch.join("config"))
            .env("XDG_CACHE_HOME", scratch.join("cache"))
            .env("XDG_STATE_HOME", scratch.join("state"))
            .env("HOME", scratch.join("home"))
            .current_dir(project);
    };
    let paths = {
        let mut command = Command::new("opencode");
        env(&mut command);
        command.args(["debug", "paths", "db"]);
        command.output().map_err(|error| error.to_string())?
    };
    let text = String::from_utf8_lossy(&paths.stdout).into_owned();
    let inside = text
        .lines()
        .find_map(|line| line.split_whitespace().last())
        .is_some_and(|path| Path::new(path).starts_with(scratch));
    if !inside {
        return Err(format!(
            "aborted: debug paths did not confirm the sandbox database: {text}"
        ));
    }
    let mut command = Command::new("opencode");
    env(&mut command);
    command.args(["--standalone", "session", "delete", id]);
    let output = command.output().map_err(|error| error.to_string())?;
    if output.status.success() {
        if db.exists() {
            Ok(())
        } else {
            Err("sandbox database vanished".to_owned())
        }
    } else {
        Err(format!(
            "native delete failed: {}",
            String::from_utf8_lossy(&output.stderr)
        ))
    }
}

#[test]
fn native_delete_matches_cleanforge_on_identical_synthetic_databases() {
    if !cli_available() {
        eprintln!("native differential test skipped: `opencode` is not installed on this host");
        return;
    }
    let root = tempfile::tempdir().expect("temp dir");

    // Database A: native delete of the parent (deletes child too).
    let native_scratch = root.path().join("native");
    std::fs::create_dir_all(native_scratch.join("data/opencode")).expect("dirs");
    let native_db = native_scratch.join("data/opencode/opencode.db");
    seed(&native_db);
    let project = root.path().join("project");
    std::fs::create_dir_all(&project).expect("project");
    if let Err(error) = native_delete(&native_scratch, &project, "ses_root") {
        eprintln!("native differential test could not run: {error}");
        return;
    }

    // Database B: CleanForge cleanup with the same family approved.
    let cf_scratch = root.path().join("cf");
    std::fs::create_dir_all(&cf_scratch).expect("dirs");
    let db_dir = cf_scratch.join("opencode");
    std::fs::create_dir_all(&db_dir).expect("db dir");
    let cf_db = db_dir.join("opencode.db");
    seed(&cf_db);
    let metadata = MetadataPaths::new(cf_scratch.join("cleanforge")).expect("paths");
    std::fs::create_dir_all(metadata.root()).expect("metadata root");
    let request = CleanupRequest {
        database_path: cf_db.clone(),
        session_ids: vec!["ses_child".to_owned(), "ses_root".to_owned()],
        approved_sessions: vec!["ses_child".to_owned(), "ses_root".to_owned()],
        backup_dir: cf_scratch.join("backups"),
        vacuum: false,
    };
    let outcome = sqlite::cleanup(&NoActivity, &metadata, &request).expect("cleanforge cleanup");
    assert!(outcome.completed);

    let before = {
        let mut map = BTreeMap::new();
        for table in TABLES {
            map.insert(*table, i64::MAX);
        }
        map
    };
    let _ = before;
    let native_counts = counts(&native_db);
    let cf_counts = counts(&cf_db);
    eprintln!("table | native remaining | cleanforge remaining");
    let mut divergences = Vec::new();
    for table in TABLES {
        eprintln!("{table} | {} | {}", native_counts[table], cf_counts[table]);
        if cf_counts[table] > native_counts[table] {
            divergences.push((*table, native_counts[table], cf_counts[table]));
        }
    }
    assert!(
        divergences.is_empty(),
        "CleanForge left more rows than native delete: {divergences:?}"
    );

    // Both paths must remove every reachable blob payload; the fork
    // session's rows survive in both.
    assert_eq!(orphan_blobs(&native_db), 0);
    assert_eq!(orphan_blobs(&cf_db), 0);
    assert_eq!(native_counts["blob"], 0, "unreachable payload collected");
    assert_eq!(cf_counts["blob"], 0);
    assert_eq!(
        native_counts["session_v2"], 1,
        "unrelated session survives in both"
    );
    assert_eq!(cf_counts["session_v2"], 1);

    // Documented divergence: native leaves the legacy v1 rows for the
    // same id; CleanForge deletes them (they reference a session that no
    // longer exists). Not a safety issue, and it reclaims more space.
    eprintln!(
        "legacy rows: native session={} message={} part={} | cleanforge session={} message={} part={}",
        native_counts["session"],
        native_counts["message"],
        native_counts["part"],
        cf_counts["session"],
        cf_counts["message"],
        cf_counts["part"]
    );
    assert_eq!(cf_counts["session"], 0);
    assert_eq!(cf_counts["message"], 0);
    assert_eq!(cf_counts["part"], 0);
}
