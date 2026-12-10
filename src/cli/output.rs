//! Output rendering.
//!
//! Text goes to stdout for command results and to stderr for failures. JSON
//! output is a single compact document with a top-level `schema_version`; the
//! shape only changes under a schema version bump.

use std::fmt::Write as _;
use std::io::{self, Write as _};

use serde::Serialize;

use crate::app::controller::DoctorReport;
use crate::error::CleanforgeError;
use crate::report::cleanup::PlanJson;
use crate::report::discover::DiscoveryJson;
use crate::report::scan::ScanJson;
use crate::report::{
    ScanReport, execution_json, format_bytes, format_discovery, format_execution, format_history,
    format_plan, format_quarantine_list, format_quarantine_operation, format_recovery,
    format_restore, format_scan, history_json, operation_json, quarantine_json, recovery_json,
    restore_json,
};
use crate::{PRODUCT_NAME, SCHEMA_VERSION, VERSION};

/// Print a rendered doctor report, or its JSON envelope.
///
/// # Errors
///
/// Returns the underlying stdout error.
pub fn emit_doctor(report: &DoctorReport, json: bool) -> io::Result<()> {
    if json {
        #[derive(Serialize)]
        struct Envelope<'a> {
            schema_version: u32,
            command: &'a str,
            ok: bool,
            data: &'a DoctorReport,
        }

        let envelope = Envelope {
            schema_version: SCHEMA_VERSION,
            command: "doctor",
            ok: report.ok,
            data: report,
        };
        let mut document = serde_json::to_string(&envelope).map_err(io::Error::other)?;
        document.push('\n');
        write_stdout(&document)
    } else {
        write_stdout(&format_doctor(report))
    }
}

/// Print a scan report, or its JSON envelope.
///
/// # Errors
///
/// Returns the underlying stdout error.
pub fn emit_scan(report: &ScanReport, json: bool, top_limit: usize) -> io::Result<()> {
    if json {
        #[derive(Serialize)]
        struct Envelope {
            schema_version: u32,
            command: &'static str,
            ok: bool,
            data: ScanJson,
        }

        let envelope = Envelope {
            schema_version: SCHEMA_VERSION,
            command: "scan",
            ok: true,
            data: report.to_json(),
        };
        let mut document = serde_json::to_string(&envelope).map_err(io::Error::other)?;
        document.push('\n');
        write_stdout(&document)
    } else {
        write_stdout(&format_scan(report, top_limit))
    }
}

/// Print a discovery report, or its JSON envelope.
///
/// # Errors
///
/// Returns the underlying stdout error.
pub fn emit_discovery(
    report: &crate::discovery::DiscoveryReport,
    json: bool,
    limit: usize,
) -> io::Result<()> {
    if json {
        #[derive(Serialize)]
        struct Envelope {
            schema_version: u32,
            command: &'static str,
            ok: bool,
            data: DiscoveryJson,
        }

        let envelope = Envelope {
            schema_version: SCHEMA_VERSION,
            command: "discover",
            ok: true,
            data: report.to_json(),
        };
        let mut document = serde_json::to_string(&envelope).map_err(io::Error::other)?;
        document.push('\n');
        write_stdout(&document)
    } else {
        write_stdout(&format_discovery(report, limit))
    }
}

/// Print a plan attempt.
///
/// # Errors
///
/// Returns the underlying stdout error.
pub fn emit_plan(
    build: &crate::plan::PlanBuild,
    json: bool,
    persisted: bool,
    quarantine_root: &std::path::Path,
) -> io::Result<()> {
    if json {
        #[derive(Serialize)]
        struct Envelope {
            schema_version: u32,
            command: &'static str,
            ok: bool,
            data: PlanJson,
        }
        let envelope = Envelope {
            schema_version: SCHEMA_VERSION,
            command: "plan",
            ok: build.plan.is_some(),
            data: PlanJson::from_build(build, persisted),
        };
        let mut document = serde_json::to_string(&envelope).map_err(io::Error::other)?;
        document.push('\n');
        write_stdout(&document)
    } else {
        write_stdout(&format_plan(build, persisted, quarantine_root))
    }
}

/// Print an execution report.
///
/// # Errors
///
/// Returns the underlying stdout error.
pub fn emit_execution(report: &crate::executor::ExecutionReport, json: bool) -> io::Result<()> {
    if json {
        #[derive(Serialize)]
        struct Envelope {
            schema_version: u32,
            command: &'static str,
            ok: bool,
            data: crate::report::cleanup::ExecutionJson,
        }
        let envelope = Envelope {
            schema_version: SCHEMA_VERSION,
            command: "execute",
            ok: report.is_complete_success(),
            data: execution_json(report),
        };
        let mut document = serde_json::to_string(&envelope).map_err(io::Error::other)?;
        document.push('\n');
        write_stdout(&document)
    } else {
        write_stdout(&format_execution(report))
    }
}

/// Print the quarantine list.
///
/// # Errors
///
/// Returns the underlying stdout error.
pub fn emit_quarantine_list(
    manifest: &crate::quarantine::manifest::Manifest,
    json: bool,
) -> io::Result<()> {
    if json {
        #[derive(Serialize)]
        struct Envelope {
            schema_version: u32,
            command: &'static str,
            ok: bool,
            data: crate::report::cleanup::QuarantineListJson,
        }
        let envelope = Envelope {
            schema_version: SCHEMA_VERSION,
            command: "quarantine",
            ok: true,
            data: quarantine_json(manifest),
        };
        let mut document = serde_json::to_string(&envelope).map_err(io::Error::other)?;
        document.push('\n');
        write_stdout(&document)
    } else {
        write_stdout(&format_quarantine_list(manifest))
    }
}

/// Print one quarantine operation.
///
/// # Errors
///
/// Returns the underlying stdout error.
pub fn emit_quarantine_operation(
    operation: &crate::quarantine::manifest::OperationRecord,
    json: bool,
) -> io::Result<()> {
    if json {
        #[derive(Serialize)]
        struct Envelope {
            schema_version: u32,
            command: &'static str,
            ok: bool,
            data: crate::report::cleanup::QuarantineOperationJson,
        }
        let envelope = Envelope {
            schema_version: SCHEMA_VERSION,
            command: "quarantine",
            ok: true,
            data: operation_json(operation),
        };
        let mut document = serde_json::to_string(&envelope).map_err(io::Error::other)?;
        document.push('\n');
        write_stdout(&document)
    } else {
        write_stdout(&format_quarantine_operation(operation))
    }
}

/// Print a restore outcome.
///
/// # Errors
///
/// Returns the underlying stdout error.
pub fn emit_restore(outcome: &crate::quarantine::RestoreOutcome, json: bool) -> io::Result<()> {
    if json {
        #[derive(Serialize)]
        struct Envelope {
            schema_version: u32,
            command: &'static str,
            ok: bool,
            data: crate::report::cleanup::RestoreJson,
        }
        let envelope = Envelope {
            schema_version: SCHEMA_VERSION,
            command: "restore",
            ok: true,
            data: restore_json(outcome),
        };
        let mut document = serde_json::to_string(&envelope).map_err(io::Error::other)?;
        document.push('\n');
        write_stdout(&document)
    } else {
        write_stdout(&format_restore(outcome))
    }
}

/// Print a recovery report.
///
/// # Errors
///
/// Returns the underlying stdout error.
pub fn emit_recovery(report: &crate::quarantine::RecoveryReport, json: bool) -> io::Result<()> {
    if json {
        #[derive(Serialize)]
        struct Envelope {
            schema_version: u32,
            command: &'static str,
            ok: bool,
            data: crate::report::cleanup::RecoveryJson,
        }
        let envelope = Envelope {
            schema_version: SCHEMA_VERSION,
            command: "recover",
            ok: report.unresolved.is_empty() && report.orphans.is_empty(),
            data: recovery_json(report),
        };
        let mut document = serde_json::to_string(&envelope).map_err(io::Error::other)?;
        document.push('\n');
        write_stdout(&document)
    } else {
        write_stdout(&format_recovery(report))
    }
}

/// Print cleanup history.
///
/// # Errors
///
/// Returns the underlying stdout error.
pub fn emit_history(history: &crate::metadata::History, json: bool) -> io::Result<()> {
    if json {
        #[derive(Serialize)]
        struct Envelope {
            schema_version: u32,
            command: &'static str,
            ok: bool,
            data: crate::report::cleanup::HistoryJson,
        }
        let envelope = Envelope {
            schema_version: SCHEMA_VERSION,
            command: "history",
            ok: true,
            data: history_json(history),
        };
        let mut document = serde_json::to_string(&envelope).map_err(io::Error::other)?;
        document.push('\n');
        write_stdout(&document)
    } else {
        write_stdout(&format_history(history))
    }
}

/// Print a SQLite inspection report.
///
/// # Errors
///
/// Returns the underlying stdout error.
#[cfg(all(target_os = "linux", feature = "sqlite"))]
pub fn emit_sqlite_inspection(
    inspection: &crate::sqlite::Inspection,
    json: bool,
) -> io::Result<()> {
    if json {
        #[derive(Serialize)]
        struct Envelope<'a> {
            schema_version: u32,
            command: &'a str,
            ok: bool,
            data: &'a crate::sqlite::Inspection,
        }
        let envelope = Envelope {
            schema_version: SCHEMA_VERSION,
            command: "sqlite inspect",
            ok: true,
            data: inspection,
        };
        let mut document = serde_json::to_string(&envelope).map_err(io::Error::other)?;
        document.push('\n');
        write_stdout(&document)
    } else {
        write_stdout(&crate::report::format_inspection(inspection))
    }
}

/// Print a SQLite cleanup plan.
///
/// # Errors
///
/// Returns the underlying stdout error.
#[cfg(all(target_os = "linux", feature = "sqlite"))]
pub fn emit_sqlite_plan(plan: &crate::sqlite::CleanupPlan, json: bool) -> io::Result<()> {
    if json {
        #[derive(Serialize)]
        struct Envelope<'a> {
            schema_version: u32,
            command: &'a str,
            ok: bool,
            data: &'a crate::sqlite::CleanupPlan,
        }
        let envelope = Envelope {
            schema_version: SCHEMA_VERSION,
            command: "sqlite cleanup",
            ok: false,
            data: plan,
        };
        let mut document = serde_json::to_string(&envelope).map_err(io::Error::other)?;
        document.push('\n');
        write_stdout(&document)
    } else {
        write_stdout(&crate::report::format_cleanup_plan(plan))
    }
}

/// Print a SQLite cleanup outcome.
///
/// # Errors
///
/// Returns the underlying stdout error.
#[cfg(all(target_os = "linux", feature = "sqlite"))]
pub fn emit_sqlite_outcome(outcome: &crate::sqlite::CleanupOutcome, json: bool) -> io::Result<()> {
    if json {
        #[derive(Serialize)]
        struct Envelope<'a> {
            schema_version: u32,
            command: &'a str,
            ok: bool,
            data: &'a crate::sqlite::CleanupOutcome,
        }
        let envelope = Envelope {
            schema_version: SCHEMA_VERSION,
            command: "sqlite cleanup",
            ok: outcome.completed,
            data: outcome,
        };
        let mut document = serde_json::to_string(&envelope).map_err(io::Error::other)?;
        document.push('\n');
        write_stdout(&document)
    } else {
        write_stdout(&crate::report::format_cleanup_outcome(outcome))
    }
}

/// Print SQLite operation and recovery status.
///
/// # Errors
///
/// Returns the underlying stdout error.
#[cfg(all(target_os = "linux", feature = "sqlite"))]
pub fn emit_sqlite_status(
    statuses: &[crate::sqlite::OperationStatus],
    json: bool,
    command: &str,
) -> io::Result<()> {
    if json {
        #[derive(Serialize)]
        struct Envelope<'a> {
            schema_version: u32,
            command: &'a str,
            ok: bool,
            data: &'a [crate::sqlite::OperationStatus],
        }
        let unresolved = statuses.iter().any(|status| {
            matches!(
                status.recovery,
                crate::sqlite::RecoveryState::ManualRecoveryRequired
            )
        });
        let envelope = Envelope {
            schema_version: SCHEMA_VERSION,
            command,
            ok: !unresolved,
            data: statuses,
        };
        let mut document = serde_json::to_string(&envelope).map_err(io::Error::other)?;
        document.push('\n');
        write_stdout(&document)
    } else {
        write_stdout(&crate::report::format_status(statuses))
    }
}

/// Print a usage error as text or as a JSON envelope.
///
/// # Errors
///
/// Returns the underlying stream error.
pub fn emit_usage_error(message: &str, json: bool) -> io::Result<()> {
    if json {
        #[derive(Serialize)]
        struct Body<'a> {
            kind: &'a str,
            message: &'a str,
        }
        #[derive(Serialize)]
        struct Envelope<'a> {
            schema_version: u32,
            ok: bool,
            error: Body<'a>,
        }
        let envelope = Envelope {
            schema_version: SCHEMA_VERSION,
            ok: false,
            error: Body {
                kind: "usage",
                message,
            },
        };
        let mut document = serde_json::to_string(&envelope).map_err(io::Error::other)?;
        document.push('\n');
        write_stdout(&document)
    } else {
        write_stderr(&format!("{PRODUCT_NAME}: {message}\n"))
    }
}

/// Print a failure either as JSON or as a single stderr line.
///
/// # Errors
///
/// Returns the underlying stream error.
pub fn emit_error(error: &CleanforgeError, json: bool) -> io::Result<()> {
    if json {
        #[derive(Serialize)]
        struct Body<'a> {
            kind: &'a str,
            message: &'a str,
        }
        #[derive(Serialize)]
        struct Envelope<'a> {
            schema_version: u32,
            ok: bool,
            error: Body<'a>,
        }

        let envelope = Envelope {
            schema_version: SCHEMA_VERSION,
            ok: false,
            error: Body {
                kind: error_kind(error),
                message: &error.to_string(),
            },
        };
        let mut document = serde_json::to_string(&envelope).map_err(io::Error::other)?;
        document.push('\n');
        write_stdout(&document)
    } else {
        write_stderr(&format!("{PRODUCT_NAME}: {error}\n"))
    }
}

/// Stable machine-readable error category.
#[must_use]
pub fn error_kind(error: &CleanforgeError) -> &'static str {
    match error {
        CleanforgeError::Platform(_) => "platform",
        CleanforgeError::Metadata(_) => "metadata",
        CleanforgeError::UnsafePath(_) => "unsafe_path",
        CleanforgeError::Config(_) => "config",
        CleanforgeError::ScanRequest(_) => "scan_request",
        CleanforgeError::Discovery(_) => "discovery",
        CleanforgeError::Plan(_) => "plan",
        CleanforgeError::Execution(_) => "execution",
        CleanforgeError::Quarantine(_) => "quarantine",
        CleanforgeError::Io { .. } => "io",
        #[cfg(all(target_os = "linux", feature = "sqlite"))]
        CleanforgeError::Sqlite(error) => error.kind(),
    }
}

/// Text shown when CleanForge runs without a command.
///
/// Text shown when CleanForge runs without a command and without a terminal.
///
/// The dashboard needs an interactive terminal; piping output gets a short,
/// scriptable summary instead.
#[must_use]
pub fn no_command_text() -> String {
    format!(
        "{PRODUCT_NAME} {VERSION} — safe storage recovery for developer workstations

Usage:
  cleanforge                      guided cleanup flow
  cleanforge --advanced           original five-screen technical dashboard
  cleanforge scan [options]       read-only storage scan
  cleanforge sqlite inspect       read-only OpenCode database inspection
  cleanforge sqlite status        recorded SQLite operation status
  cleanforge sqlite recover       read-only SQLite recovery report
  cleanforge doctor [--json]      diagnose this installation
  cleanforge --version            print the version

Scan options:
  --path <PATH>      directory to scan (default: your home directory)
  --max-depth <N>    maximum depth to descend, 0..=64
  --top <N>          how many largest directories to rank, 1..=1000
  --json             emit one schema-versioned JSON document

Scanning is read-only. SQLite cleanup is destructive and requires the optional
`sqlite` Cargo feature, a verified backup, an inactive OpenCode process, and
exact session approval. `--yes` never approves SQLite cleanup.
"
    )
}

/// Render the human-readable doctor report.
#[must_use]
pub fn format_doctor(report: &DoctorReport) -> String {
    let mut text = String::new();

    let _ignored = writeln!(text, "{PRODUCT_NAME} doctor");
    let _ignored = writeln!(text, "  version            {}", report.version);
    let _ignored = writeln!(text, "  build              {}", report.build_profile);
    let _ignored = writeln!(
        text,
        "  platform           {} {}",
        report.platform.kind, report.platform.arch
    );
    let _ignored = writeln!(text);

    let _ignored = writeln!(text, "Data directory");
    let _ignored = writeln!(text, "  path               {}", report.data_directory.path);
    let _ignored = writeln!(
        text,
        "  existed            {}",
        yes_no(report.data_directory.existed)
    );
    let _ignored = writeln!(
        text,
        "  writable           {}",
        report.data_directory.writable.map_or("not checked", yes_no)
    );
    let _ignored = writeln!(text);

    let _ignored = writeln!(text, "Configuration");
    let _ignored = writeln!(text, "  path               {}", report.configuration.path);
    let _ignored = writeln!(text, "  source             {}", report.configuration.source);
    let _ignored = writeln!(
        text,
        "  schema             v{}",
        report.configuration.schema_version
    );
    let _ignored = writeln!(
        text,
        "  scan max depth     {}",
        report.configuration.max_depth
    );
    let _ignored = writeln!(
        text,
        "  scan concurrency   {}",
        report.configuration.concurrency
    );
    let _ignored = writeln!(
        text,
        "  log level          {}",
        report.configuration.log_level
    );
    if let Some(error) = &report.configuration.error {
        let _ignored = writeln!(text, "  error              {error}");
    }
    let _ignored = writeln!(text);

    let _ignored = writeln!(text, "Metadata");
    for file in &report.metadata.files {
        let used = file.bytes.map_or_else(|| "absent".to_owned(), format_bytes);
        let _ignored = writeln!(
            text,
            "  {:<26} {:>10} / {}",
            file.name,
            used,
            format_bytes(file.cap)
        );
    }
    let _ignored = writeln!(
        text,
        "  {:<26} {:>10} / {}",
        "total",
        format_bytes(report.metadata.total_bytes),
        format_bytes(report.metadata.total_cap)
    );
    if let Some(error) = &report.metadata.error {
        let _ignored = writeln!(text, "  error: {error}");
    }
    let _ignored = writeln!(text);

    let _ignored = writeln!(text, "Checks");
    for check in &report.checks {
        let label = match check.status {
            crate::app::controller::CheckStatus::Ok => "ok  ",
            crate::app::controller::CheckStatus::Fail => "FAIL",
        };
        let _ignored = writeln!(text, "  {label}  {}: {}", check.name, check.detail);
    }
    let _ignored = writeln!(text);

    let failed = report
        .checks
        .iter()
        .filter(|check| check.status == crate::app::controller::CheckStatus::Fail)
        .count();
    if report.ok {
        let _ignored = writeln!(text, "Result: PASS");
    } else {
        let _ignored = writeln!(text, "Result: FAIL ({failed} failing checks)");
    }

    text
}

fn yes_no(value: bool) -> &'static str {
    if value { "yes" } else { "no" }
}

/// Write a complete string to stdout.
///
/// # Errors
///
/// Returns the underlying stdout error.
pub fn write_stdout(text: &str) -> io::Result<()> {
    let mut stdout = io::stdout().lock();
    stdout.write_all(sanitize_control(text).as_bytes())?;
    stdout.flush()
}

/// Write a complete string to stderr.
///
/// # Errors
///
/// Returns the underlying stderr error.
pub fn write_stderr(text: &str) -> io::Result<()> {
    let mut stderr = io::stderr().lock();
    stderr.write_all(sanitize_control(text).as_bytes())?;
    stderr.flush()
}

/// Remove terminal control characters while preserving line structure.
///
/// JSON is unaffected because serde escapes control characters; text output
/// can contain attacker-controlled filenames, mount names or process names.
fn sanitize_control(text: &str) -> String {
    text.chars()
        .filter(|character| !character.is_control() || matches!(character, '\n' | '\t'))
        .collect()
}

#[cfg(test)]
mod control_tests {
    use super::sanitize_control;

    #[test]
    fn terminal_escape_sequences_are_removed() {
        let text = "safe\u{1b}]52;c;evil\u{7}tail\nnext\tcell";
        assert_eq!(sanitize_control(text), "safe]52;c;eviltail\nnext\tcell");
    }
}
