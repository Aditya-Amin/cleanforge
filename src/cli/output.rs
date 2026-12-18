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

/// Print reservation-ledger diagnostics and decoded reservations.
///
/// # Errors
///
/// Returns the underlying stdout error.
#[allow(clippy::too_many_lines)]
pub fn emit_reservation_report(
    report: &crate::quarantine::ReservationLedgerReport,
    json: bool,
) -> io::Result<()> {
    if json {
        #[derive(Serialize)]
        struct Envelope<'a> {
            schema_version: u32,
            command: &'a str,
            ok: bool,
            data: &'a crate::quarantine::ReservationLedgerReport,
        }
        let envelope = Envelope {
            schema_version: SCHEMA_VERSION,
            command: "quarantine reservations",
            ok: true,
            data: report,
        };
        let mut document = serde_json::to_string(&envelope).map_err(io::Error::other)?;
        document.push('\n');
        write_stdout(&document)
    } else {
        use std::fmt::Write as _;
        let mut text = String::new();
        let _ = writeln!(text, "Reservation ledger: {}", report.ledger_path);
        let _ = writeln!(
            text,
            "  schema version: {} (legacy entries preserved; no migration performed)",
            report.schema_version
        );
        let _ = writeln!(
            text,
            "  integrity mechanism: {}",
            report.integrity_mechanism
        );
        let _ = writeln!(
            text,
            "  authenticated: {} (same-account local-state tampering is not cryptographic protection)",
            report.integrity_authenticated
        );
        let _ = writeln!(text, "  migration: {}", report.migration_status);
        let _ = writeln!(
            text,
            "  entries: {} / {} · available capacity: {} · bytes: {} / {} · exists: {}",
            report.entry_count,
            report.max_entries,
            report.available_entries,
            report.ledger_bytes,
            report.ledger_max_bytes,
            report.ledger_exists
        );
        let _ = writeln!(
            text,
            "  active: {} (pending {}, executing {}, recovery_required {}) · terminal: {} (completed {}, released {}, conflict {})",
            report.active_count,
            report.pending_count,
            report.executing_count,
            report.recovery_required_count,
            report.terminal_count,
            report.completed_count,
            report.released_count,
            report.conflict_count
        );
        let _ = writeln!(
            text,
            "  archive: {} ({}) · entries: {} / {} · archive bytes limit: {}",
            report.archive_path,
            if report.metadata.archive_exists {
                "exists"
            } else {
                "missing"
            },
            report.archive_entry_count,
            report.archive_max_entries,
            report.archive_max_bytes
        );
        let _ = writeln!(
            text,
            "  retention policy: {}",
            report.retention_policy.summary
        );
        let _ = writeln!(
            text,
            "  platform: {} · lock: {}",
            report.platform.target_os, report.platform.lock_backend
        );
        let _ = writeln!(
            text,
            "  Linux runtime verification: {}",
            report.platform.linux_runtime_verification
        );
        let _ = writeln!(
            text,
            "  Windows native runtime verification: {}",
            report.platform.windows_native_runtime_verification
        );
        if let Some(mode) = &report.metadata.ledger_mode {
            let _ = writeln!(
                text,
                "  ledger mode: {} · owner uid: {:?} · expected uid: {:?}",
                mode, report.metadata.ledger_owner_uid, report.metadata.expected_owner_uid
            );
        }
        if report.metadata.warnings.is_empty() {
            let _ = writeln!(text, "  ownership/permission warnings: none");
        } else {
            let _ = writeln!(text, "  ownership/permission warnings:");
            for warning in &report.metadata.warnings {
                let _ = writeln!(text, "    - {warning}");
            }
        }
        if report.reservations.is_empty() {
            let _ = writeln!(text, "No operation reservations are recorded.");
        } else {
            let _ = writeln!(text, "Reservations:");
            for reservation in &report.reservations {
                let _ = writeln!(text, "\n{}", format_reservation(reservation));
            }
        }
        write_stdout(&text)
    }
}

/// Print a read-only metadata ownership/permission diagnostic.
///
/// # Errors
///
/// Returns the underlying stdout error.
pub fn emit_permission_report(
    report: &crate::quarantine::MetadataPermissionReport,
    json: bool,
) -> io::Result<()> {
    if json {
        #[derive(Serialize)]
        struct Envelope<'a> {
            schema_version: u32,
            command: &'a str,
            ok: bool,
            data: &'a crate::quarantine::MetadataPermissionReport,
        }
        let envelope = Envelope {
            schema_version: SCHEMA_VERSION,
            command: "quarantine permissions",
            ok: true,
            data: report,
        };
        let mut document = serde_json::to_string(&envelope).map_err(io::Error::other)?;
        document.push('\n');
        write_stdout(&document)
    } else {
        use std::fmt::Write as _;
        let mut text = String::new();
        let _ = writeln!(
            text,
            "Quarantine metadata permission diagnostic (READ-ONLY; changed nothing)"
        );
        let _ = writeln!(text, "  safety: {}", report.mutation_safety_summary);
        let _ = writeln!(text, "  boundary: {}", report.security_boundary);
        for check in &report.checks {
            let _ = writeln!(
                text,
                "  [{}] {}: {} · exists={} · blocked={}",
                check.status, check.target, check.path, check.exists, check.mutation_blocked
            );
            let _ = writeln!(
                text,
                "      type={} · file_type={}",
                check.file_type, check.file_type
            );
            if let Some(mode) = &check.mode {
                let _ = writeln!(
                    text,
                    "      mode={} owner_uid={:?} expected_uid={:?}",
                    mode, check.owner_uid, check.expected_owner_uid
                );
            }
            let _ = writeln!(text, "      reason: {}", check.reason);
            if let Some(remediation) = &check.remediation {
                let _ = writeln!(text, "      action: {remediation}");
            }
        }
        if report.blocking_issues.is_empty() {
            let _ = writeln!(text, "  blocking issues: none");
        } else {
            let _ = writeln!(text, "  blocking issues:");
            for issue in &report.blocking_issues {
                let _ = writeln!(text, "    - {issue}");
            }
        }
        if report.warnings.is_empty() {
            let _ = writeln!(text, "  warnings: none");
        } else {
            let _ = writeln!(text, "  warnings:");
            for warning in &report.warnings {
                let _ = writeln!(text, "    - {warning}");
            }
        }
        write_stdout(&text)
    }
}

/// Print a read-only reservation retention compaction preview.
///
/// # Errors
///
/// Returns the underlying stdout error.
pub fn emit_reservation_compaction_plan(
    plan: &crate::quarantine::ReservationCompactionPlan,
    json: bool,
) -> io::Result<()> {
    if json {
        #[derive(Serialize)]
        struct Envelope<'a> {
            schema_version: u32,
            command: &'a str,
            ok: bool,
            data: &'a crate::quarantine::ReservationCompactionPlan,
        }
        let envelope = Envelope {
            schema_version: SCHEMA_VERSION,
            command: "quarantine reservation-retention",
            ok: true,
            data: plan,
        };
        let mut document = serde_json::to_string(&envelope).map_err(io::Error::other)?;
        document.push('\n');
        write_stdout(&document)
    } else {
        use std::fmt::Write as _;
        let mut text = String::new();
        let _ = writeln!(
            text,
            "Reservation retention preview (READ-ONLY; nothing changed)"
        );
        let _ = writeln!(text, "  ledger: {}", plan.ledger_path);
        let _ = writeln!(text, "  archive: {}", plan.archive_path);
        let _ = writeln!(text, "  integrity: {}", plan.integrity_mechanism);
        let _ = writeln!(
            text,
            "  ledger entries before: {} · would archive: {} · would retain: {}",
            plan.ledger_entries_before, plan.eligible_terminal_count, plan.retained_count
        );
        let _ = writeln!(
            text,
            "  archive entries: {} → {} (limit {}) · archive bytes limit {}",
            plan.archive_entries_before,
            plan.archive_entries_after,
            plan.archive_max_entries,
            plan.archive_max_bytes
        );
        let _ = writeln!(text, "  retention policy: {}", plan.retention_policy);
        let _ = writeln!(text, "  would archive (terminal only):");
        if plan.would_archive.is_empty() {
            let _ = writeln!(text, "    (none)");
        }
        for item in &plan.would_archive {
            let _ = writeln!(
                text,
                "    {} state={} type={} ops={:?} fingerprint={}",
                item.reservation_id,
                item.state,
                item.reservation_type,
                item.operation_ids,
                item.reservation_fingerprint
            );
        }
        let _ = writeln!(text, "  would retain (active states are never pruned):");
        for item in &plan.would_retain {
            let _ = writeln!(
                text,
                "    {} state={} type={} ops={:?} fingerprint={}",
                item.reservation_id,
                item.state,
                item.reservation_type,
                item.operation_ids,
                item.reservation_fingerprint
            );
        }
        let _ = writeln!(
            text,
            "  authorization fingerprint: {}",
            plan.authorization_fingerprint
        );
        let _ = writeln!(
            text,
            "  apply explicitly with: cleanforge quarantine compact-reservations --approve {} --reason <reason>",
            plan.authorization_fingerprint
        );
        write_stdout(&text)
    }
}

/// Print the result of explicitly authorized terminal compaction.
///
/// # Errors
///
/// Returns the underlying stdout error.
pub fn emit_reservation_compaction_outcome(
    outcome: &crate::quarantine::ReservationCompactionOutcome,
    json: bool,
) -> io::Result<()> {
    if json {
        #[derive(Serialize)]
        struct Envelope<'a> {
            schema_version: u32,
            command: &'a str,
            ok: bool,
            data: &'a crate::quarantine::ReservationCompactionOutcome,
        }
        let envelope = Envelope {
            schema_version: SCHEMA_VERSION,
            command: "quarantine compact-reservations",
            ok: true,
            data: outcome,
        };
        let mut document = serde_json::to_string(&envelope).map_err(io::Error::other)?;
        document.push('\n');
        write_stdout(&document)
    } else {
        use std::fmt::Write as _;
        let mut text = String::new();
        let _ = writeln!(text, "Reservation retention compaction completed");
        let _ = writeln!(text, "  ledger: {}", outcome.ledger_path);
        let _ = writeln!(text, "  archive: {}", outcome.archive_path);
        let _ = writeln!(
            text,
            "  authorization: {}",
            outcome.authorization_fingerprint
        );
        let _ = writeln!(
            text,
            "  archived: {} · retained: {} · ledger entries: {} · archive entries: {}",
            outcome.archived.len(),
            outcome.retained.len(),
            outcome.ledger_entries_after,
            outcome.archive_entries_after
        );
        for item in &outcome.archived {
            let _ = writeln!(
                text,
                "    archived {} state={} fingerprint={}",
                item.reservation_id, item.state, item.reservation_fingerprint
            );
        }
        for item in &outcome.retained {
            let _ = writeln!(
                text,
                "    retained {} state={} fingerprint={}",
                item.reservation_id, item.state, item.reservation_fingerprint
            );
        }
        write_stdout(&text)
    }
}

/// Print one durable reservation.
///
/// # Errors
///
/// Returns the underlying stdout error.
pub fn emit_reservation(
    reservation: &crate::quarantine::Reservation,
    command: &str,
    json: bool,
) -> io::Result<()> {
    if json {
        #[derive(Serialize)]
        struct Envelope<'a> {
            schema_version: u32,
            command: &'a str,
            ok: bool,
            data: &'a crate::quarantine::Reservation,
        }
        let envelope = Envelope {
            schema_version: SCHEMA_VERSION,
            command,
            ok: true,
            data: reservation,
        };
        let mut document = serde_json::to_string(&envelope).map_err(io::Error::other)?;
        document.push('\n');
        write_stdout(&document)
    } else {
        write_stdout(&format!("{}\n", format_reservation(reservation)))
    }
}

fn format_reservation(reservation: &crate::quarantine::Reservation) -> String {
    use std::fmt::Write as _;
    let mut text = String::new();
    let _ = writeln!(
        text,
        "Reservation {}: {} · {} · session {} · pid {}",
        reservation.reservation_id,
        reservation.state.as_str(),
        reservation.reservation_type.as_str(),
        reservation.session_id,
        reservation.process_id
    );
    let _ = writeln!(
        text,
        "  exact operations ({}): {}",
        reservation.operation_count,
        reservation.operation_ids.join(", ")
    );
    let _ = writeln!(
        text,
        "  created_at_unix_ms: {} · last_validated_unix_ms: {}",
        reservation.created_at_unix_ms,
        reservation
            .last_validated_unix_ms
            .map_or_else(|| "never".to_owned(), |value| value.to_string())
    );
    let _ = writeln!(
        text,
        "  approval snapshot: {}",
        reservation.approval_fingerprint
    );
    let _ = writeln!(
        text,
        "  reservation snapshot: {}",
        reservation.reservation_fingerprint
    );
    let _ = writeln!(
        text,
        "  audit correlation: {}",
        reservation.audit_correlation_id
    );
    if let Some(reason) = &reservation.release_reason {
        let _ = writeln!(text, "  explicit reason: {reason}");
    }
    for operation in &reservation.operations {
        let _ = writeln!(
            text,
            "  operation {} snapshot {}",
            operation.operation_id, operation.snapshot_fingerprint
        );
    }
    let intervention = match reservation.state {
        crate::quarantine::ReservationState::Pending => {
            "owner can execute, cancel or release; other sessions are blocked"
        }
        crate::quarantine::ReservationState::Executing => {
            "execution in progress; if no owner is active require explicit recovery review"
        }
        crate::quarantine::ReservationState::RecoveryRequired => {
            "owner/operator intervention required: inspect and resolve explicitly"
        }
        crate::quarantine::ReservationState::Completed => "completed; no active block",
        crate::quarantine::ReservationState::Released => "released; no active block",
        crate::quarantine::ReservationState::Conflict => "conflicted; no active block",
    };
    let _ = writeln!(text, "  intervention: {intervention}");
    text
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
        CleanforgeError::Quarantine(error) => match error {
            crate::quarantine::QuarantineError::Busy(_) => "busy",
            crate::quarantine::QuarantineError::LockError(_) => "lock_error",
            crate::quarantine::QuarantineError::ApprovalConflict(_)
            | crate::quarantine::QuarantineError::Conflict { .. } => "conflict",
            crate::quarantine::QuarantineError::ReservationConflict(_) => "reservation_conflict",
            crate::quarantine::QuarantineError::ReservationError(_) => "reservation_error",
            _ => "quarantine",
        },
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

/// Print a payload-directory audit, or its JSON envelope.
///
/// # Errors
///
/// Returns the underlying stdout error.
pub fn emit_payload_audit(
    report: &crate::quarantine::PayloadAuditReport,
    json: bool,
) -> io::Result<()> {
    if json {
        #[derive(Serialize)]
        struct Envelope<'a> {
            schema_version: u32,
            command: &'a str,
            ok: bool,
            data: &'a crate::quarantine::PayloadAuditReport,
        }
        let envelope = Envelope {
            schema_version: SCHEMA_VERSION,
            command: "quarantine audit",
            ok: true,
            data: report,
        };
        let mut document = serde_json::to_string(&envelope).map_err(io::Error::other)?;
        document.push('\n');
        write_stdout(&document)
    } else {
        use std::fmt::Write as _;
        let mut text = String::new();
        let _ = writeln!(text, "CleanForge quarantine payload audit (read-only)");
        let _ = writeln!(text, "  manifest           {}", report.manifest_path);
        let _ = writeln!(text, "  payload root       {}", report.payload_root);
        if let Some(error) = &report.manifest_error {
            let _ = writeln!(text, "  manifest error     {error}");
        }
        let _ = writeln!(
            text,
            "  directories        {}\n  matched            {}\n  orphaned           {}\n  incomplete         {}\n  ambiguous          {}\n  unsafe to inspect  {}",
            report.directories_total,
            report.counts.matched,
            report.counts.orphaned,
            report.counts.incomplete,
            report.counts.ambiguous,
            report.counts.unsafe_to_inspect
        );
        let _ = writeln!(
            text,
            "  manifest records without payload: {}",
            report.manifest_records_without_payload.len()
        );
        for row in &report.directories {
            let _ = writeln!(
                text,
                "  {:<10} {}  ({} files, {} dirs, {} B apparent, {} B allocated) — {}",
                format!("{:?}", row.classification),
                row.name,
                row.file_count,
                row.directory_count,
                row.logical_apparent_bytes,
                row.allocated_bytes
                    .map_or_else(|| "?".to_owned(), |v| v.to_string()),
                row.reason
            );
        }
        for missing in &report.manifest_records_without_payload {
            let _ = writeln!(
                text,
                "  missing payload record {} [{}] {}",
                missing.operation_id, missing.state, missing.payload_path
            );
        }
        write_stdout(&text)
    }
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
