//! Human-readable SQLite inspection and maintenance reports.

use std::fmt::Write as _;

use crate::report::format_bytes;
use crate::sqlite::{CleanupOutcome, CleanupPlan, Inspection, OperationStatus, SafetyStatus};

/// Format an inspection.
#[must_use]
pub fn format_inspection(inspection: &Inspection) -> String {
    let mut text = String::new();
    let _ = writeln!(text, "CleanForge SQLite inspection");
    let _ = writeln!(text, "  application        {}", inspection.application);
    let _ = writeln!(text, "  database           {}", inspection.database_path);
    let _ = writeln!(
        text,
        "  sizes              db {}, wal {}, shm {}, journal {}",
        format_bytes(inspection.database_bytes),
        format_bytes(inspection.wal_bytes),
        format_bytes(inspection.shm_bytes),
        format_bytes(inspection.journal_bytes)
    );
    let _ = writeln!(
        text,
        "  sqlite             {} ({})",
        inspection.sqlite_version, inspection.journal_mode
    );
    let _ = writeln!(
        text,
        "  schema             {} (user_version {}, application_id {}, migrations {}, latest {})",
        if inspection.schema_supported {
            "supported"
        } else {
            "unsupported"
        },
        inspection
            .user_version
            .map_or_else(|| "n/a".to_owned(), |value| value.to_string()),
        inspection
            .application_id
            .map_or_else(|| "n/a".to_owned(), |value| value.to_string()),
        inspection
            .migration_count
            .map_or_else(|| "n/a".to_owned(), |value| value.to_string()),
        inspection.latest_migration.as_deref().unwrap_or("n/a")
    );
    if let Some(error) = &inspection.schema_error {
        let _ = writeln!(text, "  schema error       {error}");
    }
    let _ = writeln!(
        text,
        "  integrity          {} (foreign-key violations {})",
        inspection.integrity_status, inspection.foreign_key_violations
    );
    let _ = writeln!(
        text,
        "  freelist           {} pages, estimated reclaimable {} (estimate, not recovered)",
        inspection.freelist_count,
        format_bytes(inspection.estimated_reclaimable_bytes)
    );
    let _ = writeln!(
        text,
        "  access             {}",
        if inspection.access.safe_for_mutation() {
            "inactive and unlocked"
        } else {
            "active, locked or unverifiable"
        }
    );
    for reason in &inspection.access.reasons {
        let _ = writeln!(text, "    - {reason}");
    }
    let _ = writeln!(
        text,
        "  safety             {}",
        safety_label(inspection.safety)
    );
    if !inspection.tables.is_empty() {
        let _ = writeln!(text, "  tables");
        for table in inspection.tables.iter().take(32) {
            let _ = writeln!(
                text,
                "    {:<28} {}",
                table.name,
                table
                    .rows
                    .map_or_else(|| "n/a".to_owned(), |rows| rows.to_string())
            );
        }
    }
    let _ = writeln!(text);
    let _ = writeln!(
        text,
        "Inspection is read-only. Estimated reclaimable bytes are not recovered space."
    );
    text
}

fn safety_label(status: SafetyStatus) -> &'static str {
    match status {
        SafetyStatus::SafeToMutate => "safe to mutate after explicit approval",
        SafetyStatus::UnsupportedSchema => "unsupported schema; mutation refused",
        SafetyStatus::Active => "active access; mutation refused",
        SafetyStatus::VerificationFailed => "verification failed; mutation refused",
        SafetyStatus::Unsafe => "unsafe path; mutation refused",
    }
}

/// Format a cleanup plan.
#[must_use]
pub fn format_cleanup_plan(plan: &CleanupPlan) -> String {
    let mut text = String::new();
    let _ = writeln!(text, "CleanForge SQLite cleanup plan");
    let _ = writeln!(text, "  database           {}", plan.database_path);
    let _ = writeln!(text, "  sessions           {}", plan.sessions.len());
    for session in &plan.sessions {
        let _ = writeln!(text, "    {session}");
    }
    let _ = writeln!(text, "  affected rows");
    for (table, count) in &plan.counts {
        let _ = writeln!(text, "    {table:<24} {count}");
    }
    let _ = writeln!(
        text,
        "  estimated payload  {} (estimate, not recovered)",
        format_bytes(plan.estimated_payload_bytes)
    );
    let _ = writeln!(
        text,
        "  freelist estimate  {} (estimate, not recovered)",
        format_bytes(plan.freelist_bytes)
    );
    let _ = writeln!(
        text,
        "  sizes              db {}, wal {}, shm {}",
        format_bytes(plan.database_bytes),
        format_bytes(plan.wal_bytes),
        format_bytes(plan.shm_bytes)
    );
    if plan.blocked_reasons.is_empty() {
        let _ = writeln!(text, "  relationships      preserved");
    } else {
        let _ = writeln!(text, "  blocked");
        for reason in &plan.blocked_reasons {
            let _ = writeln!(text, "    - {reason}");
        }
    }
    let _ = writeln!(text);
    let _ = writeln!(
        text,
        "Cleanup requires exact session approval and a verified backup. --yes is not accepted for SQLite cleanup."
    );
    text
}

/// Format a cleanup outcome.
#[must_use]
pub fn format_cleanup_outcome(outcome: &CleanupOutcome) -> String {
    let mut text = String::new();
    let _ = writeln!(text, "CleanForge SQLite cleanup");
    let _ = writeln!(text, "  operation          {}", outcome.operation_id);
    let _ = writeln!(text, "  phase              {}", outcome.phase.label());
    let _ = writeln!(text, "  completed          {}", outcome.completed);
    let _ = writeln!(text, "  backup             {}", outcome.backup.path);
    let _ = writeln!(
        text,
        "  backup size        {}",
        format_bytes(outcome.backup.bytes)
    );
    let _ = writeln!(text, "  deleted rows");
    for (table, count) in &outcome.deleted_rows {
        let _ = writeln!(text, "    {table:<24} {count}");
    }
    let _ = writeln!(
        text,
        "  database           {} -> {} (reduction {})",
        format_bytes(outcome.database_bytes_before),
        format_bytes(outcome.database_bytes_after),
        format_bytes(outcome.database_reduction_bytes)
    );
    let _ = writeln!(
        text,
        "  wal                {} -> {}",
        format_bytes(outcome.wal_bytes_before),
        format_bytes(outcome.wal_bytes_after)
    );
    let _ = writeln!(
        text,
        "  free space         {} -> {} (delta {})",
        format_bytes(outcome.free_bytes_before),
        format_bytes(outcome.free_bytes_after),
        if outcome.free_space_delta_bytes >= 0 {
            format!(
                "+{}",
                format_bytes(u64::try_from(outcome.free_space_delta_bytes).unwrap_or(0))
            )
        } else {
            format!(
                "-{}",
                format_bytes(outcome.free_space_delta_bytes.unsigned_abs())
            )
        }
    );
    let _ = writeln!(
        text,
        "  checkpoint         busy {}, frames {}",
        outcome.checkpoint_busy, outcome.checkpointed_frames
    );
    let _ = writeln!(
        text,
        "  integrity          {} (foreign-key violations {})",
        outcome.integrity_after, outcome.foreign_key_violations_after
    );
    let _ = writeln!(text, "  vacuum             {}", outcome.vacuumed);
    let _ = writeln!(text, "  note               {}", outcome.note);
    text
}

/// Format operation/recovery status.
#[must_use]
pub fn format_status(statuses: &[OperationStatus]) -> String {
    let mut text = String::new();
    let _ = writeln!(text, "CleanForge SQLite status");
    if statuses.is_empty() {
        let _ = writeln!(text, "  no recorded SQLite operations");
        return text;
    }
    for status in statuses {
        let _ = writeln!(text, "  operation          {}", status.operation_id);
        let _ = writeln!(text, "    phase            {}", status.phase.label());
        let _ = writeln!(text, "    recovery         {:?}", status.recovery);
        let _ = writeln!(text, "    database exists  {}", status.database_exists);
        if let Some(integrity) = &status.database_integrity {
            let _ = writeln!(text, "    integrity        {integrity}");
        }
        if let Some(remaining) = status.selected_sessions_remaining {
            let _ = writeln!(text, "    sessions left    {remaining}");
        }
        if let Some(backup) = &status.backup {
            let _ = writeln!(
                text,
                "    backup           {} ({})",
                backup.path,
                if backup.is_valid() {
                    "verified"
                } else {
                    "invalid/unverified"
                }
            );
        }
        if let Some(message) = &status.message {
            let _ = writeln!(text, "    detail           {message}");
        }
    }
    let _ = writeln!(text);
    let _ = writeln!(
        text,
        "Recovery reporting is read-only. CleanForge never restores or overwrites a database automatically."
    );
    text
}
