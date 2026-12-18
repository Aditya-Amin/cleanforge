//! Reporting for plans, execution, quarantine, restore, recovery and history.
//!
//! DTOs are explicit and versioned by the command envelope. Internal identity
//! fields stay out of the JSON contract.

use std::fmt::Write as _;

use serde::Serialize;

use crate::executor::{ExecutionReport, OperationStatus};
use crate::metadata::{History, HistoryEntry};
use crate::plan::{PlanBuild, PlanRecord};
use crate::quarantine::manifest::{Manifest, OperationRecord, OperationState};
use crate::quarantine::{RecoveryReport, RestoreOutcome};
use crate::report::format_bytes;
use crate::time::format_rfc3339_millis;

/// One planned candidate.
#[derive(Debug, Clone, Serialize)]
pub struct PlannedCandidateJson {
    /// Candidate id.
    pub candidate_id: String,
    /// Absolute path.
    pub path: String,
    /// Category identifier.
    pub category: String,
    /// Application identifier, when the source adapter is application-specific.
    pub application: Option<String>,
    /// Apparent bytes from discovery.
    pub apparent_bytes: u64,
    /// Allocated bytes from discovery.
    pub allocated_bytes: Option<u64>,
}

/// One excluded candidate.
#[derive(Debug, Clone, Serialize)]
pub struct ExcludedCandidateJson {
    /// Candidate id.
    pub candidate_id: String,
    /// Path.
    pub path: String,
    /// Stable reason.
    pub reason: &'static str,
    /// Human-readable detail.
    pub detail: String,
}

/// Plan document.
#[derive(Debug, Clone, Serialize)]
pub struct PlanJson {
    /// Plan id, when a plan was produced.
    pub plan_id: Option<String>,
    /// Creation timestamp.
    pub created_at: Option<String>,
    /// Expiry timestamp.
    pub expires_at: Option<String>,
    /// Discovery root.
    pub root: Option<String>,
    /// Whether the plan was persisted.
    pub persisted: bool,
    /// Planned candidates.
    pub candidates: Vec<PlannedCandidateJson>,
    /// Conservative reclaimable apparent bytes (shared data excluded).
    pub estimated_apparent_bytes: u64,
    /// Estimated allocated bytes (primary; shared data excluded).
    pub estimated_allocated_bytes: Option<u64>,
    /// Primary estimate: allocated when available, else apparent.
    pub estimated_primary_bytes: u64,
    /// Apparent bytes of shared hard-link data excluded from the estimate.
    pub estimated_shared_apparent_bytes: u64,
    /// Allocated bytes of shared data, when all were reported.
    pub estimated_shared_allocated_bytes: Option<u64>,
    /// `allocated` or `apparent`.
    pub size_basis: &'static str,
    /// Rejected candidates.
    pub excluded: Vec<ExcludedCandidateJson>,
    /// Selected ids that did not exist.
    pub unknown: Vec<String>,
}

/// One execution outcome.
#[derive(Debug, Clone, Serialize)]
pub struct OperationOutcomeJson {
    /// Candidate id.
    pub candidate_id: String,
    /// Original path.
    pub path: String,
    /// `quarantined`, `skipped`, `failed` or `recovery_required`.
    pub status: &'static str,
    /// Operation id, when one was created.
    pub operation_id: Option<String>,
    /// Measured apparent bytes.
    pub apparent_bytes: Option<u64>,
    /// Measured allocated bytes.
    pub allocated_bytes: Option<u64>,
    /// Reason for a skip or failure.
    pub reason: Option<String>,
}

/// Execution document.
#[derive(Debug, Clone, Serialize)]
pub struct ExecutionJson {
    /// Plan executed.
    pub plan_id: String,
    /// Whether every candidate was quarantined.
    pub ok: bool,
    /// Successful operations.
    pub quarantined: u64,
    /// Skipped operations.
    pub skipped: u64,
    /// Failed or recovery-required operations.
    pub failed: u64,
    /// Apparent bytes moved into quarantine (not recovered).
    pub quarantined_apparent_bytes: u64,
    /// Allocated bytes moved into quarantine.
    pub quarantined_allocated_bytes: Option<u64>,
    /// Primary quarantined size: allocated when available, else apparent.
    pub quarantined_primary_bytes: u64,
    /// `allocated` or `apparent`.
    pub size_basis: &'static str,
    /// Start timestamp.
    pub started_at: String,
    /// Finish timestamp.
    pub finished_at: String,
    /// Duration in milliseconds.
    pub duration_ms: u64,
    /// Per-candidate outcomes.
    pub operations: Vec<OperationOutcomeJson>,
}

/// One quarantine operation.
#[derive(Debug, Clone, Serialize)]
pub struct QuarantineOperationJson {
    /// Operation id.
    pub operation_id: String,
    /// Candidate id.
    pub candidate_id: String,
    /// Plan id.
    pub plan_id: Option<String>,
    /// Original path.
    pub original_path: String,
    /// Payload path.
    pub payload_path: String,
    /// Object kind.
    pub source_kind: &'static str,
    /// Expected bytes.
    pub expected_bytes: u64,
    /// Measured apparent bytes.
    pub actual_bytes: Option<u64>,
    /// Measured allocated bytes, when available.
    pub actual_allocated_bytes: Option<u64>,
    /// Primary measured size: allocated when available, else apparent.
    pub primary_bytes: u64,
    /// `allocated` or `apparent`.
    pub size_basis: &'static str,
    /// Measured files.
    pub actual_files: Option<u64>,
    /// Measured directories.
    pub actual_directories: Option<u64>,
    /// Creation timestamp.
    pub created_at: String,
    /// Last update timestamp.
    pub updated_at: String,
    /// State.
    pub state: &'static str,
    /// Detail.
    pub message: Option<String>,
}

/// Quarantine list document.
#[derive(Debug, Clone, Serialize)]
pub struct QuarantineListJson {
    /// Manifest schema version.
    pub schema_version: u32,
    /// Operations.
    pub operations: Vec<QuarantineOperationJson>,
}

/// Restore document.
#[derive(Debug, Clone, Serialize)]
pub struct RestoreJson {
    /// Operation restored.
    pub operation_id: String,
    /// Restored path.
    pub restored_path: String,
    /// Recorded payload apparent bytes.
    pub apparent_bytes: Option<u64>,
    /// Recorded payload allocated bytes, when available.
    pub allocated_bytes: Option<u64>,
}

/// One reconciliation.
#[derive(Debug, Clone, Serialize)]
pub struct ReconciledJson {
    /// Operation id.
    pub operation_id: String,
    /// Previous state.
    pub from: &'static str,
    /// New state.
    pub to: &'static str,
    /// Explanation.
    pub message: Option<String>,
}

/// One unresolved operation.
#[derive(Debug, Clone, Serialize)]
pub struct UnresolvedJson {
    /// Operation id.
    pub operation_id: String,
    /// Current state.
    pub state: &'static str,
    /// Explanation.
    pub reason: String,
    /// What inspection established with certainty.
    pub known: String,
    /// What remains uncertain.
    pub unknown: String,
    /// Whether payload bytes may still exist and be recoverable by hand.
    pub potentially_recoverable: bool,
    /// Whether explicit snapshot-bound reconciliation is available.
    pub explicit_reconciliation_available: bool,
    /// Fingerprint of the immutable operation snapshot at inspection time.
    pub snapshot_fingerprint: String,
}

/// Recovery document.
#[derive(Debug, Clone, Serialize)]
pub struct RecoveryJson {
    /// Whether anything changed.
    pub changed: bool,
    /// Reconciled records.
    pub reconciled: Vec<ReconciledJson>,
    /// Records needing inspection.
    pub unresolved: Vec<UnresolvedJson>,
    /// Payload directories without a record.
    pub orphans: Vec<String>,
    /// Purge records explicitly finalized after verified absence.
    pub purged: Vec<String>,
}

/// History document.
#[derive(Debug, Clone, Serialize)]
pub struct HistoryJson {
    /// Entries, newest last.
    pub entries: Vec<HistoryEntryJson>,
}

/// One history entry.
#[derive(Debug, Clone, Serialize)]
pub struct HistoryEntryJson {
    /// Operation or plan id.
    pub id: String,
    /// Timestamp.
    pub at: String,
    /// Source.
    pub source: String,
    /// Items.
    pub items: u32,
    /// Apparent bytes deleted (reported separately from quarantine bytes).
    pub bytes_deleted: u64,
    /// Apparent bytes quarantined (secondary/older records).
    pub bytes_quarantined: u64,
    /// Allocated bytes quarantined, when measured.
    pub bytes_quarantined_allocated: Option<u64>,
    /// Measured free-space gain (zero for quarantine moves).
    pub bytes_recovered: u64,
    /// Failures.
    pub failures: u32,
    /// Restores.
    pub restores: u32,
}

impl PlanJson {
    /// Build from a plan attempt.
    #[must_use]
    pub fn from_build(build: &PlanBuild, persisted: bool) -> Self {
        let plan = build.plan.as_ref();
        Self {
            plan_id: plan.map(|plan| plan.plan_id.clone()),
            created_at: plan.map(|plan| format_rfc3339_millis(plan.created_at_unix_ms)),
            expires_at: plan.map(|plan| format_rfc3339_millis(plan.expires_at_unix_ms)),
            root: plan.map(|plan| plan.root.clone()),
            persisted: persisted && plan.is_some(),
            candidates: plan.map_or_else(Vec::new, |plan| {
                plan.candidates
                    .iter()
                    .map(|candidate| PlannedCandidateJson {
                        candidate_id: candidate.candidate_id.clone(),
                        path: candidate.path.clone(),
                        category: candidate.category.clone(),
                        application: candidate.application.clone(),
                        apparent_bytes: candidate.apparent_size,
                        allocated_bytes: candidate.allocated_size,
                    })
                    .collect()
            }),
            estimated_apparent_bytes: plan.map_or(0, |plan| plan.estimated_apparent_bytes),
            estimated_allocated_bytes: plan.and_then(|plan| plan.estimated_allocated_bytes),
            estimated_primary_bytes: plan.map_or(0, |plan| {
                crate::core::scan::primary_bytes(
                    plan.estimated_apparent_bytes,
                    plan.estimated_allocated_bytes,
                )
            }),
            estimated_shared_apparent_bytes: plan.map_or(0, |plan| {
                plan.candidates.iter().fold(0_u64, |total, candidate| {
                    total.saturating_add(candidate.shared_apparent_size)
                })
            }),
            estimated_shared_allocated_bytes: plan.and_then(|plan| {
                plan.candidates.iter().try_fold(0_u64, |total, candidate| {
                    candidate
                        .shared_allocated_size
                        .and_then(|size| total.checked_add(size))
                })
            }),
            size_basis: plan.map_or("apparent", |plan| {
                crate::core::scan::size_basis(plan.estimated_allocated_bytes)
            }),
            excluded: build
                .excluded
                .iter()
                .map(|excluded| ExcludedCandidateJson {
                    candidate_id: excluded.candidate_id.clone(),
                    path: excluded.path.display().to_string(),
                    reason: excluded.reason.as_str(),
                    detail: excluded.reason.detail(),
                })
                .collect(),
            unknown: build.unknown.clone(),
        }
    }
}

/// Build the execution DTO.
#[must_use]
pub fn execution_json(report: &ExecutionReport) -> ExecutionJson {
    let quarantined = report.quarantined() as u64;
    let failed = u64::from(report.failed);
    let skipped = u64::try_from(
        report
            .operations
            .iter()
            .filter(|outcome| matches!(outcome.status, OperationStatus::Skipped { .. }))
            .count(),
    )
    .unwrap_or(u64::MAX);

    ExecutionJson {
        plan_id: report.plan_id.clone(),
        ok: report.is_complete_success(),
        quarantined,
        skipped,
        failed,
        quarantined_apparent_bytes: report.quarantined_apparent_bytes,
        quarantined_allocated_bytes: report.quarantined_allocated_bytes,
        quarantined_primary_bytes: crate::core::scan::primary_bytes(
            report.quarantined_apparent_bytes,
            report.quarantined_allocated_bytes,
        ),
        size_basis: crate::core::scan::size_basis(report.quarantined_allocated_bytes),
        started_at: format_rfc3339_millis(report.started_unix_ms),
        finished_at: format_rfc3339_millis(report.finished_unix_ms),
        duration_ms: report.duration_ms,
        operations: report
            .operations
            .iter()
            .map(|outcome| match &outcome.status {
                OperationStatus::Quarantined {
                    operation_id,
                    apparent_bytes,
                    allocated_bytes,
                    ..
                } => OperationOutcomeJson {
                    candidate_id: outcome.candidate_id.clone(),
                    path: outcome.path.display().to_string(),
                    status: "quarantined",
                    operation_id: Some(operation_id.clone()),
                    apparent_bytes: *apparent_bytes,
                    allocated_bytes: *allocated_bytes,
                    reason: None,
                },
                OperationStatus::Skipped { reason } => OperationOutcomeJson {
                    candidate_id: outcome.candidate_id.clone(),
                    path: outcome.path.display().to_string(),
                    status: "skipped",
                    operation_id: None,
                    apparent_bytes: None,
                    allocated_bytes: None,
                    reason: Some(reason.clone()),
                },
                OperationStatus::Failed { reason } => OperationOutcomeJson {
                    candidate_id: outcome.candidate_id.clone(),
                    path: outcome.path.display().to_string(),
                    status: "failed",
                    operation_id: None,
                    apparent_bytes: None,
                    allocated_bytes: None,
                    reason: Some(reason.clone()),
                },
                OperationStatus::RecoveryRequired {
                    operation_id,
                    reason,
                } => OperationOutcomeJson {
                    candidate_id: outcome.candidate_id.clone(),
                    path: outcome.path.display().to_string(),
                    status: "recovery_required",
                    operation_id: Some(operation_id.clone()),
                    apparent_bytes: None,
                    allocated_bytes: None,
                    reason: Some(reason.clone()),
                },
            })
            .collect(),
    }
}

/// Build the quarantine list DTO.
#[must_use]
pub fn quarantine_json(manifest: &Manifest) -> QuarantineListJson {
    QuarantineListJson {
        schema_version: manifest.schema_version,
        operations: manifest.operations.iter().map(operation_json).collect(),
    }
}

/// Build one operation DTO.
#[must_use]
pub fn operation_json(operation: &OperationRecord) -> QuarantineOperationJson {
    QuarantineOperationJson {
        operation_id: operation.operation_id.clone(),
        candidate_id: operation.candidate_id.clone(),
        plan_id: operation.plan_id.clone(),
        original_path: operation.original_path.display().to_string(),
        payload_path: operation.payload_path.display().to_string(),
        source_kind: operation.source_kind.as_str(),
        expected_bytes: operation.expected_bytes,
        actual_bytes: operation.actual_bytes,
        actual_allocated_bytes: operation.actual_allocated_bytes,
        primary_bytes: crate::core::scan::primary_bytes(
            operation.actual_bytes.unwrap_or(operation.expected_bytes),
            operation.actual_allocated_bytes,
        ),
        size_basis: crate::core::scan::size_basis(operation.actual_allocated_bytes),
        actual_files: operation.actual_files,
        actual_directories: operation.actual_directories,
        created_at: format_rfc3339_millis(operation.created_at_unix_ms),
        updated_at: format_rfc3339_millis(operation.updated_at_unix_ms),
        state: operation.state.as_str(),
        message: operation.message.clone(),
    }
}

/// Build the restore DTO.
#[must_use]
pub fn restore_json(outcome: &RestoreOutcome) -> RestoreJson {
    RestoreJson {
        operation_id: outcome.operation_id.clone(),
        restored_path: outcome.restored_path.display().to_string(),
        apparent_bytes: outcome.apparent_bytes,
        allocated_bytes: outcome.allocated_bytes,
    }
}

/// Build the recovery DTO.
#[must_use]
pub fn recovery_json(report: &RecoveryReport) -> RecoveryJson {
    RecoveryJson {
        changed: report.changed,
        reconciled: report
            .reconciled
            .iter()
            .map(|entry| ReconciledJson {
                operation_id: entry.operation_id.clone(),
                from: entry.from.as_str(),
                to: entry.to.as_str(),
                message: entry.message.clone(),
            })
            .collect(),
        unresolved: report
            .unresolved
            .iter()
            .map(|entry| UnresolvedJson {
                operation_id: entry.operation_id.clone(),
                state: entry.state.as_str(),
                reason: entry.reason.clone(),
                known: entry.known.clone(),
                unknown: entry.unknown.clone(),
                potentially_recoverable: entry.potentially_recoverable,
                explicit_reconciliation_available: entry.explicit_reconciliation_available,
                snapshot_fingerprint: entry.snapshot_fingerprint.clone(),
            })
            .collect(),
        orphans: report
            .orphans
            .iter()
            .map(|path| path.display().to_string())
            .collect(),
        purged: report.purged.clone(),
    }
}

/// Build the history DTO.
#[must_use]
pub fn history_json(history: &History) -> HistoryJson {
    HistoryJson {
        entries: history.entries().map(history_entry_json).collect(),
    }
}

fn history_entry_json(entry: &HistoryEntry) -> HistoryEntryJson {
    HistoryEntryJson {
        id: entry.id.clone(),
        at: format_rfc3339_millis(entry.at_unix_ms),
        source: entry.source.clone(),
        items: entry.items,
        bytes_deleted: entry.bytes_deleted,
        bytes_quarantined: entry.bytes_quarantined,
        bytes_quarantined_allocated: entry.bytes_quarantined_allocated,
        bytes_recovered: entry.bytes_recovered,
        failures: entry.failures,
        restores: entry.restores,
    }
}

/// Render a plan for humans.
#[must_use]
pub fn format_plan(
    build: &PlanBuild,
    persisted: bool,
    quarantine_root: &std::path::Path,
) -> String {
    let mut text = String::new();
    let _ = writeln!(text, "CleanForge plan");

    match &build.plan {
        Some(plan) => {
            let _ = writeln!(text, "  plan id            {}", plan.plan_id);
            let _ = writeln!(text, "  candidates         {}", plan.candidates.len());
            let _ = writeln!(
                text,
                "  estimated size     {} {} (reclaimable; shared data excluded)",
                format_bytes(crate::core::scan::primary_bytes(
                    plan.estimated_apparent_bytes,
                    plan.estimated_allocated_bytes,
                )),
                crate::core::scan::size_basis(plan.estimated_allocated_bytes)
            );
            let _ = writeln!(
                text,
                "  apparent estimate  {} (secondary)",
                format_bytes(plan.estimated_apparent_bytes)
            );
            let shared_apparent = plan.candidates.iter().fold(0_u64, |total, candidate| {
                total.saturating_add(candidate.shared_apparent_size)
            });
            if shared_apparent > 0 {
                let _ = writeln!(
                    text,
                    "  shared data        {} apparent (may not free space; excluded)",
                    format_bytes(shared_apparent)
                );
            }
            let _ = writeln!(text, "  quarantine         {}", quarantine_root.display());
            let _ = writeln!(
                text,
                "  expires            {}",
                format_rfc3339_millis(plan.expires_at_unix_ms)
            );
            let _ = writeln!(
                text,
                "  persisted          {}",
                if persisted { "yes" } else { "no" }
            );
            let _ = writeln!(text);
            let _ = writeln!(text, "Candidates");
            let _ = writeln!(
                text,
                "  {:>10}  {:<12} {:<12} path",
                "size", "category", "app"
            );
            for candidate in &plan.candidates {
                let _ = writeln!(
                    text,
                    "  {:>10}  {:<12} {:<12} {}",
                    format_bytes(candidate.primary_size()),
                    candidate.category,
                    candidate.application.as_deref().unwrap_or("-"),
                    candidate.path
                );
            }
        }
        None => {
            let _ = writeln!(text, "  no candidate can be planned");
        }
    }

    if !build.excluded.is_empty() {
        let _ = writeln!(text);
        let _ = writeln!(text, "Excluded");
        for excluded in &build.excluded {
            let _ = writeln!(
                text,
                "  [{}] {}: {}",
                excluded.reason.as_str(),
                excluded.path.display(),
                excluded.reason.detail()
            );
        }
    }
    if !build.unknown.is_empty() {
        let _ = writeln!(text);
        let _ = writeln!(text, "Unknown candidate ids: {}", build.unknown.join(", "));
    }

    let _ = writeln!(text);
    let _ = writeln!(
        text,
        "Planning is read-only. Execution requires explicit approval and moves\\n\\
         payloads into quarantine; quarantined data still occupies disk space."
    );
    text
}

/// Render an execution report for humans.
#[must_use]
pub fn format_execution(report: &ExecutionReport) -> String {
    let mut text = String::new();
    let _ = writeln!(text, "CleanForge execute");
    let _ = writeln!(text, "  plan               {}", report.plan_id);
    let _ = writeln!(
        text,
        "  quarantined        {} ({} {} on disk, {} apparent secondary)",
        report.quarantined(),
        format_bytes(crate::core::scan::primary_bytes(
            report.quarantined_apparent_bytes,
            report.quarantined_allocated_bytes,
        )),
        crate::core::scan::size_basis(report.quarantined_allocated_bytes),
        format_bytes(report.quarantined_apparent_bytes)
    );
    let _ = writeln!(text, "  failed             {}", report.failed);
    let _ = writeln!(text, "  duration           {} ms", report.duration_ms);
    let _ = writeln!(text);
    let _ = writeln!(text, "Operations");

    for outcome in &report.operations {
        match &outcome.status {
            OperationStatus::Quarantined { operation_id, .. } => {
                let _ = writeln!(
                    text,
                    "  quarantined  {}  {}",
                    operation_id,
                    outcome.path.display()
                );
            }
            OperationStatus::Skipped { reason } => {
                let _ = writeln!(
                    text,
                    "  skipped      {}  ({reason})",
                    outcome.path.display()
                );
            }
            OperationStatus::Failed { reason } => {
                let _ = writeln!(
                    text,
                    "  FAILED       {}  ({reason})",
                    outcome.path.display()
                );
            }
            OperationStatus::RecoveryRequired {
                operation_id,
                reason,
            } => {
                let _ = writeln!(
                    text,
                    "  RECOVERY     {operation_id}  {}  ({reason})",
                    outcome.path.display()
                );
            }
        }
    }

    let _ = writeln!(text);
    let _ = writeln!(
        text,
        "Quarantined data still occupies disk space. This is not recovered space."
    );
    let _ = writeln!(text, "Restore with: cleanforge restore <operation_id>");
    text
}

/// Render the quarantine list for humans.
#[must_use]
pub fn format_quarantine_list(manifest: &Manifest) -> String {
    let mut text = String::new();
    let _ = writeln!(text, "CleanForge quarantine");
    if manifest.operations.is_empty() {
        let _ = writeln!(text, "  (empty)");
        return text;
    }
    let _ = writeln!(
        text,
        "  {:<24} {:<18} {:>10}  original path",
        "operation", "state", "size"
    );
    for operation in &manifest.operations {
        let _ = writeln!(
            text,
            "  {:<24} {:<18} {:>10}  {}",
            operation.operation_id,
            operation.state.as_str(),
            format_bytes(crate::core::scan::primary_bytes(
                operation.actual_bytes.unwrap_or(operation.expected_bytes),
                operation.actual_allocated_bytes,
            )),
            operation.original_path.display()
        );
    }
    text
}

/// Render one operation for humans.
#[must_use]
pub fn format_quarantine_operation(operation: &OperationRecord) -> String {
    let mut text = String::new();
    let _ = writeln!(text, "CleanForge quarantine inspect");
    let _ = writeln!(text, "  operation          {}", operation.operation_id);
    let _ = writeln!(text, "  state              {}", operation.state.as_str());
    let _ = writeln!(text, "  candidate          {}", operation.candidate_id);
    let _ = writeln!(
        text,
        "  plan               {}",
        operation.plan_id.as_deref().unwrap_or("-")
    );
    let _ = writeln!(
        text,
        "  original           {}",
        operation.original_path.display()
    );
    let _ = writeln!(
        text,
        "  payload            {}",
        operation.payload_path.display()
    );
    let _ = writeln!(
        text,
        "  kind               {}",
        operation.source_kind.as_str()
    );
    let _ = writeln!(
        text,
        "  expected           {}",
        format_bytes(operation.expected_bytes)
    );
    let _ = writeln!(
        text,
        "  measured           {} {}",
        format_bytes(crate::core::scan::primary_bytes(
            operation.actual_bytes.unwrap_or(operation.expected_bytes),
            operation.actual_allocated_bytes,
        )),
        crate::core::scan::size_basis(operation.actual_allocated_bytes)
    );
    if let Some(apparent) = operation.actual_bytes {
        let _ = writeln!(text, "  apparent           {}", format_bytes(apparent));
    }
    let _ = writeln!(
        text,
        "  contents           {} files / {} directories",
        operation.actual_files.unwrap_or(0),
        operation.actual_directories.unwrap_or(0)
    );
    let _ = writeln!(
        text,
        "  created            {}",
        format_rfc3339_millis(operation.created_at_unix_ms)
    );
    let _ = writeln!(
        text,
        "  updated            {}",
        format_rfc3339_millis(operation.updated_at_unix_ms)
    );
    if let Some(message) = &operation.message {
        let _ = writeln!(text, "  message            {message}");
    }
    text
}

/// Render a restore result for humans.
#[must_use]
pub fn format_restore(outcome: &RestoreOutcome) -> String {
    let mut text = String::new();
    let _ = writeln!(text, "CleanForge restore");
    let _ = writeln!(text, "  operation          {}", outcome.operation_id);
    let _ = writeln!(
        text,
        "  restored to        {}",
        outcome.restored_path.display()
    );
    let _ = writeln!(
        text,
        "  size               {} {}",
        format_bytes(crate::core::scan::primary_bytes(
            outcome.apparent_bytes.unwrap_or(0),
            outcome.allocated_bytes,
        )),
        crate::core::scan::size_basis(outcome.allocated_bytes)
    );
    if let Some(bytes) = outcome.apparent_bytes {
        let _ = writeln!(text, "  apparent size      {}", format_bytes(bytes));
    }
    text
}

/// Render a recovery report for humans.
#[must_use]
pub fn format_recovery(report: &RecoveryReport) -> String {
    let mut text = String::new();
    let _ = writeln!(text, "CleanForge recover (inspection is read-only)");
    let _ = writeln!(text, "  reconciled         {}", report.reconciled.len());
    for entry in &report.reconciled {
        let _ = writeln!(
            text,
            "  {}  {} -> {}",
            entry.operation_id,
            entry.from.as_str(),
            entry.to.as_str()
        );
    }
    if !report.purged.is_empty() {
        let _ = writeln!(text);
        let _ = writeln!(text, "Explicitly finalized purge records");
        for id in &report.purged {
            let _ = writeln!(text, "  {id}");
        }
    }
    if !report.unresolved.is_empty() {
        let _ = writeln!(text);
        let _ = writeln!(text, "Needs inspection (nothing changed automatically)");
        for entry in &report.unresolved {
            let _ = writeln!(
                text,
                "  {}  [{}] {}",
                entry.operation_id,
                entry.state.as_str(),
                entry.reason
            );
            let _ = writeln!(text, "    known: {}", entry.known);
            let _ = writeln!(text, "    unknown: {}", entry.unknown);
            let _ = writeln!(
                text,
                "    potentially recoverable: {}",
                if entry.potentially_recoverable {
                    "yes (stored bytes may remain)"
                } else {
                    "no (verified absent)"
                }
            );
            if entry.explicit_reconciliation_available {
                let _ = writeln!(
                    text,
                    "    explicit reconciliation: cleanforge recover --approve {} --snapshot {}",
                    entry.operation_id, entry.snapshot_fingerprint
                );
            } else {
                let _ = writeln!(
                    text,
                    "    explicit reconciliation: not available; manual inspection required"
                );
            }
            let _ = writeln!(text, "    snapshot: {}", entry.snapshot_fingerprint);
        }
    }
    if !report.orphans.is_empty() {
        let _ = writeln!(text);
        let _ = writeln!(text, "Orphan payload directories (never deleted)");
        for path in &report.orphans {
            let _ = writeln!(text, "  {}", path.display());
        }
    }
    text
}

/// Render history for humans.
#[must_use]
pub fn format_history(history: &History) -> String {
    let mut text = String::new();
    let _ = writeln!(text, "CleanForge history");
    if history.is_empty() {
        let _ = writeln!(text, "  (empty)");
        return text;
    }
    let _ = writeln!(
        text,
        "  {:<24} {:<12} {:>5} {:>12}  quarantined note",
        "id", "source", "items", "quarantined"
    );
    for entry in history.entries() {
        let _ = writeln!(
            text,
            "  {:<24} {:<12} {:>5} {:>12}  recovered={}",
            entry.id,
            entry.source,
            entry.items,
            format_bytes(
                entry
                    .bytes_quarantined_allocated
                    .unwrap_or(entry.bytes_quarantined)
            ),
            format_bytes(entry.bytes_recovered)
        );
    }
    let _ = writeln!(text);
    let _ = writeln!(
        text,
        "Quarantined bytes are not recovered bytes; recovered is only a measured free-space gain."
    );
    text
}

/// Neutral state label used by tests.
#[must_use]
pub fn state_label(state: OperationState) -> &'static str {
    state.as_str()
}

/// Access the plan record for callers that need it.
#[must_use]
pub fn plan_record(build: &PlanBuild) -> Option<&PlanRecord> {
    build.plan.as_ref()
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use super::{
        format_execution, format_history, format_plan, history_json, quarantine_json,
        recovery_json, restore_json,
    };
    use crate::core::candidate::{
        Candidate, CandidateCategory, CandidateConfidence, CandidateDraft, CandidateRisk,
        CandidateSource, CleanupEligibility, Evidence, EvidenceKind,
    };
    use crate::executor::ExecutionReport;
    use crate::metadata::History;
    use crate::plan::{PlanBuild, PlanRecord};
    use crate::quarantine::manifest::{Manifest, OperationState, SourceKind};
    use crate::quarantine::{RecoveryReport, RestoreOutcome};

    fn plan() -> PlanRecord {
        PlanRecord {
            plan_id: "plan-1".to_owned(),
            created_at_unix_ms: 0,
            expires_at_unix_ms: 86_400_000,
            root: "/home/dev".to_owned(),
            candidates: Vec::new(),
            estimated_apparent_bytes: 100,
            estimated_allocated_bytes: Some(100),
            warnings: Vec::new(),
            executed_at_unix_ms: None,
        }
    }

    #[test]
    fn plan_json_reflects_the_build() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("cache");
        std::fs::create_dir(&path).expect("mkdir");
        std::fs::write(path.join("content"), vec![b'x'; 10]).expect("write");
        let candidate = Candidate::build(CandidateDraft {
            path: path.clone(),
            category: CandidateCategory::NpmCache,
            source: CandidateSource::NpmCache,
            apparent_size: 10,
            allocated_size: Some(10),
            file_count: Some(1),
            directory_count: Some(0),
            description: "x".to_owned(),
            evidence: vec![Evidence::new(EvidenceKind::Structure, "x")],
            risk: CandidateRisk::Low,
            confidence: CandidateConfidence::High,
            eligibility: CleanupEligibility::PlanningEligible,
        })
        .expect("candidate");

        let build = crate::plan::build_plan(
            dir.path(),
            &dir.path().join("data"),
            crate::platform::current().as_ref(),
            &crate::core::scan::NoopSink,
            &[candidate],
            None,
            0,
            "plan-1".to_owned(),
        )
        .expect("build");
        let json = super::PlanJson::from_build(&build, true);
        assert_eq!(json.plan_id.as_deref(), Some("plan-1"));
        assert_eq!(json.candidates.len(), 1);
        assert!(json.persisted);
    }

    #[test]
    fn execution_json_counts_outcomes() {
        use crate::executor::{OperationOutcome, OperationStatus};
        let report = ExecutionReport {
            plan_id: "plan-1".to_owned(),
            operations: vec![
                OperationOutcome {
                    candidate_id: "cf-1".to_owned(),
                    path: PathBuf::from("/a"),
                    status: OperationStatus::Quarantined {
                        operation_id: "op-1".to_owned(),
                        apparent_bytes: Some(10),
                        allocated_bytes: Some(10),
                        expected_bytes: 10,
                    },
                    detail: crate::executor::OperationDetail::default(),
                },
                OperationOutcome {
                    candidate_id: "cf-2".to_owned(),
                    path: PathBuf::from("/b"),
                    status: OperationStatus::Skipped {
                        reason: "changed".to_owned(),
                    },
                    detail: crate::executor::OperationDetail::default(),
                },
            ],
            quarantined_apparent_bytes: 10,
            quarantined_allocated_bytes: Some(10),
            failed: 0,
            started_unix_ms: 0,
            finished_unix_ms: 5,
            duration_ms: 5,
        };
        let json = super::execution_json(&report);
        assert_eq!(json.quarantined, 1);
        assert_eq!(json.skipped, 1);
        assert_eq!(json.failed, 0);
        assert!(!json.ok);
        assert!(format_execution(&report).contains("still occupies disk space"));
    }

    #[test]
    fn quarantine_json_serializes_states() {
        let manifest = Manifest::default();
        let json = quarantine_json(&manifest);
        assert_eq!(json.schema_version, 1);
        assert!(json.operations.is_empty());
    }

    #[test]
    fn restore_and_recovery_json_are_stable() {
        let restore = RestoreOutcome {
            operation_id: "op-1".to_owned(),
            restored_path: PathBuf::from("/a"),
            apparent_bytes: Some(5),
            allocated_bytes: None,
        };
        assert_eq!(restore_json(&restore).operation_id, "op-1");

        let recovery = RecoveryReport {
            changed: true,
            reconciled: Vec::new(),
            unresolved: Vec::new(),
            orphans: vec![PathBuf::from("/orphan")],
            purged: Vec::new(),
        };
        assert_eq!(recovery_json(&recovery).orphans.len(), 1);
    }

    #[test]
    fn history_json_and_text_are_stable() {
        let history = History::default();
        assert!(format_history(&history).contains("empty"));
        assert!(history_json(&history).entries.is_empty());
    }

    #[test]
    fn plan_text_names_exclusions() {
        let build = PlanBuild::default();
        let text = format_plan(&build, false, Path::new("/data/quarantine/payloads"));
        assert!(text.contains("no candidate can be planned"));
    }

    #[test]
    fn operation_state_labels_are_exposed() {
        assert_eq!(
            super::state_label(OperationState::Quarantined),
            "quarantined"
        );
        assert_eq!(SourceKind::File.as_str(), "file");
    }

    #[test]
    fn plan_record_helper_returns_the_plan() {
        let build = PlanBuild {
            plan: Some(plan()),
            ..PlanBuild::default()
        };
        assert_eq!(super::plan_record(&build).expect("plan").plan_id, "plan-1");
    }
}
