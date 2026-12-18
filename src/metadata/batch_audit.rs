//! Bounded per-batch mutation audit ledger (`batch-audit.jsonl`).
//!
//! Records requested/approved/accepted/rejected operation ids, before/after
//! snapshots, deletion results and batch outcome. It is supplementary
//! evidence; the manifest remains authoritative and is never rewritten from
//! this log.

use std::path::Path;

use serde::{Deserialize, Serialize};

use super::storage;
use super::{MetadataError, limits::HISTORY_MAX};

/// One rejected operation id and reason.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditRejected {
    pub operation_id: String,
    pub reason: String,
}

/// Before/after snapshot of one operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditState {
    pub operation_id: String,
    pub state: Option<String>,
    pub snapshot_fingerprint: Option<String>,
}

/// Per-operation deletion result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditDeletion {
    pub operation_id: String,
    pub outcome: String,
    pub apparent_deleted_bytes: u64,
    pub allocated_deleted_bytes: Option<u64>,
    pub reason: Option<String>,
}

/// One batch mutation audit entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BatchAuditEntry {
    pub batch_id: String,
    pub session_id: String,
    pub process_id: u32,
    pub approval_fingerprint: Option<String>,
    pub requested_operation_ids: Vec<String>,
    pub approved_operation_ids: Vec<String>,
    pub accepted_operation_ids: Vec<String>,
    pub rejected: Vec<AuditRejected>,
    pub before: Vec<AuditState>,
    pub after: Vec<AuditState>,
    pub deletions: Vec<AuditDeletion>,
    pub failure_recovery: Vec<String>,
    pub status: String,
    pub started_at_unix_ms: u64,
    pub finished_at_unix_ms: u64,
}

/// One reservation lifecycle audit event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReservationAuditEntry {
    pub event: String,
    pub reservation_id: Option<String>,
    pub batch_id: Option<String>,
    pub session_id: String,
    pub process_id: u32,
    pub operation_ids: Vec<String>,
    pub approval_fingerprint: Option<String>,
    pub reservation_fingerprint: Option<String>,
    pub at_unix_ms: u64,
    pub previous_state: Option<String>,
    pub resulting_state: String,
    pub outcome: String,
    pub reason: Option<String>,
}

/// Append a reservation audit event to the same bounded batch-audit ledger.
///
/// # Errors
///
/// Returns [`MetadataError`] on read/write failure.
pub fn append_reservation_entry(
    path: &Path,
    entry: &ReservationAuditEntry,
) -> Result<(), MetadataError> {
    let line = serde_json::to_string(entry).map_err(|error| MetadataError::JsonParseAtLine {
        path: path.to_path_buf(),
        line: 0,
        source: error,
    })?;
    append_line(path, &line)
}

fn append_line(path: &Path, line: &str) -> Result<(), MetadataError> {
    let existing = storage::read_bounded(path, HISTORY_MAX, "batch-audit.jsonl")?;
    let mut lines: Vec<String> = existing
        .unwrap_or_default()
        .split(|byte| *byte == b'\n')
        .filter(|line| !line.trim_ascii().is_empty())
        .map(|line| String::from_utf8_lossy(line).into_owned())
        .collect();
    lines.push(line.to_owned());
    let bytes = loop {
        let candidate = lines.join("\n").into_bytes();
        if u64::try_from(candidate.len()).unwrap_or(u64::MAX) <= HISTORY_MAX || lines.len() <= 1 {
            break candidate;
        }
        lines.remove(0);
    };
    storage::write_atomic(path, &bytes, HISTORY_MAX, "batch-audit.jsonl")
}

/// Append a batch audit entry to a bounded JSONL ledger, dropping oldest
/// entries first when the cap would be exceeded.
///
/// # Errors
///
/// Returns [`MetadataError`] on read/write failure.
pub fn append(path: &Path, entry: &BatchAuditEntry) -> Result<(), MetadataError> {
    let line = serde_json::to_string(entry).map_err(|error| MetadataError::JsonParseAtLine {
        path: path.to_path_buf(),
        line: 0,
        source: error,
    })?;
    append_line(path, &line)
}
