//! Reservation-ledger diagnostics and explicit terminal retention compaction.
//!
//! The reservation ledger has a fixed bounded capacity. Ordinary mutations
//! never prune or auto-release entries: when capacity is exhausted the ledger
//! fails closed. Terminal reservations (`Completed`, `Released`, `Conflict`)
//! can only be archived by an explicit, preview-bound operator action that
//! preserves their complete evidence in a separate bounded archive.
//!
//! None of the functions in the diagnostics path create directories, lock
//! files, or mutate state.

use std::collections::BTreeSet;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use super::QuarantineError;
use super::QuarantineLayout;
use super::QuarantineLock;
use super::manager::stable_fingerprint_for_reservation;
use super::metadata_guard;
use super::reservation::{
    RESERVATION_MAX_BYTES, RESERVATION_MAX_ENTRIES, Reservation, ReservationState, load_ledger,
    save_ledger, validate_reservation_record,
};

const ARCHIVE_SCHEMA_VERSION: u32 = 1;
pub const RESERVATION_ARCHIVE_MAX_BYTES: u64 = 512 * 1024;
pub const RESERVATION_ARCHIVE_MAX_ENTRIES: usize = 512;
pub const RESERVATION_INTEGRITY_MECHANISM: &str = "unkeyed deterministic dual-FNV-1a 128-bit fingerprints (accidental corruption and coordination only; NOT authenticated; no protected key configured)";
pub const RESERVATION_RETENTION_POLICY: &str = "Pending/Executing/RecoveryRequired are never pruned or auto-released; Completed/Released/Conflict are retained until explicit operator-approved compaction archives them; capacity exhaustion fails closed; no automatic pruning occurs on ordinary mutation";
const RESERVATION_MIGRATION_STATUS: &str = "schema v1 is read directly; P26.2 performs no migration and preserves legacy reservations unchanged; any future migration requires a read-only assessment plus explicit operator authorization";

/// One archived terminal reservation with decision evidence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReservationArchiveEntry {
    pub reservation: Reservation,
    pub archived_at_unix_ms: u64,
    pub reason: String,
    pub authorization_fingerprint: String,
    pub ledger_entry_count_before: usize,
}

/// Bounded archive document for explicitly compacted terminal reservations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReservationArchive {
    schema_version: u32,
    entries: Vec<ReservationArchiveEntry>,
}

impl Default for ReservationArchive {
    fn default() -> Self {
        Self {
            schema_version: ARCHIVE_SCHEMA_VERSION,
            entries: Vec::new(),
        }
    }
}

fn archive_path(layout: &QuarantineLayout) -> PathBuf {
    layout
        .data_root
        .join("quarantine")
        .join("reservations-archive.json")
}

fn archive_error(detail: impl std::fmt::Display) -> QuarantineError {
    QuarantineError::ReservationError(format!(
        "reservation archive integrity error: {detail}; no reservation ledger mutation occurred and no automatic repair was attempted; inspect the archive and request explicit operator intervention"
    ))
}

fn validate_archive_path_metadata(layout: &QuarantineLayout) -> Result<(), QuarantineError> {
    let path = archive_path(layout);
    let metadata = match std::fs::symlink_metadata(&path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => {
            return Err(archive_error(format!(
                "archive metadata cannot be inspected at {}: {error}",
                path.display()
            )));
        }
    };
    metadata_guard::validate_private_regular_file(&metadata, metadata_guard::expected_owner_uid())
        .map_err(|reason| {
            archive_error(format!(
                "archive {} metadata refused: {reason}",
                path.display()
            ))
        })
}

fn load_archive(layout: &QuarantineLayout) -> Result<ReservationArchive, QuarantineError> {
    let path = archive_path(layout);
    let bytes = match metadata_guard::read_private_file(
        &path,
        RESERVATION_ARCHIVE_MAX_BYTES,
        "quarantine/reservations-archive.json",
    ) {
        Ok(Some(bytes)) => bytes,
        Ok(None) => return Ok(ReservationArchive::default()),
        Err(reason) => return Err(archive_error(reason)),
    };
    let archive: ReservationArchive = serde_json::from_slice(&bytes).map_err(|error| {
        archive_error(format!("archive {} is malformed: {error}", path.display()))
    })?;
    validate_archive(&archive)?;
    Ok(archive)
}

fn validate_archive(archive: &ReservationArchive) -> Result<(), QuarantineError> {
    if archive.schema_version != ARCHIVE_SCHEMA_VERSION {
        return Err(archive_error(format!(
            "unsupported archive schema {}",
            archive.schema_version
        )));
    }
    if archive.entries.len() > RESERVATION_ARCHIVE_MAX_ENTRIES {
        return Err(archive_error(format!(
            "archive contains {} entries, above the {RESERVATION_ARCHIVE_MAX_ENTRIES}-entry limit",
            archive.entries.len()
        )));
    }
    let mut ids = BTreeSet::new();
    for entry in &archive.entries {
        validate_reservation_record(&entry.reservation)
            .map_err(|reason| archive_error(format!("archived reservation invalid: {reason}")))?;
        if !matches!(
            entry.reservation.state,
            ReservationState::Completed | ReservationState::Released | ReservationState::Conflict
        ) {
            return Err(archive_error(format!(
                "archive contains non-terminal reservation {} ({})",
                entry.reservation.reservation_id,
                entry.reservation.state.as_str()
            )));
        }
        if entry.reason.trim().is_empty() || entry.authorization_fingerprint.trim().is_empty() {
            return Err(archive_error(
                "archive entry is missing explicit reason or authorization fingerprint",
            ));
        }
        if !ids.insert(entry.reservation.reservation_id.clone()) {
            return Err(archive_error(format!(
                "duplicate archived reservation id {}",
                entry.reservation.reservation_id
            )));
        }
    }
    Ok(())
}

fn save_archive(
    layout: &QuarantineLayout,
    archive: &ReservationArchive,
) -> Result<(), QuarantineError> {
    validate_archive(archive)?;
    validate_archive_path_metadata(layout)?;
    let bytes = serde_json::to_vec(archive)
        .map_err(|error| archive_error(format!("cannot encode archive: {error}")))?;
    crate::metadata::storage::write_atomic(
        &archive_path(layout),
        &bytes,
        RESERVATION_ARCHIVE_MAX_BYTES,
        "quarantine/reservations-archive.json",
    )
    .map_err(|error| archive_error(format!("cannot persist archive: {error}")))?;
    validate_archive_path_metadata(layout)
}

/// Compact summary of one reservation in a retention plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReservationSummary {
    pub reservation_id: String,
    pub state: String,
    pub reservation_type: String,
    pub operation_ids: Vec<String>,
    pub reservation_fingerprint: String,
}

impl From<&Reservation> for ReservationSummary {
    fn from(reservation: &Reservation) -> Self {
        Self {
            reservation_id: reservation.reservation_id.clone(),
            state: reservation.state.as_str().to_owned(),
            reservation_type: reservation.reservation_type.as_str().to_owned(),
            operation_ids: reservation.operation_ids.clone(),
            reservation_fingerprint: reservation.reservation_fingerprint.clone(),
        }
    }
}

/// Read-only retention plan and exact operator authorization fingerprint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReservationCompactionPlan {
    pub ledger_path: String,
    pub archive_path: String,
    pub schema_version: u32,
    pub integrity_mechanism: String,
    pub ledger_entries_before: usize,
    pub eligible_terminal_count: usize,
    pub retained_count: usize,
    pub would_archive: Vec<ReservationSummary>,
    pub would_retain: Vec<ReservationSummary>,
    pub archive_entries_before: usize,
    pub archive_entries_after: usize,
    pub archive_max_entries: usize,
    pub archive_bytes_before: u64,
    pub archive_max_bytes: u64,
    pub retention_policy: String,
    pub authorization_fingerprint: String,
}

/// Result of explicitly authorized compaction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReservationCompactionOutcome {
    pub ledger_path: String,
    pub archive_path: String,
    pub authorization_fingerprint: String,
    pub archived: Vec<ReservationSummary>,
    pub retained: Vec<ReservationSummary>,
    pub ledger_entries_after: usize,
    pub archive_entries_after: usize,
    pub completed_at_unix_ms: u64,
}

/// Platform runtime verification caveat shown in diagnostics.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReservationPlatformStatus {
    pub target_os: String,
    pub lock_backend: String,
    pub linux_runtime_verification: String,
    pub windows_native_runtime_verification: String,
}

/// Bounded retention policy description.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReservationRetentionPolicy {
    pub max_entries: usize,
    pub max_bytes: u64,
    pub archive_max_entries: usize,
    pub archive_max_bytes: u64,
    pub automatic_pruning: bool,
    pub automatic_release_or_expiry: bool,
    pub summary: String,
}

/// Ownership/permission and file-size diagnostics.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReservationMetadataStatus {
    pub ledger_exists: bool,
    pub ledger_bytes: u64,
    pub ledger_mode: Option<String>,
    pub ledger_owner_uid: Option<u32>,
    pub expected_owner_uid: Option<u32>,
    pub archive_exists: bool,
    pub archive_bytes: u64,
    pub warnings: Vec<String>,
}

/// Read-only reservation-ledger diagnostics plus decoded reservations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReservationLedgerReport {
    pub ledger_path: String,
    pub archive_path: String,
    pub schema_version: u32,
    pub integrity_mechanism: String,
    pub integrity_authenticated: bool,
    pub migration_status: String,
    pub ledger_exists: bool,
    pub ledger_bytes: u64,
    pub ledger_max_bytes: u64,
    pub entry_count: usize,
    pub max_entries: usize,
    pub available_entries: usize,
    pub active_count: usize,
    pub pending_count: usize,
    pub executing_count: usize,
    pub recovery_required_count: usize,
    pub terminal_count: usize,
    pub completed_count: usize,
    pub released_count: usize,
    pub conflict_count: usize,
    pub archive_entry_count: usize,
    pub archive_max_entries: usize,
    pub archive_max_bytes: u64,
    pub retention_policy: ReservationRetentionPolicy,
    pub platform: ReservationPlatformStatus,
    pub metadata: ReservationMetadataStatus,
    pub reservations: Vec<Reservation>,
}

fn platform_status() -> ReservationPlatformStatus {
    #[cfg(unix)]
    let lock_backend =
        "OS advisory whole-file lock (std File::try_lock / flock) on a private no-follow .lock file"
            .to_owned();
    #[cfg(not(unix))]
    let lock_backend =
        "Rust std File::try_lock sharing-mode lock on a private .lock file (native Windows process runtime must be verified on Windows)"
            .to_owned();
    ReservationPlatformStatus {
        target_os: std::env::consts::OS.to_owned(),
        lock_backend,
        linux_runtime_verification:
            "Linux runtime-locking evidence comes from the native Linux process tests in this repository; the binary does not self-certify test execution".to_owned(),
        windows_native_runtime_verification:
            "NOT VERIFIED by cross-compilation or Linux tests; requires the native Windows process suite to be run on Windows"
                .to_owned(),
    }
}

#[cfg(unix)]
fn mode_and_owner(metadata: &std::fs::Metadata) -> (Option<String>, Option<u32>) {
    use std::os::unix::fs::MetadataExt;
    (
        Some(metadata_guard::mode_string(metadata)),
        Some(metadata.uid()),
    )
}

#[cfg(not(unix))]
fn mode_and_owner(_metadata: &std::fs::Metadata) -> (Option<String>, Option<u32>) {
    (None, None)
}

/// Read-only reservation ledger diagnostics. Missing ledger is reported as an
/// empty ledger; malformed/inaccessible state returns an error and never falls
/// back to an empty ledger for mutation.
///
/// # Errors
///
/// Returns [`QuarantineError::ReservationError`] when the ledger or archive is
/// malformed, insecure, oversized or unreadable.
#[allow(clippy::too_many_lines)]
pub fn inspect_reservation_ledger(
    layout: &QuarantineLayout,
) -> Result<ReservationLedgerReport, QuarantineError> {
    let ledger = load_ledger(layout)?;
    let archive = load_archive(layout)?;
    let ledger_file = ledger_path_display(layout);
    let archive_file = archive_path(layout);
    let mut warnings = Vec::new();
    warnings.extend(metadata_guard::directory_security_warnings(
        &layout.data_root,
        "metadata data root",
    ));
    warnings.extend(metadata_guard::directory_security_warnings(
        &layout.data_root.join("quarantine"),
        "quarantine directory",
    ));

    let mut ledger_exists = false;
    let mut ledger_bytes = 0_u64;
    let mut ledger_mode = None;
    let mut ledger_owner_uid = None;
    if let Ok(metadata) = std::fs::symlink_metadata(&ledger_file) {
        ledger_exists = true;
        ledger_bytes = metadata.len();
        let (mode, uid) = mode_and_owner(&metadata);
        ledger_mode = mode;
        ledger_owner_uid = uid;
    }
    let mut archive_exists = false;
    let mut archive_bytes = 0_u64;
    if let Ok(metadata) = std::fs::symlink_metadata(&archive_file) {
        archive_exists = true;
        archive_bytes = metadata.len();
    }
    let lock_path = layout.data_root.join("quarantine").join(".lock");
    if let Ok(metadata) = std::fs::symlink_metadata(&lock_path)
        && let Err(reason) = metadata_guard::validate_private_regular_file(
            &metadata,
            metadata_guard::expected_owner_uid(),
        )
    {
        warnings.push(format!(
            "mutation lock {} would be refused: {reason}",
            lock_path.display()
        ));
    }

    let mut pending_count = 0;
    let mut executing_count = 0;
    let mut recovery_required_count = 0;
    let mut completed_count = 0;
    let mut released_count = 0;
    let mut conflict_count = 0;
    for reservation in &ledger.reservations {
        match reservation.state {
            ReservationState::Pending => pending_count += 1,
            ReservationState::Executing => executing_count += 1,
            ReservationState::RecoveryRequired => recovery_required_count += 1,
            ReservationState::Completed => completed_count += 1,
            ReservationState::Released => released_count += 1,
            ReservationState::Conflict => conflict_count += 1,
        }
    }
    let active_count = pending_count + executing_count + recovery_required_count;
    let terminal_count = completed_count + released_count + conflict_count;
    let entry_count = ledger.reservations.len();
    Ok(ReservationLedgerReport {
        ledger_path: ledger_file.display().to_string(),
        archive_path: archive_file.display().to_string(),
        schema_version: ledger.schema_version,
        integrity_mechanism: RESERVATION_INTEGRITY_MECHANISM.to_owned(),
        integrity_authenticated: false,
        migration_status: RESERVATION_MIGRATION_STATUS.to_owned(),
        ledger_exists,
        ledger_bytes,
        ledger_max_bytes: RESERVATION_MAX_BYTES,
        entry_count,
        max_entries: RESERVATION_MAX_ENTRIES,
        available_entries: RESERVATION_MAX_ENTRIES.saturating_sub(entry_count),
        active_count,
        pending_count,
        executing_count,
        recovery_required_count,
        terminal_count,
        completed_count,
        released_count,
        conflict_count,
        archive_entry_count: archive.entries.len(),
        archive_max_entries: RESERVATION_ARCHIVE_MAX_ENTRIES,
        archive_max_bytes: RESERVATION_ARCHIVE_MAX_BYTES,
        retention_policy: ReservationRetentionPolicy {
            max_entries: RESERVATION_MAX_ENTRIES,
            max_bytes: RESERVATION_MAX_BYTES,
            archive_max_entries: RESERVATION_ARCHIVE_MAX_ENTRIES,
            archive_max_bytes: RESERVATION_ARCHIVE_MAX_BYTES,
            automatic_pruning: false,
            automatic_release_or_expiry: false,
            summary: RESERVATION_RETENTION_POLICY.to_owned(),
        },
        platform: platform_status(),
        metadata: ReservationMetadataStatus {
            ledger_exists,
            ledger_bytes,
            ledger_mode,
            ledger_owner_uid,
            expected_owner_uid: metadata_guard::expected_owner_uid(),
            archive_exists,
            archive_bytes,
            warnings,
        },
        reservations: ledger.reservations,
    })
}

fn ledger_path_display(layout: &QuarantineLayout) -> PathBuf {
    super::reservation::ledger_path(layout)
}

fn is_terminal(state: ReservationState) -> bool {
    matches!(
        state,
        ReservationState::Completed | ReservationState::Released | ReservationState::Conflict
    ) && !state.is_active()
}

fn build_plan(
    layout: &QuarantineLayout,
    ledger: &super::reservation::ReservationLedger,
    archive: &ReservationArchive,
    archive_bytes: u64,
) -> ReservationCompactionPlan {
    let mut would_archive = Vec::new();
    let mut would_retain = Vec::new();
    for reservation in &ledger.reservations {
        let summary = ReservationSummary::from(reservation);
        if is_terminal(reservation.state) {
            would_archive.push(summary);
        } else {
            would_retain.push(summary);
        }
    }
    let ledger_fingerprint = stable_fingerprint_for_reservation(ledger);
    let archive_fingerprint = stable_fingerprint_for_reservation(archive);
    let authorization_fingerprint = stable_fingerprint_for_reservation(&(
        "reservation-compaction-v1",
        &ledger_fingerprint,
        &archive_fingerprint,
        &would_archive,
    ));
    ReservationCompactionPlan {
        ledger_path: ledger_path_display(layout).display().to_string(),
        archive_path: archive_path(layout).display().to_string(),
        schema_version: ledger.schema_version,
        integrity_mechanism: RESERVATION_INTEGRITY_MECHANISM.to_owned(),
        ledger_entries_before: ledger.reservations.len(),
        eligible_terminal_count: would_archive.len(),
        retained_count: would_retain.len(),
        would_archive,
        would_retain,
        archive_entries_before: archive.entries.len(),
        archive_entries_after: archive.entries.len(),
        archive_max_entries: RESERVATION_ARCHIVE_MAX_ENTRIES,
        archive_bytes_before: archive_bytes,
        archive_max_bytes: RESERVATION_ARCHIVE_MAX_BYTES,
        retention_policy: RESERVATION_RETENTION_POLICY.to_owned(),
        authorization_fingerprint,
    }
}

/// Preview terminal retention compaction without acquiring a mutation lock or
/// writing any files. The returned authorization fingerprint binds the exact
/// current ledger, archive, and terminal reservations.
///
/// # Errors
///
/// Returns [`QuarantineError::ReservationError`] on malformed or insecure
/// ledger/archive state, or lock/manifest-independent read failures.
pub fn preview_reservation_compaction(
    layout: &QuarantineLayout,
) -> Result<ReservationCompactionPlan, QuarantineError> {
    let ledger = load_ledger(layout)?;
    let archive = load_archive(layout)?;
    let archive_bytes =
        std::fs::symlink_metadata(archive_path(layout)).map_or(0, |metadata| metadata.len());
    let mut plan = build_plan(layout, &ledger, &archive, archive_bytes);
    let new_entries = plan
        .would_archive
        .iter()
        .filter(|summary| {
            !archive
                .entries
                .iter()
                .any(|entry| entry.reservation.reservation_id == summary.reservation_id)
        })
        .count();
    plan.archive_entries_after = archive.entries.len().saturating_add(new_entries);
    Ok(plan)
}

/// Apply an explicitly authorized, preview-bound terminal retention
/// compaction. Active (`Pending`, `Executing`, `RecoveryRequired`) entries are
/// never eligible. Archive evidence is written and synchronized before the
/// active ledger is atomically replaced.
///
/// # Errors
///
/// Returns [`QuarantineError::ApprovalConflict`] when the authorization
/// fingerprint no longer matches current state, [`QuarantineError::Rejected`]
/// for missing reason or no eligible terminal entries, and
/// [`QuarantineError::ReservationError`] on corrupt/full/insecure ledger or
/// archive state.
#[allow(clippy::too_many_lines)]
pub fn apply_reservation_compaction(
    layout: &QuarantineLayout,
    approved_fingerprint: &str,
    reason: &str,
    now_ms: u64,
) -> Result<ReservationCompactionOutcome, QuarantineError> {
    if reason.trim().is_empty() {
        return Err(QuarantineError::Rejected(
            "an explicit operator reason is required for reservation retention compaction"
                .to_owned(),
        ));
    }
    let lock = QuarantineLock::acquire(layout)?;
    lock.verify_path_identity()?;
    let mut ledger = load_ledger(layout)?;
    let archive = load_archive(layout)?;
    let archive_bytes =
        std::fs::symlink_metadata(archive_path(layout)).map_or(0, |metadata| metadata.len());
    let plan = build_plan(layout, &ledger, &archive, archive_bytes);
    if plan.authorization_fingerprint != approved_fingerprint {
        return Err(QuarantineError::ApprovalConflict(
            "reservation retention approval fingerprint does not match current ledger/archive state; nothing was compacted; run the read-only preview again and explicitly approve the new fingerprint"
                .to_owned(),
        ));
    }
    let terminal: Vec<Reservation> = ledger
        .reservations
        .iter()
        .filter(|reservation| is_terminal(reservation.state))
        .cloned()
        .collect();
    if terminal.is_empty() {
        return Err(QuarantineError::Rejected(
            "no terminal reservations are eligible for explicit retention compaction".to_owned(),
        ));
    }
    let mut updated_archive = archive.clone();
    for reservation in &terminal {
        if let Some(existing) = updated_archive
            .entries
            .iter()
            .find(|entry| entry.reservation.reservation_id == reservation.reservation_id)
        {
            if existing.reservation != *reservation {
                return Err(archive_error(format!(
                    "conflicting archived evidence for reservation {}",
                    reservation.reservation_id
                )));
            }
            continue;
        }
        updated_archive.entries.push(ReservationArchiveEntry {
            reservation: reservation.clone(),
            archived_at_unix_ms: now_ms,
            reason: reason.to_owned(),
            authorization_fingerprint: approved_fingerprint.to_owned(),
            ledger_entry_count_before: ledger.reservations.len(),
        });
    }
    let archive_after = updated_archive.entries.len();
    // Bound archive entries and bytes before writing anything.
    validate_archive(&updated_archive)?;
    let encoded_archive = serde_json::to_vec(&updated_archive)
        .map_err(|error| archive_error(format!("cannot encode archive: {error}")))?;
    if u64::try_from(encoded_archive.len()).unwrap_or(u64::MAX) > RESERVATION_ARCHIVE_MAX_BYTES {
        return Err(archive_error(format!(
            "archive would be {} bytes, above the {RESERVATION_ARCHIVE_MAX_BYTES}-byte limit; no reservation was removed from the active ledger",
            encoded_archive.len()
        )));
    }
    save_archive(layout, &updated_archive)?;

    let archived_ids: BTreeSet<String> = terminal
        .iter()
        .map(|reservation| reservation.reservation_id.clone())
        .collect();
    ledger
        .reservations
        .retain(|reservation| !archived_ids.contains(&reservation.reservation_id));
    let ledger_after = ledger.reservations.len();
    save_ledger(layout, &mut ledger)?;

    let archived = terminal
        .iter()
        .map(ReservationSummary::from)
        .collect::<Vec<_>>();
    let retained = ledger
        .reservations
        .iter()
        .map(ReservationSummary::from)
        .collect::<Vec<_>>();
    for reservation in &terminal {
        let entry = crate::metadata::batch_audit::ReservationAuditEntry {
            event: "reservation_compacted".to_owned(),
            reservation_id: Some(reservation.reservation_id.clone()),
            batch_id: Some(reservation.audit_correlation_id.clone()),
            session_id: super::current_session_id().to_owned(),
            process_id: std::process::id(),
            operation_ids: reservation.operation_ids.clone(),
            approval_fingerprint: Some(reservation.approval_fingerprint.clone()),
            reservation_fingerprint: Some(reservation.reservation_fingerprint.clone()),
            at_unix_ms: now_ms,
            previous_state: Some(reservation.state.as_str().to_owned()),
            resulting_state: "archived".to_owned(),
            outcome: "compacted".to_owned(),
            reason: Some(reason.to_owned()),
        };
        if let Err(error) = crate::metadata::batch_audit::append_reservation_entry(
            &layout.data_root.join("batch-audit.jsonl"),
            &entry,
        ) {
            tracing::warn!(%error, "cannot append reservation compaction audit event");
        }
    }
    Ok(ReservationCompactionOutcome {
        ledger_path: plan.ledger_path,
        archive_path: plan.archive_path,
        authorization_fingerprint: approved_fingerprint.to_owned(),
        archived,
        retained,
        ledger_entries_after: ledger_after,
        archive_entries_after: archive_after,
        completed_at_unix_ms: now_ms,
    })
}

/// Read-only archive summary for diagnostics/tests. Returns `(entry_count, bytes)`.
///
/// # Errors
///
/// Returns [`QuarantineError::ReservationError`] on malformed/insecure archive.
pub fn reservation_archive_summary(
    layout: &QuarantineLayout,
) -> Result<(usize, u64), QuarantineError> {
    let archive = load_archive(layout)?;
    let bytes =
        std::fs::symlink_metadata(archive_path(layout)).map_or(0, |metadata| metadata.len());
    Ok((archive.entries.len(), bytes))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::unwrap_used)]
    use super::*;

    #[cfg(unix)]
    #[test]
    fn archive_security_checks_refuse_symlink_and_permissive_files() {
        use std::os::unix::fs::PermissionsExt;
        let temp = tempfile::tempdir().expect("temp");
        let layout = QuarantineLayout::new(temp.path().join("data"));
        let quarantine = layout.data_root.join("quarantine");
        std::fs::create_dir_all(&quarantine).expect("dirs");
        let archive = quarantine.join("reservations-archive.json");
        std::fs::write(&archive, b"{}").expect("write");
        std::fs::set_permissions(&archive, std::fs::Permissions::from_mode(0o644)).expect("chmod");
        let error = load_archive(&layout).expect_err("permissive archive refused");
        assert!(matches!(error, QuarantineError::ReservationError(_)));
        std::fs::set_permissions(&archive, std::fs::Permissions::from_mode(0o600)).expect("chmod");
        let _ = load_archive(&layout).expect_err("malformed archive refused");
        std::fs::remove_file(&archive).expect("remove");
        let target = layout.data_root.join("target");
        std::fs::write(&target, b"{}").expect("target");
        std::os::unix::fs::symlink(&target, &archive).expect("symlink");
        let error = load_archive(&layout).expect_err("symlink archive refused");
        assert!(matches!(error, QuarantineError::ReservationError(_)));
    }

    fn synthetic_terminal(index: usize, state: ReservationState) -> Reservation {
        let operation_id = format!("op-{index}");
        let mut reservation = Reservation {
            schema_version: 1,
            reservation_id: format!("res-cap-{index}"),
            session_id: format!("session-{index}"),
            process_id: 1,
            reservation_type: crate::quarantine::ReservationType::Purge,
            operation_ids: vec![operation_id.clone()],
            operation_count: 1,
            operations: vec![crate::quarantine::ReservationOperation {
                operation_id,
                snapshot_fingerprint: "snapshot".to_owned(),
            }],
            approval_fingerprint: "approval".to_owned(),
            created_at_unix_ms: u64::try_from(index).unwrap_or(u64::MAX),
            last_validated_unix_ms: None,
            state,
            release_reason: Some("synthetic terminal".to_owned()),
            audit_correlation_id: format!("audit-{index}"),
            reservation_fingerprint: String::new(),
        };
        let mut body = reservation.clone();
        body.reservation_fingerprint.clear();
        reservation.reservation_fingerprint = stable_fingerprint_for_reservation(&body);
        reservation
    }

    #[test]
    fn archive_capacity_overflow_fails_closed_before_ledger_change() {
        let temp = tempfile::tempdir().expect("temp");
        let layout = QuarantineLayout::new(temp.path().join("data"));
        std::fs::create_dir_all(layout.data_root.join("quarantine")).expect("quarantine");
        let entries = (0..RESERVATION_ARCHIVE_MAX_ENTRIES)
            .map(|index| ReservationArchiveEntry {
                reservation: synthetic_terminal(index, ReservationState::Completed),
                archived_at_unix_ms: 1,
                reason: "seed archive".to_owned(),
                authorization_fingerprint: "seed-approval".to_owned(),
                ledger_entry_count_before: 1,
            })
            .collect();
        let archive = ReservationArchive {
            schema_version: ARCHIVE_SCHEMA_VERSION,
            entries,
        };
        save_archive(&layout, &archive).expect("seed archive within byte cap");
        let reservation = synthetic_terminal(9999, ReservationState::Released);
        let mut ledger = super::super::reservation::ReservationLedger {
            schema_version: super::super::reservation::RESERVATION_SCHEMA_VERSION,
            reservations: vec![reservation],
        };
        super::super::reservation::save_ledger(&layout, &mut ledger).expect("seed ledger");
        let plan = preview_reservation_compaction(&layout).expect("preview");
        assert_eq!(plan.eligible_terminal_count, 1);
        assert_eq!(
            plan.archive_entries_after,
            RESERVATION_ARCHIVE_MAX_ENTRIES + 1
        );
        let error = apply_reservation_compaction(
            &layout,
            &plan.authorization_fingerprint,
            "attempt overflow",
            100,
        )
        .expect_err("archive capacity overflow fails closed");
        assert!(matches!(error, QuarantineError::ReservationError(_)));
        assert!(error.to_string().contains("limit"), "{error}");
        let remaining = super::super::reservation::list_reservations(&layout).expect("ledger");
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].state, ReservationState::Released);
        let (archived_count, _) = reservation_archive_summary(&layout).expect("archive unchanged");
        assert_eq!(archived_count, RESERVATION_ARCHIVE_MAX_ENTRIES);
    }

    #[test]
    fn compaction_retains_all_active_states_and_archives_all_terminal_states() {
        let temp = tempfile::tempdir().expect("temp");
        let layout = QuarantineLayout::new(temp.path().join("data"));
        std::fs::create_dir_all(layout.data_root.join("quarantine")).expect("quarantine");
        let states = [
            ReservationState::Completed,
            ReservationState::Released,
            ReservationState::Conflict,
            ReservationState::Pending,
            ReservationState::Executing,
            ReservationState::RecoveryRequired,
        ];
        let reservations = states
            .iter()
            .enumerate()
            .map(|(index, state)| {
                let mut reservation = synthetic_terminal(index, *state);
                reservation.session_id = format!("session-{index}");
                let mut body = reservation.clone();
                body.reservation_fingerprint.clear();
                reservation.reservation_fingerprint = stable_fingerprint_for_reservation(&body);
                reservation
            })
            .collect();
        let mut ledger = super::super::reservation::ReservationLedger {
            schema_version: super::super::reservation::RESERVATION_SCHEMA_VERSION,
            reservations,
        };
        super::super::reservation::save_ledger(&layout, &mut ledger).expect("seed ledger");
        let plan = preview_reservation_compaction(&layout).expect("preview");
        assert_eq!(plan.eligible_terminal_count, 3);
        assert_eq!(plan.retained_count, 3);
        let outcome = apply_reservation_compaction(
            &layout,
            &plan.authorization_fingerprint,
            "archive all terminal states only",
            500,
        )
        .expect("compact");
        assert_eq!(outcome.archived.len(), 3);
        assert_eq!(outcome.retained.len(), 3);
        let remaining = super::super::reservation::list_reservations(&layout).expect("remaining");
        let mut remaining_states: Vec<&str> = remaining
            .iter()
            .map(|reservation| reservation.state.as_str())
            .collect();
        remaining_states.sort_unstable();
        assert_eq!(
            remaining_states,
            vec!["executing", "pending", "recovery_required"]
        );
        let (archive_count, _) = reservation_archive_summary(&layout).expect("archive");
        assert_eq!(archive_count, 3);
    }
}
