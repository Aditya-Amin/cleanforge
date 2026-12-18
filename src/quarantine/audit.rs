#![allow(
    clippy::assigning_clones,
    clippy::too_many_lines,
    clippy::struct_excessive_bools,
    clippy::unnecessary_wraps,
    clippy::expect_used,
    clippy::len_zero,
    clippy::collapsible_if,
    clippy::single_match_else,
    dead_code,
    unused_variables,
    unused_mut
)]
//! Read-only payload-directory audit (P26).
//!
//! Never writes the manifest, creates directories, adopts payloads, deletes
//! or repairs anything. Traversal is bounded and never follows symlinks.

use std::path::Path;

use serde::Serialize;

use super::manifest::{Manifest, OperationState};
use super::{QuarantineLayout, is_valid_operation_id};

const MAX_AUDIT_ENTRIES: u64 = 1_000_000;
const MAX_AUDIT_DEPTH: usize = 64;
const MAX_NAME_EVIDENCE: usize = 32;

/// Classification of one payload operation directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PayloadClassification {
    /// Manifest record matches an intact payload identity/type/state.
    Matched,
    /// Valid operation directory with no matching manifest record.
    Orphaned,
    /// Record references missing/mismatched payload, or partial purge state.
    Incomplete,
    /// Contradictory payload/record evidence or unexpected entries.
    Ambiguous,
    /// Inspection could not safely establish the directory evidence.
    UnsafeToInspect,
}

/// One payload operation directory audit row.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, Serialize)]
pub struct PayloadDirectoryAudit {
    /// Directory name and parsed operation id.
    pub name: String,
    pub operation_id: Option<String>,
    pub valid_operation_id: bool,
    pub path: String,
    pub classification: PayloadClassification,
    pub reason: String,
    pub device: Option<u64>,
    pub inode: Option<u64>,
    pub kind: String,
    pub mode: Option<u32>,
    pub mount_id: Option<u64>,
    pub birth_time_secs: Option<i64>,
    pub birth_time_nanos: Option<i64>,
    pub modified_secs: Option<i64>,
    pub modified_nanos: Option<i64>,
    pub payload_root_device: Option<u64>,
    pub payload_root_inode: Option<u64>,
    pub payload_root_mount_id: Option<u64>,
    pub top_level_names: Vec<String>,
    pub item_present: bool,
    pub item_names: Vec<String>,
    pub logical_apparent_bytes: u64,
    pub allocated_bytes: Option<u64>,
    pub file_count: u64,
    pub directory_count: u64,
    pub symlink_count: u64,
    pub hardlink_entries: u64,
    pub special_count: u64,
    pub unreadable_count: u64,
    pub unknown_entries: Vec<String>,
    pub matching_record: bool,
    pub manifest_state: Option<String>,
    pub recorded_source_kind: Option<String>,
    pub recorded_device: Option<u64>,
    pub recorded_inode: Option<u64>,
    pub identity_matches_record: Option<bool>,
    pub appears_partially_purged: bool,
    pub manifest_references_missing_payload: bool,
    pub duplicate_claim: bool,
}

/// Manifest record with no payload directory.
#[derive(Debug, Clone, Serialize)]
pub struct MissingPayloadAudit {
    pub operation_id: String,
    pub state: String,
    pub payload_path: String,
    pub recorded_device: u64,
    pub recorded_inode: u64,
}

/// Root quarantine audit report.
#[derive(Debug, Clone, Serialize)]
pub struct PayloadAuditReport {
    pub manifest_path: String,
    pub payload_root: String,
    pub payload_root_device: Option<u64>,
    pub payload_root_inode: Option<u64>,
    pub payload_root_mount_id: Option<u64>,
    pub manifest_error: Option<String>,
    pub manifest_operations: usize,
    pub directories_total: usize,
    pub counts: AuditCounts,
    pub directories: Vec<PayloadDirectoryAudit>,
    pub manifest_records_without_payload: Vec<MissingPayloadAudit>,
    pub unreadable_display: Vec<String>,
}

/// Classification counts.
#[derive(Debug, Clone, Default, Serialize)]
pub struct AuditCounts {
    pub matched: usize,
    pub orphaned: usize,
    pub incomplete: usize,
    pub ambiguous: usize,
    pub unsafe_to_inspect: usize,
}

/// Audit the quarantine payload root and manifest strictly read-only.
#[allow(clippy::too_many_lines)]
#[must_use]
pub fn audit_payloads(layout: &QuarantineLayout) -> PayloadAuditReport {
    let mut report = PayloadAuditReport {
        manifest_path: layout.manifest_path.display().to_string(),
        payload_root: layout.payload_root.display().to_string(),
        payload_root_device: None,
        payload_root_inode: None,
        payload_root_mount_id: None,
        manifest_error: None,
        manifest_operations: 0,
        directories_total: 0,
        counts: AuditCounts::default(),
        directories: Vec::new(),
        manifest_records_without_payload: Vec::new(),
        unreadable_display: Vec::new(),
    };
    let manifest = match Manifest::load(layout) {
        Ok(manifest) => manifest,
        Err(error) => {
            report.manifest_error = Some(error.to_string());
            Manifest::default()
        }
    };
    report.manifest_operations = manifest.operations.len();

    if let Ok(meta) = std::fs::symlink_metadata(&layout.payload_root) {
        report.payload_root_device = identity_device(&meta);
        report.payload_root_inode = identity_inode(&meta);
        report.payload_root_mount_id = crate::platform::current().mount_id(&layout.payload_root);
    }
    let mut seen_names = std::collections::BTreeSet::new();
    match std::fs::read_dir(&layout.payload_root) {
        Ok(entries) => {
            let mut names: Vec<_> = entries.flatten().map(|entry| entry.file_name()).collect();
            names.sort();
            for name in names {
                let name_text = name.to_string_lossy().into_owned();
                seen_names.insert(name_text.clone());
                let path = layout.payload_root.join(&name);
                let dir = audit_directory(
                    layout,
                    &manifest,
                    &name_text,
                    &path,
                    report.manifest_error.is_some(),
                );
                increment_counts(&mut report.counts, dir.classification);
                report.directories.push(dir);
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            report
                .unreadable_display
                .push(format!("{}: {error}", layout.payload_root.display()));
        }
    }
    report.directories_total = report.directories.len();
    for record in &manifest.operations {
        let derived_name = record.operation_id.clone();
        if !seen_names.contains(&derived_name) {
            report
                .manifest_records_without_payload
                .push(MissingPayloadAudit {
                    operation_id: record.operation_id.clone(),
                    state: record.state.as_str().to_owned(),
                    payload_path: record.payload_path.display().to_string(),
                    recorded_device: record.device,
                    recorded_inode: record.inode,
                });
        }
    }
    report
}

fn increment_counts(counts: &mut AuditCounts, class: PayloadClassification) {
    match class {
        PayloadClassification::Matched => counts.matched += 1,
        PayloadClassification::Orphaned => counts.orphaned += 1,
        PayloadClassification::Incomplete => counts.incomplete += 1,
        PayloadClassification::Ambiguous => counts.ambiguous += 1,
        PayloadClassification::UnsafeToInspect => counts.unsafe_to_inspect += 1,
    }
}

#[cfg(unix)]
#[allow(clippy::unnecessary_wraps)]
fn identity_device(meta: &std::fs::Metadata) -> Option<u64> {
    use std::os::unix::fs::MetadataExt as _;
    Some(meta.dev())
}

#[cfg(not(unix))]
fn identity_device(_meta: &std::fs::Metadata) -> Option<u64> {
    None
}

#[cfg(unix)]
#[allow(clippy::unnecessary_wraps)]
fn identity_inode(meta: &std::fs::Metadata) -> Option<u64> {
    use std::os::unix::fs::MetadataExt as _;
    Some(meta.ino())
}

#[cfg(not(unix))]
fn identity_inode(_meta: &std::fs::Metadata) -> Option<u64> {
    None
}

#[cfg(unix)]
#[allow(clippy::unnecessary_wraps)]
fn allocated_bytes(meta: &std::fs::Metadata) -> Option<u64> {
    use std::os::unix::fs::MetadataExt as _;
    meta.blocks().checked_mul(512)
}

#[cfg(not(unix))]
fn allocated_bytes(_meta: &std::fs::Metadata) -> Option<u64> {
    None
}

fn audit_directory(
    layout: &QuarantineLayout,
    manifest: &Manifest,
    name: &str,
    path: &Path,
    manifest_invalid: bool,
) -> PayloadDirectoryAudit {
    let (valid_id, operation_id) = (
        is_valid_operation_id(name),
        is_valid_operation_id(name).then(|| name.to_owned()),
    );
    let mut row = PayloadDirectoryAudit {
        name: name.to_owned(),
        operation_id,
        valid_operation_id: valid_id,
        path: path.display().to_string(),
        classification: PayloadClassification::UnsafeToInspect,
        reason: String::new(),
        device: None,
        inode: None,
        kind: "unknown".to_owned(),
        mode: None,
        mount_id: None,
        birth_time_secs: None,
        birth_time_nanos: None,
        modified_secs: None,
        modified_nanos: None,
        payload_root_device: None,
        payload_root_inode: None,
        payload_root_mount_id: None,
        top_level_names: Vec::new(),
        item_present: false,
        item_names: Vec::new(),
        logical_apparent_bytes: 0,
        allocated_bytes: None,
        file_count: 0,
        directory_count: 0,
        symlink_count: 0,
        hardlink_entries: 0,
        special_count: 0,
        unreadable_count: 0,
        unknown_entries: Vec::new(),
        matching_record: false,
        manifest_state: None,
        recorded_source_kind: None,
        recorded_device: None,
        recorded_inode: None,
        identity_matches_record: None,
        appears_partially_purged: false,
        manifest_references_missing_payload: false,
        duplicate_claim: false,
    };
    let root_meta = match std::fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(error) => {
            row.reason = format!("cannot inspect operation directory: {error}");
            return row;
        }
    };
    if let Ok(root_meta) = std::fs::symlink_metadata(&layout.payload_root) {
        row.payload_root_device = identity_device(&root_meta);
        row.payload_root_inode = identity_inode(&root_meta);
        row.payload_root_mount_id = crate::platform::current().mount_id(&layout.payload_root);
    }
    row.device = identity_device(&root_meta);
    row.inode = identity_inode(&root_meta);
    row.mode = mode_of(&root_meta);
    row.kind = kind_of(&root_meta).to_owned();
    let x = crate::platform::current();
    row.mount_id = x.mount_id(path);
    let birth = x.birth_time(path);
    row.birth_time_secs = birth.map(|(s, _)| s);
    row.birth_time_nanos = birth.map(|(_, n)| n);
    if let Some((secs, nanos)) = modified_time(&root_meta) {
        row.modified_secs = Some(secs);
        row.modified_nanos = Some(nanos);
    }
    if root_meta.file_type().is_symlink() {
        row.reason = "operation directory entry is a symlink; not followed".to_owned();
        return row;
    }
    if !root_meta.is_dir() {
        row.reason = "operation directory entry is not a directory".to_owned();
        return row;
    }
    let record = manifest.find(name);
    row.matching_record = record.is_some();
    if let Some(record) = record {
        row.manifest_state = Some(record.state.as_str().to_owned());
        row.recorded_source_kind = Some(record.source_kind.as_str().to_owned());
        row.recorded_device = Some(record.device);
        row.recorded_inode = Some(record.inode);
    }
    let entries = match std::fs::read_dir(path) {
        Ok(entries) => entries,
        Err(error) => {
            row.reason = format!("cannot read operation directory: {error}");
            return row;
        }
    };
    let mut top_names = Vec::new();
    for entry in entries {
        let entry = match entry {
            Ok(entry) => entry,
            Err(error) => {
                row.unreadable_count += 1;
                row.reason = format!("unreadable operation directory entry: {error}");
                return row;
            }
        };
        top_names.push(entry.file_name().to_string_lossy().into_owned());
    }
    top_names.sort();
    row.top_level_names = top_names.clone();
    let expected_item = layout.payload_path(name);
    row.item_present = top_names.iter().any(|item| item == "item");
    let leftovers: Vec<&String> = top_names
        .iter()
        .filter(|item| item.starts_with(".purging-"))
        .collect();
    let unexpected: Vec<String> = top_names
        .iter()
        .filter(|item| *item != "item" && !item.starts_with(".purging-"))
        .take(MAX_NAME_EVIDENCE)
        .cloned()
        .collect();
    row.unknown_entries = unexpected.clone();
    if !leftovers.is_empty() {
        row.appears_partially_purged = true;
        row.item_names = leftovers.iter().map(|item| (*item).clone()).collect();
    }

    let mut scan_error = None;
    let mut depth_limited = false;
    let mut entry_limit = false;
    let mut seen_links = std::collections::HashSet::new();
    if row.item_present {
        match std::fs::symlink_metadata(&expected_item) {
            Ok(meta) => {
                let state = WalkState {
                    logical: 0,
                    allocated: 0,
                    allocated_known: true,
                    files: 0,
                    directories: 0,
                    symlinks: 0,
                    hardlinks: 0,
                    special: 0,
                    unreadable: 0,
                    entries: 0,
                    seen_links: &mut seen_links,
                    names: &mut row.item_names,
                };
                let mut state = state;
                if meta.file_type().is_symlink() {
                    row.symlink_count += 1;
                    state.unreadable += 1;
                } else if meta.is_file() {
                    state.files += 1;
                    state.logical = meta.len();
                    if !add_allocated(&mut state, &meta) {
                        // recorded as unknown below
                    }
                } else if meta.is_dir() {
                    state.directories += 1;
                    walk_item(
                        &expected_item,
                        &mut state,
                        0,
                        &mut scan_error,
                        &mut depth_limited,
                        &mut entry_limit,
                    );
                } else {
                    state.special += 1;
                }
                row.logical_apparent_bytes = state.logical;
                row.allocated_bytes = state.allocated_known.then_some(state.allocated);
                row.file_count = state.files;
                row.directory_count = state.directories;
                row.symlink_count = state.symlinks;
                row.hardlink_entries = state.hardlinks;
                row.special_count = state.special;
                row.unreadable_count = state.unreadable;
            }
            Err(error) => scan_error = Some(format!("cannot inspect item holding: {error}")),
        }
    }
    if let Some(error) = scan_error {
        row.unreadable_count += 1;
        row.reason = error;
        return row;
    }
    if depth_limited || entry_limit {
        row.reason = if depth_limited {
            "payload traversal exceeded the bounded depth limit".to_owned()
        } else {
            "payload traversal exceeded the bounded entry limit".to_owned()
        };
        return row;
    }
    let identity_match = record.map(|record| {
        let item_meta = std::fs::symlink_metadata(&expected_item).ok();
        item_meta.as_ref().is_some_and(|meta| {
            !meta.file_type().is_symlink()
                && (kind_of(meta) == record.source_kind.as_str())
                && identity_device(meta) == Some(record.device)
                && identity_inode(meta) == Some(record.inode)
        })
    });
    row.identity_matches_record = identity_match;
    row.manifest_references_missing_payload = record.is_some() && !row.item_present;
    row.duplicate_claim = manifest_invalid;

    if manifest_invalid {
        row.classification = PayloadClassification::UnsafeToInspect;
        row.reason = "manifest is invalid; records cannot be matched safely".to_owned();
    } else if record.is_none() {
        row.classification = PayloadClassification::Orphaned;
        row.reason = if !valid_id {
            "directory name is not a valid operation id".to_owned()
        } else if leftovers.len() > 0 || !unexpected.is_empty() {
            "no manifest record; unexpected or purge-remnant entries exist".to_owned()
        } else {
            "no manifest record references this payload directory".to_owned()
        };
    } else {
        let record = record.expect("checked");
        let mut problems = Vec::new();
        if record.payload_path != expected_item {
            problems.push("record payload path does not match derived layout".to_owned());
        }
        if !row.item_present {
            problems.push("manifest references a missing item payload".to_owned());
        }
        if row.item_present && identity_match == Some(false) {
            problems.push("payload identity/type does not match the manifest record".to_owned());
        }
        if record.state == OperationState::RecoveryRequired || record.purge_started {
            problems.push("manifest record is recovery_required/purge_started".to_owned());
        }
        if record.state == OperationState::Prepared && row.item_present {
            problems.push("record is prepared but a payload item exists".to_owned());
        }
        if record.state == OperationState::Failed || record.state == OperationState::Restored {
            if row.item_present {
                problems.push("terminal record unexpectedly owns a payload".to_owned());
            }
        }
        if !leftovers.is_empty() {
            problems
                .push("leftover .purging-* entries exist (appears partially purged)".to_owned());
        }
        if !unexpected.is_empty() {
            problems.push("unexpected top-level entries exist".to_owned());
        }
        if !problems.is_empty() {
            if !unexpected.is_empty() || !leftovers.is_empty() {
                row.classification = PayloadClassification::Ambiguous;
            } else {
                row.classification = PayloadClassification::Incomplete;
            }
            row.reason = problems.join("; ");
        } else if record.state == OperationState::Quarantined && identity_match == Some(true) {
            row.classification = PayloadClassification::Matched;
            row.reason = "manifest record, state and payload identity match".to_owned();
        } else {
            row.classification = PayloadClassification::Ambiguous;
            row.reason =
                "manifest state does not support a clean matched classification".to_owned();
        }
    }
    row
}

struct WalkState<'a> {
    logical: u64,
    allocated: u64,
    allocated_known: bool,
    files: u64,
    directories: u64,
    symlinks: u64,
    hardlinks: u64,
    special: u64,
    unreadable: u64,
    entries: u64,
    seen_links: &'a mut std::collections::HashSet<(u64, u64)>,
    names: &'a mut Vec<String>,
}

fn add_allocated(state: &mut WalkState<'_>, meta: &std::fs::Metadata) -> bool {
    match allocated_bytes(meta) {
        Some(bytes) => {
            state.allocated = state.allocated.saturating_add(bytes);
            true
        }
        None => {
            state.allocated_known = false;
            false
        }
    }
}

fn walk_item(
    path: &Path,
    state: &mut WalkState<'_>,
    depth: usize,
    scan_error: &mut Option<String>,
    depth_limited: &mut bool,
    entry_limit: &mut bool,
) {
    if depth > MAX_AUDIT_DEPTH {
        *depth_limited = true;
        return;
    }
    let entries = match std::fs::read_dir(path) {
        Ok(entries) => entries,
        Err(error) => {
            state.unreadable += 1;
            if scan_error.is_none() {
                *scan_error = Some(format!("cannot read payload directory: {error}"));
            }
            return;
        }
    };
    for entry in entries {
        state.entries += 1;
        if state.entries > MAX_AUDIT_ENTRIES {
            *entry_limit = true;
            return;
        }
        let entry = match entry {
            Ok(entry) => entry,
            Err(error) => {
                state.unreadable += 1;
                if scan_error.is_none() {
                    *scan_error = Some(format!("unreadable payload entry: {error}"));
                }
                continue;
            }
        };
        let child = entry.path();
        let meta = match std::fs::symlink_metadata(&child) {
            Ok(meta) => meta,
            Err(error) => {
                state.unreadable += 1;
                if scan_error.is_none() {
                    *scan_error = Some(format!("cannot inspect payload entry: {error}"));
                }
                continue;
            }
        };
        if meta.file_type().is_symlink() {
            state.symlinks += 1;
            continue;
        }
        if meta.is_file() {
            state.files += 1;
            let mut count = true;
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt as _;
                if meta.nlink() > 1 {
                    state.hardlinks += 1;
                    count = state.seen_links.insert((meta.dev(), meta.ino()));
                }
            }
            if count {
                state.logical = state.logical.saturating_add(meta.len());
                let _ = add_allocated(state, &meta);
            }
        } else if meta.is_dir() {
            state.directories += 1;
            if state.names.len() < MAX_NAME_EVIDENCE {
                if let Some(name) = child.file_name() {
                    state.names.push(name.to_string_lossy().into_owned());
                }
            }
            walk_item(
                &child,
                state,
                depth + 1,
                scan_error,
                depth_limited,
                entry_limit,
            );
        } else {
            state.special += 1;
        }
    }
}

#[cfg(unix)]
fn mode_of(meta: &std::fs::Metadata) -> Option<u32> {
    use std::os::unix::fs::MetadataExt as _;
    Some(meta.mode())
}

#[cfg(not(unix))]
fn mode_of(_meta: &std::fs::Metadata) -> Option<u32> {
    None
}

fn kind_of(meta: &std::fs::Metadata) -> &'static str {
    if meta.file_type().is_symlink() {
        "symlink"
    } else if meta.is_dir() {
        "directory"
    } else if meta.is_file() {
        "file"
    } else {
        "special"
    }
}

#[cfg(unix)]
fn modified_time(meta: &std::fs::Metadata) -> Option<(i64, i64)> {
    use std::os::unix::fs::MetadataExt as _;
    Some((meta.mtime(), meta.mtime_nsec()))
}

#[cfg(not(unix))]
fn modified_time(meta: &std::fs::Metadata) -> Option<(i64, i64)> {
    None
}
