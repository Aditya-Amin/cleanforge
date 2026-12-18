//! Quarantine manifest schema.
//!
//! One file lists every operation. It is bounded (256 KiB), written atomically
//! and validated strictly on load: a manifest that cannot be trusted blocks all
//! quarantine mutations rather than risking an untracked payload.
//!
//! Payload paths are **derived** from the operation id and compared on load, so
//! a tampered manifest cannot redirect a restore outside the payload root.
//!
//! `actual_allocated_bytes` is optional and defaults to `None`, so manifests
//! written before allocated-size reporting still load; reporting then falls
//! back to apparent bytes and labels the basis. An older binary reading a new
//! manifest fails closed because records deny unknown fields.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::metadata::limits::MANIFEST_MAX;
use crate::metadata::storage;

use super::{QuarantineError, QuarantineLayout, is_valid_operation_id};

/// Manifest schema version written by this build.
pub const MANIFEST_SCHEMA_VERSION: u32 = 1;

/// Maximum number of operation records, independent of the byte budget.
pub const MAX_OPERATIONS: usize = 400;

/// What kind of filesystem object was quarantined.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SourceKind {
    /// A regular file.
    File,
    /// A directory.
    Directory,
}

impl SourceKind {
    /// Stable identifier used in JSON.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::File => "file",
            Self::Directory => "directory",
        }
    }
}

/// Lifecycle state of one operation.
///
/// The plan-level "planned" state lives in the plan store; an operation record
/// starts once the intent is reserved, immediately before the payload move.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OperationState {
    /// Intent recorded, payload not moved yet.
    Prepared,
    /// Payload moved and recorded.
    Quarantined,
    /// Payload restored to its original path.
    Restored,
    /// The operation failed without leaving a payload.
    Failed,
    /// The filesystem and manifest disagree; a human must inspect it.
    RecoveryRequired,
}

impl OperationState {
    /// Stable identifier used in JSON.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Prepared => "prepared",
            Self::Quarantined => "quarantined",
            Self::Restored => "restored",
            Self::Failed => "failed",
            Self::RecoveryRequired => "recovery_required",
        }
    }

    /// Whether the record may be pruned to reclaim manifest space.
    ///
    /// Only states that cannot own a payload may be dropped.
    #[must_use]
    pub fn is_terminal_without_payload(self) -> bool {
        matches!(self, Self::Restored | Self::Failed)
    }
}

/// One quarantined item.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperationRecord {
    /// Operation id, also the payload directory name.
    pub operation_id: String,
    /// Candidate id from discovery.
    pub candidate_id: String,
    /// Plan that produced the operation, when applicable.
    pub plan_id: Option<String>,
    /// Approved discovery root the original path was validated beneath.
    ///
    /// Records written before anchored restore have `None` and cannot be
    /// restored automatically; they remain listed and recoverable.
    #[serde(default)]
    pub plan_root: Option<String>,
    /// Original absolute path.
    pub original_path: PathBuf,
    /// Derived payload path inside the quarantine root.
    pub payload_path: PathBuf,
    /// Device id captured before the move.
    pub device: u64,
    /// Inode number captured before the move.
    pub inode: u64,
    /// Object kind captured before the move.
    pub source_kind: SourceKind,
    /// Apparent bytes expected at plan time.
    pub expected_bytes: u64,
    /// Apparent bytes measured after the move.
    pub actual_bytes: Option<u64>,
    /// Allocated bytes measured after the move.
    ///
    /// Records written before this field existed decode as `None`; reporting
    /// then falls back to [`OperationRecord::actual_bytes`] and labels the
    /// basis as apparent.
    #[serde(default)]
    pub actual_allocated_bytes: Option<u64>,
    /// Files counted after the move.
    pub actual_files: Option<u64>,
    /// Directories counted after the move.
    pub actual_directories: Option<u64>,
    /// Creation timestamp in milliseconds since the Unix epoch.
    pub created_at_unix_ms: u64,
    /// Last update timestamp in milliseconds since the Unix epoch.
    pub updated_at_unix_ms: u64,
    /// Current state.
    pub state: OperationState,
    /// Bounded human-readable detail (failure or recovery reason).
    pub message: Option<String>,
    /// State before the record entered `recovery_required`.
    ///
    /// `#[serde(default)]` keeps records written before this field existed
    /// loadable; those records are only auto-resolved when the evidence is
    /// unambiguous without it.
    #[serde(default)]
    pub recovery_from: Option<OperationState>,
    /// Whether permanent removal had started for this record before it
    /// entered `recovery_required`.
    ///
    /// `#[serde(default)]` keeps older records loadable. When true, the
    /// payload may be partially deleted; recovery must not restore it.
    #[serde(default)]
    pub purge_started: bool,
    /// Kernel mount identity recorded when the payload was marked held
    /// (Linux `statx` mount id when supported). `None` on historical records
    /// or platforms without a verified mount id; absent values are not
    /// guessed and simply skip this extra check.
    #[serde(default)]
    pub mount_id: Option<u64>,
    /// File birth time seconds recorded at quarantine time when the
    /// filesystem reports a trustworthy `STATX_BTIME`; `None` otherwise.
    #[serde(default)]
    pub birth_time_secs: Option<i64>,
    /// File birth time nanoseconds paired with `birth_time_secs`.
    #[serde(default)]
    pub birth_time_nanos: Option<i64>,
}

impl OperationRecord {
    /// Whether the record can be pruned without orphaning a payload.
    #[must_use]
    pub fn is_prunable(&self) -> bool {
        self.state.is_terminal_without_payload()
    }
}

/// The manifest document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    /// Schema version.
    pub schema_version: u32,
    /// Operations, oldest first.
    pub operations: Vec<OperationRecord>,
}

impl Default for Manifest {
    fn default() -> Self {
        Self {
            schema_version: MANIFEST_SCHEMA_VERSION,
            operations: Vec::new(),
        }
    }
}

impl Manifest {
    /// Load and validate the manifest.
    ///
    /// A missing file is an empty manifest. An unreadable, oversized or
    /// structurally invalid file is an error: mutations must stop.
    ///
    /// # Errors
    ///
    /// Returns [`QuarantineError`] when the file cannot be read or is invalid.
    pub fn load(layout: &QuarantineLayout) -> Result<Self, QuarantineError> {
        let Some(bytes) = storage::read_bounded(
            &layout.manifest_path,
            MANIFEST_MAX,
            "quarantine/manifest.json",
        )
        .map_err(|error| QuarantineError::Corrupt(format!("cannot read manifest: {error}")))?
        else {
            return Ok(Self::default());
        };

        let manifest: Self = serde_json::from_slice(&bytes)
            .map_err(|error| QuarantineError::Corrupt(format!("cannot parse manifest: {error}")))?;
        manifest.validate(layout)?;
        Ok(manifest)
    }

    /// Validate structural invariants.
    ///
    /// # Errors
    ///
    /// Returns [`QuarantineError::Corrupt`] with the first violated invariant.
    pub fn validate(&self, layout: &QuarantineLayout) -> Result<(), QuarantineError> {
        if self.schema_version != MANIFEST_SCHEMA_VERSION {
            return Err(QuarantineError::Corrupt(format!(
                "unsupported schema version {}",
                self.schema_version
            )));
        }
        if self.operations.len() > MAX_OPERATIONS {
            return Err(QuarantineError::Corrupt(format!(
                "{} operations exceed the {MAX_OPERATIONS}-operation limit",
                self.operations.len()
            )));
        }

        let mut seen = std::collections::HashSet::new();
        for operation in &self.operations {
            if !is_valid_operation_id(&operation.operation_id) {
                return Err(QuarantineError::Corrupt(format!(
                    "invalid operation id `{}`",
                    operation.operation_id
                )));
            }
            if !seen.insert(operation.operation_id.clone()) {
                return Err(QuarantineError::Corrupt(format!(
                    "duplicate operation id `{}`",
                    operation.operation_id
                )));
            }
            validate_original_path(layout, &operation.original_path)?;
            if let Some(root) = &operation.plan_root {
                let root = crate::safety::validate(root).map_err(|error| {
                    QuarantineError::Corrupt(format!(
                        "invalid plan root for `{}`: {error}",
                        operation.operation_id
                    ))
                })?;
                crate::safety::ensure_within(root.as_path(), &operation.original_path).map_err(
                    |error| {
                        QuarantineError::Corrupt(format!(
                            "original path for `{}` is not beneath its plan root: {error}",
                            operation.operation_id
                        ))
                    },
                )?;
            }

            let expected = layout.payload_path(&operation.operation_id);
            if operation.payload_path != expected {
                return Err(QuarantineError::Corrupt(format!(
                    "payload path for `{}` is not the derived path",
                    operation.operation_id
                )));
            }
            if operation.original_path == operation.payload_path {
                return Err(QuarantineError::Corrupt(
                    "original path equals the payload path".to_owned(),
                ));
            }
        }
        Ok(())
    }

    /// Find an operation by id.
    #[must_use]
    pub fn find(&self, operation_id: &str) -> Option<&OperationRecord> {
        self.operations
            .iter()
            .find(|operation| operation.operation_id == operation_id)
    }

    /// Find an operation mutably.
    pub fn find_mut(&mut self, operation_id: &str) -> Option<&mut OperationRecord> {
        self.operations
            .iter_mut()
            .find(|operation| operation.operation_id == operation_id)
    }

    /// Add an operation record.
    ///
    /// # Errors
    ///
    /// Returns [`QuarantineError::Corrupt`] when the id is duplicated.
    pub fn push(&mut self, record: OperationRecord) -> Result<(), QuarantineError> {
        if self.find(&record.operation_id).is_some() {
            return Err(QuarantineError::Corrupt(format!(
                "duplicate operation id `{}`",
                record.operation_id
            )));
        }
        self.operations.push(record);
        Ok(())
    }

    /// Serialize, prune terminal records if needed, and write atomically.
    ///
    /// `keep` protects one operation id from pruning during this write.
    ///
    /// # Errors
    ///
    /// Returns [`QuarantineError::BudgetExceeded`] when live records alone
    /// exceed the manifest budget, and I/O errors when the write fails.
    pub fn save(
        &mut self,
        layout: &QuarantineLayout,
        keep: Option<&str>,
    ) -> Result<(), QuarantineError> {
        self.prune_to_fit(layout, keep)?;
        let bytes = serde_json::to_vec(self).map_err(|error| {
            QuarantineError::Corrupt(format!("cannot encode manifest: {error}"))
        })?;
        storage::write_atomic(
            &layout.manifest_path,
            &bytes,
            MANIFEST_MAX,
            "quarantine/manifest.json",
        )
        .map_err(|error| {
            if matches!(error, crate::metadata::MetadataError::BudgetExceeded { .. }) {
                QuarantineError::BudgetExceeded {
                    file: "quarantine/manifest.json",
                }
            } else {
                QuarantineError::Corrupt(format!("cannot write manifest: {error}"))
            }
        })
    }

    /// Drop terminal records (no payload) until the document fits.
    ///
    /// Never drops `prepared`, `quarantined` or `recovery_required` records:
    /// those may still own a payload.
    fn prune_to_fit(
        &mut self,
        layout: &QuarantineLayout,
        keep: Option<&str>,
    ) -> Result<(), QuarantineError> {
        let cap = usize::try_from(MANIFEST_MAX).unwrap_or(usize::MAX);

        while self.operations.len() > MAX_OPERATIONS || self.encoded_len() > cap {
            let candidate = self
                .operations
                .iter()
                .position(|operation| {
                    Some(operation.operation_id.as_str()) != keep
                        && prunable_without_payload(layout, operation)
                })
                .or_else(|| {
                    // Any terminal record, even the protected one, beats
                    // refusing a write that keeps live payload metadata safe.
                    self.operations
                        .iter()
                        .position(|operation| prunable_without_payload(layout, operation))
                });

            match candidate {
                Some(index) => {
                    let _removed = self.operations.remove(index);
                }
                None => {
                    return Err(QuarantineError::BudgetExceeded {
                        file: "quarantine/manifest.json",
                    });
                }
            }
        }
        Ok(())
    }

    fn encoded_len(&self) -> usize {
        serde_json::to_vec(self).map_or(usize::MAX, |bytes| bytes.len())
    }
}

fn prunable_without_payload(layout: &QuarantineLayout, operation: &OperationRecord) -> bool {
    if !operation.is_prunable() {
        return false;
    }
    matches!(
        std::fs::symlink_metadata(layout.payload_path(&operation.operation_id)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound
    )
}

fn validate_original_path(layout: &QuarantineLayout, path: &Path) -> Result<(), QuarantineError> {
    if !path.is_absolute() {
        return Err(QuarantineError::Corrupt(format!(
            "original path is not absolute: {}",
            path.display()
        )));
    }
    if path == Path::new("/") {
        return Err(QuarantineError::Corrupt(
            "original path is a filesystem root".to_owned(),
        ));
    }
    if path
        .components()
        .any(|component| matches!(component, std::path::Component::ParentDir))
    {
        return Err(QuarantineError::Corrupt(format!(
            "original path contains `..`: {}",
            path.display()
        )));
    }
    if path.starts_with(&layout.data_root) {
        return Err(QuarantineError::Corrupt(format!(
            "original path is inside CleanForge metadata: {}",
            path.display()
        )));
    }
    if path.to_str().is_none() {
        return Err(QuarantineError::Corrupt(
            "original path is not valid UTF-8".to_owned(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::{MANIFEST_SCHEMA_VERSION, Manifest, OperationRecord, OperationState, SourceKind};
    use crate::quarantine::QuarantineLayout;

    fn layout() -> (tempfile::TempDir, QuarantineLayout) {
        let dir = tempfile::tempdir().expect("temp dir");
        let layout = QuarantineLayout::new(dir.path().join("data"));
        std::fs::create_dir_all(&layout.payload_root).expect("payload root");
        (dir, layout)
    }

    fn record(id: &str, path: &str, state: OperationState) -> OperationRecord {
        OperationRecord {
            operation_id: id.to_owned(),
            candidate_id: "cf-test".to_owned(),
            plan_id: Some("plan-test".to_owned()),
            plan_root: None,
            original_path: PathBuf::from(path),
            payload_path: PathBuf::from(format!("/tmp/payload/{id}/item")),
            device: 1,
            inode: 2,
            source_kind: SourceKind::Directory,
            expected_bytes: 10,
            actual_bytes: Some(10),
            actual_allocated_bytes: None,
            actual_files: Some(1),
            actual_directories: Some(0),
            created_at_unix_ms: 1,
            updated_at_unix_ms: 1,
            state,
            message: None,
            recovery_from: None,
            purge_started: false,
            mount_id: None,
            birth_time_secs: None,
            birth_time_nanos: None,
        }
    }

    #[test]
    fn missing_manifest_loads_empty() {
        let (_dir, layout) = layout();
        let manifest = Manifest::load(&layout).expect("load");
        assert_eq!(manifest.operations.len(), 0);
        assert_eq!(manifest.schema_version, MANIFEST_SCHEMA_VERSION);
    }

    #[test]
    fn old_records_without_allocated_bytes_load_as_none() {
        let (_dir, layout) = layout();
        let mut manifest = Manifest::default();
        let mut old = record("op-old", "/home/dev/.npm", OperationState::Quarantined);
        old.payload_path = layout.payload_path("op-old");
        manifest.operations.push(old);
        let mut value = serde_json::to_value(&manifest).expect("encode");
        let operation = value["operations"][0]
            .as_object_mut()
            .expect("operation object");
        assert!(operation.remove("actual_allocated_bytes").is_some());
        manifest
            .save(&layout, None)
            .expect("save old-shaped manifest");
        // Write the old shape directly, because `save` always emits the field.
        let bytes = serde_json::to_vec(&value).expect("encode old shape");
        std::fs::write(&layout.manifest_path, bytes).expect("write old manifest");
        let loaded = Manifest::load(&layout).expect("old manifest must load");
        assert_eq!(loaded.operations[0].actual_allocated_bytes, None);
        assert_eq!(loaded.operations[0].actual_bytes, Some(10));
    }

    #[test]
    fn save_and_load_round_trip() {
        let (_dir, layout) = layout();
        let mut manifest = Manifest::default();
        let mut entry = record("op-1", "/home/dev/.cache/pip", OperationState::Quarantined);
        entry.payload_path = layout.payload_path("op-1");
        manifest.push(entry).expect("push");
        manifest.save(&layout, None).expect("save");

        let loaded = Manifest::load(&layout).expect("load");
        assert_eq!(loaded.operations.len(), 1);
        assert_eq!(loaded.operations[0].state, OperationState::Quarantined);
    }

    #[test]
    fn a_failed_record_with_a_payload_is_never_pruned() {
        let (_dir, layout) = layout();
        let mut manifest = Manifest::default();
        for index in 0..super::MAX_OPERATIONS {
            manifest.operations.push(record(
                &format!("op-{index}"),
                "/home/dev/cache",
                OperationState::Failed,
            ));
        }
        let mut protected = record("op-protected", "/home/dev/cache", OperationState::Failed);
        protected.payload_path = layout.payload_path("op-protected");
        manifest.operations.push(protected);
        std::fs::create_dir_all(layout.payload_path("op-protected")).expect("payload");
        std::fs::write(layout.payload_path("op-protected").join("item"), b"x").expect("write");

        manifest
            .save(&layout, None)
            .expect("save prunes other records");
        assert!(
            manifest
                .operations
                .iter()
                .any(|operation| operation.operation_id == "op-protected"),
            "a payload-owning failed record must survive pruning"
        );
    }

    #[test]
    fn historical_records_without_mount_or_birth_metadata_load_as_none() {
        let (_dir, layout) = layout();
        let mut manifest = Manifest::default();
        let mut old = record("op-old", "/home/dev/.npm", OperationState::Quarantined);
        old.payload_path = layout.payload_path("op-old");
        manifest.operations.push(old);
        let mut value = serde_json::to_value(&manifest).expect("encode");
        let operation = value["operations"][0]
            .as_object_mut()
            .expect("operation object");
        operation.remove("mount_id");
        operation.remove("birth_time_secs");
        operation.remove("birth_time_nanos");
        std::fs::create_dir_all(layout.manifest_path.parent().expect("parent")).expect("dirs");
        std::fs::write(
            &layout.manifest_path,
            serde_json::to_vec(&value).expect("encode"),
        )
        .expect("write");
        let loaded = Manifest::load(&layout).expect("old record loads");
        let record = loaded.find("op-old").expect("record");
        assert_eq!(record.mount_id, None);
        assert_eq!(record.birth_time_secs, None);
        assert_eq!(record.birth_time_nanos, None);
    }

    #[test]
    fn corrupt_manifest_is_an_error() {
        let (_dir, layout) = layout();
        std::fs::create_dir_all(layout.manifest_path.parent().expect("parent")).expect("dirs");
        std::fs::write(&layout.manifest_path, b"{not json").expect("write");

        assert!(matches!(
            Manifest::load(&layout),
            Err(crate::quarantine::QuarantineError::Corrupt(_))
        ));
    }

    #[test]
    fn tampered_payload_paths_are_rejected() {
        let (_dir, layout) = layout();
        let mut manifest = Manifest::default();
        let mut entry = record("op-1", "/home/dev/.cache", OperationState::Quarantined);
        entry.payload_path = PathBuf::from("/etc/passwd");
        manifest.operations.push(entry);
        std::fs::create_dir_all(layout.manifest_path.parent().expect("parent")).expect("dirs");
        std::fs::write(
            &layout.manifest_path,
            serde_json::to_vec(&manifest).expect("encode"),
        )
        .expect("write");

        assert!(matches!(
            Manifest::load(&layout),
            Err(crate::quarantine::QuarantineError::Corrupt(_))
        ));
    }

    #[test]
    fn inconsistent_plan_roots_are_rejected_on_load() {
        let (_dir, layout) = layout();
        for (root, original) in [
            ("/", "/home/dev/.cache"),
            ("/home/dev/other", "/home/dev/.cache"),
        ] {
            let mut manifest = Manifest::default();
            let mut entry = record("op-root", original, OperationState::Quarantined);
            entry.plan_root = Some(root.to_owned());
            entry.payload_path = layout.payload_path("op-root");
            manifest.operations.push(entry);
            std::fs::create_dir_all(layout.manifest_path.parent().expect("parent")).expect("dirs");
            std::fs::write(
                &layout.manifest_path,
                serde_json::to_vec(&manifest).expect("encode"),
            )
            .expect("write");
            assert!(
                matches!(
                    Manifest::load(&layout),
                    Err(crate::quarantine::QuarantineError::Corrupt(_))
                ),
                "root {root} with original {original} must be rejected"
            );
        }
    }

    #[test]
    fn original_paths_inside_metadata_are_rejected() {
        let (_dir, layout) = layout();
        let inside = layout.data_root.join("state.json");
        assert!(super::validate_original_path(&layout, &inside).is_err());
        assert!(super::validate_original_path(&layout, std::path::Path::new("/")).is_err());
        assert!(
            super::validate_original_path(&layout, std::path::Path::new("/home/dev/../etc"))
                .is_err()
        );
    }

    #[test]
    fn duplicate_ids_are_rejected() {
        let (_dir, layout) = layout();
        let mut manifest = Manifest::default();
        let mut first = record("op-1", "/home/dev/a", OperationState::Quarantined);
        first.payload_path = layout.payload_path("op-1");
        let mut second = first.clone();
        second.original_path = PathBuf::from("/home/dev/b");
        manifest.push(first).expect("first");
        assert!(manifest.push(second).is_err());
    }

    #[test]
    fn terminal_records_are_pruned_but_live_records_are_kept() {
        let (_dir, layout) = layout();
        let mut manifest = Manifest::default();
        for index in 0..MAX_OPERATIONS_FOR_TEST {
            let id = format!("op-{index:04}");
            let state = if index % 2 == 0 {
                OperationState::Restored
            } else {
                OperationState::Quarantined
            };
            let mut entry = record(&id, &format!("/home/dev/{id}"), state);
            entry.payload_path = layout.payload_path(&id);
            entry.actual_allocated_bytes = Some(10);
            manifest.operations.push(entry);
        }
        manifest
            .save(&layout, None)
            .expect("pruning terminal records makes room");
        assert!(manifest.operations.len() <= super::MAX_OPERATIONS);
        assert_eq!(
            manifest
                .operations
                .iter()
                .filter(|operation| operation.state == OperationState::Quarantined)
                .count(),
            MAX_OPERATIONS_FOR_TEST / 2,
            "live payload records are never pruned"
        );
    }

    const MAX_OPERATIONS_FOR_TEST: usize = 500;
}
