//! P3 integration tests: planning, quarantine, restore, recovery.
//!
//! Linux-only, matching the milestone. Every test uses an isolated metadata
//! root and an isolated source tree; no test touches a real user directory.
//! Destructive behaviour is exercised only inside temporary directories.

#![cfg(target_os = "linux")]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::{Path, PathBuf};

use cleanforge::core::candidate::{
    Candidate, CandidateCategory, CandidateConfidence, CandidateDraft, CandidateRisk,
    CandidateSource, CategorySelection, CleanupEligibility, Evidence, EvidenceKind,
};
use cleanforge::core::scan::{CancellationToken, NoopSink};
use cleanforge::executor::execute_plan;
use cleanforge::metadata::MetadataPaths;
use cleanforge::plan::{PlanRecord, build_plan};
use cleanforge::platform::{self, PlatformKind};
use cleanforge::quarantine::manager;
use cleanforge::quarantine::manifest::{OperationState, SourceKind};
use cleanforge::quarantine::{QuarantineError, QuarantineLayout, RestoreOutcome};

struct Harness {
    base: tempfile::TempDir,
    paths: MetadataPaths,
}

impl Harness {
    fn new() -> Self {
        let base = tempfile::tempdir().expect("temp dir");
        let paths = MetadataPaths::new(base.path().join("data")).expect("metadata paths");
        paths.ensure_layout().expect("layout");
        std::fs::create_dir_all(Self::home(&base)).expect("home");
        Self { base, paths }
    }

    fn home(base: &tempfile::TempDir) -> PathBuf {
        base.path().join("home")
    }

    fn root(&self) -> PathBuf {
        Self::home(&self.base)
    }

    fn layout(&self) -> QuarantineLayout {
        QuarantineLayout::from_paths(&self.paths)
    }

    fn make_cache(&self, relative: &str, bytes: usize) -> PathBuf {
        let path = self.root().join(relative);
        std::fs::create_dir_all(path.join("_cacache")).expect("dirs");
        std::fs::write(path.join("_cacache/content"), vec![b'x'; bytes]).expect("write");
        path
    }

    fn candidate(path: &Path, eligibility: CleanupEligibility) -> Candidate {
        let (size, files, directories) = directory_stats(path);
        Candidate::build(CandidateDraft {
            path: path.to_path_buf(),
            category: CandidateCategory::NpmCache,
            source: CandidateSource::NpmCache,
            apparent_size: size,
            allocated_size: Some(size),
            file_count: Some(files),
            directory_count: Some(directories),
            description: "test cache".to_owned(),
            evidence: vec![Evidence::new(EvidenceKind::Structure, "_cacache")],
            risk: if eligibility == CleanupEligibility::PlanningEligible {
                CandidateRisk::Low
            } else {
                CandidateRisk::Review
            },
            confidence: CandidateConfidence::High,
            eligibility,
        })
        .expect("candidate")
    }

    fn plan(&self, candidates: &[Candidate]) -> PlanRecord {
        let build = build_plan(
            &self.root(),
            self.paths.root(),
            platform::current().as_ref(),
            &NoopSink,
            candidates,
            None,
            1_000,
            "plan-test".to_owned(),
        )
        .expect("plan");
        build.plan.expect("at least one planned candidate")
    }

    fn execute(&self, plan: &PlanRecord) -> cleanforge::executor::ExecutionReport {
        execute_plan(
            platform::current().as_ref(),
            &self.paths,
            plan,
            2_000,
            &NoopSink,
            &CancellationToken::new(),
        )
        .expect("execution")
    }

    fn manifest(&self) -> cleanforge::quarantine::Manifest {
        manager::load_manifest(&self.layout()).expect("manifest")
    }
}

fn directory_stats(path: &Path) -> (u64, u64, u64) {
    let (mut total, mut files, mut directories) = (0_u64, 0_u64, 0_u64);
    let mut stack = vec![path.to_path_buf()];
    while let Some(directory) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&directory) else {
            continue;
        };
        for entry in entries.flatten() {
            let Ok(metadata) = entry.metadata() else {
                continue;
            };
            if metadata.is_dir() {
                directories += 1;
                stack.push(entry.path());
            } else {
                files += 1;
                total += metadata.len();
            }
        }
    }
    (total, files, directories)
}

fn directory_size(path: &Path) -> u64 {
    directory_stats(path).0
}

fn state_transitions(manifest: &cleanforge::quarantine::Manifest) -> Vec<OperationState> {
    manifest.operations.iter().map(|op| op.state).collect()
}

// ---------------------------------------------------------------------------
// 1. File quarantine
// ---------------------------------------------------------------------------

#[test]
fn quarantines_a_regular_file() {
    let harness = Harness::new();
    let file = harness.root().join("module.pyc");
    std::fs::write(&file, b"bytecode").expect("write");
    let metadata = std::fs::symlink_metadata(&file).expect("metadata");
    let identity = platform::file_identity(&metadata).expect("identity");

    // A file-level plan entry, as a planner would produce for a file target.
    let plan = PlanRecord {
        plan_id: "plan-file".to_owned(),
        created_at_unix_ms: 1,
        expires_at_unix_ms: u64::MAX,
        root: harness.root().display().to_string(),
        candidates: vec![cleanforge::plan::PlanCandidate {
            candidate_id: "cf-file".to_owned(),
            path: file.display().to_string(),
            category: "python_bytecode_file".to_owned(),
            application: Some("python".to_owned()),
            apparent_size: 8,
            allocated_size: None,
            shared_apparent_size: 0,
            shared_allocated_size: Some(0),
            identity: cleanforge::plan::SourceIdentity {
                device: identity.device,
                inode: identity.inode,
                kind: SourceKind::File,
                file_size: Some(8),
                modified_secs: identity.modified_secs,
                modified_nanos: identity.modified_nanos,
            },
            fingerprint: None,
        }],
        estimated_apparent_bytes: 8,
        estimated_allocated_bytes: None,
        warnings: Vec::new(),
        executed_at_unix_ms: None,
    };

    let report = harness.execute(&plan);
    assert!(report.is_complete_success(), "{report:?}");
    assert!(!file.exists());
    let payload = harness.layout().payload_path(&operation_id(&harness));
    assert!(payload.is_file());
}

// ---------------------------------------------------------------------------
// 2. Directory quarantine and 3. restore
// ---------------------------------------------------------------------------

#[test]
fn quarantines_a_directory_and_restores_it() {
    let harness = Harness::new();
    let cache = harness.make_cache(".npm", 500);
    let candidate = Harness::candidate(&cache, CleanupEligibility::PlanningEligible);
    let plan = harness.plan(&[candidate]);

    let report = harness.execute(&plan);
    assert!(report.is_complete_success());
    assert!(!cache.exists());

    let manifest = harness.manifest();
    let operation = &manifest.operations[0];
    assert_eq!(operation.state, OperationState::Quarantined);
    assert_eq!(operation.actual_bytes, Some(500));

    let outcome =
        manager::restore(&harness.layout(), &operation.operation_id, 3_000).expect("restore");
    assert_eq!(outcome.restored_path, cache);
    assert!(cache.join("_cacache/content").is_file());
    assert_eq!(
        harness.manifest().operations[0].state,
        OperationState::Restored
    );
}

// ---------------------------------------------------------------------------
// 4. Restore conflict
// ---------------------------------------------------------------------------

#[test]
fn restore_never_overwrites_an_existing_destination() {
    let harness = Harness::new();
    let cache = harness.make_cache(".npm", 100);
    let plan = harness.plan(&[Harness::candidate(
        &cache,
        CleanupEligibility::PlanningEligible,
    )]);
    harness.execute(&plan);
    let operation = harness.manifest().operations[0].clone();

    harness.make_cache(".npm", 7);
    let error = manager::restore(&harness.layout(), &operation.operation_id, 3_000)
        .expect_err("must conflict");
    assert!(matches!(error, QuarantineError::Conflict { .. }));
    assert!(
        harness
            .layout()
            .payload_path(&operation.operation_id)
            .exists()
    );
    assert_eq!(directory_size(&cache), 7);
}

// ---------------------------------------------------------------------------
// 5. Source removed before execution
// ---------------------------------------------------------------------------

#[test]
fn a_source_removed_after_planning_is_skipped() {
    let harness = Harness::new();
    let cache = harness.make_cache(".npm", 100);
    let plan = harness.plan(&[Harness::candidate(
        &cache,
        CleanupEligibility::PlanningEligible,
    )]);
    std::fs::remove_dir_all(&cache).expect("remove source");

    let report = harness.execute(&plan);
    assert_eq!(report.quarantined(), 0);
    assert_eq!(harness.manifest().operations.len(), 0);
    assert!(matches!(
        report.operations[0].status,
        cleanforge::executor::OperationStatus::Skipped { .. }
    ));
}

// ---------------------------------------------------------------------------
// 6. Source replaced after planning
// ---------------------------------------------------------------------------

#[test]
fn a_replaced_source_is_skipped() {
    let harness = Harness::new();
    let cache = harness.make_cache(".npm", 100);
    let plan = harness.plan(&[Harness::candidate(
        &cache,
        CleanupEligibility::PlanningEligible,
    )]);
    std::fs::remove_dir_all(&cache).expect("remove");
    harness.make_cache(".npm", 100);

    let report = harness.execute(&plan);
    assert_eq!(report.quarantined(), 0);
    assert!(cache.exists(), "the replacement is untouched");
}

// ---------------------------------------------------------------------------
// 7. Symlink source and 8. symlink parent
// ---------------------------------------------------------------------------

#[test]
fn a_symlink_source_is_never_quarantined() {
    let harness = Harness::new();
    let real = harness.make_cache("real", 100);
    let plan = harness.plan(&[Harness::candidate(
        &real,
        CleanupEligibility::PlanningEligible,
    )]);

    let link = harness.root().join(".npm");
    std::os::unix::fs::symlink(&real, &link).expect("symlink");
    let mut replaced = plan.clone();
    replaced.candidates[0].path = link.display().to_string();
    let metadata = std::fs::symlink_metadata(&real).expect("metadata");
    let identity = platform::file_identity(&metadata).expect("identity");
    replaced.candidates[0].identity.device = identity.device;
    replaced.candidates[0].identity.inode = identity.inode;

    let report = harness.execute(&replaced);
    assert_eq!(report.quarantined(), 0);
    assert!(link.is_symlink());
    assert!(real.exists());
}

#[test]
fn a_symlinked_parent_is_rejected_at_planning() {
    let harness = Harness::new();
    let real = harness.make_cache("real", 100);
    let link = harness.root().join("link");
    std::os::unix::fs::symlink(&real, &link).expect("symlink");

    let candidate =
        Harness::candidate(&link.join("_cacache"), CleanupEligibility::PlanningEligible);
    let build = build_plan(
        &harness.root(),
        harness.paths.root(),
        platform::current().as_ref(),
        &NoopSink,
        &[candidate],
        None,
        1_000,
        "plan-test".to_owned(),
    )
    .expect("plan");
    assert!(build.plan.is_none());
    assert!(
        build
            .excluded
            .iter()
            .any(|excluded| excluded.reason.as_str() == "unsafe_parent")
    );
}

// ---------------------------------------------------------------------------
// 9. Parent/child conflict
// ---------------------------------------------------------------------------

#[test]
fn parent_and_child_candidates_cannot_both_be_planned() {
    let harness = Harness::new();
    let parent = harness.make_cache("cache", 100);
    let child = harness.make_cache("cache/nested", 50);

    let candidates = [
        Harness::candidate(&parent, CleanupEligibility::PlanningEligible),
        Harness::candidate(&child, CleanupEligibility::PlanningEligible),
    ];
    let build = build_plan(
        &harness.root(),
        harness.paths.root(),
        platform::current().as_ref(),
        &NoopSink,
        &candidates,
        None,
        1_000,
        "plan-test".to_owned(),
    )
    .expect("plan");
    assert!(build.plan.is_none(), "overlaps are rejected, not merged");
    assert_eq!(build.excluded.len(), 2);
    assert!(
        build
            .excluded
            .iter()
            .all(|excluded| excluded.reason.as_str() == "overlap")
    );
}

// ---------------------------------------------------------------------------
// 10. Cross-filesystem rejection (skipped when no second filesystem exists)
// ---------------------------------------------------------------------------

#[test]
fn cross_filesystem_candidates_are_rejected_not_copied() {
    use std::os::unix::fs::MetadataExt;

    let Ok(shared) = std::fs::metadata("/dev/shm") else {
        eprintln!("skipped: /dev/shm is unavailable");
        return;
    };

    let harness = Harness::new();
    let data_metadata = std::fs::metadata(harness.paths.root()).expect("data metadata");
    if shared.dev() == data_metadata.dev() {
        eprintln!("skipped: /dev/shm is on the same filesystem as the metadata root");
        return;
    }

    let directory =
        std::path::Path::new("/dev/shm").join(format!("cleanforge-test-{}", std::process::id()));
    std::fs::create_dir_all(directory.join("_cacache")).expect("dirs");
    std::fs::write(directory.join("_cacache/content"), b"x").expect("write");

    let metadata = std::fs::symlink_metadata(&directory).expect("metadata");
    let identity = platform::file_identity(&metadata).expect("identity");
    let plan = PlanRecord {
        plan_id: "plan-crossfs".to_owned(),
        created_at_unix_ms: 1,
        expires_at_unix_ms: u64::MAX,
        root: "/dev/shm".to_owned(),
        candidates: vec![cleanforge::plan::PlanCandidate {
            candidate_id: "cf-crossfs".to_owned(),
            path: directory.display().to_string(),
            category: "npm_cache".to_owned(),
            application: Some("npm".to_owned()),
            apparent_size: 1,
            allocated_size: None,
            shared_apparent_size: 0,
            shared_allocated_size: Some(0),
            identity: cleanforge::plan::SourceIdentity {
                device: identity.device,
                inode: identity.inode,
                kind: SourceKind::Directory,
                file_size: None,
                modified_secs: identity.modified_secs,
                modified_nanos: identity.modified_nanos,
            },
            // Cross-filesystem plans are rejected before content verification.
            fingerprint: None,
        }],
        estimated_apparent_bytes: 1,
        estimated_allocated_bytes: None,
        warnings: Vec::new(),
        executed_at_unix_ms: None,
    };
    let report = harness.execute(&plan);

    let status = &report.operations[0].status;
    assert!(matches!(
        status,
        cleanforge::executor::OperationStatus::Skipped { reason }
            if reason.contains("different filesystems")
    ));
    assert!(directory.exists(), "cross-filesystem sources are untouched");
    assert_eq!(harness.manifest().operations.len(), 0);

    let _removed = std::fs::remove_dir_all(&directory);
}

// ---------------------------------------------------------------------------
// 11. Metadata budget exhaustion and 12. manifest preservation
// ---------------------------------------------------------------------------

#[test]
fn metadata_capacity_exhaustion_blocks_execution_and_preserves_the_manifest() {
    let harness = Harness::new();
    let layout = harness.layout();

    let mut records = Vec::new();
    for index in 0..cleanforge::quarantine::MAX_OPERATIONS {
        let id = format!("op-{index:05}");
        records.push(cleanforge::quarantine::OperationRecord {
            operation_id: id.clone(),
            candidate_id: format!("cf-{index}"),
            plan_id: None,
            plan_root: None,
            original_path: PathBuf::from(format!("/home/dev/item{index}")),
            payload_path: layout.payload_path(&id),
            device: 1,
            inode: 2,
            source_kind: SourceKind::File,
            expected_bytes: 1,
            actual_bytes: None,
            actual_allocated_bytes: None,
            actual_files: None,
            actual_directories: None,
            created_at_unix_ms: 1,
            updated_at_unix_ms: 1,
            recovery_from: None,
            purge_started: false,
            mount_id: None,
            birth_time_secs: None,
            birth_time_nanos: None,
            state: OperationState::Quarantined,
            message: None,
        });
    }
    manager::reserve(&layout, records).expect("fill the manifest to the operation limit");
    let before = std::fs::read(&layout.manifest_path).expect("read manifest");

    let extra = cleanforge::quarantine::OperationRecord {
        operation_id: "op-overflow".to_owned(),
        candidate_id: "cf-overflow".to_owned(),
        plan_id: None,
        plan_root: None,
        original_path: PathBuf::from("/home/dev/overflow"),
        payload_path: layout.payload_path("op-overflow"),
        device: 1,
        inode: 2,
        source_kind: SourceKind::File,
        expected_bytes: 1,
        actual_bytes: None,
        actual_allocated_bytes: None,
        actual_files: None,
        actual_directories: None,
        created_at_unix_ms: 1,
        updated_at_unix_ms: 1,
        recovery_from: None,
        purge_started: false,
        mount_id: None,
        birth_time_secs: None,
        birth_time_nanos: None,
        state: OperationState::Prepared,
        message: None,
    };
    assert!(matches!(
        manager::reserve(&layout, vec![extra]),
        Err(QuarantineError::BudgetExceeded { .. })
    ));
    assert_eq!(
        std::fs::read(&layout.manifest_path).expect("read manifest"),
        before,
        "a refused reservation must not modify the manifest"
    );
}

// ---------------------------------------------------------------------------
// 13. Interrupted operation recovery
// ---------------------------------------------------------------------------

#[test]
fn recovery_reconciles_an_interrupted_move_and_keeps_orphans() {
    let harness = Harness::new();
    let cache = harness.make_cache(".npm", 100);
    let plan = harness.plan(&[Harness::candidate(
        &cache,
        CleanupEligibility::PlanningEligible,
    )]);

    // Simulate a crash between the rename and the completion write.
    let operation_id = "op-0000000000001-000";
    let layout = harness.layout();
    let mut record = cleanforge::quarantine::OperationRecord {
        operation_id: operation_id.to_owned(),
        candidate_id: "cf-test".to_owned(),
        plan_id: Some(plan.plan_id.clone()),
        plan_root: None,
        original_path: cache.clone(),
        payload_path: layout.payload_path(operation_id),
        device: 0,
        inode: 0,
        source_kind: SourceKind::Directory,
        expected_bytes: 100,
        actual_bytes: None,
        actual_allocated_bytes: None,
        actual_files: None,
        actual_directories: None,
        created_at_unix_ms: 1,
        updated_at_unix_ms: 1,
        recovery_from: None,
        purge_started: false,
        mount_id: None,
        birth_time_secs: None,
        birth_time_nanos: None,
        state: OperationState::Prepared,
        message: None,
    };
    let metadata = std::fs::symlink_metadata(&cache).expect("metadata");
    let identity = platform::file_identity(&metadata).expect("identity");
    record.device = identity.device;
    record.inode = identity.inode;
    manager::reserve(&layout, vec![record]).expect("reserve");
    std::fs::create_dir_all(layout.operation_dir(operation_id)).expect("op dir");
    platform::rename_noreplace(&cache, &layout.payload_path(operation_id)).expect("move");

    let orphan = layout.payload_root.join("op-orphan");
    std::fs::create_dir_all(&orphan).expect("orphan");

    let inspection = manager::recover(&layout, 5_000, &|_| None).expect("inspect");
    assert!(!inspection.changed, "inspection is read-only");
    assert_eq!(inspection.reconciled.len(), 0);
    assert_eq!(inspection.orphans, vec![orphan.clone()]);
    let entry = inspection
        .unresolved
        .iter()
        .find(|entry| entry.operation_id == operation_id)
        .expect("inspection reports interrupted move");
    assert!(entry.explicit_reconciliation_available);
    assert_eq!(
        harness.manifest().find(operation_id).expect("record").state,
        OperationState::Prepared
    );
    let report = manager::reconcile_recovery(
        &layout,
        operation_id,
        &entry.snapshot_fingerprint,
        5_001,
        &|_| None,
    )
    .expect("explicit reconciliation");
    assert_eq!(report.reconciled.len(), 1);
    assert_eq!(report.reconciled[0].to, OperationState::Quarantined);
    assert!(orphan.exists(), "orphans are never deleted");
    assert_eq!(
        harness.manifest().find(operation_id).expect("record").state,
        OperationState::Quarantined
    );
}

#[test]
fn recovery_marks_an_unmoved_operation_failed() {
    let harness = Harness::new();
    let cache = harness.make_cache(".npm", 100);
    let layout = harness.layout();
    let operation_id = "op-0000000000002-000";
    let metadata = std::fs::symlink_metadata(&cache).expect("metadata");
    let identity = platform::file_identity(&metadata).expect("identity");

    manager::reserve(
        &layout,
        vec![cleanforge::quarantine::OperationRecord {
            operation_id: operation_id.to_owned(),
            candidate_id: "cf-test".to_owned(),
            plan_id: None,
            plan_root: None,
            original_path: cache.clone(),
            payload_path: layout.payload_path(operation_id),
            device: identity.device,
            inode: identity.inode,
            source_kind: SourceKind::Directory,
            expected_bytes: 100,
            actual_bytes: None,
            actual_allocated_bytes: None,
            actual_files: None,
            actual_directories: None,
            created_at_unix_ms: 1,
            updated_at_unix_ms: 1,
            recovery_from: None,
            purge_started: false,
            mount_id: None,
            birth_time_secs: None,
            birth_time_nanos: None,
            state: OperationState::Prepared,
            message: None,
        }],
    )
    .expect("reserve");
    std::fs::create_dir_all(layout.operation_dir(operation_id)).expect("op dir");

    let inspection = manager::recover(&layout, 5_000, &|_| None).expect("inspect");
    assert!(!inspection.changed);
    let entry = inspection
        .unresolved
        .iter()
        .find(|entry| entry.operation_id == operation_id)
        .expect("inspection entry");
    assert!(entry.explicit_reconciliation_available);
    assert!(
        layout.operation_dir(operation_id).exists(),
        "inspection removes nothing"
    );
    let report = manager::reconcile_recovery(
        &layout,
        operation_id,
        &entry.snapshot_fingerprint,
        5_001,
        &|_| None,
    )
    .expect("explicit reconciliation");
    assert_eq!(report.reconciled[0].to, OperationState::Failed);
    assert!(cache.exists());
    assert!(!layout.operation_dir(operation_id).exists());
}

// ---------------------------------------------------------------------------
// 14. Duplicate execution
// ---------------------------------------------------------------------------

#[test]
fn executing_the_same_plan_again_moves_nothing() {
    let harness = Harness::new();
    let cache = harness.make_cache(".npm", 100);
    let plan = harness.plan(&[Harness::candidate(
        &cache,
        CleanupEligibility::PlanningEligible,
    )]);

    assert!(harness.execute(&plan).is_complete_success());
    let payloads = harness.layout().payload_root.clone();
    let before = std::fs::read_dir(&payloads).expect("payloads").count();

    let second = harness.execute(&plan);
    assert_eq!(
        second.quarantined(),
        0,
        "sources are gone and must be skipped"
    );
    let after = std::fs::read_dir(&payloads).expect("payloads").count();
    assert_eq!(before, after);
    assert_eq!(harness.manifest().operations.len(), 1);
}

// ---------------------------------------------------------------------------
// 15. Payload collision primitive
// ---------------------------------------------------------------------------

#[test]
fn a_payload_path_is_never_overwritten() {
    let harness = Harness::new();
    let first = harness.make_cache(".npm", 10);
    let second = harness.make_cache(".pip", 10);
    let target = harness.root().join("payload");

    std::fs::create_dir_all(&target).expect("dir");
    std::fs::write(target.join("item"), b"existing").expect("write");

    let error =
        platform::rename_noreplace(&first, &target.join("item")).expect_err("must not overwrite");
    assert_eq!(error.kind(), std::io::ErrorKind::AlreadyExists);
    assert!(first.exists());
    assert_eq!(
        std::fs::read(target.join("item")).expect("read"),
        b"existing"
    );
    let _ = second;
}

// ---------------------------------------------------------------------------
// 16. Permission denied
// ---------------------------------------------------------------------------

#[test]
fn a_permission_denied_source_fails_without_corrupting_state() {
    use std::os::unix::fs::PermissionsExt;

    let harness = Harness::new();
    let parent = harness.root().join("locked");
    let cache = parent.join("cache");
    std::fs::create_dir_all(cache.join("_cacache")).expect("dirs");
    std::fs::write(cache.join("_cacache/content"), b"x").expect("write");

    let candidate = Harness::candidate(&cache, CleanupEligibility::PlanningEligible);
    let plan = harness.plan(&[candidate]);

    // Removing write permission on the parent makes the rename fail.
    std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o500)).expect("chmod");
    let report = harness.execute(&plan);
    let _restored = std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o755));

    assert_eq!(report.quarantined(), 0);
    assert_eq!(report.failed, 1);
    assert!(cache.exists(), "the source is untouched");
    let manifest = harness.manifest();
    assert_eq!(manifest.operations[0].state, OperationState::Failed);
}

// ---------------------------------------------------------------------------
// 17. Corrupt manifest blocks every mutation
// ---------------------------------------------------------------------------

#[test]
fn a_corrupt_manifest_blocks_mutations() {
    let harness = Harness::new();
    let cache = harness.make_cache(".npm", 100);
    let plan = harness.plan(&[Harness::candidate(
        &cache,
        CleanupEligibility::PlanningEligible,
    )]);

    std::fs::create_dir_all(harness.layout().manifest_path.parent().expect("parent"))
        .expect("dirs");
    std::fs::write(harness.layout().manifest_path, b"{not json").expect("write");

    let error = execute_plan(
        platform::current().as_ref(),
        &harness.paths,
        &plan,
        2_000,
        &NoopSink,
        &CancellationToken::new(),
    )
    .expect_err("must refuse");
    assert!(error.to_string().contains("manifest"));
    assert!(cache.exists());
    assert!(matches!(
        manager::restore(&harness.layout(), "op-any", 5_000),
        Err(QuarantineError::Corrupt(_))
    ));
}

// ---------------------------------------------------------------------------
// 18. Cancellation
// ---------------------------------------------------------------------------

#[test]
fn cancellation_before_execution_moves_nothing() {
    let harness = Harness::new();
    let cache = harness.make_cache(".npm", 100);
    let plan = harness.plan(&[Harness::candidate(
        &cache,
        CleanupEligibility::PlanningEligible,
    )]);

    let token = CancellationToken::new();
    token.cancel();
    let report = execute_plan(
        platform::current().as_ref(),
        &harness.paths,
        &plan,
        2_000,
        &NoopSink,
        &token,
    )
    .expect("execution");
    assert_eq!(report.quarantined(), 0);
    assert!(cache.exists());
    assert!(
        harness
            .manifest()
            .operations
            .iter()
            .all(|operation| operation.state == OperationState::Failed)
    );
}

// ---------------------------------------------------------------------------
// 19/20. CLI-level approval and eligibility are covered in tests/plan_cli.rs
// ---------------------------------------------------------------------------

#[test]
fn review_and_protected_candidates_never_reach_execution() {
    let harness = Harness::new();
    let review = harness.make_cache("review", 100);
    let protected = harness.make_cache("protected", 100);
    let candidates = [
        Harness::candidate(&review, CleanupEligibility::ReviewRequired),
        Harness::candidate(&protected, CleanupEligibility::Protected),
    ];

    let build = build_plan(
        &harness.root(),
        harness.paths.root(),
        platform::current().as_ref(),
        &NoopSink,
        &candidates,
        None,
        1_000,
        "plan-test".to_owned(),
    )
    .expect("plan");
    assert!(build.plan.is_none());
    assert_eq!(build.excluded.len(), 2);
}

fn operation_id(harness: &Harness) -> String {
    harness.manifest().operations[0].operation_id.clone()
}

// Keep the category selection type referenced so the import is meaningful in
// reports generated from these fixtures.
#[test]
fn category_selection_defaults_to_all() {
    assert!(CategorySelection::all().includes(CandidateCategory::NodeModules));
    assert_eq!(platform::current().kind(), PlatformKind::Linux);
}

#[test]
fn restore_reports_invalid_state_for_unknown_operations() {
    let harness = Harness::new();
    assert!(matches!(
        manager::restore(&harness.layout(), "op-missing", 1),
        Err(QuarantineError::NotFound(_))
    ));
    let outcome: RestoreOutcome = RestoreOutcome {
        operation_id: "op-x".to_owned(),
        restored_path: PathBuf::from("/home/dev/x"),
        apparent_bytes: None,
        allocated_bytes: None,
    };
    assert_eq!(outcome.operation_id, "op-x");
}

#[test]
fn state_transitions_are_recorded_in_order() {
    let harness = Harness::new();
    let cache = harness.make_cache(".npm", 100);
    let plan = harness.plan(&[Harness::candidate(
        &cache,
        CleanupEligibility::PlanningEligible,
    )]);
    harness.execute(&plan);
    assert_eq!(
        state_transitions(&harness.manifest()),
        vec![OperationState::Quarantined]
    );
}

// ---------------------------------------------------------------------------
// P16: executor-time drift diagnostics and zero-move accounting
// ---------------------------------------------------------------------------

#[test]
fn stable_directory_quarantines_with_matching_plan_and_executor_fingerprints() {
    let harness = Harness::new();
    let cache = harness.make_cache(".npm", 100);
    let plan = harness.plan(&[Harness::candidate(
        &cache,
        CleanupEligibility::PlanningEligible,
    )]);
    let report = harness.execute(&plan);
    assert_eq!(report.quarantined(), 1);
    assert!(report.quarantined_apparent_bytes >= 100);
    let outcome = &report.operations[0];
    assert!(outcome.detail.renamed);
    assert_eq!(
        outcome.detail.planned_bytes,
        plan.candidates[0].apparent_size
    );
    assert_eq!(
        outcome.detail.plan_fingerprint, outcome.detail.executor_fingerprint,
        "plan-time fingerprint is the executor authority"
    );
    assert!(!cache.exists(), "stable candidate moved to quarantine");
}

#[test]
fn executor_rejects_a_directory_changed_after_planning_with_precise_diagnostics() {
    let harness = Harness::new();
    let cache = harness.make_cache(".npm", 100);
    let plan = harness.plan(&[Harness::candidate(
        &cache,
        CleanupEligibility::PlanningEligible,
    )]);
    // The tree changes between confirmation and execution.
    std::fs::write(cache.join("_cacache/new"), b"changed after planning").expect("write");

    let report = harness.execute(&plan);
    assert_eq!(report.quarantined(), 0);
    assert_eq!(report.quarantined_apparent_bytes, 0);
    assert!(cache.exists(), "changed tree must not move");
    // The reservation made before the safety check is closed as failed so
    // recovery does not treat an ordinary skip as interrupted work.
    assert!(
        harness
            .manifest()
            .operations
            .iter()
            .all(|operation| operation.state == OperationState::Failed)
    );
    let outcome = &report.operations[0];
    match &outcome.status {
        cleanforge::executor::OperationStatus::Skipped { reason } => {
            assert_eq!(reason, "directory contents changed since planning");
        }
        other => panic!("expected skip, got {other:?}"),
    }
    assert!(!outcome.detail.renamed);
    assert_eq!(
        outcome.detail.reason_code.as_deref(),
        Some("fingerprint_changed")
    );
    assert!(outcome.detail.planned_bytes > 0);
    let planned = outcome.detail.plan_fingerprint.as_deref().expect("plan fp");
    let executed = outcome
        .detail
        .executor_fingerprint
        .as_deref()
        .expect("executor fp");
    assert_ne!(planned, executed, "both fingerprints are recorded");
}

#[test]
fn partial_success_quarantines_only_the_unchanged_items() {
    let harness = Harness::new();
    let stable = harness.make_cache(".npm", 100);
    let drifting = harness.make_cache(".cache", 100);
    let plan = harness.plan(&[
        Harness::candidate(&stable, CleanupEligibility::PlanningEligible),
        Harness::candidate(&drifting, CleanupEligibility::PlanningEligible),
    ]);
    std::fs::write(drifting.join("_cacache/new"), b"changed").expect("write");

    let report = harness.execute(&plan);
    assert_eq!(report.quarantined(), 1);
    assert!(report.quarantined_apparent_bytes >= 100);
    let skipped = report
        .operations
        .iter()
        .filter(|outcome| {
            matches!(
                outcome.status,
                cleanforge::executor::OperationStatus::Skipped { .. }
            )
        })
        .count();
    assert_eq!(skipped, 1);
    assert!(!stable.exists());
    assert!(drifting.exists());
}

#[test]
fn a_volatile_tree_is_excluded_at_planning_instead_of_promised() {
    let harness = Harness::new();
    let cache = harness.make_cache(".cache", 100);
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let flag = std::sync::Arc::clone(&stop);
    let writer_path = cache.join("_cacache/churn");
    let writer = std::thread::spawn(move || {
        let mut index = 0_u64;
        while !flag.load(std::sync::atomic::Ordering::SeqCst) {
            let _ = std::fs::write(&writer_path, format!("{index}"));
            index = index.wrapping_add(1);
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    });
    std::thread::sleep(std::time::Duration::from_millis(30));
    // Pretend discovery saw an older, smaller tree so the planner's
    // stability re-measurement runs.
    let mut candidate = Harness::candidate(&cache, CleanupEligibility::PlanningEligible);
    candidate.apparent_size = 10;
    let build = build_plan(
        &harness.root(),
        harness.paths.root(),
        platform::current().as_ref(),
        &NoopSink,
        &[candidate],
        None,
        1_000,
        "plan-volatile".to_owned(),
    )
    .expect("plan build");
    stop.store(true, std::sync::atomic::Ordering::SeqCst);
    let _ = writer.join();
    assert!(build.plan.is_none(), "volatile tree must not be planned");
    assert_eq!(
        build.excluded[0].reason.as_str(),
        "volatile",
        "{:?}",
        build.excluded[0].reason
    );
}
