//! P3.1 regression tests: directory content revalidation.
//!
//! These tests plan a directory from a complete metadata fingerprint, mutate
//! specific parts of the tree, and verify that execution refuses to quarantine
//! unless the tree still matches the plan. The "preserved parent mtime" case is
//! the one that top-level identity alone cannot detect.

#![cfg(target_os = "linux")]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs::{File, FileTimes};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use cleanforge::core::candidate::{
    Candidate, CandidateCategory, CandidateConfidence, CandidateDraft, CandidateRisk,
    CandidateSource, CleanupEligibility, Evidence, EvidenceKind,
};
use cleanforge::core::scan::{CancellationToken, NoopSink};
use cleanforge::executor::{OperationStatus, execute_plan};
use cleanforge::metadata::MetadataPaths;
use cleanforge::plan::{PlanRecord, build_plan};
use cleanforge::platform;

struct Harness {
    base: tempfile::TempDir,
    paths: MetadataPaths,
}

impl Harness {
    fn new() -> Self {
        let base = tempfile::tempdir().expect("temp dir");
        let paths = MetadataPaths::new(base.path().join("data")).expect("paths");
        paths.ensure_layout().expect("layout");
        Self { base, paths }
    }

    fn root(&self) -> PathBuf {
        self.base.path().join("home")
    }

    fn make_cache(&self) -> PathBuf {
        let root = self.root().join("cache");
        std::fs::create_dir_all(root.join("nested")).expect("dirs");
        std::fs::write(root.join("top.bin"), b"top-content").expect("write");
        std::fs::write(root.join("nested/deep.bin"), b"deep-content").expect("write");
        root
    }

    fn candidate(path: &Path) -> Candidate {
        let (bytes, files, directories) = stats(path);
        Candidate::build(CandidateDraft {
            path: path.to_path_buf(),
            category: CandidateCategory::NpmCache,
            source: CandidateSource::NpmCache,
            apparent_size: bytes,
            allocated_size: None,
            file_count: Some(files),
            directory_count: Some(directories),
            description: "test cache".to_owned(),
            evidence: vec![Evidence::new(EvidenceKind::Structure, "_cacache")],
            risk: CandidateRisk::Low,
            confidence: CandidateConfidence::High,
            eligibility: CleanupEligibility::PlanningEligible,
        })
        .expect("candidate")
    }

    fn node_candidate(path: &Path) -> Candidate {
        let (bytes, files, directories) = stats(path);
        Candidate::build(CandidateDraft {
            path: path.to_path_buf(),
            category: CandidateCategory::NodeBuild,
            source: CandidateSource::NodeArtifacts,
            apparent_size: bytes,
            allocated_size: None,
            file_count: Some(files),
            directory_count: Some(directories),
            description: "test build output".to_owned(),
            evidence: vec![Evidence::new(EvidenceKind::Structure, "dist")],
            risk: CandidateRisk::Low,
            confidence: CandidateConfidence::High,
            eligibility: CleanupEligibility::PlanningEligible,
        })
        .expect("candidate")
    }

    fn plan(&self, path: &Path) -> PlanRecord {
        build_plan(
            &self.root(),
            self.paths.root(),
            platform::current().as_ref(),
            &NoopSink,
            &[Self::candidate(path)],
            None,
            1_000,
            "plan-test".to_owned(),
        )
        .expect("plan")
        .plan
        .expect("planned candidate")
    }

    fn opencode_candidate(path: &Path) -> Candidate {
        let (bytes, files, directories) = stats(path);
        let measured = cleanforge::plan::measure_directory(
            platform::current().as_ref(),
            path,
            &NoopSink,
            &CancellationToken::new(),
        )
        .expect("fingerprint");
        let mut candidate = Candidate::build(CandidateDraft {
            path: path.to_path_buf(),
            category: CandidateCategory::OpenCodeCache,
            source: CandidateSource::OpenCode,
            apparent_size: bytes,
            allocated_size: None,
            file_count: Some(files),
            directory_count: Some(directories),
            description: "test OpenCode cache".to_owned(),
            evidence: vec![Evidence::new(EvidenceKind::Structure, "models.json")],
            risk: CandidateRisk::Low,
            confidence: CandidateConfidence::High,
            eligibility: CleanupEligibility::PlanningEligible,
        })
        .expect("candidate");
        candidate.audit_fingerprint = Some(measured.fingerprint.canonical());
        candidate
    }

    fn plan_opencode(&self, path: &Path) -> PlanRecord {
        build_plan(
            &self.root(),
            self.paths.root(),
            platform::current().as_ref(),
            &NoopSink,
            &[Self::opencode_candidate(path)],
            None,
            1_000,
            "plan-opencode-test".to_owned(),
        )
        .expect("plan")
        .plan
        .expect("planned candidate")
    }

    fn plan_node(&self, path: &Path) -> PlanRecord {
        build_plan(
            &self.root(),
            self.paths.root(),
            platform::current().as_ref(),
            &NoopSink,
            &[Self::node_candidate(path)],
            None,
            1_000,
            "plan-node-test".to_owned(),
        )
        .expect("plan")
        .plan
        .expect("planned candidate")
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
}

fn stats(path: &Path) -> (u64, u64, u64) {
    let (mut bytes, mut files, mut directories) = (0_u64, 0_u64, 0_u64);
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
                bytes += metadata.len();
            }
        }
    }
    (bytes, files, directories)
}

fn assert_skipped(report: &cleanforge::executor::ExecutionReport, needle: &str) {
    assert_eq!(report.quarantined(), 0, "{report:?}");
    match &report.operations[0].status {
        OperationStatus::Skipped { reason } => {
            assert!(reason.contains(needle), "reason was: {reason}");
        }
        other => panic!("expected a skip, got {other:?}"),
    }
}

fn assert_untouched(path: &Path) {
    assert!(path.exists(), "the source must be untouched");
    assert!(
        std::fs::read_dir(path)
            .expect("source readable")
            .next()
            .is_some(),
        "the source must still contain data"
    );
}

fn set_directory_mtime(path: &Path, seconds: i64, nanos: i64) {
    let file = File::open(path).expect("open directory");
    let duration = Duration::new(seconds.unsigned_abs(), u32::try_from(nanos).unwrap_or(0));
    let time = if seconds >= 0 {
        SystemTime::UNIX_EPOCH + duration
    } else {
        SystemTime::UNIX_EPOCH - duration
    };
    file.set_times(FileTimes::new().set_modified(time))
        .expect("set directory mtime");
}

#[test]
fn existing_nested_file_content_modified_after_planning_is_rejected() {
    let harness = Harness::new();
    let root = harness.make_cache();
    let plan = harness.plan(&root);

    // Same size, different bytes: only the file metadata reveals it.
    std::fs::write(root.join("nested/deep.bin"), b"DEEP-CONTENT").expect("modify");

    let report = harness.execute(&plan);
    assert_skipped(&report, "changed since planning");
    assert_untouched(&root);
}

#[test]
fn node_build_output_modified_after_planning_is_rejected() {
    let harness = Harness::new();
    let project = harness.root().join("project");
    std::fs::create_dir_all(project.join("dist/assets")).expect("dirs");
    std::fs::write(
        project.join("package.json"),
        br#"{"name":"app","scripts":{"build":"vite build"},"devDependencies":{"vite":"^5"}}"#,
    )
    .expect("write");
    std::fs::write(project.join("dist/index.html"), b"<html></html>").expect("write");
    std::fs::write(project.join("dist/assets/app.js"), b"first").expect("write");

    let dist = project.join("dist");
    let plan = harness.plan_node(&dist);
    std::fs::write(dist.join("assets/app.js"), b"second").expect("modify");

    let report = harness.execute(&plan);
    assert_skipped(&report, "changed since planning");
    assert_untouched(&dist);
}

#[test]
fn opencode_cache_modified_after_planning_is_rejected() {
    let harness = Harness::new();
    let cache = harness.root().join("cache/opencode");
    std::fs::create_dir_all(cache.join("bin")).expect("dirs");
    std::fs::write(cache.join("models.json"), br#"{"models":[]}"#).expect("write");
    std::fs::write(cache.join("bin/rg"), b"rg").expect("write");

    let plan = harness.plan_opencode(&cache);
    std::fs::write(cache.join("bin/rg"), b"RG").expect("modify");

    let report = harness.execute(&plan);
    assert_skipped(&report, "changed since planning");
    assert_untouched(&cache);
}

#[test]
fn nested_file_replacement_is_rejected() {
    let harness = Harness::new();
    let root = harness.make_cache();
    let plan = harness.plan(&root);

    std::fs::remove_file(root.join("nested/deep.bin")).expect("remove");
    std::fs::write(root.join("nested/deep.bin"), b"deep-content").expect("recreate");

    let report = harness.execute(&plan);
    assert_skipped(&report, "changed since planning");
    assert_untouched(&root);
}

#[test]
fn nested_directory_modification_is_rejected() {
    let harness = Harness::new();
    let root = harness.make_cache();
    let plan = harness.plan(&root);

    std::fs::create_dir(root.join("nested/extra")).expect("mkdir");
    std::fs::write(root.join("nested/extra/file"), b"extra").expect("write");

    let report = harness.execute(&plan);
    assert_skipped(&report, "changed since planning");
    assert_untouched(&root);
}

#[test]
fn new_nested_file_is_rejected() {
    let harness = Harness::new();
    let root = harness.make_cache();
    let plan = harness.plan(&root);

    std::fs::write(root.join("nested/new.bin"), b"new").expect("write");

    let report = harness.execute(&plan);
    assert_skipped(&report, "changed since planning");
    assert_untouched(&root);
}

#[test]
fn removed_nested_file_is_rejected() {
    let harness = Harness::new();
    let root = harness.make_cache();
    let plan = harness.plan(&root);

    // Removing inside the nested directory leaves the top-level directory
    // mtime unchanged, so only the content fingerprint can detect it.
    std::fs::remove_file(root.join("nested/deep.bin")).expect("remove");

    let report = harness.execute(&plan);
    assert_skipped(&report, "changed since planning");
    assert_untouched(&root);
}

#[test]
fn modification_that_preserves_parent_directory_mtimes_is_rejected() {
    let harness = Harness::new();
    let root = harness.make_cache();
    let plan = harness.plan(&root);

    let top = std::fs::metadata(&root).expect("top metadata");
    let nested = std::fs::metadata(root.join("nested")).expect("nested metadata");
    let (top_secs, top_nanos) = (metadata_secs(&top), metadata_nanos(&top));
    let (nested_secs, nested_nanos) = (metadata_secs(&nested), metadata_nanos(&nested));

    // Modify content and then restore every directory mtime on the path so the
    // top-level identity check cannot notice.
    std::fs::write(root.join("nested/deep.bin"), b"FORGED-CONTENT").expect("modify");
    set_directory_mtime(&root.join("nested"), nested_secs, nested_nanos);
    set_directory_mtime(&root, top_secs, top_nanos);

    // Prove the gap is real: the directory metadata now matches the plan.
    let after = std::fs::metadata(&root).expect("metadata");
    assert_eq!(metadata_secs(&after), top_secs);
    assert_eq!(metadata_nanos(&after), top_nanos);

    let report = harness.execute(&plan);
    assert_skipped(&report, "changed since planning");
    assert_untouched(&root);
}

fn metadata_secs(metadata: &std::fs::Metadata) -> i64 {
    use std::os::unix::fs::MetadataExt;
    metadata.mtime()
}

fn metadata_nanos(metadata: &std::fs::Metadata) -> i64 {
    use std::os::unix::fs::MetadataExt;
    metadata.mtime_nsec()
}

#[cfg(unix)]
#[test]
fn permission_denied_nested_content_is_rejected() {
    use std::os::unix::fs::PermissionsExt;

    let harness = Harness::new();
    let root = harness.make_cache();
    let plan = harness.plan(&root);

    let nested = root.join("nested");
    std::fs::set_permissions(&nested, std::fs::Permissions::from_mode(0o000)).expect("chmod");
    let enforced = std::fs::read_dir(&nested).is_err();
    let report = harness.execute(&plan);
    let _restored = std::fs::set_permissions(&nested, std::fs::Permissions::from_mode(0o755));

    if enforced {
        assert_skipped(&report, "could not be read");
        assert_untouched(&root);
    }
}

#[test]
fn matching_content_still_quarantines() {
    let harness = Harness::new();
    let root = harness.make_cache();
    let plan = harness.plan(&root);

    let report = harness.execute(&plan);
    assert!(report.is_complete_success(), "{report:?}");
    assert!(!root.exists());
}

#[test]
fn directory_candidates_require_a_fingerprint() {
    let harness = Harness::new();
    let root = harness.make_cache();
    let mut plan = harness.plan(&root);
    plan.candidates[0].fingerprint = None;

    let report = harness.execute(&plan);
    assert_skipped(&report, "no directory content verification");
    assert_untouched(&root);
}
