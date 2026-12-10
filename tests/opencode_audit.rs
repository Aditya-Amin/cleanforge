//! `OpenCode` audit/plan consistency regression tests.
//!
//! These tests reproduce the race between a complete discovery-time eligibility
//! audit and the planner's own fingerprint capture. The protected/unknown
//! replacement keeps the aggregate byte and entry counts unchanged, so only the
//! audit fingerprint can reject it.

#![cfg(target_os = "linux")]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::{Path, PathBuf};

use cleanforge::core::candidate::{Candidate, CandidateCategory, CleanupEligibility};
use cleanforge::core::scan::{CancellationToken, DirectorySummary, NoopSink};
use cleanforge::discovery::adapters::opencode::cache_candidate;
use cleanforge::discovery::env::LocatedPath;
use cleanforge::executor::{OperationStatus, execute_plan};
use cleanforge::metadata::MetadataPaths;
use cleanforge::plan::build_plan;
use cleanforge::platform;

fn write(path: &Path, bytes: &[u8]) {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).expect("create parent");
    }
    std::fs::write(path, bytes).expect("write file");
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

fn summary(path: &Path) -> DirectorySummary {
    let (bytes, files, directories) = stats(path);
    DirectorySummary {
        path: path.to_path_buf(),
        depth: 0,
        apparent_bytes: bytes,
        allocated_bytes: None,
        files,
        directories,
    }
}

fn cache(root: &Path) -> PathBuf {
    let cache = root.join("cache");
    write(&cache.join("models.json"), br#"{"models":[]}"#);
    write(&cache.join("bin/rg"), b"rg");
    write(
        &cache.join("bin/opencode-pty/0.6.0-3a781ac5ff8bc189/opencode-pty"),
        b"0123456789abcdef",
    );
    cache
}

fn discover(cache: &Path) -> Candidate {
    let outcome = cache_candidate(
        &LocatedPath::platform_default(cache.to_path_buf()),
        &summary(cache),
    );
    let candidate = outcome
        .candidates
        .into_iter()
        .next()
        .expect("OpenCode cache candidate");
    assert_eq!(candidate.category, CandidateCategory::OpenCodeCache);
    assert_eq!(candidate.eligibility, CleanupEligibility::PlanningEligible);
    assert!(
        candidate.audit_fingerprint.is_some(),
        "eligible OpenCode candidate must carry its discovery audit fingerprint"
    );
    candidate
}

fn plan(root: &Path, candidate: Candidate) -> cleanforge::plan::PlanBuild {
    build_plan(
        root,
        &root.join("metadata"),
        platform::current().as_ref(),
        &NoopSink,
        &[candidate],
        None,
        1_000,
        "plan-opencode-audit".to_owned(),
    )
    .expect("plan")
}

#[test]
fn unchanged_cache_plans_normally() {
    let root = tempfile::tempdir().expect("temp dir");
    let cache = cache(root.path());
    let candidate = discover(&cache);

    let build = plan(root.path(), candidate);
    let plan = build.plan.expect("plan");
    assert_eq!(plan.candidates.len(), 1);
    assert_eq!(plan.candidates[0].category, "opencode_cache");
}

#[test]
fn protected_file_appearing_after_discovery_is_rejected_at_planning() {
    let root = tempfile::tempdir().expect("temp dir");
    let cache = cache(root.path());
    let candidate = discover(&cache);

    // Same byte count, same file/directory counts: only the metadata
    // fingerprint changes. A protected file replaces a known helper.
    let helper = cache.join("bin/opencode-pty/0.6.0-3a781ac5ff8bc189/opencode-pty");
    std::fs::remove_file(&helper).expect("remove helper");
    write(
        &cache.join("bin/opencode-pty/0.6.0-3a781ac5ff8bc189/auth.json"),
        b"0123456789abcdef",
    );

    let build = plan(root.path(), candidate);
    assert!(build.plan.is_none());
    assert!(
        build
            .excluded
            .iter()
            .any(|excluded| excluded.reason.as_str() == "eligibility_audit_changed"),
        "{:?}",
        build.excluded
    );
    assert!(
        cache
            .join("bin/opencode-pty/0.6.0-3a781ac5ff8bc189/auth.json")
            .is_file()
    );
}

#[test]
fn unknown_file_appearing_after_discovery_is_rejected_at_planning() {
    let root = tempfile::tempdir().expect("temp dir");
    let cache = cache(root.path());
    let candidate = discover(&cache);

    let helper = cache.join("bin/opencode-pty/0.6.0-3a781ac5ff8bc189/opencode-pty");
    std::fs::remove_file(&helper).expect("remove helper");
    write(
        &cache.join("bin/opencode-pty/0.6.0-3a781ac5ff8bc189/user-data.bin"),
        b"0123456789abcdef",
    );

    let build = plan(root.path(), candidate);
    assert!(build.plan.is_none());
    assert!(
        build
            .excluded
            .iter()
            .any(|excluded| excluded.reason.as_str() == "eligibility_audit_changed"),
        "{:?}",
        build.excluded
    );
    assert!(
        cache
            .join("bin/opencode-pty/0.6.0-3a781ac5ff8bc189/user-data.bin")
            .is_file()
    );
}

#[test]
fn same_size_change_after_planning_is_rejected_at_execution() {
    let root = tempfile::tempdir().expect("temp dir");
    let cache = cache(root.path());
    let candidate = discover(&cache);

    let paths = MetadataPaths::new(root.path().join("cleanforge-data")).expect("paths");
    paths.ensure_layout().expect("layout");
    let build = build_plan(
        root.path(),
        paths.root(),
        platform::current().as_ref(),
        &NoopSink,
        &[candidate],
        None,
        1_000,
        "plan-opencode-audit".to_owned(),
    )
    .expect("plan");
    let plan = build.plan.expect("plan");

    let helper = cache.join("bin/opencode-pty/0.6.0-3a781ac5ff8bc189/opencode-pty");
    std::fs::remove_file(&helper).expect("remove helper");
    write(
        &cache.join("bin/opencode-pty/0.6.0-3a781ac5ff8bc189/auth.json"),
        b"0123456789abcdef",
    );

    let report = execute_plan(
        platform::current().as_ref(),
        &paths,
        &plan,
        2_000,
        &NoopSink,
        &CancellationToken::new(),
    )
    .expect("execution");
    assert_eq!(report.quarantined(), 0);
    match &report.operations[0].status {
        OperationStatus::Skipped { reason } => {
            assert!(reason.contains("changed since planning"), "{reason}");
        }
        other => panic!("expected a skip, got {other:?}"),
    }
    assert!(
        cache
            .join("bin/opencode-pty/0.6.0-3a781ac5ff8bc189/auth.json")
            .is_file()
    );
}
