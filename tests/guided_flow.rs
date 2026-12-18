//! Guided-flow behavior proof: same controller, plan, executor and restore
//! paths; plans are not persisted until approval.

#![cfg(target_os = "linux")]
#![allow(unsafe_code, clippy::unwrap_used, clippy::expect_used)]

use std::path::{Path, PathBuf};
use std::sync::Arc;

use cleanforge::app::controller::AppContext;
use cleanforge::core::scan::{CancellationToken, NoopSink};
use cleanforge::discovery::DiscoveryRequest;
use cleanforge::plan::PlanStore;
use cleanforge::tui::cleanup::{CleanupService, ControllerCleanupService};
use cleanforge::tui::cleanup_summary::safe_candidate_ids;

/// P15b: large needs-review selections must produce a plan for the valid
/// candidates while excluding invalid ones with explicit reasons — the
/// exact failure the owner reported (10.2 GiB → "no safe items").
#[test]
#[allow(clippy::too_many_lines)] // one full audit-shape fixture
fn approved_large_review_selection_plans_valid_and_excludes_invalid() {
    use cleanforge::core::candidate::{
        Candidate, CandidateCategory, CandidateConfidence, CandidateDraft, CandidateRisk,
        CandidateSource, CleanupEligibility, Evidence, EvidenceKind,
    };

    let _env_guard = ENV_LOCK.lock().expect("env lock");
    let (root, context) = setup();
    let home = root.path().join("home");

    let valid = home.join("tmp/valid-cache");
    write(&valid.join("payload.bin"), 4096);
    // npm-style node_modules with a relative in-tree symlink (.bin).
    let npm = home.join("project/node_modules");
    std::fs::create_dir_all(npm.join(".bin")).expect("dirs");
    write(&npm.join("pkg/index.js"), 2048);
    std::os::unix::fs::symlink("../pkg/index.js", npm.join(".bin/tool")).expect("symlink");

    // Invalidated after the scan: a relative symlink that escapes the
    // tree would change meaning when moved.
    let invalid = home.join("tmp/invalid-cache");
    write(&invalid.join("payload.bin"), 4096);
    std::os::unix::fs::symlink("../../outside", invalid.join("escape")).expect("escape");

    // Protected user configuration is never eligible.
    let protected = home.join(".config/app");
    write(&protected.join("settings.json"), 32);

    let candidate = |path: &std::path::Path, category, source, eligibility| {
        let (bytes, files, dirs) = measure(path);
        Candidate::build(CandidateDraft {
            path: path.to_path_buf(),
            category,
            source,
            apparent_size: bytes,
            allocated_size: Some(bytes),
            file_count: Some(files),
            directory_count: Some(dirs),
            description: "synthetic".to_owned(),
            evidence: vec![Evidence::new(EvidenceKind::Name, "fixture")],
            risk: if eligibility == CleanupEligibility::Protected {
                CandidateRisk::Protected
            } else {
                CandidateRisk::Review
            },
            confidence: CandidateConfidence::High,
            eligibility,
        })
        .expect("candidate")
    };
    let valid_candidate = candidate(
        &valid,
        CandidateCategory::Cache,
        CandidateSource::UserCache,
        CleanupEligibility::ReviewRequired,
    );
    let npm_candidate = candidate(
        &npm,
        CandidateCategory::NodeModules,
        CandidateSource::NodeArtifacts,
        CleanupEligibility::ReviewRequired,
    );
    let invalid_candidate = candidate(
        &invalid,
        CandidateCategory::Cache,
        CandidateSource::UserCache,
        CleanupEligibility::ReviewRequired,
    );
    let protected_candidate = candidate(
        &protected,
        CandidateCategory::ClaudeCodeData,
        CandidateSource::ClaudeCode,
        CleanupEligibility::Protected,
    );

    // Deliberately stale discovery sizes (depth-limited scan undercounts).
    let mut valid_candidate = valid_candidate;
    valid_candidate.apparent_size = 10;
    let mut npm_candidate = npm_candidate;
    npm_candidate.apparent_size = 10;

    let report = cleanforge::discovery::DiscoveryReport {
        root: home.clone(),
        candidates: vec![
            valid_candidate.clone(),
            npm_candidate.clone(),
            invalid_candidate.clone(),
            protected_candidate.clone(),
        ],
        warnings: Vec::new(),
        summary: cleanforge::discovery::DiscoverySummary::default(),
        stats: cleanforge::discovery::DiscoveryStats::default(),
        started_unix_ms: 0,
        finished_unix_ms: 1,
        duration_ms: 1,
        cancelled: false,
    };
    let approved: Vec<String> = report
        .candidates
        .iter()
        .map(|candidate| candidate.id.to_string())
        .collect();
    let build = context
        .build_cleanup_plan_approved(&report, Some(&approved), &approved, 1)
        .expect("plan build");
    let plan = build.plan.expect("valid approved candidates must plan");
    let planned: Vec<&str> = plan
        .candidates
        .iter()
        .map(|candidate| candidate.path.as_str())
        .collect();
    assert!(planned.contains(&valid.to_str().unwrap()), "{planned:?}");
    assert!(planned.contains(&npm.to_str().unwrap()), "{planned:?}");
    assert!(!planned.contains(&invalid.to_str().unwrap()));
    assert!(!planned.contains(&protected.to_str().unwrap()));
    assert_eq!(plan.candidates.len(), 2);
    // Re-measured at planning, not the stale discovery number.
    assert!(plan.estimated_apparent_bytes >= 2048 + 4096);
    assert!(
        build
            .warnings
            .iter()
            .any(|warning| warning.contains("scan estimate")),
        "{:?}",
        build.warnings
    );
    let reasons: Vec<String> = build
        .excluded
        .iter()
        .map(|excluded| excluded.reason.as_str().to_owned())
        .collect();
    assert!(
        reasons.contains(&"incomplete_evidence".to_owned()),
        "{reasons:?}"
    );
    assert!(
        reasons.contains(&"not_planning_eligible".to_owned()),
        "{reasons:?}"
    );
}

fn measure(path: &Path) -> (u64, u64, u64) {
    let (mut bytes, mut files, mut dirs) = (0_u64, 0_u64, 0_u64);
    let mut stack = vec![path.to_path_buf()];
    while let Some(directory) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&directory) else {
            continue;
        };
        for entry in entries.flatten() {
            let Ok(kind) = entry.file_type() else {
                continue;
            };
            if kind.is_symlink() {
                continue;
            }
            if kind.is_dir() {
                dirs += 1;
                stack.push(entry.path());
            } else if kind.is_file() {
                files += 1;
                bytes += entry.metadata().map_or(0, |m| m.len());
            }
        }
    }
    (bytes, files, dirs)
}

#[allow(clippy::too_many_lines)] // one end-to-end proof: build -> approve -> execute -> restore
#[test]
fn approved_unknown_directory_quarantines_and_protected_stays_untouched() {
    use cleanforge::core::candidate::{
        Candidate, CandidateCategory, CandidateConfidence, CandidateDraft, CandidateRisk,
        CandidateSource, CleanupEligibility, Evidence, EvidenceKind,
    };

    let _env_guard = ENV_LOCK.lock().expect("env lock");
    let (root, context) = setup();
    let home = root.path().join("home");

    // Unknown development garbage: no adapter recognises this tree.
    let unknown = home.join("dev-artifacts");
    write(&unknown.join("blob.bin"), 64 * 1024);
    // Protected user content that must never move.
    let protected_dir = home.join("keep-docs");
    write(&protected_dir.join("notes.txt"), 128);
    let protected_bytes = std::fs::read(protected_dir.join("notes.txt")).expect("read protected");

    let unknown_candidate = Candidate::build(CandidateDraft {
        path: unknown.clone(),
        category: CandidateCategory::LargeDirectory,
        source: CandidateSource::LargeDirectories,
        apparent_size: 64 * 1024,
        allocated_size: None,
        file_count: Some(1),
        directory_count: Some(0),
        description: "Unknown development artifacts (AI-measured, needs review)".to_owned(),
        evidence: vec![Evidence::new(
            EvidenceKind::Structure,
            "size measured by CleanForge recursive walk",
        )],
        risk: CandidateRisk::Review,
        confidence: CandidateConfidence::Medium,
        eligibility: CleanupEligibility::ReviewRequired,
    })
    .expect("unknown candidate");
    // Registration promotion: a Rust-validated candidate is actionable.
    let mut unknown_candidate = unknown_candidate;
    unknown_candidate.informational = false;

    let protected_candidate = Candidate::build(CandidateDraft {
        path: protected_dir.clone(),
        category: CandidateCategory::ClaudeCodeData,
        source: CandidateSource::ClaudeCode,
        apparent_size: 128,
        allocated_size: None,
        file_count: Some(1),
        directory_count: Some(0),
        description: "Protected user documents".to_owned(),
        evidence: vec![Evidence::new(
            EvidenceKind::ProtectedContent,
            "user documents are never cleanup candidates",
        )],
        risk: CandidateRisk::Protected,
        confidence: CandidateConfidence::High,
        eligibility: CleanupEligibility::Protected,
    })
    .expect("protected candidate");

    let report = cleanforge::discovery::DiscoveryReport {
        root: home.clone(),
        candidates: vec![unknown_candidate.clone(), protected_candidate.clone()],
        warnings: Vec::new(),
        summary: cleanforge::discovery::DiscoverySummary::default(),
        stats: cleanforge::discovery::DiscoveryStats::default(),
        started_unix_ms: 0,
        finished_unix_ms: 1,
        duration_ms: 1,
        cancelled: false,
    };

    let service = ControllerCleanupService::new(Arc::clone(&context));
    let unknown_id = unknown_candidate.id.to_string();
    let protected_id = protected_candidate.id.to_string();

    // Even with both ids selected AND approved, only the unknown
    // review-required candidate may enter the plan; Protected is refused.
    let outcome = service
        .build(
            &report,
            Some(&[unknown_id.clone(), protected_id.clone()]),
            &[unknown_id.clone(), protected_id.clone()],
        )
        .expect("build approved plan");
    let plan = outcome.plan.expect("plan without protected");
    assert_eq!(plan.candidates.len(), 1);
    assert_eq!(plan.candidates[0].path, unknown.display().to_string());
    assert_eq!(outcome.excluded, 1, "protected candidate excluded");

    // Without approval the same candidate is refused (no silent safe).
    let refused = service
        .build(&report, Some(std::slice::from_ref(&unknown_id)), &[])
        .expect("build unapproved");
    assert!(refused.plan.is_none());

    let session = service.execute(&plan).expect("execute");
    let outcome = session
        .outcome
        .recv()
        .expect("execution outcome")
        .expect("ok");
    assert_eq!(outcome.report.quarantined(), 1);
    assert_eq!(
        outcome.freed_space(),
        cleanforge::tui::cleanup::FreedSpace::NotFreedYet,
        "quarantined bytes are never reported as freed"
    );
    assert!(!unknown.exists(), "approved unknown dir moved to safety");
    assert_eq!(
        std::fs::read(protected_dir.join("notes.txt")).expect("protected intact"),
        protected_bytes,
        "protected content untouched"
    );

    let operation_id = outcome
        .report
        .operations
        .iter()
        .find_map(|operation| match &operation.status {
            cleanforge::executor::OperationStatus::Quarantined { operation_id, .. } => {
                Some(operation_id.clone())
            }
            _ => None,
        })
        .expect("quarantined operation");
    context
        .restore_operation(&operation_id)
        .expect("restore unknown dir");
    assert_eq!(
        std::fs::metadata(unknown.join("blob.bin"))
            .expect("restored")
            .len(),
        64 * 1024,
        "restore returns the exact payload"
    );

    // Second cycle: quarantine again, then permanently purge. After
    // purge the payload and its manifest record are gone, restore is
    // refused, and protected content is still untouched.
    let outcome2 = service
        .build(&report, Some(std::slice::from_ref(&unknown_id)), &[])
        .expect("rebuild unapproved plan is refused");
    assert!(outcome2.plan.is_none());
    let plan2 = service
        .build(
            &report,
            Some(std::slice::from_ref(&unknown_id)),
            std::slice::from_ref(&unknown_id),
        )
        .expect("rebuild approved plan")
        .plan
        .expect("plan2");
    let session2 = service.execute(&plan2).expect("execute2");
    let outcome2 = session2
        .outcome
        .recv()
        .expect("execution2 outcome")
        .expect("ok2");
    let op2 = outcome2
        .report
        .operations
        .iter()
        .find_map(|operation| match &operation.status {
            cleanforge::executor::OperationStatus::Quarantined { operation_id, .. } => {
                Some(operation_id.clone())
            }
            _ => None,
        })
        .expect("quarantined operation2");
    // A concurrent purge attempt cannot interleave: the advisory lock held
    // by another instance refuses before any deletion.
    {
        let held_layout = context.quarantine_layout();
        let (ready_tx, ready_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let holder = std::thread::spawn(move || {
            let _held = cleanforge::quarantine::QuarantineLock::acquire(&held_layout)
                .expect("hold purge lock in another session thread");
            let _ = ready_tx.send(());
            let _ = release_rx.recv();
        });
        ready_rx.recv().expect("lock acquired");
        let blocked = context
            .purge_quarantine(std::slice::from_ref(&op2), std::slice::from_ref(&op2))
            .expect_err("concurrent purge must be refused");
        assert!(
            blocked.to_string().contains("another CleanForge instance")
                && blocked.to_string().starts_with("BUSY:"),
            "{blocked}"
        );
        assert!(
            context
                .quarantine_inspect(&op2)
                .expect("record kept")
                .payload_path
                .exists(),
            "concurrent refusal leaves the payload untouched"
        );
        let _ = release_tx.send(());
        holder.join().expect("holder released");
    }
    let purged = context
        .purge_quarantine(std::slice::from_ref(&op2), std::slice::from_ref(&op2))
        .expect("purge held item");
    assert_eq!(purged.removed, vec![op2.clone()]);
    assert_eq!(purged.removed_bytes, 64 * 1024);
    assert!(!unknown.exists(), "payload permanently gone");
    // Purge is recorded in history as deletion, never as quarantine.
    let history = cleanforge::metadata::History::load(&context.paths().history()).expect("history");
    let purge_entry = history
        .entries()
        .find(|entry| entry.source == "purge")
        .expect("purge history entry");
    assert_eq!(purge_entry.bytes_deleted, 64 * 1024);
    assert_eq!(purge_entry.bytes_quarantined, 0);
    assert_eq!(purge_entry.items, 1);
    assert!(
        context.restore_operation(&op2).is_err(),
        "purged items cannot be restored"
    );
    assert_eq!(
        std::fs::read(protected_dir.join("notes.txt")).expect("protected intact after purge"),
        protected_bytes
    );
}

/// Both tests in this file mutate process-wide HOME/XDG variables, so
/// they must never run concurrently.
static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn write(path: &Path, bytes: usize) {
    std::fs::create_dir_all(path.parent().expect("parent")).expect("dirs");
    std::fs::write(path, vec![b'x'; bytes]).expect("write");
}

fn setup() -> (tempfile::TempDir, Arc<AppContext>) {
    let root = tempfile::tempdir().expect("temp dir");
    let home = root.path().join("home");
    let xdg = root.path().join("xdg-data");
    write(&home.join(".npm/_cacache/content-v2/entry"), 1_000);
    write(&home.join(".cache/pip/http-v2/entry"), 500);

    // SAFETY: this integration test runs in its own process and configures the
    // isolated fixture before constructing the controller.
    unsafe {
        std::env::set_var("HOME", &home);
        std::env::set_var("XDG_DATA_HOME", &xdg);
        std::env::set_var("XDG_CACHE_HOME", root.path().join("xdg-cache"));
        std::env::set_var("XDG_CONFIG_HOME", root.path().join("xdg-config"));
        std::env::set_var("XDG_STATE_HOME", root.path().join("xdg-state"));
        std::env::set_var("NPM_CONFIG_CACHE", home.join(".npm"));
        std::env::set_var("PIP_CACHE_DIR", home.join(".cache/pip"));
    }

    let context = Arc::new(AppContext::bootstrap(0).expect("bootstrap").context);
    (root, context)
}

fn discover(context: &AppContext) -> cleanforge::discovery::DiscoveryReport {
    let request = context
        .resolve_scan_request(None, None, None)
        .expect("scan request");
    let scan = context
        .scan(&request, &NoopSink, &CancellationToken::new())
        .expect("scan");
    assert!(scan.summary.files > 0);
    let environment = context.discovery_environment().expect("environment");
    let config = context.config();
    let request = DiscoveryRequest {
        root: None,
        categories: cleanforge::core::candidate::CategorySelection::all(),
        max_depth: config.discovery.max_depth,
        top_n: config.discovery.top_n,
        min_size: 0,
        concurrency: config.scan.concurrency,
    };
    context
        .discover(&environment, &request, &NoopSink, &CancellationToken::new())
        .expect("discover")
}

#[test]
fn declining_repeatedly_persists_nothing_then_approval_moves_and_puts_back() {
    let _env_guard = ENV_LOCK.lock().expect("env lock");
    let (_root, context) = setup();
    let discovery = discover(&context);
    let selected = safe_candidate_ids(&discovery);
    assert_ne!(selected.len(), 0);
    let service = ControllerCleanupService::new(Arc::clone(&context));

    let mut last_plan = None;
    for _ in 0..30 {
        let outcome = service
            .build(&discovery, Some(&selected), &[])
            .expect("build in memory");
        let plan = outcome.plan.expect("plan");
        assert_eq!(plan.candidates.len(), selected.len());
        last_plan = Some(plan);
    }
    // Thirty Enter/decline cycles must not consume the bounded plan store.
    let store = PlanStore::load(&context.paths().plans()).expect("load plan store");
    assert!(
        store.plans.is_empty(),
        "declined guided plans must not be persisted"
    );

    let plan = last_plan.expect("plan");
    let session = service.execute(&plan).expect("execute");
    let outcome = session
        .outcome
        .recv()
        .expect("execution outcome")
        .expect("ok");
    assert_eq!(outcome.report.quarantined(), plan.candidates.len());
    assert_eq!(
        outcome.freed_space(),
        cleanforge::tui::cleanup::FreedSpace::NotFreedYet
    );

    let candidates: std::collections::HashMap<&str, &Path> = plan
        .candidates
        .iter()
        .map(|candidate| {
            (
                candidate.candidate_id.as_str(),
                Path::new(candidate.path.as_str()),
            )
        })
        .collect();
    let mut operations: Vec<(String, PathBuf)> = outcome
        .report
        .operations
        .iter()
        .filter_map(|outcome| match &outcome.status {
            cleanforge::executor::OperationStatus::Quarantined { operation_id, .. } => Some((
                operation_id.clone(),
                candidates.get(outcome.candidate_id.as_str())?.to_path_buf(),
            )),
            _ => None,
        })
        .collect();
    assert_eq!(operations.len(), plan.candidates.len());

    // No-overwrite: occupy one original path, put back the rest, then resolve.
    let (blocked_operation, blocked_path) = operations.remove(0);
    std::fs::write(&blocked_path, b"occupied").expect("occupy destination");
    let blocked = context.restore_operation(&blocked_operation);
    assert!(blocked.is_err());
    assert_eq!(
        std::fs::read(&blocked_path).expect("conflict remains"),
        b"occupied"
    );
    let manifest = context.quarantine_list().expect("manifest");
    let record = manifest.find(&blocked_operation).expect("record");
    assert_eq!(
        record.state,
        cleanforge::quarantine::OperationState::Quarantined
    );
    assert!(record.payload_path.exists());

    std::fs::remove_file(&blocked_path).expect("remove conflict");
    context
        .restore_operation(&blocked_operation)
        .expect("put back after conflict");
    for (operation, _) in operations {
        context.restore_operation(&operation).expect("put back");
    }
    assert!(blocked_path.exists(), "payload returned");
    if blocked_path.is_file() {
        assert_ne!(
            std::fs::read(&blocked_path).expect("restored content"),
            b"occupied",
            "the occupied file was not overwritten"
        );
    }
}
