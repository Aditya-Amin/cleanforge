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
    let (_root, context) = setup();
    let discovery = discover(&context);
    let selected = safe_candidate_ids(&discovery);
    assert_ne!(selected.len(), 0);
    let service = ControllerCleanupService::new(Arc::clone(&context));

    let mut last_plan = None;
    for _ in 0..30 {
        let outcome = service
            .build(&discovery, Some(&selected))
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
