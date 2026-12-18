//! Discovery integration tests.
//!
//! Every fixture is a synthetic workstation inside a temporary directory. The
//! real platform is used for scanning, but all discovered locations come from
//! an injected [`DiscoveryEnvironment`], so no test touches the user's home,
//! caches or temporary directories.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::{Path, PathBuf};

use cleanforge::core::candidate::{
    Candidate, CandidateApplication, CandidateCategory, CandidateRisk, CategorySelection,
    CleanupEligibility,
};
use cleanforge::core::scan::{CancellationToken, NoopSink};
use cleanforge::discovery::discover;
use cleanforge::discovery::env::{LocatedPath, PathOrigin};
use cleanforge::discovery::{DiscoveryEnvironment, DiscoveryReport, DiscoveryRequest};
use cleanforge::platform::{self, PlatformKind};

struct Workstation {
    base: tempfile::TempDir,
}

impl Workstation {
    fn new() -> Self {
        let base = tempfile::tempdir().expect("temp dir");
        let home = base.path().join("home");
        // The user temp directory lives inside the scan root: a location
        // outside it is no longer advertised (see the dedicated test).
        let tmp = home.join(".tmp");
        std::fs::create_dir_all(&tmp).expect("home tmp");
        Self { base }
    }

    fn home(&self) -> PathBuf {
        self.base.path().join("home")
    }

    fn tmp(&self) -> PathBuf {
        self.home().join(".tmp")
    }

    fn write(&self, relative: &str, bytes: usize) {
        let path = self.home().join(relative);
        std::fs::create_dir_all(path.parent().expect("parent")).expect("dirs");
        std::fs::write(path, vec![b'x'; bytes]).expect("write");
    }

    fn write_text(&self, relative: &str, text: &str) {
        let path = self.home().join(relative);
        std::fs::create_dir_all(path.parent().expect("parent")).expect("dirs");
        std::fs::write(path, text).expect("write");
    }

    fn write_tmp(&self, name: &str, bytes: usize) {
        std::fs::write(self.tmp().join(name), vec![b'x'; bytes]).expect("write");
    }

    fn env(&self) -> DiscoveryEnvironment {
        DiscoveryEnvironment {
            kind: PlatformKind::Linux,
            home: self.home(),
            cache_home: Some(self.home().join(".cache")),
            temp_dirs: vec![self.tmp()],
            npm_cache: Some(LocatedPath::platform_default(self.home().join(".npm"))),
            pip_cache: Some(LocatedPath::platform_default(
                self.home().join(".cache").join("pip"),
            )),
            yarn_caches: Vec::new(),
            pnpm_stores: Vec::new(),
            opencode_cache: None,
            opencode_data: None,
            opencode_state: None,
            opencode_config: None,
            claude_root: None,
            claude_cache: None,
            claude_versions: None,
            claude_state: None,
        }
    }

    fn discover(&self, request: &DiscoveryRequest) -> DiscoveryReport {
        Self::discover_with_env(request, &self.env())
    }

    fn discover_with_env(
        request: &DiscoveryRequest,
        env: &DiscoveryEnvironment,
    ) -> DiscoveryReport {
        discover(
            platform::current().as_ref(),
            env,
            request,
            &NoopSink,
            &CancellationToken::new(),
        )
        .expect("discovery should run")
    }
}

/// A workstation with one of each supported artifact.
fn populated() -> Workstation {
    let station = Workstation::new();

    // Verified pip cache inside the user cache root.
    station.write(".cache/pip/http-v2/entry", 100);
    station.write(".cache/unknown/data", 200);

    // Verified npm cache.
    station.write(".npm/_cacache/content-v2/entry", 300);

    // Node project with dependencies, build output and Python artifacts.
    station.write("project/package.json", 10);
    station.write("project/node_modules/pkg/index.js", 400);
    station.write("project/__pycache__/module.cpython-312.pyc", 50);
    station.write("project/.venv/pyvenv.cfg", 30);
    station.write("project/dist/app.js", 60);

    station.write_tmp("scratch.bin", 70);
    station
}

fn request() -> DiscoveryRequest {
    DiscoveryRequest {
        root: None,
        categories: CategorySelection::all(),
        max_depth: 8,
        top_n: 20,
        min_size: 0,
        concurrency: 2,
    }
}

fn opencode_env(station: &Workstation) -> DiscoveryEnvironment {
    let mut env = station.env();
    env.opencode_cache = Some(LocatedPath::platform_default(
        station.home().join(".cache/opencode"),
    ));
    env.opencode_data = Some(LocatedPath::platform_default(
        station.home().join(".local/share/opencode"),
    ));
    env.opencode_state = Some(LocatedPath::platform_default(
        station.home().join(".local/state/opencode"),
    ));
    env.opencode_config = Some(LocatedPath::platform_default(
        station.home().join(".config/opencode"),
    ));
    env
}

fn claude_env(station: &Workstation) -> DiscoveryEnvironment {
    let mut env = station.env();
    env.claude_root = Some(LocatedPath::platform_default(
        station.home().join(".claude"),
    ));
    env.claude_cache = Some(LocatedPath::platform_default(
        station.home().join(".claude/cache"),
    ));
    env.claude_versions = Some(LocatedPath::platform_default(
        station.home().join(".local/share/claude"),
    ));
    env.claude_state = Some(LocatedPath::platform_default(
        station.home().join(".local/state/claude"),
    ));
    env
}

fn populated_claude(station: &Workstation) {
    station.write_text(
        ".claude/cache/changelog.md",
        "# Changelog\n\n## 2.1.319\n- Fixed Claude Code sessions\n",
    );
    station.write_text(
        ".claude/cache/model-catalog/published-floor.json",
        r#"{"version":1,"sources":{}}"#,
    );
    station.write_text(
        ".claude/cache/model-catalog/catalog-cc.json",
        r#"{"version":2,"catalog":{"surface":"cc","config":{"models":[{"id":"claude-opus-5-5"}]}}}"#,
    );
    station.write_text(
        ".claude/projects/project/session.jsonl",
        "{\"type\":\"user\"}\n",
    );
    station.write_text(".claude/.credentials.json", "{}");
    station.write_text(".claude/settings.json", "{}");
    station.write(".claude/file-history/session/file@v1", 10);
    station.write(".local/share/claude/versions/2.1.319", 100);
    station.write_text(".local/state/claude/locks/lock", "{}");
}

fn populated_opencode(station: &Workstation) {
    station.write_text(".cache/opencode/models.json", r#"{"models":[]}"#);
    station.write(".cache/opencode/bin/rg", 10);
    station.write(
        ".cache/opencode/bin/opencode-pty/0.6.0-3a781ac5ff8bc189/opencode-pty",
        5,
    );
    station.write(".local/share/opencode/opencode.db", 1_000);
    station.write(".local/share/opencode/opencode.db-wal", 100);
    station.write(".local/share/opencode/opencode.db-shm", 50);
    station.write_text(".local/share/opencode/auth.json", "{}");
    station.write(".local/share/opencode/log/opencode.log", 20);
    station.write_text(".local/state/opencode/prompt-history.jsonl", "{}\n");
    station.write_text(".local/state/opencode/kv.json", "{}");
    station.write_text(".config/opencode/opencode.jsonc", "{}");
    station.write(".config/opencode/node_modules/pkg/index.js", 50);
}

fn find(report: &DiscoveryReport, category: CandidateCategory) -> Vec<&Candidate> {
    report
        .candidates
        .iter()
        .filter(|candidate| candidate.category == category)
        .collect()
}

fn by_path<'a>(report: &'a DiscoveryReport, suffix: &str) -> &'a Candidate {
    report
        .candidates
        .iter()
        .find(|candidate| candidate.path().ends_with(suffix))
        .unwrap_or_else(|| panic!("no candidate ending with {suffix}"))
}

#[test]
fn discovers_every_supported_artifact() {
    let station = populated();
    let report = station.discover(&request());

    assert!(!report.cancelled);
    assert_eq!(report.summary.warnings, 0, "{:?}", report.warnings);

    assert_eq!(find(&report, CandidateCategory::NpmCache).len(), 1);
    assert_eq!(find(&report, CandidateCategory::PipCache).len(), 1);
    assert_eq!(find(&report, CandidateCategory::Cache).len(), 1);
    assert_eq!(find(&report, CandidateCategory::Temp).len(), 1);
    assert_eq!(find(&report, CandidateCategory::NodeModules).len(), 1);
    assert_eq!(find(&report, CandidateCategory::NodeBuild).len(), 1);
    assert_eq!(find(&report, CandidateCategory::PythonBytecode).len(), 1);
    assert_eq!(find(&report, CandidateCategory::PythonVenv).len(), 1);
}

#[test]
fn verified_caches_are_low_risk_and_planning_eligible() {
    let station = populated();
    let report = station.discover(&request());

    for category in [CandidateCategory::NpmCache, CandidateCategory::PipCache] {
        let candidate = find(&report, category)[0];
        assert_eq!(candidate.risk, CandidateRisk::Low);
        assert_eq!(candidate.eligibility, CleanupEligibility::PlanningEligible);
        assert!(
            candidate
                .evidence
                .iter()
                .any(|evidence| evidence.kind
                    == cleanforge::core::candidate::EvidenceKind::Structure)
        );
    }
}

#[test]
fn temp_dirs_outside_the_scan_root_are_not_offered() {
    // A home-rooted scan cannot plan /tmp: quarantine is a same-filesystem
    // rename inside the scan root. Advertising it would repeat the exact
    // "large estimate, empty plan" failure. It is reported, not offered.
    let station = Workstation::new();
    let outside = station.base.path().join("outside-tmp");
    std::fs::create_dir_all(&outside).expect("outside tmp");
    std::fs::write(outside.join("junk.bin"), vec![b'x'; 64]).expect("write");
    let mut env = station.env();
    env.temp_dirs = vec![outside.clone()];
    let report = Workstation::discover_with_env(&request(), &env);
    assert!(
        find(&report, CandidateCategory::Temp).is_empty(),
        "{:?}",
        report
            .candidates
            .iter()
            .map(Candidate::path)
            .collect::<Vec<_>>()
    );
    assert!(
        report
            .warnings
            .iter()
            .any(|warning| warning.path == outside),
        "{:?}",
        report.warnings
    );
}

#[test]
fn generic_cache_and_temp_require_review() {
    let station = populated();
    let report = station.discover(&request());

    for category in [CandidateCategory::Cache, CandidateCategory::Temp] {
        let candidate = find(&report, category)[0];
        assert_eq!(candidate.risk, CandidateRisk::Review);
        assert_eq!(candidate.eligibility, CleanupEligibility::ReviewRequired);
    }
}

#[test]
fn weak_node_and_python_artifacts_require_review() {
    let station = populated();
    let report = station.discover(&request());

    // This fixture has an invalid package.json, so node_modules and build
    // output stay review-required. A valid project with strong build evidence
    // is covered by `node_build_output_with_strong_context_is_planning_eligible`.
    for category in [
        CandidateCategory::NodeModules,
        CandidateCategory::NodeBuild,
        CandidateCategory::PythonVenv,
    ] {
        let candidate = find(&report, category)[0];
        assert_eq!(
            candidate.eligibility,
            CleanupEligibility::ReviewRequired,
            "{category} must require review"
        );
        assert_ne!(candidate.risk, CandidateRisk::Low);
    }
}

#[test]
fn sizes_match_the_fixture() {
    let station = populated();
    let report = station.discover(&request());

    assert_eq!(by_path(&report, ".npm").apparent_size, 300);
    assert_eq!(by_path(&report, "pip").apparent_size, 100);
    assert_eq!(by_path(&report, "node_modules").apparent_size, 400);
    assert_eq!(by_path(&report, "__pycache__").apparent_size, 50);
    assert_eq!(by_path(&report, ".venv").apparent_size, 30);
    assert_eq!(by_path(&report, "dist").apparent_size, 60);
    assert_eq!(by_path(&report, ".tmp").apparent_size, 70);

    // Eligible: npm 300 + pip 100 + __pycache__ 50. The review-only cache,
    // node_modules, venv, build output and temp directory are excluded.
    assert_eq!(report.summary.eligible_apparent_bytes, 450);
    assert!(
        report.summary.eligible_allocated_bytes.is_some(),
        "allocated bytes are block-rounded but must be reported"
    );
}

#[test]
fn nested_candidates_are_related_and_never_double_counted() {
    let station = populated();
    let report = station.discover(&request());

    let cache = by_path(&report, ".cache");
    let pip = by_path(&report, "pip");

    assert_eq!(pip.contained_by.as_ref(), Some(&cache.id));
    assert!(cache.contains.contains(&pip.id));
    assert!(cache.apparent_size >= pip.apparent_size);

    // 300 npm + 300 cache + 70 temp + 400 node_modules + 50 __pycache__
    // + 30 venv + 60 dist = 1210. The pip cache (100) is inside the cache root
    // and is therefore not counted twice.
    assert_eq!(
        report.summary.unique_apparent_bytes,
        1_210,
        "candidates: {:?}",
        report
            .candidates
            .iter()
            .map(|candidate| (
                candidate.path(),
                candidate.apparent_size,
                candidate.informational
            ))
            .collect::<Vec<_>>()
    );
}

#[test]
fn large_directories_are_informational_and_excluded_from_the_union() {
    let station = populated();
    let report = station.discover(&request());

    let large = find(&report, CandidateCategory::LargeDirectory);
    assert!(!large.is_empty(), "the project should rank as large");
    assert!(large.iter().all(|candidate| candidate.informational));
    assert!(report.summary.informational >= 1);
}

#[test]
fn a_large_specific_candidate_keeps_its_eligibility() {
    let station = Workstation::new();
    // A multi-megabyte __pycache__ that will also rank among the largest
    // directories must not be merged into an informational large-directory
    // entry that downgrades its eligibility.
    station.write("project/package.json", 10);
    for index in 0..40 {
        station.write(&format!("project/__pycache__/module{index}.pyc"), 64 * 1024);
    }

    let report = station.discover(&request());
    let pycache = report
        .candidates
        .iter()
        .find(|candidate| candidate.category == CandidateCategory::PythonBytecode)
        .expect("pycache candidate");
    assert!(!pycache.informational);
    assert_eq!(pycache.eligibility, CleanupEligibility::PlanningEligible);
    assert_eq!(
        report
            .candidates
            .iter()
            .filter(|candidate| candidate.path().ends_with("__pycache__"))
            .count(),
        1,
        "the same path must not appear twice"
    );
}

#[test]
fn candidate_ids_are_stable_across_runs() {
    let station = populated();
    let first = station.discover(&request());
    let second = station.discover(&request());

    let ids = |report: &DiscoveryReport| {
        report
            .candidates
            .iter()
            .map(|candidate| (candidate.id.clone(), candidate.path().to_path_buf()))
            .collect::<Vec<_>>()
    };
    assert_eq!(ids(&first), ids(&second));
}

#[test]
fn discovery_does_not_modify_the_workstation() {
    let station = populated();
    let before = snapshot(&station.home());
    let before_tmp = snapshot(&station.tmp());

    let _ = station.discover(&request());

    assert_eq!(before, snapshot(&station.home()));
    assert_eq!(before_tmp, snapshot(&station.tmp()));
}

fn snapshot(root: &Path) -> Vec<(String, u64)> {
    let mut files = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(directory) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&directory) else {
            continue;
        };
        for entry in entries.flatten() {
            let Ok(metadata) = entry.metadata() else {
                continue;
            };
            if metadata.is_dir() {
                stack.push(entry.path());
            } else {
                files.push((
                    entry
                        .path()
                        .strip_prefix(root)
                        .expect("under root")
                        .to_string_lossy()
                        .into_owned(),
                    metadata.len(),
                ));
            }
        }
    }
    files.sort();
    files
}

#[test]
fn category_filters_skip_other_adapters() {
    let station = populated();
    let mut request = request();
    request.categories = CategorySelection::from_names(&["npm"]).expect("valid");

    let report = station.discover(&request);

    assert!(!report.candidates.is_empty());
    assert!(
        report
            .candidates
            .iter()
            .all(|candidate| candidate.category == CandidateCategory::NpmCache),
        "only npm candidates expected: {:?}",
        report
            .candidates
            .iter()
            .map(|candidate| candidate.category)
            .collect::<Vec<_>>()
    );
    // No tree walk happened, so no large directories either.
    assert_eq!(report.summary.informational, 0);
}

#[test]
fn python_filter_excludes_node_candidates() {
    let station = populated();
    let mut request = request();
    request.categories = CategorySelection::from_names(&["python"]).expect("valid");

    let report = station.discover(&request);
    assert!(!report.candidates.is_empty());
    assert!(report.candidates.iter().all(|candidate| matches!(
        candidate.category,
        CandidateCategory::PythonBytecode
            | CandidateCategory::PythonBytecodeFile
            | CandidateCategory::PythonVenv
    )));
}

#[test]
fn explicit_root_restricts_fixed_locations() {
    let station = populated();
    let mut request = request();
    request.root = Some(station.home().join("project"));

    let report = station.discover(&request);

    assert!(
        report
            .candidates
            .iter()
            .all(|candidate| candidate.path().starts_with(station.home().join("project"))),
        "a scoped discovery must not report workstation-wide caches"
    );
    assert_eq!(find(&report, CandidateCategory::NodeModules).len(), 1);
    assert!(find(&report, CandidateCategory::NpmCache).is_empty());
}

#[test]
fn missing_locations_are_skipped_without_warnings() {
    let station = Workstation::new();
    let report = station.discover(&request());

    assert!(report.candidates.is_empty());
    assert_eq!(report.summary.warnings, 0);
    assert!(!report.cancelled);
}

#[test]
fn cancellation_before_start_returns_a_partial_report() {
    let station = populated();
    let token = CancellationToken::new();
    token.cancel();

    let report = discover(
        platform::current().as_ref(),
        &station.env(),
        &request(),
        &NoopSink,
        &token,
    )
    .expect("cancelled discovery still returns a report");

    assert!(report.cancelled);
    assert_eq!(report.candidates.len(), 0);
}

#[test]
fn a_directory_named_like_a_cache_is_not_verified() {
    let station = Workstation::new();
    station.write(".npm/random/file", 10);
    station.write(".cache/pip/random/file", 10);

    let report = station.discover(&request());

    assert!(find(&report, CandidateCategory::NpmCache).is_empty());
    assert!(find(&report, CandidateCategory::PipCache).is_empty());
    // The generic cache root is still reported, because it exists.
    assert_eq!(find(&report, CandidateCategory::Cache).len(), 1);
}

#[test]
fn report_counts_match_the_candidate_list() {
    let station = populated();
    let report = station.discover(&request());

    assert_eq!(
        report.summary.candidates,
        u64::try_from(report.candidates.len()).expect("fits")
    );
    let planning = report
        .candidates
        .iter()
        .filter(|candidate| candidate.eligibility == CleanupEligibility::PlanningEligible)
        .count();
    assert_eq!(
        report.summary.planning_eligible,
        u64::try_from(planning).expect("fits")
    );
    assert!(!report.summary.truncated);
    assert!(report.duration_ms <= report.finished_unix_ms - report.started_unix_ms + 5);
}

#[test]
fn discover_is_read_only_even_with_protected_content() {
    let station = Workstation::new();
    station.write("project/package.json", 10);
    station.write("project/node_modules/pkg/index.js", 100);
    station.write("project/state.db", 20);

    let before = snapshot(&station.home());
    let report = station.discover(&request());

    // A database at the project root does not turn node_modules into a
    // planning-eligible candidate.
    let modules = by_path(&report, "node_modules");
    assert_eq!(
        modules.eligibility,
        CleanupEligibility::ReviewRequired,
        "node_modules always requires review"
    );
    assert_eq!(before, snapshot(&station.home()));
}

#[test]
fn repeated_discovery_is_deterministic() {
    let station = populated();
    let first = station.discover(&request());
    let second = station.discover(&request());

    let shape = |report: &DiscoveryReport| {
        report
            .candidates
            .iter()
            .map(|candidate| {
                (
                    candidate.category,
                    candidate.path().to_path_buf(),
                    candidate.apparent_size,
                    candidate.risk,
                    candidate.eligibility,
                )
            })
            .collect::<Vec<_>>()
    };
    assert_eq!(shape(&first), shape(&second));
    assert_eq!(
        first.summary.unique_apparent_bytes,
        second.summary.unique_apparent_bytes
    );
}

#[test]
fn candidates_carry_application_identity() {
    let station = populated();
    let report = station.discover(&request());

    assert_eq!(
        by_path(&report, ".npm").application,
        Some(CandidateApplication::Npm)
    );
    assert_eq!(
        by_path(&report, "pip").application,
        Some(CandidateApplication::Pip)
    );
    assert_eq!(
        by_path(&report, "node_modules").application,
        Some(CandidateApplication::Node)
    );
    assert_eq!(by_path(&report, ".tmp").application, None);
    assert_eq!(by_path(&report, ".cache").application, None);
}

#[test]
fn npm_unknown_top_level_entries_require_review() {
    let station = populated();
    station.write(".npm/notes.txt", 10);

    let report = station.discover(&request());
    let npm = by_path(&report, ".npm");

    assert_eq!(npm.risk, CandidateRisk::Review);
    assert_eq!(npm.eligibility, CleanupEligibility::ReviewRequired);
    assert!(
        npm.evidence
            .iter()
            .any(|evidence| evidence.detail.contains("notes.txt")),
        "{:?}",
        npm.evidence
    );
}

#[test]
fn npm_known_regenerable_entries_stay_planning_eligible() {
    let station = populated();
    station.write(".npm/_logs/debug.log", 10);
    station.write(".npm/_npx/abc/package.json", 10);

    let report = station.discover(&request());
    let npm = by_path(&report, ".npm");

    assert_eq!(npm.risk, CandidateRisk::Low);
    assert_eq!(npm.eligibility, CleanupEligibility::PlanningEligible);
    assert_eq!(
        npm.apparent_size, 320,
        "the whole cache root is measured once"
    );
}

#[cfg(unix)]
#[test]
fn npm_symlink_top_level_entries_require_review() {
    let station = populated();
    std::os::unix::fs::symlink("/tmp", station.home().join(".npm/link")).expect("symlink");

    let report = station.discover(&request());
    let npm = by_path(&report, ".npm");

    assert_eq!(npm.risk, CandidateRisk::Review);
    assert_eq!(npm.eligibility, CleanupEligibility::ReviewRequired);
}

#[test]
fn pip_unknown_top_level_entries_require_review() {
    let station = populated();
    station.write(".cache/pip/notes.txt", 10);

    let report = station.discover(&request());
    let pip = by_path(&report, "pip");

    assert_eq!(pip.risk, CandidateRisk::Review);
    assert_eq!(pip.eligibility, CleanupEligibility::ReviewRequired);
    assert!(
        pip.evidence
            .iter()
            .any(|evidence| evidence.detail.contains("notes.txt")),
        "{:?}",
        pip.evidence
    );
}

#[test]
fn pip_known_layouts_and_selfcheck_stay_planning_eligible() {
    let station = populated();
    station.write(".cache/pip/http/ab/legacy", 10);
    station.write(".cache/pip/wheels/aa/bb/cc/dd/pkg-1.0-py3-none-any.whl", 20);
    let selfcheck = station.home().join(".cache/pip/selfcheck/state");
    std::fs::create_dir_all(selfcheck.parent().expect("parent")).expect("dirs");
    std::fs::write(
        &selfcheck,
        br#"{"last_check":"2026-01-01T00:00:00Z","pypi_version":"25.1"}"#,
    )
    .expect("write");

    let report = station.discover(&request());
    let pip = by_path(&report, "pip");

    assert_eq!(pip.risk, CandidateRisk::Low);
    assert_eq!(pip.eligibility, CleanupEligibility::PlanningEligible);
    assert!(pip.apparent_size >= 130);
}

#[cfg(unix)]
#[test]
fn pip_symlink_top_level_entries_require_review() {
    let station = populated();
    std::os::unix::fs::symlink("/tmp", station.home().join(".cache/pip/link")).expect("symlink");

    let report = station.discover(&request());
    let pip = by_path(&report, "pip");

    assert_eq!(pip.risk, CandidateRisk::Review);
    assert_eq!(pip.eligibility, CleanupEligibility::ReviewRequired);
}

#[cfg(unix)]
#[test]
fn pip_symlinked_cache_root_is_skipped() {
    let station = Workstation::new();
    let target = station.home().join(".cache/pip-real");
    std::fs::create_dir_all(target.join("http-v2/ab")).expect("dirs");
    std::fs::write(target.join("http-v2/ab/entry"), b"x").expect("write");
    std::fs::create_dir_all(station.home().join(".cache")).expect("cache");
    std::os::unix::fs::symlink(&target, station.home().join(".cache/pip")).expect("symlink");

    let report = station.discover(&request());
    assert!(find(&report, CandidateCategory::PipCache).is_empty());
}

fn node_build_project() -> Workstation {
    let station = Workstation::new();
    station.write_text(
        "project/package.json",
        r#"{"name":"app","scripts":{"build":"vite build"},"devDependencies":{"vite":"^5"}}"#,
    );
    station.write("project/dist/index.html", 20);
    station.write("project/dist/assets/app.js", 100);
    station
}

#[test]
fn node_build_output_with_strong_context_is_planning_eligible() {
    let station = node_build_project();
    let report = station.discover(&request());
    let build = by_path(&report, "dist");

    assert_eq!(build.category, CandidateCategory::NodeBuild);
    assert_eq!(build.application, Some(CandidateApplication::Node));
    assert_eq!(build.risk, CandidateRisk::Low);
    assert_eq!(build.eligibility, CleanupEligibility::PlanningEligible);
    assert!(
        build
            .evidence
            .iter()
            .any(|evidence| evidence.detail.contains("Vite"))
    );
    assert_eq!(report.summary.eligible_apparent_bytes, 120);
}

#[test]
fn node_build_output_without_project_context_is_review_required() {
    let station = Workstation::new();
    station.write("dist/app.js", 100);

    let report = station.discover(&request());
    let build = by_path(&report, "dist");
    assert_eq!(build.category, CandidateCategory::NodeBuild);
    assert_eq!(build.application, Some(CandidateApplication::Node));
    assert_eq!(build.risk, CandidateRisk::Review);
    assert_eq!(build.eligibility, CleanupEligibility::ReviewRequired);
}

#[cfg(unix)]
#[test]
fn node_build_output_with_nested_symlink_is_review_required() {
    let station = node_build_project();
    std::os::unix::fs::symlink("/tmp", station.home().join("project/dist/assets/link"))
        .expect("symlink");

    let report = station.discover(&request());
    let build = by_path(&report, "dist");
    assert_eq!(build.risk, CandidateRisk::Review);
    assert_eq!(build.eligibility, CleanupEligibility::ReviewRequired);
}

#[test]
fn node_modules_stays_review_only_even_with_strong_build_context() {
    let station = node_build_project();
    station.write("project/node_modules/pkg/index.js", 400);

    let report = station.discover(&request());
    let modules = by_path(&report, "node_modules");
    assert_eq!(modules.category, CandidateCategory::NodeModules);
    assert_eq!(modules.application, Some(CandidateApplication::Node));
    assert_eq!(modules.risk, CandidateRisk::Review);
    assert_eq!(modules.eligibility, CleanupEligibility::ReviewRequired);
}

#[test]
fn node_build_output_inside_node_modules_is_protected() {
    let station = node_build_project();
    station.write_text("project/node_modules/pkg/package.json", r#"{"name":"pkg"}"#);
    station.write("project/node_modules/pkg/dist/index.js", 50);

    let report = station.discover(&request());
    let nested = by_path(&report, "node_modules/pkg/dist");
    assert_eq!(nested.category, CandidateCategory::NodeBuild);
    assert_eq!(nested.risk, CandidateRisk::Protected);
    assert_eq!(nested.eligibility, CleanupEligibility::Protected);
}

#[test]
fn opencode_cache_is_eligible_and_application_data_is_protected() {
    let station = Workstation::new();
    populated_opencode(&station);
    let env = opencode_env(&station);
    let report = discover(
        platform::current().as_ref(),
        &env,
        &request(),
        &NoopSink,
        &CancellationToken::new(),
    )
    .expect("discovery");

    let cache = find(&report, CandidateCategory::OpenCodeCache);
    assert_eq!(cache.len(), 1);
    assert_eq!(cache[0].application, Some(CandidateApplication::OpenCode));
    assert_eq!(cache[0].risk, CandidateRisk::Low);
    assert_eq!(cache[0].eligibility, CleanupEligibility::PlanningEligible);

    let data = find(&report, CandidateCategory::OpenCodeData);
    assert_eq!(data.len(), 3, "data, state and config roots");
    assert!(
        data.iter()
            .all(|candidate| candidate.risk == CandidateRisk::Protected
                && candidate.eligibility == CleanupEligibility::Protected
                && candidate.application == Some(CandidateApplication::OpenCode))
    );
    assert!(
        data.iter().any(|candidate| candidate
            .evidence
            .iter()
            .any(|evidence| evidence.detail.contains("SQLite"))),
        "{data:?}"
    );
    assert!(data.iter().any(|candidate| {
        candidate
            .evidence
            .iter()
            .any(|evidence| evidence.detail.contains("prompt history"))
    }));
    assert!(data.iter().any(|candidate| {
        candidate
            .evidence
            .iter()
            .any(|evidence| evidence.detail.contains("configuration"))
    }));

    assert!(report.summary.eligible_apparent_bytes > 0);
    assert!(
        report.summary.eligible_apparent_bytes < report.summary.unique_apparent_bytes,
        "protected application data must not count as eligible"
    );
}

#[test]
fn opencode_missing_locations_are_skipped() {
    let station = Workstation::new();
    let env = opencode_env(&station);
    let report = discover(
        platform::current().as_ref(),
        &env,
        &request(),
        &NoopSink,
        &CancellationToken::new(),
    )
    .expect("discovery");

    assert!(report.candidates.iter().all(|candidate| !matches!(
        candidate.category,
        CandidateCategory::OpenCodeCache | CandidateCategory::OpenCodeData
    )));
}

#[test]
fn opencode_unknown_cache_content_requires_review() {
    let station = Workstation::new();
    station.write_text(".cache/opencode/models.json", r#"{"models":[]}"#);
    station.write_text(".cache/opencode/notes.txt", "user");
    let env = opencode_env(&station);
    let report = discover(
        platform::current().as_ref(),
        &env,
        &request(),
        &NoopSink,
        &CancellationToken::new(),
    )
    .expect("discovery");

    let cache = find(&report, CandidateCategory::OpenCodeCache);
    assert_eq!(cache.len(), 1);
    assert_eq!(cache[0].risk, CandidateRisk::Review);
    assert_eq!(cache[0].eligibility, CleanupEligibility::ReviewRequired);
}

#[test]
fn opencode_cache_with_session_data_is_protected() {
    let station = Workstation::new();
    station.write_text(".cache/opencode/models.json", r#"{"models":[]}"#);
    station.write(".cache/opencode/sessions/session.json", 10);
    let env = opencode_env(&station);
    let report = discover(
        platform::current().as_ref(),
        &env,
        &request(),
        &NoopSink,
        &CancellationToken::new(),
    )
    .expect("discovery");

    let cache = find(&report, CandidateCategory::OpenCodeCache);
    assert_eq!(cache.len(), 1);
    assert_eq!(cache[0].risk, CandidateRisk::Protected);
    assert_eq!(cache[0].eligibility, CleanupEligibility::Protected);
}

#[cfg(unix)]
#[test]
fn opencode_symlinked_cache_root_is_skipped() {
    let station = Workstation::new();
    let target = station.home().join(".cache/opencode-real");
    std::fs::create_dir_all(&target).expect("dirs");
    std::fs::write(target.join("models.json"), br#"{"models":[]}"#).expect("write");
    std::fs::create_dir_all(station.home().join(".cache")).expect("cache");
    std::os::unix::fs::symlink(&target, station.home().join(".cache/opencode")).expect("symlink");
    let env = opencode_env(&station);
    let report = discover(
        platform::current().as_ref(),
        &env,
        &request(),
        &NoopSink,
        &CancellationToken::new(),
    )
    .expect("discovery");

    assert!(find(&report, CandidateCategory::OpenCodeCache).is_empty());
}

#[test]
fn claude_cache_is_eligible_and_application_data_is_protected() {
    let station = Workstation::new();
    populated_claude(&station);
    let env = claude_env(&station);
    let report = discover(
        platform::current().as_ref(),
        &env,
        &request(),
        &NoopSink,
        &CancellationToken::new(),
    )
    .expect("discovery");

    let cache = find(&report, CandidateCategory::ClaudeCodeCache);
    assert_eq!(cache.len(), 1);
    assert_eq!(cache[0].application, Some(CandidateApplication::ClaudeCode));
    assert_eq!(cache[0].risk, CandidateRisk::Low);
    assert_eq!(cache[0].eligibility, CleanupEligibility::PlanningEligible);

    let data = find(&report, CandidateCategory::ClaudeCodeData);
    assert_eq!(data.len(), 3, "root, versions and state");
    assert!(
        data.iter()
            .all(|candidate| candidate.risk == CandidateRisk::Protected
                && candidate.eligibility == CleanupEligibility::Protected
                && candidate.application == Some(CandidateApplication::ClaudeCode))
    );
    assert!(
        data.iter().any(|candidate| candidate
            .evidence
            .iter()
            .any(|evidence| evidence.detail.contains("project conversation"))),
        "{data:?}"
    );
    assert!(data.iter().any(|candidate| {
        candidate
            .evidence
            .iter()
            .any(|evidence| evidence.detail.contains("Installed Claude Code version"))
    }));

    assert!(report.summary.eligible_apparent_bytes > 0);
    assert!(
        report.summary.eligible_apparent_bytes < report.summary.unique_apparent_bytes,
        "protected application data must not count as eligible"
    );
}

#[test]
fn claude_missing_locations_are_skipped() {
    let station = Workstation::new();
    let env = claude_env(&station);
    let report = discover(
        platform::current().as_ref(),
        &env,
        &request(),
        &NoopSink,
        &CancellationToken::new(),
    )
    .expect("discovery");

    assert!(report.candidates.iter().all(|candidate| !matches!(
        candidate.category,
        CandidateCategory::ClaudeCodeCache | CandidateCategory::ClaudeCodeData
    )));
}

#[test]
fn claude_unknown_cache_content_requires_review() {
    let station = Workstation::new();
    populated_claude(&station);
    station.write_text(".claude/cache/notes.txt", "user");
    let env = claude_env(&station);
    let report = discover(
        platform::current().as_ref(),
        &env,
        &request(),
        &NoopSink,
        &CancellationToken::new(),
    )
    .expect("discovery");

    let cache = find(&report, CandidateCategory::ClaudeCodeCache);
    assert_eq!(cache.len(), 1);
    assert_eq!(cache[0].risk, CandidateRisk::Review);
    assert_eq!(cache[0].eligibility, CleanupEligibility::ReviewRequired);
}

#[test]
fn claude_cache_with_session_data_is_protected() {
    let station = Workstation::new();
    populated_claude(&station);
    station.write_text(".claude/cache/projects/session.jsonl", "{}");
    let env = claude_env(&station);
    let report = discover(
        platform::current().as_ref(),
        &env,
        &request(),
        &NoopSink,
        &CancellationToken::new(),
    )
    .expect("discovery");

    let cache = find(&report, CandidateCategory::ClaudeCodeCache);
    assert_eq!(cache.len(), 1);
    assert_eq!(cache[0].risk, CandidateRisk::Protected);
    assert_eq!(cache[0].eligibility, CleanupEligibility::Protected);
}

#[cfg(unix)]
#[test]
fn claude_symlinked_cache_root_is_skipped() {
    let station = Workstation::new();
    populated_claude(&station);
    let target = station.home().join(".claude/cache-real");
    std::fs::rename(station.home().join(".claude/cache"), &target).expect("rename cache");
    std::os::unix::fs::symlink(&target, station.home().join(".claude/cache")).expect("symlink");
    let env = claude_env(&station);
    let report = discover(
        platform::current().as_ref(),
        &env,
        &request(),
        &NoopSink,
        &CancellationToken::new(),
    )
    .expect("discovery");

    assert!(find(&report, CandidateCategory::ClaudeCodeCache).is_empty());
}

#[test]
fn origin_override_is_reflected_in_evidence() {
    let station = populated();
    let mut env = station.env();
    env.npm_cache = Some(LocatedPath {
        path: station.home().join(".npm"),
        origin: PathOrigin::Configuration,
    });

    let report = discover(
        platform::current().as_ref(),
        &env,
        &request(),
        &NoopSink,
        &CancellationToken::new(),
    )
    .expect("discovery");

    let npm = by_path(&report, ".npm");
    assert!(
        npm.evidence
            .iter()
            .any(|evidence| evidence.kind
                == cleanforge::core::candidate::EvidenceKind::Configuration)
    );
}
