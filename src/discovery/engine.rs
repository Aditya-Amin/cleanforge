//! Discovery orchestration.
//!
//! One shared tree walk feeds the Python, Node.js and large-directory
//! adapters. Fixed locations (temporary directories, caches, npm/pip stores)
//! are measured once each, outermost first, so nested locations are captured by
//! a collector instead of being walked again.
//!
//! The engine deduplicates by path, records parent/child relationships and
//! computes a *union* size that never double-counts nested candidates. That
//! union is a description of candidate paths, not a reclaimable figure.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use crate::core::candidate::{Candidate, CandidateCategory, CategorySelection, CleanupEligibility};
use crate::core::scan::{
    CancellationToken, DirectorySummary, ProgressSink, ScanEvent, ScanRequest, ScanRequestError,
    ScanSummary,
};
use crate::platform::Platform;
use crate::scanner;
use crate::time;

use super::adapters::{self, AdapterOutcome};
use super::collector::AggregateCollector;
use super::env::{DiscoveryEnvironment, LocatedPath, PathOrigin};
use super::{
    DiscoveryError, DiscoveryReport, DiscoveryRequest, DiscoveryStats, DiscoverySummary,
    DiscoveryWarning, DiscoveryWarningKind, MAX_CANDIDATES, MAX_COLLECTED_DIRECTORIES,
    MAX_DISCOVERY_DEPTH, MAX_PYC_CANDIDATES, MAX_WARNINGS,
};

/// Fixed-location adapter kinds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FixedKind {
    Temp,
    Cache,
    Npm,
    Pip,
    Yarn,
    Pnpm,
    OpenCodeCache,
    OpenCodeData,
    OpenCodeState,
    OpenCodeConfig,
    ClaudeCache,
    ClaudeRoot,
    ClaudeVersions,
    ClaudeState,
}

/// One known location to measure.
#[derive(Debug, Clone)]
struct FixedLocation {
    path: PathBuf,
    kind: FixedKind,
    origin: PathOrigin,
}

/// Run one read-only discovery pass.
///
/// # Errors
///
/// Returns [`DiscoveryError`] when the discovery root is unusable. Problems with
/// individual locations are warnings in the report.
#[allow(clippy::too_many_lines)] // linear orchestration of one discovery pass
pub fn discover(
    platform: &dyn Platform,
    env: &DiscoveryEnvironment,
    request: &DiscoveryRequest,
    sink: &dyn ProgressSink,
    cancellation: &CancellationToken,
) -> Result<DiscoveryReport, DiscoveryError> {
    let started_unix_ms = time::now_unix_millis();
    let started = Instant::now();

    let root = request.validate(&env.home)?;
    let mut warnings = Warnings::default();
    let mut stats = DiscoveryStats::default();
    let mut truncated = false;

    let mut fixed = fixed_locations(env, request);
    fixed.retain(|location| keep_location(location, &mut warnings));

    let collected = if request.categories.wants_tree() {
        let exact: Vec<PathBuf> = fixed
            .iter()
            .map(|location| location.path.clone())
            .filter(|path| path.starts_with(&root))
            .collect();
        let names = tree_names(&request.categories);
        let collector = AggregateCollector::new(&exact, &names, MAX_COLLECTED_DIRECTORIES);
        let pyc = PycCapture::new(MAX_PYC_CANDIDATES);
        let python_selected = request
            .categories
            .includes(CandidateCategory::PythonBytecode)
            || request
                .categories
                .includes(CandidateCategory::PythonBytecodeFile);
        let sink_wrapper = DiscoverySink {
            inner: sink,
            pyc: python_selected.then_some(&pyc),
        };

        let scan_request = ScanRequest {
            root: root.clone(),
            max_depth: request.effective_depth(),
            top_n: request
                .top_n
                .clamp(1, crate::core::scan::MAX_TOP_DIRECTORIES),
            concurrency: request.effective_concurrency(),
            same_filesystem: true,
        };

        let summary = scanner::scan_with(
            platform,
            &scan_request,
            &collector,
            &sink_wrapper,
            cancellation,
        )?;
        stats.absorb(&summary);

        let (entries, collector_truncated) = collector.take();
        truncated |= collector_truncated;
        let (pyc_entries, pyc_truncated) = pyc.take();
        truncated |= pyc_truncated;

        WalkResult {
            summary: Some(summary),
            directories: entries,
            pyc_files: pyc_entries,
        }
    } else {
        WalkResult {
            summary: None,
            directories: Vec::new(),
            pyc_files: Vec::new(),
        }
    };

    let mut cancelled = cancellation.is_cancelled()
        || collected
            .summary
            .as_ref()
            .is_some_and(|summary| summary.cancelled);

    // Fixed locations inside the walk are already measured by the collector.
    let collected_by_path: HashMap<PathBuf, DirectorySummary> = collected
        .directories
        .iter()
        .map(|entry| (entry.path.clone(), entry.clone()))
        .collect();

    let mut aggregates: HashMap<PathBuf, DirectorySummary> = HashMap::new();
    let mut missing: Vec<PathBuf> = Vec::new();
    for location in &fixed {
        match collected_by_path.get(&location.path) {
            Some(summary) => {
                aggregates.insert(location.path.clone(), summary.clone());
            }
            None => missing.push(location.path.clone()),
        }
    }

    if !cancelled && !missing.is_empty() {
        let measured = measure_locations(
            platform,
            &missing,
            request,
            sink,
            cancellation,
            &mut stats,
            &mut warnings,
        );
        aggregates.extend(measured);
    }

    // Build candidates.
    let mut candidates: Vec<Candidate> = Vec::new();
    let fixed_paths: HashSet<PathBuf> =
        fixed.iter().map(|location| location.path.clone()).collect();

    for location in &fixed {
        let Some(summary) = aggregates.get(&location.path) else {
            continue;
        };
        if summary.apparent_bytes == 0 {
            continue;
        }
        let outcome = fixed_candidates(location, summary, env);
        absorb(outcome, &mut candidates, &mut warnings, &mut truncated);
    }

    let pycache_paths: HashSet<PathBuf> = collected
        .directories
        .iter()
        .filter(|entry| {
            entry
                .path
                .file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.eq_ignore_ascii_case("__pycache__"))
        })
        .map(|entry| entry.path.clone())
        .collect();

    for entry in &collected.directories {
        if fixed_paths.contains(&entry.path) {
            continue;
        }
        if let Some(candidate) = tree_candidate(entry, &request.categories) {
            push_candidate(candidate, &mut candidates, &mut truncated);
        }
    }

    if request
        .categories
        .includes(CandidateCategory::PythonBytecodeFile)
    {
        for (path, size) in &collected.pyc_files {
            if pycache_paths
                .iter()
                .any(|pycache| path.starts_with(pycache))
            {
                continue;
            }
            if let Some(candidate) = adapters::python::pyc_candidate(path, *size) {
                push_candidate(candidate, &mut candidates, &mut truncated);
            }
        }
    }

    if request
        .categories
        .includes(CandidateCategory::LargeDirectory)
        && let Some(summary) = &collected.summary
    {
        // A large directory inside a specifically classified candidate is
        // already represented by that candidate; reporting it again would
        // duplicate the same underlying data.
        let specific_paths: Vec<PathBuf> = candidates
            .iter()
            .filter(|candidate| !candidate.informational)
            .map(|candidate| candidate.path().to_path_buf())
            .collect();

        for directory in &summary.top_directories {
            if fixed_paths.contains(&directory.path) {
                continue;
            }
            // Equal paths are already represented by the specific candidate;
            // merging an informational entry there would downgrade its
            // eligibility.
            if specific_paths
                .iter()
                .any(|specific| directory.path.starts_with(specific))
            {
                continue;
            }
            if let Some(candidate) = adapters::large::candidate(directory, request.min_size) {
                push_candidate(candidate, &mut candidates, &mut truncated);
            }
        }
    }

    // Only the scan root can be planned: the planner refuses anything
    // outside it, and quarantine is a same-filesystem rename. A fixed
    // location outside the root (a system temp dir, for example) would
    // otherwise be advertised as recoverable but never become a plan.
    let outside_root: Vec<PathBuf> = candidates
        .iter()
        .filter(|candidate| !candidate.path().starts_with(&root))
        .map(|candidate| candidate.path().to_path_buf())
        .collect();
    if !outside_root.is_empty() {
        for path in &outside_root {
            warnings.push(crate::discovery::DiscoveryWarning::new(
                path.clone(),
                crate::discovery::DiscoveryWarningKind::Unsupported,
                "outside the scanned folder; not offered for cleanup",
            ));
        }
        candidates.retain(|candidate| candidate.path().starts_with(&root));
    }

    let mut candidates = deduplicate(candidates);
    annotate_relationships(&mut candidates);
    candidates.sort_by(|left, right| {
        right
            .primary_size()
            .cmp(&left.primary_size())
            .then_with(|| left.path().cmp(right.path()))
    });

    let (unique_apparent_bytes, unique_allocated_bytes) = union_sizes(&candidates);
    let (eligible_apparent_bytes, eligible_allocated_bytes) =
        union_sizes_where(&candidates, |candidate| {
            candidate.eligibility == CleanupEligibility::PlanningEligible
        });
    let summary = summarize(
        &candidates,
        unique_apparent_bytes,
        unique_allocated_bytes,
        eligible_apparent_bytes,
        eligible_allocated_bytes,
        warnings.total,
        truncated,
    );

    cancelled |= cancellation.is_cancelled();
    let finished_unix_ms = time::now_unix_millis();
    let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);

    Ok(DiscoveryReport {
        root,
        candidates,
        warnings: warnings.retained,
        summary,
        stats,
        started_unix_ms,
        finished_unix_ms,
        duration_ms,
        cancelled,
    })
}

/// Output of the optional shared walk.
struct WalkResult {
    summary: Option<ScanSummary>,
    directories: Vec<DirectorySummary>,
    pyc_files: Vec<(PathBuf, u64)>,
}

fn keep_location(location: &FixedLocation, warnings: &mut Warnings) -> bool {
    match std::fs::symlink_metadata(&location.path) {
        Ok(metadata) if metadata.file_type().is_dir() => true,
        Ok(metadata) if metadata.file_type().is_symlink() => {
            if location.origin == PathOrigin::Configuration {
                warnings.push(DiscoveryWarning::new(
                    &location.path,
                    DiscoveryWarningKind::Unsupported,
                    "configured location is a symlink; links are not followed",
                ));
            }
            false
        }
        Ok(_) | Err(_) => false,
    }
}

#[allow(clippy::too_many_lines)] // one auditable list of known locations
fn fixed_locations(env: &DiscoveryEnvironment, request: &DiscoveryRequest) -> Vec<FixedLocation> {
    let categories = &request.categories;
    let mut locations = Vec::new();

    if categories.includes(CandidateCategory::NpmCache)
        && let Some(npm) = &env.npm_cache
    {
        locations.push(FixedLocation {
            path: npm.path.clone(),
            kind: FixedKind::Npm,
            origin: npm.origin,
        });
    }
    if categories.includes(CandidateCategory::PipCache)
        && let Some(pip) = &env.pip_cache
    {
        locations.push(FixedLocation {
            path: pip.path.clone(),
            kind: FixedKind::Pip,
            origin: pip.origin,
        });
    }
    if categories.includes(CandidateCategory::Cache)
        && let Some(cache) = &env.cache_home
    {
        locations.push(FixedLocation {
            path: cache.clone(),
            kind: FixedKind::Cache,
            origin: PathOrigin::PlatformDefault,
        });
    }
    if categories.includes(CandidateCategory::Temp) {
        for directory in &env.temp_dirs {
            locations.push(FixedLocation {
                path: directory.clone(),
                kind: FixedKind::Temp,
                origin: PathOrigin::PlatformDefault,
            });
        }
    }
    if categories.includes(CandidateCategory::NodeCache) {
        for yarn in &env.yarn_caches {
            locations.push(FixedLocation {
                path: yarn.path.clone(),
                kind: FixedKind::Yarn,
                origin: yarn.origin,
            });
        }
        for pnpm in &env.pnpm_stores {
            locations.push(FixedLocation {
                path: pnpm.path.clone(),
                kind: FixedKind::Pnpm,
                origin: pnpm.origin,
            });
        }
    }
    if categories.includes(CandidateCategory::OpenCodeCache)
        || categories.includes(CandidateCategory::OpenCodeData)
    {
        if let Some(cache) = &env.opencode_cache {
            locations.push(FixedLocation {
                path: cache.path.clone(),
                kind: FixedKind::OpenCodeCache,
                origin: cache.origin,
            });
        }
        for (location, kind) in [
            (&env.opencode_data, FixedKind::OpenCodeData),
            (&env.opencode_state, FixedKind::OpenCodeState),
            (&env.opencode_config, FixedKind::OpenCodeConfig),
        ] {
            if let Some(location) = location {
                locations.push(FixedLocation {
                    path: location.path.clone(),
                    kind,
                    origin: location.origin,
                });
            }
        }
    }
    if categories.includes(CandidateCategory::ClaudeCodeCache)
        || categories.includes(CandidateCategory::ClaudeCodeData)
    {
        for (location, kind) in [
            (&env.claude_cache, FixedKind::ClaudeCache),
            (&env.claude_root, FixedKind::ClaudeRoot),
            (&env.claude_versions, FixedKind::ClaudeVersions),
            (&env.claude_state, FixedKind::ClaudeState),
        ] {
            if let Some(location) = location {
                locations.push(FixedLocation {
                    path: location.path.clone(),
                    kind,
                    origin: location.origin,
                });
            }
        }
    }

    if let Some(scope) = request.scope() {
        locations.retain(|location| location.path.starts_with(scope));
    }

    let mut seen = HashSet::new();
    locations.retain(|location| seen.insert(location.path.clone()));
    locations
}

fn tree_names(categories: &CategorySelection) -> Vec<&'static str> {
    let mut names = Vec::new();
    if categories.includes(CandidateCategory::PythonBytecode)
        || categories.includes(CandidateCategory::PythonVenv)
    {
        names.extend(["__pycache__", ".venv", "venv"]);
    }
    if categories.includes(CandidateCategory::NodeModules)
        || categories.includes(CandidateCategory::NodeBuild)
    {
        names.extend(["node_modules", "dist", "build", "out", ".next"]);
    }
    names
}

fn fixed_candidates(
    location: &FixedLocation,
    summary: &DirectorySummary,
    env: &DiscoveryEnvironment,
) -> AdapterOutcome {
    let located = LocatedPath {
        path: location.path.clone(),
        origin: location.origin,
    };

    match location.kind {
        FixedKind::Temp => {
            let mut outcome = AdapterOutcome::new();
            if let Some(candidate) =
                adapters::temp::candidate(&location.path, summary, env.is_in_home(&location.path))
            {
                outcome.candidates.push(candidate);
            }
            outcome
        }
        FixedKind::Cache => {
            let mut outcome = AdapterOutcome::new();
            if let Some(candidate) = adapters::cache::candidate(&location.path, summary) {
                outcome.candidates.push(candidate);
            }
            outcome
        }
        FixedKind::Npm => adapters::npm::candidate(&located, summary),
        FixedKind::Pip => adapters::pip::candidate(&located, summary),
        FixedKind::Yarn => adapters::node::yarn_candidate(&located, summary),
        FixedKind::Pnpm => adapters::node::pnpm_candidate(&located, summary),
        FixedKind::OpenCodeCache => adapters::opencode::cache_candidate(&located, summary),
        FixedKind::OpenCodeData => adapters::opencode::data_candidate(
            &located,
            summary,
            adapters::opencode::DataKind::Data,
        ),
        FixedKind::OpenCodeState => adapters::opencode::data_candidate(
            &located,
            summary,
            adapters::opencode::DataKind::State,
        ),
        FixedKind::OpenCodeConfig => adapters::opencode::data_candidate(
            &located,
            summary,
            adapters::opencode::DataKind::Config,
        ),
        FixedKind::ClaudeCache => adapters::claude::cache_candidate(&located, summary),
        FixedKind::ClaudeRoot => {
            adapters::claude::data_candidate(&located, summary, adapters::claude::DataKind::Root)
        }
        FixedKind::ClaudeVersions => adapters::claude::data_candidate(
            &located,
            summary,
            adapters::claude::DataKind::Versions,
        ),
        FixedKind::ClaudeState => {
            adapters::claude::data_candidate(&located, summary, adapters::claude::DataKind::State)
        }
    }
}

fn tree_candidate(summary: &DirectorySummary, categories: &CategorySelection) -> Option<Candidate> {
    let name = summary.path.file_name()?.to_str()?;

    if name.eq_ignore_ascii_case("__pycache__")
        && categories.includes(CandidateCategory::PythonBytecode)
    {
        return adapters::python::pycache_candidate(summary);
    }
    if adapters::python::is_venv_name(name) && categories.includes(CandidateCategory::PythonVenv) {
        return adapters::python::venv_candidate(summary);
    }
    if name.eq_ignore_ascii_case("node_modules")
        && categories.includes(CandidateCategory::NodeModules)
    {
        return adapters::node::node_modules_candidate(summary);
    }
    if (name.eq_ignore_ascii_case("dist")
        || name.eq_ignore_ascii_case("build")
        || name.eq_ignore_ascii_case("out")
        || name.eq_ignore_ascii_case(".next"))
        && categories.includes(CandidateCategory::NodeBuild)
    {
        return adapters::node::build_candidate(summary);
    }
    None
}

/// Measure paths that the walk did not cover, outermost first.
fn measure_locations(
    platform: &dyn Platform,
    paths: &[PathBuf],
    request: &DiscoveryRequest,
    sink: &dyn ProgressSink,
    cancellation: &CancellationToken,
    stats: &mut DiscoveryStats,
    warnings: &mut Warnings,
) -> HashMap<PathBuf, DirectorySummary> {
    let mut unique: Vec<PathBuf> = paths.to_vec();
    unique.sort_by(|left, right| {
        left.components()
            .count()
            .cmp(&right.components().count())
            .then_with(|| left.cmp(right))
    });
    unique.dedup();

    let mut measured: HashMap<PathBuf, DirectorySummary> = HashMap::new();

    for (index, path) in unique.iter().enumerate() {
        if cancellation.is_cancelled() {
            break;
        }
        if measured.keys().any(|known| path.starts_with(known)) {
            continue;
        }

        let descendants: Vec<PathBuf> = unique[index + 1..]
            .iter()
            .filter(|candidate| candidate.starts_with(path))
            .cloned()
            .collect();
        let collector = AggregateCollector::new(&descendants, &[], MAX_COLLECTED_DIRECTORIES);

        let scan_request = ScanRequest {
            root: path.clone(),
            max_depth: MAX_DISCOVERY_DEPTH,
            top_n: 1,
            concurrency: request.effective_concurrency(),
            same_filesystem: true,
        };

        match scanner::scan_with(platform, &scan_request, &collector, sink, cancellation) {
            Ok(summary) => {
                stats.absorb(&summary);
                measured.insert(
                    path.clone(),
                    DirectorySummary {
                        path: path.clone(),
                        depth: 0,
                        apparent_bytes: summary.tree_apparent_bytes,
                        allocated_bytes: summary.allocated_bytes,
                        files: summary.files,
                        directories: summary.directories.saturating_sub(1),
                    },
                );
                let (entries, truncated) = collector.take();
                if truncated {
                    warnings.push(DiscoveryWarning::new(
                        path,
                        DiscoveryWarningKind::Truncated,
                        "nested location collection reached its cap",
                    ));
                }
                for entry in entries {
                    measured.insert(entry.path.clone(), entry);
                }
                if summary.cancelled {
                    break;
                }
            }
            Err(error) => {
                warnings.push(DiscoveryWarning::new(
                    path,
                    warning_kind_for(&error),
                    format!("cannot measure location: {error}"),
                ));
            }
        }
    }

    measured
}

fn warning_kind_for(error: &ScanRequestError) -> DiscoveryWarningKind {
    match error {
        ScanRequestError::Root { kind, .. } => DiscoveryWarningKind::from_io(*kind),
        ScanRequestError::NotADirectory(_) | ScanRequestError::SymlinkRoot(_) => {
            DiscoveryWarningKind::Unsupported
        }
        ScanRequestError::NotAbsolute(_)
        | ScanRequestError::ParentTraversal(_)
        | ScanRequestError::MaxDepth(_)
        | ScanRequestError::TopN(_)
        | ScanRequestError::Concurrency(_) => DiscoveryWarningKind::Io,
    }
}

/// Sink wrapper that captures standalone `.pyc` files during the walk.
struct DiscoverySink<'a> {
    inner: &'a dyn ProgressSink,
    pyc: Option<&'a PycCapture>,
}

impl ProgressSink for DiscoverySink<'_> {
    fn on_event(&self, event: ScanEvent<'_>) {
        if let ScanEvent::FileProcessed {
            path,
            apparent_bytes,
            ..
        } = &event
            && let Some(capture) = self.pyc
        {
            capture.offer(path, *apparent_bytes);
        }
        self.inner.on_event(event);
    }
}

/// Bounded capture of standalone `.pyc` paths.
struct PycCapture {
    limit: usize,
    entries: Mutex<Vec<(PathBuf, u64)>>,
    truncated: AtomicBool,
}

impl PycCapture {
    fn new(limit: usize) -> Self {
        Self {
            limit,
            entries: Mutex::new(Vec::new()),
            truncated: AtomicBool::new(false),
        }
    }

    fn offer(&self, path: &Path, size: u64) {
        if path.extension().and_then(|extension| extension.to_str()) != Some("pyc") {
            return;
        }
        let mut entries = match self.entries.lock() {
            Ok(entries) => entries,
            Err(poisoned) => poisoned.into_inner(),
        };
        if entries.len() >= self.limit {
            self.truncated.store(true, Ordering::Relaxed);
            return;
        }
        entries.push((path.to_path_buf(), size));
    }

    fn take(&self) -> (Vec<(PathBuf, u64)>, bool) {
        let entries = match self.entries.lock() {
            Ok(mut entries) => std::mem::take(&mut *entries),
            Err(poisoned) => std::mem::take(&mut *poisoned.into_inner()),
        };
        (entries, self.truncated.load(Ordering::Relaxed))
    }
}

/// Bounded warning list with a total counter.
#[derive(Debug, Default)]
struct Warnings {
    retained: Vec<DiscoveryWarning>,
    total: u64,
}

impl Warnings {
    fn push(&mut self, warning: DiscoveryWarning) {
        self.total = self.total.saturating_add(1);
        if self.retained.len() < MAX_WARNINGS {
            self.retained.push(warning);
        }
    }
}

fn absorb(
    outcome: AdapterOutcome,
    candidates: &mut Vec<Candidate>,
    warnings: &mut Warnings,
    truncated: &mut bool,
) {
    for warning in outcome.warnings {
        warnings.push(warning);
    }
    for candidate in outcome.candidates {
        push_candidate(candidate, candidates, truncated);
    }
}

fn push_candidate(candidate: Candidate, candidates: &mut Vec<Candidate>, truncated: &mut bool) {
    if candidates.len() >= MAX_CANDIDATES {
        *truncated = true;
        return;
    }
    candidates.push(candidate);
}

fn dedupe_key(path: &Path) -> String {
    let text = path.to_string_lossy();
    if cfg!(windows) {
        text.to_ascii_lowercase()
    } else {
        text.into_owned()
    }
}

fn deduplicate(candidates: Vec<Candidate>) -> Vec<Candidate> {
    let mut order: Vec<String> = Vec::new();
    let mut merged: HashMap<String, Candidate> = HashMap::new();

    for candidate in candidates {
        let key = dedupe_key(candidate.path());
        if let Some(existing) = merged.get_mut(&key) {
            existing.merge(candidate);
        } else {
            order.push(key.clone());
            merged.insert(key, candidate);
        }
    }

    order
        .into_iter()
        .filter_map(|key| merged.remove(&key))
        .collect()
}

fn annotate_relationships(candidates: &mut [Candidate]) {
    let mut links: Vec<(usize, Option<usize>)> = Vec::with_capacity(candidates.len());

    for (index, candidate) in candidates.iter().enumerate() {
        let mut best: Option<(usize, usize)> = None;
        for (other_index, other) in candidates.iter().enumerate() {
            if index == other_index {
                continue;
            }
            if candidate.path() == other.path() {
                continue;
            }
            if candidate.path().starts_with(other.path()) {
                let depth = other.path().components().count();
                if best.is_none_or(|(best_depth, _)| depth > best_depth) {
                    best = Some((depth, other_index));
                }
            }
        }
        links.push((index, best.map(|(_, parent)| parent)));
    }

    for (index, parent) in links {
        let Some(parent_index) = parent else {
            continue;
        };
        let parent_id = candidates[parent_index].id.clone();
        let child_id = candidates[index].id.clone();
        candidates[index].contained_by = Some(parent_id);
        candidates[parent_index].contains.push(child_id);
    }
}

fn union_sizes(candidates: &[Candidate]) -> (u64, Option<u64>) {
    union_sizes_where(candidates, |_| true)
}

fn union_sizes_where(
    candidates: &[Candidate],
    include: impl Fn(&Candidate) -> bool,
) -> (u64, Option<u64>) {
    let mut apparent = 0_u64;
    let mut allocated: Option<u64> = Some(0);

    for (index, candidate) in candidates.iter().enumerate() {
        if !include(candidate) || candidate.informational {
            continue;
        }
        if candidates.iter().enumerate().any(|(other_index, other)| {
            other_index != index
                && include(other)
                && !other.informational
                && candidate.path() != other.path()
                && candidate.path().starts_with(other.path())
        }) {
            continue;
        }

        apparent = apparent.saturating_add(candidate.apparent_size);
        allocated = match (allocated, candidate.allocated_size) {
            (Some(total), Some(size)) => Some(total.saturating_add(size)),
            _ => None,
        };
    }

    (apparent, allocated)
}

fn summarize(
    candidates: &[Candidate],
    unique_apparent_bytes: u64,
    unique_allocated_bytes: Option<u64>,
    eligible_apparent_bytes: u64,
    eligible_allocated_bytes: Option<u64>,
    warnings: u64,
    truncated: bool,
) -> DiscoverySummary {
    let mut summary = DiscoverySummary {
        candidates: u64::try_from(candidates.len()).unwrap_or(u64::MAX),
        unique_apparent_bytes,
        unique_allocated_bytes,
        eligible_apparent_bytes,
        eligible_allocated_bytes,
        warnings,
        truncated,
        ..DiscoverySummary::default()
    };

    for candidate in candidates {
        if candidate.informational {
            summary.informational += 1;
        }
        match candidate.eligibility {
            CleanupEligibility::PlanningEligible => summary.planning_eligible += 1,
            CleanupEligibility::ReviewRequired => summary.review_required += 1,
            CleanupEligibility::Protected => summary.protected += 1,
        }
    }

    summary
}
