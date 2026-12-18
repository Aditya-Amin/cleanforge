//! Plan construction.
//!
//! The planner is read-only. It accepts discovery candidates, enforces the
//! eligibility policy, captures the identity of each target, rejects
//! overlapping candidates, and produces a deterministic plan.
//!
//! A plan never contains review-required, protected or informational
//! candidates, and `--yes` cannot change that.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use crate::core::candidate::{
    Candidate, CandidateCategory, CandidateConfidence, CandidateDraft, CandidateRisk,
    CleanupEligibility, Evidence, EvidenceKind,
};
use crate::core::scan::{CancellationToken, ProgressSink};
use crate::discovery::verify;
use crate::plan::fingerprint::measure_directory;
use crate::plan::store::PlanError;
use crate::plan::{MAX_PLAN_CANDIDATES, PLAN_TTL_MS, PlanCandidate, PlanRecord, SourceIdentity};
use crate::platform::Platform;
use crate::quarantine::SourceKind;
use crate::safety;

/// Why a selected candidate was not planned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExclusionReason {
    /// The candidate is not planning-eligible.
    NotPlanningEligible {
        /// Risk label.
        risk: &'static str,
        /// Eligibility label.
        eligibility: &'static str,
    },
    /// The candidate is informational only.
    Informational,
    /// The path is inside a protected location.
    ProtectedLocation,
    /// The path is a symlink.
    Symlink,
    /// The path no longer exists.
    Missing,
    /// The path changed since discovery.
    ChangedSinceDiscovery,
    /// Another selected candidate has the same path.
    Duplicate,
    /// The candidate overlaps another selected candidate.
    Overlap {
        /// The other candidate's path.
        with: String,
    },
    /// The path has an unsupported type.
    UnsupportedType,
    /// A parent component is not a real directory.
    UnsafeParent(String),
    /// The path failed lexical validation.
    InvalidPath(String),
    /// The plan already holds the maximum number of candidates.
    TooMany,
    /// The platform has no verified identity primitive.
    UnsupportedPlatform,
    /// The directory contents could not be verified completely.
    IncompleteEvidence(String),
    /// An adapter's complete eligibility audit no longer matches the
    /// filesystem state captured by the planner.
    EligibilityAuditChanged(String),
    /// The target is on another filesystem than the quarantine storage;
    /// quarantine moves are same-filesystem renames and never copy.
    DifferentFilesystem,
    /// The tree changed between two consecutive measurements: it is
    /// actively being written, so the executor could not validate it and
    /// promising its size would be misleading.
    Volatile,
}

impl ExclusionReason {
    /// Stable identifier used in JSON.
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::NotPlanningEligible { .. } => "not_planning_eligible",
            Self::Informational => "informational",
            Self::ProtectedLocation => "protected_location",
            Self::Symlink => "symlink",
            Self::Missing => "missing",
            Self::ChangedSinceDiscovery => "changed_since_discovery",
            Self::Duplicate => "duplicate",
            Self::Overlap { .. } => "overlap",
            Self::UnsupportedType => "unsupported_type",
            Self::UnsafeParent(_) => "unsafe_parent",
            Self::InvalidPath(_) => "invalid_path",
            Self::TooMany => "too_many",
            Self::UnsupportedPlatform => "unsupported_platform",
            Self::IncompleteEvidence(_) => "incomplete_evidence",
            Self::EligibilityAuditChanged(_) => "eligibility_audit_changed",
            Self::DifferentFilesystem => "different_filesystem",
            Self::Volatile => "volatile",
        }
    }

    /// Human-readable explanation.
    #[must_use]
    pub fn detail(&self) -> String {
        match self {
            Self::NotPlanningEligible { risk, eligibility } => {
                format!("candidate is {eligibility} with {risk} risk")
            }
            Self::Informational => "candidate is informational only".to_owned(),
            Self::ProtectedLocation => "path is inside a protected location".to_owned(),
            Self::Symlink => "path is a symlink".to_owned(),
            Self::Missing => "path no longer exists".to_owned(),
            Self::ChangedSinceDiscovery => {
                "size changed since discovery; discover again".to_owned()
            }
            Self::Duplicate => "another selected candidate has the same path".to_owned(),
            Self::Overlap { with } => {
                format!("overlaps the selected candidate at {with}")
            }
            Self::UnsupportedType => "path is neither a regular file nor a directory".to_owned(),
            Self::UnsafeParent(detail)
            | Self::InvalidPath(detail)
            | Self::IncompleteEvidence(detail)
            | Self::EligibilityAuditChanged(detail) => detail.clone(),
            Self::DifferentFilesystem => {
                "target is on another filesystem than the safety storage; \
                 items are moved, never copied across filesystems"
                    .to_owned()
            }
            Self::Volatile => "the folder is still changing while it is measured; close the \
                 application using it, then scan again"
                .to_owned(),
            Self::TooMany => "plan candidate limit reached".to_owned(),
            Self::UnsupportedPlatform => {
                "cleanup planning is not supported on this platform".to_owned()
            }
        }
    }
}

/// A candidate that was selected but not planned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExcludedCandidate {
    /// Candidate id.
    pub candidate_id: String,
    /// Candidate path.
    pub path: PathBuf,
    /// Why it was excluded.
    pub reason: ExclusionReason,
}

/// Result of planning.
#[derive(Debug, Clone, Default)]
pub struct PlanBuild {
    /// The plan, when at least one candidate survived.
    pub plan: Option<PlanRecord>,
    /// Selected candidates that were rejected.
    pub excluded: Vec<ExcludedCandidate>,
    /// Selected ids that do not exist in the discovery result.
    pub unknown: Vec<String>,
    /// Human-readable planning notes (for example, a re-measured size that
    /// differs from the depth-limited scan estimate).
    pub warnings: Vec<String>,
}

/// Build a plan from discovery candidates.
///
/// `selected` restricts the plan to the given candidate ids; `None` plans every
/// planning-eligible candidate.
///
/// # Errors
///
/// Returns [`PlanError`] when the discovery root is not valid UTF-8.
#[allow(clippy::too_many_arguments)] // explicit inputs keep the policy auditable
pub fn build_plan(
    root: &Path,
    data_root: &Path,
    platform: &dyn Platform,
    sink: &dyn ProgressSink,
    candidates: &[Candidate],
    selected: Option<&[String]>,
    now_ms: u64,
    plan_id: String,
) -> Result<PlanBuild, PlanError> {
    build_plan_approved(
        root,
        data_root,
        platform,
        sink,
        candidates,
        selected,
        &[],
        now_ms,
        plan_id,
    )
}

/// Build a plan allowing explicitly user-approved review-required
/// candidates (Class B) in addition to planning-eligible ones.
///
/// Approval is an explicit, per-candidate user decision recorded by the
/// caller after evidence review; the planner still revalidates every
/// candidate (identity, protected locations, overlaps) before accepting
/// it. Nothing is approved by default.
///
/// # Errors
///
/// Returns [`PlanError`] when the discovery root is not valid UTF-8.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)] // one plan build, all inputs explicit
pub fn build_plan_approved(
    root: &Path,
    data_root: &Path,
    platform: &dyn Platform,
    sink: &dyn ProgressSink,
    candidates: &[Candidate],
    selected: Option<&[String]>,
    approved_review_ids: &[String],
    now_ms: u64,
    plan_id: String,
) -> Result<PlanBuild, PlanError> {
    let root_text = root.to_str().ok_or_else(|| {
        PlanError::Corrupt("discovery root is not valid UTF-8; cannot plan".to_owned())
    })?;

    let mut build = PlanBuild::default();
    let by_id: std::collections::HashMap<&str, &Candidate> = candidates
        .iter()
        .map(|candidate| (candidate.id.as_str(), candidate))
        .collect();

    let mut ordered: Vec<&Candidate> = match selected {
        Some(ids) => {
            let mut ordered = Vec::with_capacity(ids.len());
            for id in ids {
                match by_id.get(id.as_str()) {
                    Some(candidate) => ordered.push(*candidate),
                    None => build.unknown.push(id.clone()),
                }
            }
            ordered
        }
        None => candidates.iter().collect(),
    };
    // Measure candidates in size order and stop once the plan is full. This
    // bounds expensive directory fingerprints without changing which
    // candidates the final size-based cap would keep.
    ordered.sort_by_key(|candidate| std::cmp::Reverse(candidate.apparent_size));

    let mut seen_paths: HashSet<PathBuf> = HashSet::new();
    let mut accepted: Vec<PlanCandidate> = Vec::new();

    for candidate in ordered {
        if accepted.len() >= MAX_PLAN_CANDIDATES {
            build
                .excluded
                .push(exclusion(candidate, ExclusionReason::TooMany));
            continue;
        }
        match evaluate(
            root,
            data_root,
            platform,
            sink,
            candidate,
            approved_review_ids.contains(&candidate.id.to_string()),
        ) {
            Ok(plan_candidate) => {
                let approved = approved_review_ids.contains(&candidate.id.to_string());
                if granular_category(candidate.category)
                    && plan_candidate.apparent_size >= GRANULAR_ROOT_MIN_BYTES
                {
                    let remaining = MAX_PLAN_CANDIDATES.saturating_sub(accepted.len());
                    let limits = GranularLimits {
                        max_nodes: remaining.min(GranularLimits::default().max_nodes),
                        ..GranularLimits::default()
                    };
                    let (children, skipped) = plan_granular_children_with_limits(
                        root, data_root, platform, sink, candidate, approved, limits,
                    );
                    if !children.is_empty() {
                        build.warnings.push(format!(
                            "{}: split into {} stable item(s); {} left alone (files, changing \
                             items, protected names or limits)",
                            candidate.path().display(),
                            children.len(),
                            skipped
                        ));
                        for child in children {
                            if !seen_paths.insert(Path::new(&child.path).to_path_buf()) {
                                build.excluded.push(ExcludedCandidate {
                                    candidate_id: child.candidate_id.clone(),
                                    path: PathBuf::from(&child.path),
                                    reason: ExclusionReason::Duplicate,
                                });
                                continue;
                            }
                            accepted.push(child);
                        }
                        continue;
                    }
                }
                if plan_candidate.apparent_size != candidate.apparent_size {
                    build.warnings.push(format!(
                        "{}: measured {} at planning; the scan estimate was {} (the scan is depth-limited)",
                        plan_candidate.path, plan_candidate.apparent_size, candidate.apparent_size
                    ));
                }
                if !seen_paths.insert(Path::new(&plan_candidate.path).to_path_buf()) {
                    build
                        .excluded
                        .push(exclusion(candidate, ExclusionReason::Duplicate));
                    continue;
                }
                accepted.push(plan_candidate);
            }
            Err(ExclusionReason::Volatile) if granular_category(candidate.category) => {
                let (children, skipped) = plan_granular_children(
                    root,
                    data_root,
                    platform,
                    sink,
                    candidate,
                    approved_review_ids.contains(&candidate.id.to_string()),
                );
                if children.is_empty() {
                    build
                        .excluded
                        .push(exclusion(candidate, ExclusionReason::Volatile));
                } else {
                    build.warnings.push(format!(
                        "{}: the folder was changing, so {} stable item(s) inside it were planned \
                         instead; {} changing item(s) were left alone",
                        candidate.path().display(),
                        children.len(),
                        skipped
                    ));
                    for child in children {
                        if !seen_paths.insert(Path::new(&child.path).to_path_buf()) {
                            build.excluded.push(ExcludedCandidate {
                                candidate_id: child.candidate_id.clone(),
                                path: PathBuf::from(&child.path),
                                reason: ExclusionReason::Duplicate,
                            });
                            continue;
                        }
                        accepted.push(child);
                    }
                }
            }
            Err(reason) => build.excluded.push(exclusion(candidate, reason)),
        }
    }

    // Reject every candidate involved in an overlap. Silently merging or
    // picking one side would move content twice or hide a conflict.
    let conflicts = conflict_map(&accepted);
    if conflicts.iter().any(Option::is_some) {
        let paths: Vec<String> = accepted.iter().map(|entry| entry.path.clone()).collect();
        let mut kept = Vec::with_capacity(accepted.len());
        for (index, plan_candidate) in accepted.into_iter().enumerate() {
            match conflicts[index] {
                Some(other) => build.excluded.push(ExcludedCandidate {
                    candidate_id: plan_candidate.candidate_id,
                    path: PathBuf::from(&plan_candidate.path),
                    reason: ExclusionReason::Overlap {
                        with: paths[other].clone(),
                    },
                }),
                None => kept.push(plan_candidate),
            }
        }
        accepted = kept;
    }

    accepted.sort_by(|left, right| left.path.cmp(&right.path));

    if accepted.is_empty() {
        return Ok(build);
    }

    // Estimates are conservative: shared hard-link data is reported
    // separately and excluded from the reclaimable figure.
    let estimated_apparent_bytes = accepted.iter().fold(0_u64, |total, candidate| {
        total.saturating_add(candidate.reclaimable_apparent_size())
    });
    let estimated_allocated_bytes = accepted.iter().try_fold(0_u64, |total, candidate| {
        candidate
            .allocated_size
            .map(|_| candidate.reclaimable_allocated_size())
            .and_then(|size| total.checked_add(size))
    });

    build.plan = Some(PlanRecord {
        plan_id,
        created_at_unix_ms: now_ms,
        expires_at_unix_ms: now_ms.saturating_add(PLAN_TTL_MS),
        root: root_text.to_owned(),
        candidates: accepted,
        estimated_apparent_bytes,
        estimated_allocated_bytes,
        warnings: build.warnings.clone(),
        executed_at_unix_ms: None,
    });

    Ok(build)
}

/// Metadata of the nearest existing ancestor (or the path itself).
fn nearest_existing_metadata(path: &Path) -> Option<std::fs::Metadata> {
    let mut current = Some(path);
    while let Some(dir) = current {
        if let Ok(metadata) = std::fs::symlink_metadata(dir) {
            return Some(metadata);
        }
        current = dir.parent();
    }
    None
}

/// Categories where a volatile cache tree may be split into stable
/// immediate children. Conservative on purpose: virtual environments,
/// application data, databases and unknown large directories are never
/// split (removing part of them would leave a broken or unsafe result).
fn granular_category(category: CandidateCategory) -> bool {
    matches!(
        category,
        CandidateCategory::Temp
            | CandidateCategory::Cache
            | CandidateCategory::NpmCache
            | CandidateCategory::PipCache
            | CandidateCategory::NodeModules
            | CandidateCategory::NodeBuild
            | CandidateCategory::NodeCache
            | CandidateCategory::OpenCodeCache
            | CandidateCategory::ClaudeCodeCache
            | CandidateCategory::PythonBytecode
    )
}

/// Conservative name guard for split children: anything that may hold
/// credentials, tokens, browser logins or a database is never split out,
/// even from a cache root.
fn look_sensitive(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    [
        "secret",
        "credential",
        "token",
        "password",
        "passwd",
        "cookie",
        "login",
        "auth",
        "keystore",
        "session",
        ".db",
        ".sqlite",
        ".pem",
        ".key",
    ]
    .iter()
    .any(|marker| lower.contains(marker))
}

/// Bound on how many immediate children are considered for one split.
const MAX_GRANULAR_CHILDREN: usize = 64;

/// A cache candidate at least this large is split into children even if
/// it happened to be stable during the short stability probe.
const GRANULAR_ROOT_MIN_BYTES: u64 = 32 * 1024 * 1024;

/// Limits for bounded recursive splitting of cache-like candidates.
#[derive(Clone, Copy)]
struct GranularLimits {
    max_depth: usize,
    max_nodes: usize,
    min_bytes: u64,
    time_budget: std::time::Duration,
}

impl Default for GranularLimits {
    fn default() -> Self {
        Self {
            max_depth: 3,
            max_nodes: 128,
            min_bytes: 512 * 1024 * 1024,
            time_budget: std::time::Duration::from_secs(30),
        }
    }
}

/// Recursive bounded splitter. Only allowlisted cache categories reach
/// here. The parent is never added to `planned`; only stable acceptable
/// descendants or (when a stable child cannot be split further) the
/// child itself. Volatile nodes are split until a stable leaf, the
/// depth/node/time limit, or a non-directory entry is reached; anything
/// that still cannot be split is counted in `skipped`.
struct GranularPlanner<'a> {
    root: &'a Path,
    data_root: &'a Path,
    platform: &'a dyn Platform,
    sink: &'a dyn ProgressSink,
    category: CandidateCategory,
    source: crate::core::candidate::CandidateSource,
    risk: CandidateRisk,
    eligibility: CleanupEligibility,
    approved: bool,
    limits: GranularLimits,
    deadline: std::time::Instant,
    nodes_left: usize,
    planned: Vec<PlanCandidate>,
    skipped: usize,
}

impl GranularPlanner<'_> {
    fn exhausted(&self) -> bool {
        self.nodes_left == 0 || std::time::Instant::now() >= self.deadline
    }

    fn template(
        &self,
    ) -> (
        CandidateCategory,
        crate::core::candidate::CandidateSource,
        CandidateRisk,
        CleanupEligibility,
    ) {
        (self.category, self.source, self.risk, self.eligibility)
    }

    /// Walk the immediate children of `dir` at `depth` (1 = children of
    /// the original candidate).
    fn run(&mut self, dir: &Path, depth: usize) {
        if depth > self.limits.max_depth {
            self.skipped += 1;
            return;
        }
        let Ok(listing) = std::fs::read_dir(dir) else {
            self.skipped += 1;
            return;
        };
        let mut names: Vec<String> = listing
            .flatten()
            .filter_map(|entry| {
                entry
                    .file_name()
                    .to_str()
                    .map(std::string::ToString::to_string)
            })
            .collect();
        names.sort();
        if names.len() > MAX_GRANULAR_CHILDREN {
            // Too broad to split safely: count it skipped and leave the
            // whole node untouched.
            self.skipped += 1;
            return;
        }
        let (category, source, risk, eligibility) = self.template();
        for name in names {
            if self.exhausted() {
                self.skipped += 1;
                continue;
            }
            let child_path = dir.join(&name);
            let Ok(metadata) = std::fs::symlink_metadata(&child_path) else {
                self.skipped += 1;
                continue;
            };
            if metadata.file_type().is_symlink() || !metadata.is_dir() {
                // Files are not split; symlinks are never followed.
                self.skipped += 1;
                continue;
            }
            if verify::is_protected_name(&name)
                || verify::is_protected_location(&child_path)
                || !verify::protected_entries(&child_path).is_empty()
                || look_sensitive(&name)
            {
                self.skipped += 1;
                continue;
            }
            let draft = CandidateDraft {
                path: child_path.clone(),
                category,
                source,
                apparent_size: metadata.len().max(1),
                allocated_size: None,
                file_count: None,
                directory_count: None,
                description: "Stable part of a cache folder".to_owned(),
                evidence: vec![Evidence::new(
                    EvidenceKind::Structure,
                    "stable subtree of a re-measured cache folder",
                )],
                risk,
                confidence: CandidateConfidence::Medium,
                eligibility,
            };
            let Ok(child) = Candidate::build(draft) else {
                self.skipped += 1;
                continue;
            };
            match evaluate(
                self.root,
                self.data_root,
                self.platform,
                self.sink,
                &child,
                self.approved,
            ) {
                Ok(plan) => self.handle_stable(plan, &child_path, depth),
                Err(ExclusionReason::Volatile) => {
                    self.handle_volatile(&child_path, depth);
                }
                Err(_) => self.skipped += 1,
            }
        }
    }

    fn handle_stable(&mut self, plan: PlanCandidate, path: &Path, depth: usize) {
        let split_more =
            depth < self.limits.max_depth && plan.apparent_size >= self.limits.min_bytes;
        if split_more {
            let before = self.planned.len();
            self.run(path, depth + 1);
            if self.planned.len() == before {
                // No acceptable child subtree: the node itself is stable,
                // so keep it whole unless a limit now blocks progress.
                if self.exhausted() {
                    self.skipped += 1;
                } else {
                    self.accept(plan);
                }
            }
        } else {
            self.accept(plan);
        }
    }

    fn handle_volatile(&mut self, path: &Path, depth: usize) {
        if depth < self.limits.max_depth && !self.exhausted() {
            let before = self.planned.len();
            self.run(path, depth + 1);
            if self.planned.len() == before {
                // Entire subtree changing or nothing acceptable inside.
                self.skipped += 1;
            }
        } else {
            self.skipped += 1;
        }
    }

    fn accept(&mut self, plan: PlanCandidate) {
        if self.nodes_left == 0 {
            self.skipped += 1;
            return;
        }
        self.nodes_left -= 1;
        self.planned.push(plan);
    }
}

/// Split a cache-like candidate into bounded stable subtrees.
///
/// Returns `(stable_plans, skipped_count)`. The original candidate is
/// never included in the plans.
fn plan_granular_children(
    root: &Path,
    data_root: &Path,
    platform: &dyn Platform,
    sink: &dyn ProgressSink,
    parent: &Candidate,
    approved: bool,
) -> (Vec<PlanCandidate>, usize) {
    plan_granular_children_with_limits(
        root,
        data_root,
        platform,
        sink,
        parent,
        approved,
        GranularLimits::default(),
    )
}

fn plan_granular_children_with_limits(
    root: &Path,
    data_root: &Path,
    platform: &dyn Platform,
    sink: &dyn ProgressSink,
    parent: &Candidate,
    approved: bool,
    limits: GranularLimits,
) -> (Vec<PlanCandidate>, usize) {
    let mut planner = GranularPlanner {
        root,
        data_root,
        platform,
        sink,
        category: parent.category,
        source: parent.source,
        risk: parent.risk,
        eligibility: parent.eligibility,
        approved,
        limits,
        deadline: std::time::Instant::now() + limits.time_budget,
        nodes_left: limits.max_nodes,
        planned: Vec::new(),
        skipped: 0,
    };
    planner.run(parent.path(), 1);
    (planner.planned, planner.skipped)
}

fn exclusion(candidate: &Candidate, reason: ExclusionReason) -> ExcludedCandidate {
    ExcludedCandidate {
        candidate_id: candidate.id.to_string(),
        path: candidate.path().to_path_buf(),
        reason,
    }
}

#[allow(clippy::too_many_lines)] // explicit ordered safety checks
fn evaluate(
    root: &Path,
    data_root: &Path,
    platform: &dyn Platform,
    sink: &dyn ProgressSink,
    candidate: &Candidate,
    user_approved_review: bool,
) -> Result<PlanCandidate, ExclusionReason> {
    if candidate.informational {
        return Err(ExclusionReason::Informational);
    }
    let eligible = match candidate.eligibility {
        CleanupEligibility::PlanningEligible => true,
        // Class B: review-required candidates may enter a plan only
        // with explicit per-candidate user approval (and Review risk);
        // every other check below still applies unchanged.
        CleanupEligibility::ReviewRequired => {
            user_approved_review && candidate.risk == CandidateRisk::Review
        }
        CleanupEligibility::Protected => false,
    };
    if !eligible {
        return Err(ExclusionReason::NotPlanningEligible {
            risk: candidate.risk.as_str(),
            eligibility: candidate.eligibility.as_str(),
        });
    }

    let path = candidate.path();
    let path_text = path
        .to_str()
        .ok_or_else(|| ExclusionReason::InvalidPath("path is not valid UTF-8".to_owned()))?;

    safety::ensure_within(root, path)
        .map_err(|error| ExclusionReason::InvalidPath(error.to_string()))?;

    if verify::is_protected_location(path) {
        return Err(ExclusionReason::ProtectedLocation);
    }
    if path.starts_with(data_root) || data_root.starts_with(path) {
        return Err(ExclusionReason::InvalidPath(
            "path overlaps CleanForge metadata".to_owned(),
        ));
    }

    let metadata = std::fs::symlink_metadata(path).map_err(|error| {
        if error.kind() == std::io::ErrorKind::NotFound {
            ExclusionReason::Missing
        } else {
            ExclusionReason::InvalidPath(format!("cannot inspect path: {error}"))
        }
    })?;

    let file_type = metadata.file_type();
    if file_type.is_symlink() {
        return Err(ExclusionReason::Symlink);
    }
    let kind = if file_type.is_dir() {
        SourceKind::Directory
    } else if file_type.is_file() {
        SourceKind::File
    } else {
        return Err(ExclusionReason::UnsupportedType);
    };

    crate::platform::validate_parent_chain(root, path)
        .map_err(|error| ExclusionReason::UnsafeParent(format!("{error}")))?;

    // Quarantine is a same-filesystem rename (never copy-then-delete),
    // so a target on another filesystem (e.g. /tmp on tmpfs while the
    // holding area lives under the home volume) can never be planned.
    // Reject it here, where the estimate is formed, instead of letting
    // the executor skip it after the user has confirmed.
    if let Some(storage_meta) = nearest_existing_metadata(data_root)
        && !platform.same_filesystem(&metadata, &storage_meta)
    {
        return Err(ExclusionReason::DifferentFilesystem);
    }

    let (fingerprint, apparent_size, allocated_size, shared_apparent, shared_allocated) = match kind
    {
        SourceKind::File => {
            if metadata.len() != candidate.apparent_size {
                return Err(ExclusionReason::ChangedSinceDiscovery);
            }
            let allocated = platform.allocated_size(&metadata);
            let shared = platform.hard_link_count(&metadata) > 1;
            (
                None,
                metadata.len(),
                allocated,
                if shared { metadata.len() } else { 0 },
                if shared { allocated } else { Some(0) },
            )
        }
        SourceKind::Directory => {
            let measured = measure_directory(platform, path, sink, &CancellationToken::new())
                .map_err(ExclusionReason::IncompleteEvidence)?;

            // A tree whose size differs from the depth-limited scan is
            // re-measured once more after a short pause. If it changed
            // again it is actively being written: accepting it would
            // promise bytes the executor must refuse minutes later.
            if measured.fingerprint.bytes != candidate.apparent_size {
                std::thread::sleep(std::time::Duration::from_millis(150));
                let second = measure_directory(platform, path, sink, &CancellationToken::new())
                    .map_err(ExclusionReason::IncompleteEvidence)?;
                if !measured.fingerprint.matches(&second.fingerprint) {
                    return Err(ExclusionReason::Volatile);
                }
            }

            // Discovery sizes are depth-limited (scan.max_depth) while this
            // verification walks the whole tree. A mismatch is therefore
            // expected for any deep candidate and is NOT evidence that the
            // user's target changed. The plan re-measures the tree and the
            // executor re-verifies against this plan-time fingerprint, so
            // the approved scope is the measured one; the difference is
            // reported as a plan warning for the confirmation screen.
            // Everything that makes the tree untrustworthy (identity,
            // escaping symlinks, special files, depth, unreadable entries)
            // still rejects above.

            if matches!(
                candidate.category,
                CandidateCategory::OpenCodeCache | CandidateCategory::ClaudeCodeCache
            ) {
                let Some(discovery_fingerprint) = candidate.audit_fingerprint.as_deref() else {
                    return Err(ExclusionReason::EligibilityAuditChanged(
                        "audited cache has no discovery-time fingerprint; discover again"
                            .to_owned(),
                    ));
                };
                if discovery_fingerprint != measured.fingerprint.canonical() {
                    return Err(ExclusionReason::EligibilityAuditChanged(
                        "eligibility audit no longer matches the filesystem; discover again"
                            .to_owned(),
                    ));
                }
            }

            let fingerprint_bytes = measured.fingerprint.bytes;
            (
                Some(measured.fingerprint),
                fingerprint_bytes,
                measured.summary.allocated_bytes,
                measured.summary.shared_apparent_bytes,
                measured.summary.shared_allocated_bytes,
            )
        }
    };

    let identity = identity_of(&metadata, kind)?;

    Ok(PlanCandidate {
        candidate_id: candidate.id.to_string(),
        path: path_text.to_owned(),
        category: candidate.category.as_str().to_owned(),
        application: candidate
            .application
            .map(|application| application.as_str().to_owned()),
        apparent_size,
        allocated_size,
        shared_apparent_size: shared_apparent,
        shared_allocated_size: shared_allocated,
        identity,
        fingerprint,
    })
}

/// Capture the filesystem identity of a target.
///
/// # Errors
///
/// Returns [`ExclusionReason::UnsupportedPlatform`] when the platform has no
/// verified identity primitive.
pub fn identity_of(
    metadata: &std::fs::Metadata,
    kind: SourceKind,
) -> Result<SourceIdentity, ExclusionReason> {
    let identity =
        crate::platform::file_identity(metadata).ok_or(ExclusionReason::UnsupportedPlatform)?;

    Ok(SourceIdentity {
        device: identity.device,
        inode: identity.inode,
        kind,
        file_size: (kind == SourceKind::File).then_some(metadata.len()),
        modified_secs: identity.modified_secs,
        modified_nanos: identity.modified_nanos,
    })
}

/// For each candidate, the first other candidate it overlaps with.
fn conflict_map(candidates: &[PlanCandidate]) -> Vec<Option<usize>> {
    let mut conflicts = vec![None; candidates.len()];
    for left in 0..candidates.len() {
        for right in left + 1..candidates.len() {
            let left_path = Path::new(&candidates[left].path);
            let right_path = Path::new(&candidates[right].path);
            if left_path == right_path
                || left_path.starts_with(right_path)
                || right_path.starts_with(left_path)
            {
                if conflicts[left].is_none() {
                    conflicts[left] = Some(right);
                }
                if conflicts[right].is_none() {
                    conflicts[right] = Some(left);
                }
            }
        }
    }
    conflicts
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use super::{
        ExclusionReason, GranularLimits, build_plan, build_plan_approved,
        plan_granular_children_with_limits,
    };
    use crate::core::candidate::{
        Candidate, CandidateCategory, CandidateConfidence, CandidateDraft, CandidateRisk,
        CandidateSource, CleanupEligibility, Evidence, EvidenceKind,
    };
    use crate::core::scan::NoopSink;
    use crate::platform::{self, Platform};

    fn write_file(path: &Path, bytes: usize) {
        std::fs::create_dir_all(path.parent().expect("parent")).expect("dirs");
        std::fs::write(path, vec![b'x'; bytes]).expect("write");
    }

    fn cache(root: &Path, name: &str, bytes: usize) -> PathBuf {
        let path = root.join(name);
        std::fs::create_dir_all(&path).expect("mkdir");
        write_file(&path.join("content"), bytes);
        path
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

    fn candidate(path: &Path, eligibility: CleanupEligibility) -> Candidate {
        let (bytes, files, directories) = stats(path);
        Candidate::build(CandidateDraft {
            path: path.to_path_buf(),
            category: CandidateCategory::NpmCache,
            source: CandidateSource::NpmCache,
            apparent_size: bytes,
            allocated_size: None,
            file_count: Some(files),
            directory_count: Some(directories),
            description: "test".to_owned(),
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

    fn file_candidate(path: &Path, size: u64, eligibility: CleanupEligibility) -> Candidate {
        Candidate::build(CandidateDraft {
            path: path.to_path_buf(),
            category: CandidateCategory::PythonBytecodeFile,
            source: CandidateSource::PythonArtifacts,
            apparent_size: size,
            allocated_size: None,
            file_count: Some(1),
            directory_count: Some(0),
            description: "test file".to_owned(),
            evidence: vec![Evidence::new(EvidenceKind::Name, ".pyc")],
            risk: CandidateRisk::Low,
            confidence: CandidateConfidence::High,
            eligibility,
        })
        .expect("candidate")
    }

    fn plan_for(root: &Path, candidates: &[Candidate]) -> super::PlanBuild {
        build_plan(
            root,
            &root.join("data"),
            platform::current().as_ref(),
            &NoopSink,
            candidates,
            None,
            1_000,
            "plan-test".to_owned(),
        )
        .expect("plan")
    }

    #[test]
    fn eligible_candidates_become_plan_entries_with_identity_and_fingerprint() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = cache(dir.path(), ".npm", 100);
        let candidates = [candidate(&path, CleanupEligibility::PlanningEligible)];

        let build = plan_for(dir.path(), &candidates);
        let plan = build.plan.expect("plan");
        assert_eq!(plan.candidates.len(), 1);
        assert_eq!(plan.candidates[0].path, path.display().to_string());
        assert_eq!(plan.estimated_apparent_bytes, 100);
        assert!(plan.candidates[0].identity.inode > 0);
        assert_eq!(
            plan.candidates[0].identity.kind,
            crate::quarantine::SourceKind::Directory
        );
        let fingerprint = plan.candidates[0]
            .fingerprint
            .as_ref()
            .expect("directories carry a content fingerprint");
        assert_eq!(fingerprint.bytes, 100);
        assert!(fingerprint.entries >= 1);
    }

    #[cfg(unix)]
    #[test]
    fn hardlinked_candidate_estimates_exclude_shared_data() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join(".npm");
        std::fs::create_dir_all(&path).expect("mkdir");
        let data = path.join("content");
        write_file(&data, 4_096);
        std::fs::hard_link(&data, path.join("link")).expect("hard link");

        let (bytes, files, directories) = stats(&path);
        assert_eq!((bytes, files), (8_192, 2));
        let candidate = Candidate::build(CandidateDraft {
            path: path.clone(),
            category: CandidateCategory::NpmCache,
            source: CandidateSource::NpmCache,
            apparent_size: bytes,
            allocated_size: Some(4_096),
            file_count: Some(files),
            directory_count: Some(directories),
            description: "test".to_owned(),
            evidence: vec![Evidence::new(EvidenceKind::Structure, "_cacache")],
            risk: CandidateRisk::Low,
            confidence: CandidateConfidence::High,
            eligibility: CleanupEligibility::PlanningEligible,
        })
        .expect("candidate");

        let build = plan_for(dir.path(), &[candidate]);
        let plan = build.plan.expect("plan");
        let planned = &plan.candidates[0];
        assert_eq!(planned.shared_apparent_size, 8_192);
        assert_eq!(planned.shared_allocated_size, Some(8_192));
        assert_eq!(planned.reclaimable_apparent_size(), 0);
        assert_eq!(planned.reclaimable_allocated_size(), 0);
        assert_eq!(plan.estimated_apparent_bytes, 0);
        assert_eq!(plan.estimated_allocated_bytes, Some(0));
    }

    #[test]
    fn review_and_protected_candidates_are_never_planned() {
        let dir = tempfile::tempdir().expect("temp dir");
        let review = cache(dir.path(), "node_modules", 100);
        let protected = cache(dir.path(), "state", 100);
        let candidates = [
            candidate(&review, CleanupEligibility::ReviewRequired),
            candidate(&protected, CleanupEligibility::Protected),
        ];

        let build = plan_for(dir.path(), &candidates);
        assert!(build.plan.is_none());
        assert_eq!(build.excluded.len(), 2);
        assert!(
            build
                .excluded
                .iter()
                .all(|excluded| excluded.reason.as_str() == "not_planning_eligible")
        );
    }

    #[test]
    fn approved_review_candidates_are_planned_only_with_explicit_approval() {
        let dir = tempfile::tempdir().expect("temp dir");
        let review = cache(dir.path(), "node_modules", 100);
        let protected_path = cache(dir.path(), "state", 100);
        let candidates = [
            candidate(&review, CleanupEligibility::ReviewRequired),
            candidate(&protected_path, CleanupEligibility::Protected),
        ];
        let approved: Vec<String> = candidates
            .iter()
            .map(|candidate| candidate.id.to_string())
            .collect();

        // Without approval nothing is planned (existing behaviour).
        let build = plan_for(dir.path(), &candidates);
        assert!(build.plan.is_none());

        // With explicit per-candidate approval the Review-risk
        // review-required candidate is planned; Protected never is.
        let build = build_plan_approved(
            dir.path(),
            &dir.path().join("data"),
            platform::current().as_ref(),
            &NoopSink,
            &candidates,
            None,
            &approved,
            1_000,
            "plan-approved".to_owned(),
        )
        .expect("approved plan");
        let plan = build.plan.expect("plan");
        assert_eq!(plan.candidates.len(), 1);
        assert_eq!(plan.candidates[0].path, review.display().to_string());
        assert_eq!(build.excluded.len(), 1);
        assert_eq!(
            build.excluded[0].reason.as_str(),
            "not_planning_eligible",
            "protected stays excluded even when its id is approved"
        );
    }

    #[test]
    fn low_risk_review_required_is_not_approved_into_a_plan() {
        // Approval channel stays narrow: only Review-risk candidates.
        let dir = tempfile::tempdir().expect("temp dir");
        let path = cache(dir.path(), "node_modules", 100);
        let (bytes, files, directories) = stats(&path);
        let low_risk = Candidate::build(CandidateDraft {
            path: path.clone(),
            category: CandidateCategory::NpmCache,
            source: CandidateSource::NpmCache,
            apparent_size: bytes,
            allocated_size: None,
            file_count: Some(files),
            directory_count: Some(directories),
            description: "test".to_owned(),
            evidence: vec![Evidence::new(EvidenceKind::Structure, "_cacache")],
            risk: CandidateRisk::Low,
            confidence: CandidateConfidence::High,
            eligibility: CleanupEligibility::ReviewRequired,
        })
        .expect("candidate");
        let approved = vec![low_risk.id.to_string()];
        let build = build_plan_approved(
            dir.path(),
            &dir.path().join("data"),
            platform::current().as_ref(),
            &NoopSink,
            &[low_risk],
            None,
            &approved,
            1_000,
            "plan-low".to_owned(),
        )
        .expect("plan");
        assert!(build.plan.is_none(), "Low-risk review stays unplanned");
        assert_eq!(build.excluded.len(), 1);
    }

    /// Platform that reports every filesystem as a different one, to
    /// prove the planner rejects cross-filesystem targets up front.
    #[derive(Debug)]
    struct CrossFilesystemPlatform(Box<dyn Platform>);

    impl Platform for CrossFilesystemPlatform {
        fn kind(&self) -> crate::platform::PlatformKind {
            self.0.kind()
        }
        fn data_root(&self) -> Result<PathBuf, crate::platform::PlatformError> {
            self.0.data_root()
        }
        fn home_dir(&self) -> Result<PathBuf, crate::platform::PlatformError> {
            self.0.home_dir()
        }
        fn cache_dir(&self) -> Result<PathBuf, crate::platform::PlatformError> {
            self.0.cache_dir()
        }
        fn temp_directories(&self) -> Result<Vec<PathBuf>, crate::platform::PlatformError> {
            self.0.temp_directories()
        }
        fn volumes(
            &self,
        ) -> Result<Vec<crate::platform::VolumeInfo>, crate::platform::PlatformError> {
            self.0.volumes()
        }
        fn same_filesystem(&self, _left: &std::fs::Metadata, _right: &std::fs::Metadata) -> bool {
            false
        }
        fn allocated_size(&self, metadata: &std::fs::Metadata) -> Option<u64> {
            self.0.allocated_size(metadata)
        }
        fn hard_link_count(&self, metadata: &std::fs::Metadata) -> u64 {
            self.0.hard_link_count(metadata)
        }
    }

    #[test]
    fn cross_filesystem_candidates_are_excluded_at_plan_time() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = cache(dir.path(), ".npm", 100);
        let candidates = [candidate(&path, CleanupEligibility::PlanningEligible)];
        let platform = CrossFilesystemPlatform(platform::current());
        let build = build_plan(
            dir.path(),
            &dir.path().join("data"),
            &platform,
            &NoopSink,
            &candidates,
            None,
            1_000,
            "plan-xfs".to_owned(),
        )
        .expect("plan build");
        assert!(
            build.plan.is_none(),
            "cross-filesystem target never planned"
        );
        assert_eq!(build.excluded.len(), 1);
        assert_eq!(
            build.excluded[0].reason,
            ExclusionReason::DifferentFilesystem
        );
        assert_eq!(build.excluded[0].reason.as_str(), "different_filesystem");
    }

    fn churner(path: PathBuf, stop: std::sync::Arc<std::sync::atomic::AtomicBool>) {
        std::thread::spawn(move || {
            let mut index = 0_u64;
            while !stop.load(std::sync::atomic::Ordering::SeqCst) {
                let _ = std::fs::write(&path, format!("{index}"));
                index = index.wrapping_add(1);
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
        });
    }

    fn volatile_parent(dir: &Path) -> (Candidate, std::sync::Arc<std::sync::atomic::AtomicBool>) {
        let parent = dir.join("cache-root");
        for child in ["alpha", "beta"] {
            std::fs::create_dir_all(parent.join(child)).expect("child");
            write_file(&parent.join(child).join("payload"), 128);
        }
        std::fs::create_dir_all(parent.join("churn")).expect("churn dir");
        write_file(&parent.join("churn").join("data"), 64);
        std::fs::create_dir_all(parent.join("state.db")).expect("protected dir");
        write_file(&parent.join("state.db").join("x"), 8);
        std::fs::create_dir_all(parent.join("my-secrets")).expect("secret dir");
        write_file(&parent.join("my-secrets").join("token"), 8);
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        churner(parent.join("top-churn"), std::sync::Arc::clone(&stop));
        churner(parent.join("churn/data"), std::sync::Arc::clone(&stop));
        let mut candidate = candidate(&parent, CleanupEligibility::ReviewRequired);
        // Force the stability re-measurement path.
        candidate.apparent_size = 1;
        (candidate, stop)
    }

    #[test]
    fn volatile_cache_parent_splits_into_stable_children() {
        let dir = tempfile::tempdir().expect("temp dir");
        let (parent, stop) = volatile_parent(dir.path());
        let build = build_plan_approved(
            dir.path(),
            &dir.path().join("data"),
            platform::current().as_ref(),
            &NoopSink,
            &[parent],
            None,
            &[candidate_id(dir.path(), "cache-root")],
            1_000,
            "plan-granular".to_owned(),
        )
        .expect("plan");
        stop.store(true, std::sync::atomic::Ordering::SeqCst);
        let plan = build.plan.expect("stable children are planned");
        let names: Vec<&str> = plan
            .candidates
            .iter()
            .map(|candidate| candidate.path.as_str())
            .collect();
        assert!(
            names.iter().any(|path| path.ends_with("/alpha")),
            "{names:?}"
        );
        assert!(
            names.iter().any(|path| path.ends_with("/beta")),
            "{names:?}"
        );
        assert!(
            !names.iter().any(|path| path.ends_with("cache-root")),
            "the volatile parent itself is never moved: {names:?}"
        );
        assert!(
            !names.iter().any(|path| path.ends_with("/churn")),
            "a volatile child is not moved: {names:?}"
        );
        assert!(
            !names.iter().any(|path| path.ends_with("state.db")),
            "protected entries are not split out: {names:?}"
        );
        assert!(
            !names.iter().any(|path| path.ends_with("my-secrets")),
            "credential-like names are never split out: {names:?}"
        );
        // No parent/child overlap and no duplicate byte counting.
        for left in &names {
            for right in &names {
                if left != right {
                    assert!(
                        !Path::new(left).starts_with(right),
                        "{left} overlaps {right}"
                    );
                }
            }
        }
        let expected: u64 = plan
            .candidates
            .iter()
            .map(super::super::PlanCandidate::reclaimable_apparent_size)
            .sum();
        assert_eq!(plan.estimated_apparent_bytes, expected);
        assert!(plan.estimated_apparent_bytes >= 256);
        assert!(
            build
                .warnings
                .iter()
                .any(|warning| warning.contains("stable item")),
            "{:?}",
            build.warnings
        );
    }

    fn candidate_id(root: &Path, name: &str) -> String {
        candidate(&root.join(name), CleanupEligibility::ReviewRequired)
            .id
            .to_string()
    }

    #[test]
    fn volatile_unknown_large_directory_is_not_split() {
        let dir = tempfile::tempdir().expect("temp dir");
        let (mut parent, stop) = volatile_parent(dir.path());
        parent.category = CandidateCategory::LargeDirectory;
        let build = build_plan_approved(
            dir.path(),
            &dir.path().join("data"),
            platform::current().as_ref(),
            &NoopSink,
            &[parent],
            None,
            &[candidate_id(dir.path(), "cache-root")],
            1_000,
            "plan-nosplit".to_owned(),
        )
        .expect("plan");
        stop.store(true, std::sync::atomic::Ordering::SeqCst);
        assert!(build.plan.is_none(), "unknown trees are not split");
        assert_eq!(build.excluded[0].reason.as_str(), "volatile");
    }

    #[test]
    fn volatile_application_data_is_never_split() {
        let dir = tempfile::tempdir().expect("temp dir");
        let (mut parent, stop) = volatile_parent(dir.path());
        parent.category = CandidateCategory::OpenCodeData;
        parent.risk = CandidateRisk::Protected;
        parent.eligibility = CleanupEligibility::Protected;
        let build = build_plan_approved(
            dir.path(),
            &dir.path().join("data"),
            platform::current().as_ref(),
            &NoopSink,
            &[parent],
            None,
            &[],
            1_000,
            "plan-opencode".to_owned(),
        )
        .expect("plan");
        stop.store(true, std::sync::atomic::Ordering::SeqCst);
        assert!(build.plan.is_none(), "application data is never split");
    }

    #[cfg(unix)]
    #[test]
    fn volatile_parent_skips_a_child_with_an_escaping_symlink() {
        let dir = tempfile::tempdir().expect("temp dir");
        let (parent, stop) = volatile_parent(dir.path());
        let escaping = dir.path().join("cache-root/leaky");
        std::fs::create_dir_all(&escaping).expect("dir");
        write_file(&escaping.join("file"), 16);
        std::os::unix::fs::symlink("../../outside", escaping.join("escape")).expect("symlink");
        let build = build_plan_approved(
            dir.path(),
            &dir.path().join("data"),
            platform::current().as_ref(),
            &NoopSink,
            std::slice::from_ref(&parent),
            None,
            &[parent.id.to_string()],
            1_000,
            "plan-leaky".to_owned(),
        )
        .expect("plan");
        stop.store(true, std::sync::atomic::Ordering::SeqCst);
        if let Some(plan) = &build.plan {
            assert!(
                !plan
                    .candidates
                    .iter()
                    .any(|candidate| candidate.path.ends_with("/leaky")),
                "escaping child must not be planned"
            );
        }
    }

    fn write_file_raw(path: &Path, bytes: usize) {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).expect("dirs");
        }
        std::fs::write(path, vec![b'x'; bytes]).expect("write");
    }

    #[test]
    fn volatile_parent_recursively_splits_into_stable_grandchildren() {
        let dir = tempfile::tempdir().expect("temp dir");
        let parent = dir.path().join("cache-root");
        write_file_raw(&parent.join("alpha/payload"), 128);
        write_file_raw(&parent.join("active/stable-grandchild/data"), 96);
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        churner(parent.join("top-churn"), std::sync::Arc::clone(&stop));
        churner(
            parent.join("active/inner-churn"),
            std::sync::Arc::clone(&stop),
        );
        let mut candidate = candidate(&parent, CleanupEligibility::ReviewRequired);
        candidate.apparent_size = 1;
        let (planned, skipped) = plan_granular_children_with_limits(
            dir.path(),
            &dir.path().join("data"),
            platform::current().as_ref(),
            &NoopSink,
            &candidate,
            true,
            GranularLimits {
                min_bytes: 1,
                ..GranularLimits::default()
            },
        );
        stop.store(true, std::sync::atomic::Ordering::SeqCst);
        let paths: Vec<&str> = planned
            .iter()
            .map(|candidate| candidate.path.as_str())
            .collect();
        assert!(
            paths.iter().any(|path| path.ends_with("alpha")),
            "{paths:?}"
        );
        assert!(
            paths
                .iter()
                .any(|path| path.contains("active/stable-grandchild")),
            "recursion must find stable grandchildren: {paths:?}"
        );
        assert!(
            !paths.iter().any(|path| path.ends_with("cache-root")
                || path.ends_with("/active")
                || path.ends_with("top-churn")
                || path.ends_with("inner-churn")),
            "volatile nodes and files are never planned: {paths:?}"
        );
        assert!(skipped >= 1, "changing leaf is counted skipped");
        for left in &paths {
            for right in &paths {
                if left != right {
                    assert!(
                        !Path::new(left).starts_with(right),
                        "overlap {left} {right}"
                    );
                }
            }
        }
    }

    #[test]
    fn volatile_grandchild_is_skipped_while_stable_siblings_are_planned() {
        let dir = tempfile::tempdir().expect("temp dir");
        let parent = dir.path().join("cache-root");
        write_file_raw(&parent.join("alpha/payload"), 128);
        write_file_raw(&parent.join("active/stable-sibling/data"), 96);
        write_file_raw(&parent.join("active/churn-leaf/data"), 64);
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        churner(parent.join("top-churn"), std::sync::Arc::clone(&stop));
        churner(
            parent.join("active/inner-churn"),
            std::sync::Arc::clone(&stop),
        );
        churner(
            parent.join("active/churn-leaf/data"),
            std::sync::Arc::clone(&stop),
        );
        let mut candidate = candidate(&parent, CleanupEligibility::ReviewRequired);
        candidate.apparent_size = 1;
        let (planned, _) = plan_granular_children_with_limits(
            dir.path(),
            &dir.path().join("data"),
            platform::current().as_ref(),
            &NoopSink,
            &candidate,
            true,
            GranularLimits {
                min_bytes: 1,
                ..GranularLimits::default()
            },
        );
        stop.store(true, std::sync::atomic::Ordering::SeqCst);
        let paths: Vec<&str> = planned
            .iter()
            .map(|candidate| candidate.path.as_str())
            .collect();
        assert!(
            paths
                .iter()
                .any(|path| path.ends_with("stable-sibling") || path.contains("stable-sibling")),
            "{paths:?}"
        );
        assert!(
            !paths.iter().any(|path| path.contains("churn-leaf")),
            "changing grandchild is not planned: {paths:?}"
        );
    }

    #[test]
    fn granular_limits_are_enforced() {
        let dir = tempfile::tempdir().expect("temp dir");
        let parent = dir.path().join("cache-root");
        for name in ["one", "two", "three"] {
            write_file_raw(&parent.join(name).join("payload"), 64);
        }
        let candidate = candidate(&parent, CleanupEligibility::ReviewRequired);
        let base = |limits: GranularLimits| {
            plan_granular_children_with_limits(
                dir.path(),
                &dir.path().join("data"),
                platform::current().as_ref(),
                &NoopSink,
                &candidate,
                true,
                limits,
            )
        };
        // Depth limit: depth 0 means no child may be considered.
        let (planned, skipped) = base(GranularLimits {
            max_depth: 0,
            min_bytes: 1,
            ..GranularLimits::default()
        });
        assert_eq!(planned.len(), 0);
        assert_eq!(skipped, 1);
        // Node-count limit: at most one accepted node.
        let (planned, _) = base(GranularLimits {
            max_nodes: 1,
            min_bytes: 1,
            ..GranularLimits::default()
        });
        assert!(planned.len() <= 1, "{:?}", planned.len());
        // Time budget: zero budget accepts nothing.
        let (planned, skipped) = base(GranularLimits {
            time_budget: std::time::Duration::ZERO,
            min_bytes: 1,
            ..GranularLimits::default()
        });
        assert_eq!(planned.len(), 0);
        assert!(skipped >= 1);
    }

    #[test]
    fn stable_large_cache_is_split_into_children_not_planned_whole() {
        let dir = tempfile::tempdir().expect("temp dir");
        let parent = dir.path().join("cache-root");
        write_file_raw(&parent.join("a/data"), 64);
        write_file_raw(&parent.join("b/data"), 64);
        let candidate = candidate(&parent, CleanupEligibility::ReviewRequired);
        let (planned, _) = plan_granular_children_with_limits(
            dir.path(),
            &dir.path().join("data"),
            platform::current().as_ref(),
            &NoopSink,
            &candidate,
            true,
            GranularLimits {
                min_bytes: 1,
                ..GranularLimits::default()
            },
        );
        let paths: Vec<&str> = planned
            .iter()
            .map(|candidate| candidate.path.as_str())
            .collect();
        assert_eq!(paths.len(), 2, "{paths:?}");
        assert!(paths.iter().any(|path| path.ends_with("/a")));
        assert!(paths.iter().any(|path| path.ends_with("/b")));
        assert!(!paths.iter().any(|path| path.ends_with("cache-root")));
    }

    #[test]
    fn missing_paths_are_excluded() {
        let dir = tempfile::tempdir().expect("temp dir");
        let missing = dir.path().join("absent");
        let candidates = [candidate(&missing, CleanupEligibility::PlanningEligible)];

        let build = plan_for(dir.path(), &candidates);
        assert!(build.plan.is_none());
        assert_eq!(build.excluded[0].reason, ExclusionReason::Missing);
    }

    #[test]
    fn files_with_a_changed_size_are_excluded() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("cache.pyc");
        std::fs::write(&path, b"12345").expect("write");
        let candidates = [file_candidate(
            &path,
            999,
            CleanupEligibility::PlanningEligible,
        )];

        let build = plan_for(dir.path(), &candidates);
        assert_eq!(
            build.excluded[0].reason,
            ExclusionReason::ChangedSinceDiscovery
        );
    }

    #[test]
    fn directory_size_drift_is_replanned_from_fresh_measurement() {
        // Discovery is depth-limited, so a deep/active tree almost always
        // differs from the plan-time full walk. The plan re-measures and
        // warns instead of rejecting; the executor still verifies the
        // plan-time fingerprint, and the user approves the measured scope.
        let dir = tempfile::tempdir().expect("temp dir");
        let path = cache(dir.path(), "cache", 100);
        let candidate = candidate(&path, CleanupEligibility::PlanningEligible);
        write_file(&path.join("content"), 50);

        let build = plan_for(dir.path(), &[candidate]);
        let plan = build.plan.expect("drifted tree is planned");
        assert_eq!(plan.candidates[0].apparent_size, 50, "fresh measurement");
        assert!(
            build
                .warnings
                .iter()
                .any(|warning| warning.contains("scan estimate")),
            "{:?}",
            build.warnings
        );
    }

    #[cfg(unix)]
    #[test]
    fn directories_with_unverifiable_content_are_excluded() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = cache(dir.path(), "cache", 100);
        // A relative link that climbs out of the tree changes meaning when
        // the directory is moved; contained/absolute links are allowed.
        std::os::unix::fs::symlink("../../outside", path.join("link")).expect("symlink");

        let candidate = candidate(&path, CleanupEligibility::PlanningEligible);
        let build = plan_for(dir.path(), &[candidate]);
        assert!(matches!(
            build.excluded[0].reason,
            ExclusionReason::IncompleteEvidence(_)
        ));
    }

    #[cfg(unix)]
    #[test]
    fn symlink_targets_are_excluded() {
        let dir = tempfile::tempdir().expect("temp dir");
        let real = cache(dir.path(), "real", 10);
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&real, &link).expect("symlink");
        let candidates = [candidate(&link, CleanupEligibility::PlanningEligible)];

        let build = plan_for(dir.path(), &candidates);
        assert_eq!(build.excluded[0].reason, ExclusionReason::Symlink);
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_parents_are_excluded() {
        let dir = tempfile::tempdir().expect("temp dir");
        let real = dir.path().join("real");
        std::fs::create_dir_all(real.join("cache")).expect("mkdir");
        write_file(&real.join("cache").join("content"), 10);
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&real, &link).expect("symlink");
        let target = link.join("cache");
        let candidates = [candidate(&target, CleanupEligibility::PlanningEligible)];

        let build = plan_for(dir.path(), &candidates);
        assert!(matches!(
            build.excluded[0].reason,
            ExclusionReason::UnsafeParent(_)
        ));
    }

    #[test]
    fn parent_child_overlaps_are_both_rejected() {
        let dir = tempfile::tempdir().expect("temp dir");
        let parent = cache(dir.path(), "cache", 100);
        let child = cache(&parent, "nested", 50);
        let candidates = [
            candidate(&parent, CleanupEligibility::PlanningEligible),
            candidate(&child, CleanupEligibility::PlanningEligible),
        ];

        let build = plan_for(dir.path(), &candidates);
        assert!(build.plan.is_none(), "overlaps are never planned silently");
        assert_eq!(build.excluded.len(), 2);
        assert!(
            build
                .excluded
                .iter()
                .all(|excluded| matches!(excluded.reason, ExclusionReason::Overlap { .. }))
        );
    }

    #[test]
    fn duplicate_paths_are_deduplicated() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = cache(dir.path(), "cache", 100);
        let candidates = [
            candidate(&path, CleanupEligibility::PlanningEligible),
            candidate(&path, CleanupEligibility::PlanningEligible),
        ];

        let build = plan_for(dir.path(), &candidates);
        assert_eq!(build.plan.expect("plan").candidates.len(), 1);
        assert_eq!(build.excluded.len(), 1);
        assert_eq!(build.excluded[0].reason, ExclusionReason::Duplicate);
    }

    #[test]
    fn selection_reports_unknown_ids() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = cache(dir.path(), "cache", 100);
        let candidates = [candidate(&path, CleanupEligibility::PlanningEligible)];
        let id = candidates[0].id.to_string();

        let build = build_plan(
            dir.path(),
            &dir.path().join("data"),
            platform::current().as_ref(),
            &NoopSink,
            &candidates,
            Some(&["cf-missing".to_owned(), id]),
            1_000,
            "plan-test".to_owned(),
        )
        .expect("plan");

        assert_eq!(build.unknown, vec!["cf-missing".to_owned()]);
        assert_eq!(build.plan.expect("plan").candidates.len(), 1);
    }

    #[test]
    fn plan_ids_and_expiry_are_set() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = cache(dir.path(), "cache", 1);
        let build = plan_for(
            dir.path(),
            &[candidate(&path, CleanupEligibility::PlanningEligible)],
        );
        let plan = build.plan.expect("plan");
        assert_eq!(plan.plan_id, "plan-test");
        assert_eq!(plan.created_at_unix_ms, 1_000);
        assert!(plan.expires_at_unix_ms > plan.created_at_unix_ms);
        assert!(!plan.is_executed());
    }

    #[test]
    fn candidates_are_sorted_by_path() {
        let dir = tempfile::tempdir().expect("temp dir");
        let a = cache(dir.path(), "a", 10);
        let b = cache(dir.path(), "b", 20);
        let candidates = [
            candidate(&b, CleanupEligibility::PlanningEligible),
            candidate(&a, CleanupEligibility::PlanningEligible),
        ];

        let plan = plan_for(dir.path(), &candidates).plan.expect("plan");
        assert!(plan.candidates[0].path < plan.candidates[1].path);
    }

    #[test]
    fn file_candidates_carry_no_directory_fingerprint() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("module.pyc");
        std::fs::write(&path, b"1234").expect("write");
        let plan = plan_for(
            dir.path(),
            &[file_candidate(
                &path,
                4,
                CleanupEligibility::PlanningEligible,
            )],
        )
        .plan
        .expect("plan");
        assert!(plan.candidates[0].fingerprint.is_none());
    }
}
