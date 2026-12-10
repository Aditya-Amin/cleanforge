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

use crate::core::candidate::{Candidate, CandidateCategory, CleanupEligibility};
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
        match evaluate(root, data_root, platform, sink, candidate) {
            Ok(plan_candidate) => {
                if !seen_paths.insert(Path::new(&plan_candidate.path).to_path_buf()) {
                    build
                        .excluded
                        .push(exclusion(candidate, ExclusionReason::Duplicate));
                    continue;
                }
                accepted.push(plan_candidate);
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
        warnings: Vec::new(),
        executed_at_unix_ms: None,
    });

    Ok(build)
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
) -> Result<PlanCandidate, ExclusionReason> {
    if candidate.informational {
        return Err(ExclusionReason::Informational);
    }
    if candidate.eligibility != CleanupEligibility::PlanningEligible {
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

            let observed_dirs = measured.summary.directories.saturating_sub(1);
            // Identity compares every directory entry (the fingerprint's byte
            // sum), not the deduplicated scan total. Reporting uses the
            // allocated total.
            if measured.fingerprint.bytes != candidate.apparent_size
                || candidate
                    .file_count
                    .is_some_and(|count| count != measured.summary.files)
                || candidate
                    .directory_count
                    .is_some_and(|count| count != observed_dirs)
            {
                return Err(ExclusionReason::ChangedSinceDiscovery);
            }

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

    use super::{ExclusionReason, build_plan};
    use crate::core::candidate::{
        Candidate, CandidateCategory, CandidateConfidence, CandidateDraft, CandidateRisk,
        CandidateSource, CleanupEligibility, Evidence, EvidenceKind,
    };
    use crate::core::scan::NoopSink;
    use crate::platform;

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
    fn directories_changed_since_discovery_are_excluded() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = cache(dir.path(), "cache", 100);
        let candidate = candidate(&path, CleanupEligibility::PlanningEligible);
        write_file(&path.join("content"), 50);

        let build = plan_for(dir.path(), &[candidate]);
        assert_eq!(
            build.excluded[0].reason,
            ExclusionReason::ChangedSinceDiscovery
        );
    }

    #[cfg(unix)]
    #[test]
    fn directories_with_unverifiable_content_are_excluded() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = cache(dir.path(), "cache", 100);
        std::os::unix::fs::symlink(path.join("content"), path.join("link")).expect("symlink");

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
