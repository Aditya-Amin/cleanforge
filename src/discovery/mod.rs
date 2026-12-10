//! Read-only candidate discovery.
//!
//! Discovery turns the general P1 scan into deterministic, explained candidates:
//! temporary directories, caches, verified npm/pip caches, Python artifacts,
//! Node.js artifacts and informational large directories.
//!
//! Nothing here deletes, renames, quarantines or executes anything. Every
//! candidate carries evidence, a risk level, a confidence level and an
//! eligibility marker for later planning milestones.

pub mod adapters;
pub mod collector;
pub mod engine;
pub mod env;
pub mod verify;

pub use engine::discover;
pub use env::{DiscoveryEnvironment, LocatedPath, PathOrigin};

use std::path::PathBuf;

use crate::core::candidate::{Candidate, CategorySelection};
use crate::core::scan::{ScanRequest, ScanRequestError};

/// Maximum candidates retained in one report.
pub const MAX_CANDIDATES: usize = 500;
/// Maximum collected directories from the shared walk.
pub const MAX_COLLECTED_DIRECTORIES: usize = 2_000;
/// Maximum retained discovery warnings.
pub const MAX_WARNINGS: usize = 200;
/// Maximum standalone `.pyc` candidates retained.
pub const MAX_PYC_CANDIDATES: usize = 200;
/// Largest accepted discovery depth.
pub const MAX_DISCOVERY_DEPTH: u32 = 64;
/// Default depth for the discovery walk.
pub const DEFAULT_DISCOVERY_DEPTH: u32 = 8;
/// Default number of large directories to rank.
pub const DEFAULT_TOP_DIRECTORIES: usize = 20;

/// One discovery run.
#[derive(Debug, Clone)]
pub struct DiscoveryRequest {
    /// Root to walk. `None` means the user's home directory.
    ///
    /// When set, fixed-location adapters are restricted to locations inside
    /// this root; the default scope keeps workstation-wide caches and
    /// temporary directories.
    pub root: Option<PathBuf>,
    /// Selected category groups.
    pub categories: CategorySelection,
    /// Maximum depth of the tree walk.
    pub max_depth: u32,
    /// How many large directories to rank.
    pub top_n: usize,
    /// Minimum apparent size for an informational large-directory candidate.
    pub min_size: u64,
    /// Traversal worker count.
    pub concurrency: usize,
}

impl Default for DiscoveryRequest {
    fn default() -> Self {
        Self {
            root: None,
            categories: CategorySelection::all(),
            max_depth: DEFAULT_DISCOVERY_DEPTH,
            top_n: DEFAULT_TOP_DIRECTORIES,
            min_size: 0,
            concurrency: 4,
        }
    }
}

impl DiscoveryRequest {
    /// Check the request without touching the filesystem beyond `symlink_metadata`.
    ///
    /// # Errors
    ///
    /// Returns [`ScanRequestError`] when the resolved root is not an absolute,
    /// existing directory, or a numeric field is out of range.
    pub fn validate(&self, home: &std::path::Path) -> Result<PathBuf, ScanRequestError> {
        let root = self.root.clone().unwrap_or_else(|| home.to_path_buf());
        let probe = ScanRequest {
            root: root.clone(),
            max_depth: self.max_depth,
            top_n: self.top_n,
            concurrency: self.concurrency,
            same_filesystem: true,
        };
        probe.validate()?;
        Ok(root)
    }

    /// Effective traversal depth, clamped to the supported maximum.
    #[must_use]
    pub fn effective_depth(&self) -> u32 {
        self.max_depth.min(MAX_DISCOVERY_DEPTH)
    }

    /// Effective worker count.
    #[must_use]
    pub fn effective_concurrency(&self) -> usize {
        self.concurrency.max(1)
    }

    /// Whether fixed-location adapters are restricted to an explicit root.
    #[must_use]
    pub fn scope(&self) -> Option<&std::path::Path> {
        self.root.as_deref()
    }
}

/// Failures that prevent a discovery run from starting.
#[derive(Debug, thiserror::Error)]
pub enum DiscoveryError {
    /// The discovery root is unusable.
    #[error("{0}")]
    Request(#[from] ScanRequestError),
}

/// Category of a discovery warning.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiscoveryWarningKind {
    /// Reading a directory or entry was denied.
    PermissionDenied,
    /// A path disappeared during discovery.
    NotFound,
    /// The path exists but does not look like what its name or configuration
    /// claims.
    VerificationFailed,
    /// A collection cap was reached.
    Truncated,
    /// The location is not supported in this milestone.
    Unsupported,
    /// Any other I/O failure.
    Io,
}

impl DiscoveryWarningKind {
    /// Stable identifier used in JSON.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PermissionDenied => "permission_denied",
            Self::NotFound => "not_found",
            Self::VerificationFailed => "verification_failed",
            Self::Truncated => "truncated",
            Self::Unsupported => "unsupported",
            Self::Io => "io",
        }
    }

    /// Map an I/O error kind.
    #[must_use]
    pub fn from_io(kind: std::io::ErrorKind) -> Self {
        match kind {
            std::io::ErrorKind::PermissionDenied => Self::PermissionDenied,
            std::io::ErrorKind::NotFound => Self::NotFound,
            _ => Self::Io,
        }
    }
}

/// A non-fatal discovery problem.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveryWarning {
    /// Affected path.
    pub path: PathBuf,
    /// Category.
    pub kind: DiscoveryWarningKind,
    /// Human-readable detail.
    pub message: String,
}

impl DiscoveryWarning {
    /// Construct a warning.
    #[must_use]
    pub fn new(
        path: impl Into<PathBuf>,
        kind: DiscoveryWarningKind,
        message: impl Into<String>,
    ) -> Self {
        Self {
            path: path.into(),
            kind,
            message: message.into(),
        }
    }
}

/// Aggregate counters for one discovery run.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DiscoveryStats {
    /// Regular files counted across all scans.
    pub files_scanned: u64,
    /// Directories counted across all scans.
    pub directories_scanned: u64,
    /// Non-fatal scan errors.
    pub errors: u64,
    /// Deepest local frame stack observed.
    pub max_local_stack: u32,
    /// Shared queue high-water mark.
    pub max_queue_len: u32,
    /// Shared queue capacity.
    pub queue_capacity: u32,
    /// Number of scans performed.
    pub scans: u32,
}

impl DiscoveryStats {
    /// Fold one scan summary into the aggregate.
    pub fn absorb(&mut self, summary: &crate::core::scan::ScanSummary) {
        self.files_scanned = self.files_scanned.saturating_add(summary.files);
        self.directories_scanned = self.directories_scanned.saturating_add(summary.directories);
        self.errors = self.errors.saturating_add(summary.errors);
        self.max_local_stack = self.max_local_stack.max(summary.max_local_stack);
        self.max_queue_len = self.max_queue_len.max(summary.max_queue_len);
        self.queue_capacity = self.queue_capacity.max(summary.queue_capacity);
        self.scans = self.scans.saturating_add(1);
    }
}

/// Totals describing the candidate set.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DiscoverySummary {
    /// Candidates in the report.
    pub candidates: u64,
    /// Informational candidates (large directories).
    pub informational: u64,
    /// Candidates eligible for future planning.
    pub planning_eligible: u64,
    /// Candidates requiring individual review.
    pub review_required: u64,
    /// Candidates that must never be planned.
    pub protected: u64,
    /// Union of non-informational candidate paths, not a reclaimable figure.
    pub unique_apparent_bytes: u64,
    /// Union allocated bytes when every counted candidate reported them.
    pub unique_allocated_bytes: Option<u64>,
    /// Union of planning-eligible candidate paths, not a reclaimable figure.
    pub eligible_apparent_bytes: u64,
    /// Union allocated bytes of planning-eligible candidates.
    pub eligible_allocated_bytes: Option<u64>,
    /// Whether a cap dropped candidates or directories.
    pub truncated: bool,
    /// Total warnings raised.
    pub warnings: u64,
}

/// Result of one discovery run.
#[derive(Debug, Clone)]
pub struct DiscoveryReport {
    /// Root that was walked.
    pub root: PathBuf,
    /// Candidates, largest first.
    pub candidates: Vec<Candidate>,
    /// Warnings, bounded.
    pub warnings: Vec<DiscoveryWarning>,
    /// Candidate totals.
    pub summary: DiscoverySummary,
    /// Traversal statistics.
    pub stats: DiscoveryStats,
    /// Start timestamp in milliseconds since the Unix epoch.
    pub started_unix_ms: u64,
    /// Finish timestamp in milliseconds since the Unix epoch.
    pub finished_unix_ms: u64,
    /// Wall-clock duration.
    pub duration_ms: u64,
    /// Whether the run was cancelled.
    pub cancelled: bool,
}

impl DiscoveryReport {
    /// Whether warnings were dropped by the cap.
    #[must_use]
    pub fn warnings_truncated(&self) -> bool {
        self.summary.warnings > u64::try_from(self.warnings.len()).unwrap_or(u64::MAX)
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{
        DEFAULT_DISCOVERY_DEPTH, DiscoveryRequest, DiscoveryWarning, DiscoveryWarningKind,
    };

    #[test]
    fn default_request_is_conservative() {
        let request = DiscoveryRequest::default();
        assert!(request.root.is_none());
        assert_eq!(request.effective_depth(), DEFAULT_DISCOVERY_DEPTH);
        assert_eq!(request.effective_concurrency(), 4);
        assert!(request.scope().is_none());
    }

    #[test]
    fn validate_resolves_home_when_no_root_is_set() {
        let dir = tempfile::tempdir().expect("temp dir");
        let request = DiscoveryRequest::default();
        assert_eq!(request.validate(dir.path()).expect("valid"), dir.path());
    }

    #[test]
    fn validate_rejects_missing_explicit_root() {
        let dir = tempfile::tempdir().expect("temp dir");
        let request = DiscoveryRequest {
            root: Some(dir.path().join("absent")),
            ..DiscoveryRequest::default()
        };
        assert!(request.validate(dir.path()).is_err());
    }

    #[test]
    fn out_of_range_limits_are_rejected() {
        let dir = tempfile::tempdir().expect("temp dir");

        let too_deep = DiscoveryRequest {
            root: Some(dir.path().to_path_buf()),
            max_depth: super::MAX_DISCOVERY_DEPTH + 1,
            ..DiscoveryRequest::default()
        };
        assert!(too_deep.validate(dir.path()).is_err());

        let no_workers = DiscoveryRequest {
            root: Some(dir.path().to_path_buf()),
            concurrency: 0,
            ..DiscoveryRequest::default()
        };
        assert!(no_workers.validate(dir.path()).is_err());

        let no_top = DiscoveryRequest {
            root: Some(dir.path().to_path_buf()),
            top_n: 0,
            ..DiscoveryRequest::default()
        };
        assert!(no_top.validate(dir.path()).is_err());
    }

    #[test]
    fn effective_limits_clamp_for_internal_use() {
        let request = DiscoveryRequest {
            max_depth: 999,
            concurrency: 0,
            ..DiscoveryRequest::default()
        };
        assert_eq!(request.effective_depth(), super::MAX_DISCOVERY_DEPTH);
        assert_eq!(request.effective_concurrency(), 1);
    }

    #[test]
    fn warning_kinds_have_stable_identifiers() {
        assert_eq!(
            DiscoveryWarningKind::VerificationFailed.as_str(),
            "verification_failed"
        );
        assert_eq!(
            DiscoveryWarningKind::from_io(std::io::ErrorKind::PermissionDenied),
            DiscoveryWarningKind::PermissionDenied
        );
        let warning = DiscoveryWarning::new(
            Path::new("/tmp"),
            DiscoveryWarningKind::Truncated,
            "cap reached",
        );
        assert_eq!(warning.kind.as_str(), "truncated");
    }

    #[test]
    fn stats_absorb_scan_summaries() {
        let dir = tempfile::tempdir().expect("temp dir");
        let request = crate::core::scan::ScanRequest::new(dir.path());
        let mut summary = crate::core::scan::ScanSummary::empty(&request);
        summary.files = 3;
        summary.directories = 2;
        summary.max_local_stack = 4;
        summary.max_queue_len = 7;
        summary.queue_capacity = 8;

        let mut stats = super::DiscoveryStats::default();
        stats.absorb(&summary);
        stats.absorb(&summary);

        assert_eq!(stats.files_scanned, 6);
        assert_eq!(stats.directories_scanned, 4);
        assert_eq!(stats.max_local_stack, 4);
        assert_eq!(stats.max_queue_len, 7);
        assert_eq!(stats.queue_capacity, 8);
        assert_eq!(stats.scans, 2);
    }
}
