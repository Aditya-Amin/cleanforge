//! Read-only scan models.
//!
//! These types are the contract between the traversal engine, the application
//! controller and both front ends. They are deliberately independent of any
//! rendering or serialization format: the report layer maps them to stable
//! JSON/`text` documents.
//!
//! Size semantics (documented here once, relied upon everywhere):
//!
//! * **Apparent size** is the sum of `st_size`/file length for regular files.
//! * **Allocated size** is the sum of allocated filesystem blocks where the
//!   platform exposes it (Unix `st_blocks`); `None` where it does not.
//! * A directory's aggregate includes every regular file below it and every
//!   descendant directory exactly once. The directory inode itself, symlinks
//!   and special files contribute zero bytes.
//! * Hard-linked files are counted once per `(device, inode)` in scan totals,
//!   using a bounded identity set. Directory aggregates still describe every
//!   entry below them, so a directory total may include shared data that a
//!   deletion would not free; the summary exposes those bytes separately.
//! * Sparse files contribute their logical length to apparent size and only
//!   their real blocks to allocated size. Allocated size is the primary
//!   reporting figure wherever the platform provides it.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

/// Largest accepted directory depth for a scan.
pub const MAX_SCAN_DEPTH: u32 = 64;

/// Largest accepted `--top` value, so a request cannot allocate unboundedly.
pub const MAX_TOP_DIRECTORIES: usize = 1_000;

/// Most warnings retained in a result; further warnings only increment a
/// counter. Keeps a broken tree from growing the result without bound.
pub const MAX_RETAINED_WARNINGS: usize = 200;

/// Report a sparse-file warning when apparent size exceeds allocated size by
/// at least this factor (and by at least [`SPARSE_MIN_BYTES`]).
pub const SPARSE_FACTOR: u64 = 4;
/// Minimum absolute divergence before a sparse warning is worth showing.
pub const SPARSE_MIN_BYTES: u64 = 64 * 1024 * 1024;

/// Primary reporting size: allocated blocks when the platform reports them,
/// otherwise apparent bytes. Allocation is what the filesystem actually holds.
#[must_use]
pub fn primary_bytes(apparent_bytes: u64, allocated_bytes: Option<u64>) -> u64 {
    allocated_bytes.unwrap_or(apparent_bytes)
}

/// Stable basis label for a size derived from [`primary_bytes`].
#[must_use]
pub fn size_basis(allocated_bytes: Option<u64>) -> &'static str {
    if allocated_bytes.is_some() {
        "allocated"
    } else {
        "apparent"
    }
}

/// Whether apparent size exceeds allocated size by a large factor.
///
/// This is a reporting heuristic, not a filesystem classification: only the
/// platform's block count proves sparseness.
#[must_use]
pub fn is_sparse(apparent_bytes: u64, allocated_bytes: Option<u64>) -> bool {
    let Some(allocated) = allocated_bytes else {
        return false;
    };
    if apparent_bytes <= allocated {
        return false;
    }
    let divergence = apparent_bytes - allocated;
    divergence >= SPARSE_MIN_BYTES && apparent_bytes >= allocated.saturating_mul(SPARSE_FACTOR)
}

/// Everything the traversal engine needs to run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanRequest {
    /// Absolute directory to scan.
    pub root: PathBuf,
    /// Deepest directory depth to descend. `0` scans only the root's entries.
    pub max_depth: u32,
    /// How many largest directories to keep.
    pub top_n: usize,
    /// Worker threads, clamped by [`ScanRequest::validate`].
    pub concurrency: usize,
    /// Do not descend into directories on a different filesystem/volume.
    pub same_filesystem: bool,
}

impl ScanRequest {
    /// Build a request with the documented defaults for a root.
    #[must_use]
    pub fn new(root: impl Into<PathBuf>) -> Self {
        let cpus = std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get);
        Self {
            root: root.into(),
            max_depth: 6,
            top_n: 20,
            concurrency: cpus.div_ceil(4).clamp(1, 4),
            same_filesystem: true,
        }
    }

    /// Check the request without touching the filesystem beyond `symlink_metadata`.
    ///
    /// # Errors
    ///
    /// Returns [`ScanRequestError`] when the root is not absolute, does not
    /// exist, is not a directory, or a numeric field is outside its range.
    pub fn validate(&self) -> Result<(), ScanRequestError> {
        if !self.root.is_absolute() {
            return Err(ScanRequestError::NotAbsolute(self.root.clone()));
        }
        if self
            .root
            .components()
            .any(|component| matches!(component, std::path::Component::ParentDir))
        {
            return Err(ScanRequestError::ParentTraversal(self.root.clone()));
        }
        if self.max_depth > MAX_SCAN_DEPTH {
            return Err(ScanRequestError::MaxDepth(self.max_depth));
        }
        if self.top_n == 0 || self.top_n > MAX_TOP_DIRECTORIES {
            return Err(ScanRequestError::TopN(self.top_n));
        }
        if self.concurrency == 0 {
            return Err(ScanRequestError::Concurrency(self.concurrency));
        }

        let metadata =
            std::fs::symlink_metadata(&self.root).map_err(|source| ScanRequestError::Root {
                path: self.root.clone(),
                kind: source.kind(),
            })?;
        if metadata.file_type().is_symlink() {
            return Err(ScanRequestError::SymlinkRoot(self.root.clone()));
        }
        if !metadata.is_dir() {
            return Err(ScanRequestError::NotADirectory(self.root.clone()));
        }
        Ok(())
    }
}

/// Why a scan request was rejected.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ScanRequestError {
    /// The root is relative, so its meaning would depend on the caller.
    #[error("scan path must be absolute: {0}")]
    NotAbsolute(PathBuf),
    /// The root itself is a symlink.
    #[error("scan path is a symlink; pass the resolved directory instead: {0}")]
    SymlinkRoot(PathBuf),
    /// The root contains `..`.
    #[error("scan path must not contain parent components: {0}")]
    ParentTraversal(PathBuf),
    /// The root does not exist or cannot be inspected.
    #[error("cannot inspect scan path {path}: {kind:?}")]
    Root {
        /// Rejected path.
        path: PathBuf,
        /// Kind of the underlying I/O error.
        kind: std::io::ErrorKind,
    },
    /// The root is not a directory.
    #[error("scan path is not a directory: {0}")]
    NotADirectory(PathBuf),
    /// Depth is above [`MAX_SCAN_DEPTH`].
    #[error("max depth must be between 0 and {MAX_SCAN_DEPTH}, got {0}")]
    MaxDepth(u32),
    /// Top-N is zero or above [`MAX_TOP_DIRECTORIES`].
    #[error("top must be between 1 and {MAX_TOP_DIRECTORIES}, got {0}")]
    TopN(usize),
    /// Concurrency is zero.
    #[error("concurrency must be at least 1, got {0}")]
    Concurrency(usize),
}

/// One directory in the largest-directory ranking.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectorySummary {
    /// Absolute path of the directory.
    pub path: PathBuf,
    /// Depth relative to the scan root (root's direct children are depth 1).
    pub depth: u32,
    /// Sum of apparent sizes of all descendant regular files.
    pub apparent_bytes: u64,
    /// Sum of allocated blocks, when the platform reports them.
    pub allocated_bytes: Option<u64>,
    /// Regular files below this directory.
    pub files: u64,
    /// Directories below this directory.
    pub directories: u64,
}

impl DirectorySummary {
    /// Allocated bytes when available, otherwise apparent bytes.
    #[must_use]
    pub fn primary_bytes(&self) -> u64 {
        primary_bytes(self.apparent_bytes, self.allocated_bytes)
    }

    /// Whether this directory shows a large apparent/allocated divergence.
    #[must_use]
    pub fn is_sparse(&self) -> bool {
        is_sparse(self.apparent_bytes, self.allocated_bytes)
    }
}

/// Category of a non-fatal scan problem.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanWarningKind {
    /// Reading a directory or entry was denied.
    PermissionDenied,
    /// The entry disappeared while the scan was running.
    NotFound,
    /// The entry was not the type it appeared to be.
    UnexpectedType,
    /// Any other I/O failure.
    Io,
}

impl ScanWarningKind {
    /// Stable lowercase identifier used in JSON output.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PermissionDenied => "permission_denied",
            Self::NotFound => "not_found",
            Self::UnexpectedType => "unexpected_type",
            Self::Io => "io",
        }
    }

    /// Map an I/O error kind onto a warning category.
    #[must_use]
    pub fn from_io(kind: std::io::ErrorKind) -> Self {
        match kind {
            std::io::ErrorKind::PermissionDenied => Self::PermissionDenied,
            std::io::ErrorKind::NotFound => Self::NotFound,
            _ => Self::Io,
        }
    }
}

/// A non-fatal problem encountered during a scan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanWarning {
    /// Path the problem concerns.
    pub path: PathBuf,
    /// Category.
    pub kind: ScanWarningKind,
    /// Human-readable detail.
    pub message: String,
}

/// Aggregated result of one read-only scan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanSummary {
    /// Absolute root that was scanned.
    pub root: PathBuf,
    /// Requested maximum depth.
    pub max_depth: u32,
    /// Deepest directory depth actually reached.
    pub max_observed_depth: u32,
    /// Worker count used.
    pub concurrency: usize,
    /// Milliseconds since the Unix epoch when the scan started.
    pub started_unix_ms: u64,
    /// Milliseconds since the Unix epoch when the scan stopped.
    pub finished_unix_ms: u64,
    /// Wall-clock duration in milliseconds.
    pub duration_ms: u64,
    /// Regular files counted.
    pub files: u64,
    /// Directories processed, including the root.
    pub directories: u64,
    /// Deduplicated sum of apparent file sizes (identity of unique inodes).
    pub apparent_bytes: u64,
    /// Sum of every directory entry's apparent size, without hard-link
    /// deduplication. Used for candidate identity, where a subtree must compare
    /// the same way regardless of what else was scanned.
    pub tree_apparent_bytes: u64,
    /// Sum of allocated blocks, when available.
    pub allocated_bytes: Option<u64>,
    /// Apparent bytes of every regular file with more than one hard link.
    ///
    /// Counted per directory entry, so this is the conservative amount of
    /// "shared data" that a candidate estimate excludes. It may exceed the
    /// deduplicated apparent total when both links are below the same root.
    pub shared_apparent_bytes: u64,
    /// Allocated bytes of the same multi-link files, when all were reported.
    pub shared_allocated_bytes: Option<u64>,
    /// Apparent bytes not added to the deduplicated total because the inode was
    /// already counted in this scan.
    pub duplicate_apparent_bytes: u64,
    /// Allocated bytes not added for the same reason, when all were reported.
    pub duplicate_allocated_bytes: Option<u64>,
    /// Whether the bounded hard-link identity set filled up, so later duplicate
    /// links may be counted again in scan totals.
    pub hardlink_tracking_truncated: bool,
    /// Non-fatal problems counted (may exceed retained warnings).
    pub errors: u64,
    /// Symlinks skipped without following.
    pub symlinks_skipped: u64,
    /// Symlinks whose target is absolute or escapes the scanned root.
    ///
    /// These are never followed and never observed, so a candidate
    /// containing one cannot be verified as self-contained.
    pub symlinks_escaping: u64,
    /// Sockets, FIFOs and device nodes skipped.
    pub special_skipped: u64,
    /// Directories not entered because they live on another filesystem.
    pub mount_boundaries_skipped: u64,
    /// Directories not entered because the depth limit was reached.
    pub depth_limited: u64,
    /// Deepest local frame stack observed on any worker.
    ///
    /// Bounded by `max_depth + 1`, independent of how many entries a directory
    /// contains.
    pub max_local_stack: u32,
    /// High-water mark of the shared work queue.
    pub max_queue_len: u32,
    /// Configured capacity of the shared work queue.
    pub queue_capacity: u32,
    /// Whether the scan was cancelled before completion.
    pub cancelled: bool,
    /// Largest directories below the root, largest first.
    pub top_directories: Vec<DirectorySummary>,
    /// Retained warnings, bounded by [`MAX_RETAINED_WARNINGS`].
    pub warnings: Vec<ScanWarning>,
}

impl ScanSummary {
    /// Empty summary for a request, used as a starting point and on failure.
    #[must_use]
    pub fn empty(request: &ScanRequest) -> Self {
        let now = crate::time::now_unix_millis();
        Self {
            root: request.root.clone(),
            max_depth: request.max_depth,
            max_observed_depth: 0,
            concurrency: request.concurrency,
            started_unix_ms: now,
            finished_unix_ms: now,
            duration_ms: 0,
            files: 0,
            directories: 0,
            apparent_bytes: 0,
            tree_apparent_bytes: 0,
            allocated_bytes: Some(0),
            shared_apparent_bytes: 0,
            shared_allocated_bytes: Some(0),
            duplicate_apparent_bytes: 0,
            duplicate_allocated_bytes: Some(0),
            hardlink_tracking_truncated: false,
            errors: 0,
            symlinks_skipped: 0,
            symlinks_escaping: 0,
            special_skipped: 0,
            mount_boundaries_skipped: 0,
            depth_limited: 0,
            max_local_stack: 0,
            max_queue_len: 0,
            queue_capacity: 0,
            cancelled: false,
            top_directories: Vec::new(),
            warnings: Vec::new(),
        }
    }

    /// Allocated bytes when available, otherwise apparent bytes.
    #[must_use]
    pub fn primary_bytes(&self) -> u64 {
        primary_bytes(self.apparent_bytes, self.allocated_bytes)
    }

    /// Whether the scan totals show a large apparent/allocated divergence.
    #[must_use]
    pub fn is_sparse(&self) -> bool {
        is_sparse(self.apparent_bytes, self.allocated_bytes)
    }

    /// Whether warnings were dropped because the retention cap was reached.
    #[must_use]
    pub fn warnings_truncated(&self) -> bool {
        self.errors > u64::try_from(self.warnings.len()).unwrap_or(u64::MAX)
    }
}

/// Lifecycle event emitted by the scan pipeline.
///
/// Paths are borrowed for the duration of the callback so a scan of millions of
/// files does not allocate an event object per file.
#[derive(Debug)]
pub enum ScanEvent<'a> {
    /// A mounted volume was discovered before traversal started.
    VolumeDiscovered {
        /// Mount point or drive root.
        root: &'a Path,
        /// Total capacity in bytes.
        total_bytes: u64,
        /// Bytes available to the current user.
        available_bytes: u64,
    },
    /// Traversal is about to start.
    Started {
        /// Root being scanned.
        root: &'a Path,
        /// Requested maximum depth.
        max_depth: u32,
        /// Worker count.
        concurrency: usize,
    },
    /// A directory's entries are being read.
    DirectoryEntered {
        /// Directory path.
        path: &'a Path,
        /// Depth relative to the root.
        depth: u32,
    },
    /// A directory and its direct files have been accounted for.
    DirectoryProcessed {
        /// Directory path.
        path: &'a Path,
        /// Depth relative to the root.
        depth: u32,
        /// Regular files found directly in the directory.
        files: u64,
        /// Apparent bytes of those files.
        apparent_bytes: u64,
    },
    /// A regular file was counted.
    FileProcessed {
        /// File path.
        path: &'a Path,
        /// Apparent size.
        apparent_bytes: u64,
        /// Allocated size when the platform reports it.
        allocated_bytes: Option<u64>,
    },
    /// A non-fatal problem was recorded.
    Warning {
        /// Warning detail.
        warning: &'a ScanWarning,
    },
    /// Traversal finished normally.
    Completed {
        /// Final summary.
        summary: &'a ScanSummary,
    },
    /// Traversal was cancelled.
    Cancelled {
        /// Partial summary.
        summary: &'a ScanSummary,
    },
}

/// Receives scanner events. Implementations must be cheap and must not panic:
/// they run on traversal worker threads.
pub trait ProgressSink: Send + Sync {
    /// Handle one event.
    fn on_event(&self, event: ScanEvent<'_>);
}

/// Sink that discards every event.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopSink;

impl ProgressSink for NoopSink {
    fn on_event(&self, _event: ScanEvent<'_>) {}
}

/// Thread-safe cancellation flag shared by the caller and the workers.
#[derive(Debug, Clone, Default)]
pub struct CancellationToken {
    cancelled: Arc<AtomicBool>,
}

impl CancellationToken {
    /// Create an uncancelled token.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Request cancellation. Safe to call repeatedly and from any thread.
    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::Relaxed);
    }

    /// Whether cancellation has been requested.
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Relaxed)
    }
}

#[cfg(test)]
mod tests {
    use super::{
        CancellationToken, MAX_SCAN_DEPTH, MAX_TOP_DIRECTORIES, ScanEvent, ScanRequest,
        ScanRequestError, ScanSummary, ScanWarningKind,
    };

    #[test]
    fn request_rejects_relative_root() {
        let request = ScanRequest::new("relative/dir");
        assert!(matches!(
            request.validate(),
            Err(ScanRequestError::NotAbsolute(_))
        ));
    }

    #[test]
    fn request_rejects_parent_traversal() {
        let request = ScanRequest::new("/home/dev/../etc");
        assert!(matches!(
            request.validate(),
            Err(ScanRequestError::ParentTraversal(_))
        ));
    }

    #[test]
    fn request_rejects_missing_root() {
        let dir = tempfile::tempdir().expect("temp dir");
        let request = ScanRequest::new(dir.path().join("absent"));
        assert!(matches!(
            request.validate(),
            Err(ScanRequestError::Root { .. })
        ));
    }

    #[test]
    fn request_rejects_a_file_root() {
        let dir = tempfile::tempdir().expect("temp dir");
        let file = dir.path().join("file");
        std::fs::write(&file, b"x").expect("seed");
        let request = ScanRequest::new(&file);
        assert!(matches!(
            request.validate(),
            Err(ScanRequestError::NotADirectory(_))
        ));
    }

    #[test]
    fn request_rejects_out_of_range_numbers() {
        let dir = tempfile::tempdir().expect("temp dir");

        let deep = ScanRequest {
            max_depth: MAX_SCAN_DEPTH + 1,
            ..ScanRequest::new(dir.path())
        };
        assert!(matches!(
            deep.validate(),
            Err(ScanRequestError::MaxDepth(_))
        ));

        let top = ScanRequest {
            top_n: MAX_TOP_DIRECTORIES + 1,
            ..ScanRequest::new(dir.path())
        };
        assert!(matches!(top.validate(), Err(ScanRequestError::TopN(_))));

        let zero_top = ScanRequest {
            top_n: 0,
            ..ScanRequest::new(dir.path())
        };
        assert!(matches!(
            zero_top.validate(),
            Err(ScanRequestError::TopN(0))
        ));

        let no_workers = ScanRequest {
            concurrency: 0,
            ..ScanRequest::new(dir.path())
        };
        assert!(matches!(
            no_workers.validate(),
            Err(ScanRequestError::Concurrency(0))
        ));
    }

    #[test]
    fn request_accepts_an_existing_directory() {
        let dir = tempfile::tempdir().expect("temp dir");
        ScanRequest::new(dir.path())
            .validate()
            .expect("temp dir is a valid root");
    }

    #[test]
    fn cancellation_token_is_shared_and_sticky() {
        let token = CancellationToken::new();
        let clone = token.clone();
        assert!(!token.is_cancelled());
        clone.cancel();
        assert!(token.is_cancelled());
    }

    #[test]
    fn empty_summary_reports_no_truncation() {
        let dir = tempfile::tempdir().expect("temp dir");
        let summary = ScanSummary::empty(&ScanRequest::new(dir.path()));
        assert!(!summary.warnings_truncated());
        assert_eq!(summary.files, 0);
        assert!(!summary.cancelled);
    }

    #[test]
    fn warnings_are_considered_truncated_only_above_retained_count() {
        let dir = tempfile::tempdir().expect("temp dir");
        let mut summary = ScanSummary::empty(&ScanRequest::new(dir.path()));
        summary.errors = 1;
        summary.warnings.push(super::ScanWarning {
            path: dir.path().to_path_buf(),
            kind: ScanWarningKind::Io,
            message: "x".to_owned(),
        });
        assert!(!summary.warnings_truncated());
        summary.errors = 2;
        assert!(summary.warnings_truncated());
    }

    #[test]
    fn event_model_carries_a_borrowed_root() {
        let root = std::path::Path::new("/tmp");
        let event = ScanEvent::Started {
            root,
            max_depth: 3,
            concurrency: 2,
        };
        match event {
            ScanEvent::Started {
                root: seen,
                max_depth,
                concurrency,
            } => {
                assert_eq!(seen, root);
                assert_eq!(max_depth, 3);
                assert_eq!(concurrency, 2);
            }
            _ => panic!("wrong event variant"),
        }
    }

    #[test]
    fn warning_kinds_have_stable_identifiers() {
        assert_eq!(
            ScanWarningKind::from_io(std::io::ErrorKind::PermissionDenied).as_str(),
            "permission_denied"
        );
        assert_eq!(
            ScanWarningKind::from_io(std::io::ErrorKind::NotFound).as_str(),
            "not_found"
        );
        assert_eq!(
            ScanWarningKind::from_io(std::io::ErrorKind::Other).as_str(),
            "io"
        );
    }
}
