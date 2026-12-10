//! Live scan progress shared between the scanner and the dashboard.
//!
//! The scanner emits an event per file; this tracker reduces those events to
//! atomics the UI can read at any time without locking the traversal. Only the
//! "current directory" needs a mutex, and it is written once per directory.

use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};

use crate::core::scan::{ProgressSink, ScanEvent};

/// Coarse phase of the running scan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanPhase {
    /// Traversal is running.
    Running,
    /// Traversal finished normally.
    Completed,
    /// Traversal was cancelled.
    Cancelled,
}

impl ScanPhase {
    fn from_u8(value: u8) -> Self {
        match value {
            1 => Self::Completed,
            2 => Self::Cancelled,
            _ => Self::Running,
        }
    }
}

/// Thread-safe counters read by the dashboard while the scan runs.
#[derive(Debug, Default)]
pub struct ScanProgress {
    files: AtomicU64,
    directories: AtomicU64,
    apparent_bytes: AtomicU64,
    allocated_bytes: AtomicU64,
    allocated_missing: AtomicU8,
    errors: AtomicU64,
    phase: AtomicU8,
    current: Mutex<Option<PathBuf>>,
}

impl ScanProgress {
    /// Snapshot the counters for rendering.
    #[must_use]
    pub fn snapshot(&self) -> ProgressSnapshot {
        ProgressSnapshot {
            files: self.files.load(Ordering::Relaxed),
            directories: self.directories.load(Ordering::Relaxed),
            apparent_bytes: self.apparent_bytes.load(Ordering::Relaxed),
            allocated_bytes: (self.allocated_missing.load(Ordering::Relaxed) == 0)
                .then(|| self.allocated_bytes.load(Ordering::Relaxed)),
            errors: self.errors.load(Ordering::Relaxed),
            phase: ScanPhase::from_u8(self.phase.load(Ordering::Relaxed)),
            current: self.current.lock().ok().and_then(|guard| guard.clone()),
        }
    }

    /// Mark the scan as cancelled so the UI reflects the request immediately.
    pub fn mark_cancelled(&self) {
        self.phase.store(2, Ordering::Relaxed);
    }
}

/// Immutable view of the progress counters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProgressSnapshot {
    /// Files counted so far.
    pub files: u64,
    /// Directories processed so far.
    pub directories: u64,
    /// Apparent bytes counted so far.
    pub apparent_bytes: u64,
    /// Allocated bytes counted so far, when every file reported them.
    pub allocated_bytes: Option<u64>,
    /// Warnings raised so far.
    pub errors: u64,
    /// Phase reported by the tracker.
    pub phase: ScanPhase,
    /// Directory currently being read, when known.
    pub current: Option<PathBuf>,
}

/// Adapter that turns scanner events into [`ScanProgress`] updates.
#[derive(Debug)]
pub struct ProgressTracker {
    progress: std::sync::Arc<ScanProgress>,
}

impl ProgressTracker {
    /// Wrap a shared progress record.
    #[must_use]
    pub fn new(progress: std::sync::Arc<ScanProgress>) -> Self {
        Self { progress }
    }
}

impl ProgressSink for ProgressTracker {
    fn on_event(&self, event: ScanEvent<'_>) {
        match event {
            ScanEvent::DirectoryEntered { path, .. } => {
                self.progress.directories.fetch_add(1, Ordering::Relaxed);
                if let Ok(mut current) = self.progress.current.lock() {
                    *current = Some(path.to_path_buf());
                }
            }
            ScanEvent::FileProcessed {
                apparent_bytes,
                allocated_bytes,
                ..
            } => {
                self.progress.files.fetch_add(1, Ordering::Relaxed);
                self.progress
                    .apparent_bytes
                    .fetch_add(apparent_bytes, Ordering::Relaxed);
                match allocated_bytes {
                    Some(bytes) => {
                        self.progress
                            .allocated_bytes
                            .fetch_add(bytes, Ordering::Relaxed);
                    }
                    None => self.progress.allocated_missing.store(1, Ordering::Relaxed),
                }
            }
            ScanEvent::Warning { .. } => {
                self.progress.errors.fetch_add(1, Ordering::Relaxed);
            }
            ScanEvent::Completed { .. } => {
                self.progress.phase.store(1, Ordering::Relaxed);
            }
            ScanEvent::Cancelled { .. } => {
                self.progress.phase.store(2, Ordering::Relaxed);
            }
            ScanEvent::VolumeDiscovered { .. }
            | ScanEvent::Started { .. }
            | ScanEvent::DirectoryProcessed { .. } => {}
        }
    }
}

/// Path of the deepest directory the tracker has seen, for display.
#[must_use]
pub fn display_path(path: Option<&Path>, max_chars: usize) -> String {
    let Some(path) = path else {
        return String::from("-");
    };
    let text = path.display().to_string();
    if text.chars().count() <= max_chars {
        return text;
    }
    let skip = text.chars().count() - max_chars.saturating_sub(1);
    let tail: String = text.chars().skip(skip).collect();
    format!("…{tail}")
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::{ProgressTracker, ScanPhase, display_path};
    use crate::core::scan::{ProgressSink, ScanEvent, ScanSummary, ScanWarning, ScanWarningKind};
    use std::path::Path;

    #[test]
    fn counters_follow_events() {
        let progress = Arc::new(super::ScanProgress::default());
        let tracker = ProgressTracker::new(Arc::clone(&progress));

        tracker.on_event(ScanEvent::DirectoryEntered {
            path: Path::new("/tmp/a"),
            depth: 1,
        });
        tracker.on_event(ScanEvent::FileProcessed {
            path: Path::new("/tmp/a/f"),
            apparent_bytes: 10,
            allocated_bytes: Some(4),
        });
        tracker.on_event(ScanEvent::FileProcessed {
            path: Path::new("/tmp/a/g"),
            apparent_bytes: 5,
            allocated_bytes: Some(4),
        });
        tracker.on_event(ScanEvent::Warning {
            warning: &ScanWarning {
                path: Path::new("/tmp/a/h").to_path_buf(),
                kind: ScanWarningKind::Io,
                message: "x".to_owned(),
            },
        });

        let snapshot = progress.snapshot();
        assert_eq!(snapshot.files, 2);
        assert_eq!(snapshot.directories, 1);
        assert_eq!(snapshot.apparent_bytes, 15);
        assert_eq!(snapshot.allocated_bytes, Some(8));
        assert_eq!(snapshot.errors, 1);
        assert_eq!(snapshot.phase, ScanPhase::Running);
        assert_eq!(snapshot.current.as_deref(), Some(Path::new("/tmp/a")));
    }

    #[test]
    fn completion_and_cancellation_update_the_phase() {
        let progress = Arc::new(super::ScanProgress::default());
        let tracker = ProgressTracker::new(Arc::clone(&progress));
        let dir = tempfile::tempdir().expect("temp dir");
        let request = crate::core::scan::ScanRequest::new(dir.path());
        let summary = ScanSummary::empty(&request);

        tracker.on_event(ScanEvent::Completed { summary: &summary });
        assert_eq!(progress.snapshot().phase, ScanPhase::Completed);

        tracker.on_event(ScanEvent::Cancelled { summary: &summary });
        assert_eq!(progress.snapshot().phase, ScanPhase::Cancelled);
    }

    #[test]
    fn mark_cancelled_is_immediate() {
        let progress = super::ScanProgress::default();
        assert_eq!(progress.snapshot().phase, ScanPhase::Running);
        progress.mark_cancelled();
        assert_eq!(progress.snapshot().phase, ScanPhase::Cancelled);
    }

    #[test]
    fn long_paths_are_truncated_from_the_left() {
        assert_eq!(display_path(None, 10), "-");
        assert_eq!(display_path(Some(Path::new("/a/b")), 10), "/a/b");
        let truncated = display_path(Some(Path::new("/very/long/directory/path")), 12);
        assert!(truncated.starts_with('…'));
        assert!(truncated.chars().count() <= 13);
    }
}
