//! Bounded collector for directories discovered during the shared tree walk.
//!
//! The engine offers every finalized directory. This collector keeps only
//! directories whose exact path was requested (known cache roots) or whose
//! name matches a pattern (`node_modules`, `__pycache__`, …). Storage is
//! capped; once the cap is reached the collector stops accepting and records
//! truncation, so a pathological tree cannot grow the candidate set without
//! bound.

use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

use crate::core::scan::DirectorySummary;
use crate::scanner::{DirectoryAggregate, DirectoryCollector};

/// Collector that filters by exact path or directory name.
#[derive(Debug)]
pub struct AggregateCollector {
    exact: Vec<String>,
    names: Vec<&'static str>,
    limit: usize,
    entries: Mutex<Vec<DirectorySummary>>,
    truncated: AtomicBool,
}

impl AggregateCollector {
    /// Create a collector.
    ///
    /// `exact` paths are matched lexically; `names` are matched against the
    /// final path component, ASCII case-insensitively.
    #[must_use]
    pub fn new(exact: &[PathBuf], names: &[&'static str], limit: usize) -> Self {
        Self {
            exact: exact.iter().map(|path| path_key(path)).collect(),
            names: names.to_vec(),
            limit,
            entries: Mutex::new(Vec::new()),
            truncated: AtomicBool::new(false),
        }
    }

    /// Whether the cap was reached.
    #[must_use]
    pub fn is_truncated(&self) -> bool {
        self.truncated.load(Ordering::Relaxed)
    }

    /// Take the collected aggregates and whether collection was truncated.
    #[must_use]
    pub fn take(&self) -> (Vec<DirectorySummary>, bool) {
        let entries = self
            .entries
            .lock()
            .map(|mut guard| std::mem::take(&mut *guard))
            .unwrap_or_default();
        (entries, self.is_truncated())
    }

    fn matches(&self, path: &Path) -> bool {
        if self.exact.iter().any(|key| *key == path_key(path)) {
            return true;
        }
        let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
            return false;
        };
        self.names
            .iter()
            .any(|pattern| name.eq_ignore_ascii_case(pattern))
    }
}

impl DirectoryCollector for AggregateCollector {
    fn offer(&self, aggregate: DirectoryAggregate<'_>) {
        if !self.matches(aggregate.path) {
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
        entries.push(DirectorySummary {
            path: aggregate.path.to_path_buf(),
            depth: aggregate.depth,
            apparent_bytes: aggregate.apparent_bytes,
            allocated_bytes: aggregate.allocated_bytes,
            files: aggregate.files,
            directories: aggregate.directories,
        });
    }
}

/// Normalized key used for exact-path matching.
fn path_key(path: &Path) -> String {
    let text = path.to_string_lossy();
    if cfg!(windows) {
        text.to_ascii_lowercase()
    } else {
        text.into_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::AggregateCollector;
    use crate::core::scan::DirectorySummary;
    use crate::scanner::{DirectoryAggregate, DirectoryCollector};

    fn offer(collector: &AggregateCollector, path: &str) {
        collector.offer(DirectoryAggregate {
            path: std::path::Path::new(path),
            depth: 1,
            apparent_bytes: 10,
            allocated_bytes: Some(10),
            files: 1,
            directories: 0,
        });
    }

    #[test]
    fn collects_exact_paths() {
        let collector =
            AggregateCollector::new(&[std::path::PathBuf::from("/home/dev/.npm")], &[], 10);
        offer(&collector, "/home/dev/.npm");
        offer(&collector, "/home/dev/.npm-other");

        let (entries, truncated) = collector.take();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].path, std::path::Path::new("/home/dev/.npm"));
        assert!(!truncated);
    }

    #[test]
    fn collects_by_name_ignoring_case() {
        let collector = AggregateCollector::new(&[], &["node_modules"], 10);
        offer(&collector, "/p/a/node_modules");
        offer(&collector, "/p/b/NODE_MODULES");
        offer(&collector, "/p/c/node_modules_old");

        let (entries, _) = collector.take();
        assert_eq!(entries.len(), 2);
    }

    #[test]
    fn caps_collection_and_records_truncation() {
        let collector = AggregateCollector::new(&[], &["__pycache__"], 2);
        for index in 0..5 {
            offer(&collector, &format!("/p/{index}/__pycache__"));
        }

        let (entries, truncated) = collector.take();
        assert_eq!(entries.len(), 2);
        assert!(truncated);
    }

    #[test]
    fn ignores_unrelated_paths() {
        let collector = AggregateCollector::new(&[], &["node_modules"], 10);
        offer(&collector, "/home/dev/project/src");
        assert_eq!(collector.take().0.len(), 0);
    }

    #[test]
    fn take_is_idempotent() {
        let collector = AggregateCollector::new(&[], &["dist"], 10);
        offer(&collector, "/p/dist");
        let (first, _) = collector.take();
        let (second, _) = collector.take();
        assert_eq!(first.len(), 1);
        assert_eq!(second.len(), 0);
        assert_eq!(
            first[0],
            DirectorySummary {
                path: std::path::PathBuf::from("/p/dist"),
                depth: 1,
                apparent_bytes: 10,
                allocated_bytes: Some(10),
                files: 1,
                directories: 0,
            }
        );
    }
}
