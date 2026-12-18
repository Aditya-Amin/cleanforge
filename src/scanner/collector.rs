//! Directory collection hook for the traversal engine.
//!
//! Discovery needs aggregates for directories it cannot name in advance
//! (`node_modules`, `__pycache__`, …). Rather than walking the tree once per
//! adapter, the engine offers every finalized directory aggregate to a
//! collector. Implementations must filter cheaply and bound their own storage.
//!
//! The collector is called while the engine holds no locks, once per directory,
//! on a traversal worker thread.

use std::path::Path;

/// Aggregate for one finalized directory.
#[derive(Debug, Clone, Copy)]
pub struct DirectoryAggregate<'a> {
    /// Absolute directory path.
    pub path: &'a Path,
    /// Depth relative to the scan root (root's children are depth 1).
    pub depth: u32,
    /// Apparent bytes below the directory.
    pub apparent_bytes: u64,
    /// Allocated bytes below the directory, when available.
    pub allocated_bytes: Option<u64>,
    /// Regular files below the directory.
    pub files: u64,
    /// Directories below the directory.
    pub directories: u64,
}

/// What kind of entry was observed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryKind {
    /// A regular file.
    File,
    /// A directory that was entered.
    Directory,
    /// A symlink that was not followed. It is fingerprinted as an entry.
    Symlink,
    /// A socket, FIFO or device node. Never opened; fingerprinted by
    /// identity only (it moves with its directory).
    Special,
}

/// Metadata for one entry inside a scanned tree.
///
/// `path` is a full path; the observer strips the scan root itself. Symlinks and
/// special files are not observed: callers that need complete evidence must
/// reject scans whose summary reports them.
#[derive(Debug, Clone, Copy)]
pub struct EntryMetadata<'a> {
    /// Full path of the entry.
    pub path: &'a std::path::Path,
    /// Entry kind.
    pub kind: EntryKind,
    /// Apparent size in bytes (0 for directories).
    pub size: u64,
    /// Device id.
    pub device: u64,
    /// Inode number.
    pub inode: u64,
    /// Modification time, seconds part.
    pub modified_secs: i64,
    /// Modification time, nanoseconds part.
    pub modified_nanos: i64,
}

/// Receives metadata for every descended directory and every regular file.
pub trait EntryObserver: Send + Sync {
    /// Handle one entry.
    fn observe(&self, entry: EntryMetadata<'_>);
}

/// Observer that discards everything.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopObserver;

impl EntryObserver for NoopObserver {
    fn observe(&self, _entry: EntryMetadata<'_>) {}
}

/// Receives one aggregate per finalized directory.
pub trait DirectoryCollector: Send + Sync {
    /// Handle one finalized directory.
    fn offer(&self, aggregate: DirectoryAggregate<'_>);
}

/// Collector that discards everything.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopCollector;

impl DirectoryCollector for NoopCollector {
    fn offer(&self, _aggregate: DirectoryAggregate<'_>) {}
}

#[cfg(test)]
mod tests {
    use super::{DirectoryAggregate, DirectoryCollector, NoopCollector};

    #[test]
    fn noop_collector_accepts_aggregates() {
        NoopCollector.offer(DirectoryAggregate {
            path: std::path::Path::new("/tmp/x"),
            depth: 1,
            apparent_bytes: 1,
            allocated_bytes: Some(1),
            files: 1,
            directories: 0,
        });
    }
}
