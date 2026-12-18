//! Bounded parallel traversal and directory aggregation.
//!
//! # Work distribution
//!
//! Directories are work units. A worker scans a directory's *direct* entries
//! and, for each subdirectory, either
//!
//! * publishes it to the bounded shared queue (when there is room), so other
//!   workers can process it in parallel, or
//! * descends into it immediately, keeping the parent's directory iterator on a
//!   local frame stack and resuming it afterwards.
//!
//! The second case is what makes memory independent of fan-out: a directory
//! with a million subdirectories never creates a million buffered tasks. At
//! most `queue_capacity` children are outstanding in the queue, and everything
//! else is handled depth-first with a stack bounded by `max_depth`. A worker
//! never blocks on a full queue, so there is no producer/consumer deadlock.
//!
//! # Aggregation
//!
//! Every directory has a node with a `pending` count: one for its own entry
//! scan plus one for every child (queued or inline) that has not finalized. A
//! child merges its aggregate into its parent exactly once and decrements that
//! count; when it reaches zero the node is final and is offered to the ranking.
//! Completed nodes leave the arena immediately, so the arena holds only
//! in-flight directories.
//!
//! # Resource bounds
//!
//! * buffered tasks: `queue_capacity` (fixed) plus one per worker;
//! * local frame stack: at most `max_depth + 1` frames per worker;
//! * open directory iterators: one per live frame, so
//!   `O(workers × depth)` file descriptors;
//! * ranking: fixed top-N.
//!
//! Traversal is read-only: the engine only calls `read_dir`, `metadata` and
//! path comparison. It never opens files, never follows symlinks and never
//! crosses a filesystem boundary unless explicitly disabled.

use std::collections::{HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use crate::core::scan::{
    CancellationToken, DirectorySummary, MAX_RETAINED_WARNINGS, ProgressSink, ScanEvent,
    ScanRequest, ScanRequestError, ScanSummary, ScanWarning, ScanWarningKind,
};
use crate::platform::Platform;
use crate::time;

use super::collector::{
    DirectoryAggregate, DirectoryCollector, EntryKind, EntryMetadata, EntryObserver, NoopCollector,
    NoopObserver,
};
use super::topn::TopDirectories;

/// Maximum worker threads, independent of what a request asks for.
const MAX_WORKERS: usize = 32;
/// Shared queue capacity per worker plus a fixed base.
const QUEUE_PER_WORKER: usize = 64;
const QUEUE_BASE: usize = 256;
/// How long an idle worker waits before re-checking cancellation.
const IDLE_WAIT: Duration = Duration::from_millis(25);
/// Descriptor budget for live directory iterators. A worker keeps at most one
/// iterator per depth level, so deeper scans use fewer workers. The cap stays
/// below the common 1024 soft limit with headroom for the rest of the process.
const FD_BUDGET: usize = 512;
/// Upper bound on tracked hard-linked inodes per scan. Only files with
/// `nlink > 1` enter this set, so ordinary trees allocate nothing. At 32 bytes
/// per entry the worst case is about 1 MiB.
const HARDLINK_TRACK_LIMIT: usize = 32_768;

type NodeId = usize;

/// Work item: a queued directory that still needs its own frame opened.
///
/// Only the node id is stored; the path lives in the node, so a queued task
/// costs 8 bytes instead of a duplicated `PathBuf`.
#[derive(Debug, Clone, Copy)]
struct Task {
    node: NodeId,
}

/// In-flight directory node.
#[derive(Debug)]
struct Node {
    path: PathBuf,
    parent: Option<NodeId>,
    depth: u32,
    /// Own frame plus every child that has not finalized yet.
    pending: u32,
    bytes: u64,
    allocated: Option<u64>,
    files: u64,
    dirs: u64,
}

impl Node {
    fn new(path: PathBuf, parent: Option<NodeId>, depth: u32) -> Self {
        Self {
            path,
            parent,
            depth,
            pending: 1,
            bytes: 0,
            allocated: Some(0),
            files: 0,
            dirs: 0,
        }
    }

    fn summary(&self) -> DirectorySummary {
        DirectorySummary {
            path: self.path.clone(),
            depth: self.depth,
            apparent_bytes: self.bytes,
            allocated_bytes: self.allocated,
            files: self.files,
            directories: self.dirs,
        }
    }
}

/// Slot table for in-flight nodes, with immediate reuse.
#[derive(Debug, Default)]
struct Arena {
    slots: Vec<Option<Node>>,
    free: Vec<NodeId>,
}

impl Arena {
    fn alloc(&mut self, node: Node) -> NodeId {
        if let Some(id) = self.free.pop() {
            self.slots[id] = Some(node);
            id
        } else {
            self.slots.push(Some(node));
            self.slots.len() - 1
        }
    }

    fn get_mut(&mut self, id: NodeId) -> Option<&mut Node> {
        self.slots.get_mut(id).and_then(Option::as_mut)
    }

    fn get(&self, id: NodeId) -> Option<&Node> {
        self.slots.get(id).and_then(Option::as_ref)
    }

    fn take(&mut self, id: NodeId) -> Option<Node> {
        let slot = self.slots.get_mut(id)?;
        let node = slot.take();
        if node.is_some() {
            self.free.push(id);
        }
        node
    }
}

/// Structural state guarded by one mutex.
#[derive(Debug)]
struct State {
    queue: VecDeque<Task>,
    arena: Arena,
    top: TopDirectories,
    /// Nodes created but not yet finalized, including local frames.
    in_flight: usize,
    /// High-water mark of `queue`, for diagnostics.
    max_queue_len: usize,
}

/// Running counters, updated lock-free.
#[derive(Debug, Default)]
struct Counters {
    files: AtomicU64,
    directories: AtomicU64,
    apparent_bytes: AtomicU64,
    tree_apparent_bytes: AtomicU64,
    allocated_bytes: AtomicU64,
    allocated_missing: AtomicBool,
    shared_apparent_bytes: AtomicU64,
    shared_allocated_bytes: AtomicU64,
    shared_allocated_missing: AtomicBool,
    duplicate_apparent_bytes: AtomicU64,
    duplicate_allocated_bytes: AtomicU64,
    duplicate_allocated_missing: AtomicBool,
    errors: AtomicU64,
    symlinks_skipped: AtomicU64,
    symlinks_escaping: AtomicU64,
    special_skipped: AtomicU64,
    mount_boundaries_skipped: AtomicU64,
    depth_limited: AtomicU64,
    max_depth_seen: AtomicU32,
    max_local_stack: AtomicU64,
}

/// Direct-file totals accumulated by one worker outside the lock.
#[derive(Debug, Clone, Copy)]
struct OwnTotals {
    bytes: u64,
    allocated: Option<u64>,
    files: u64,
}

impl Default for OwnTotals {
    fn default() -> Self {
        Self {
            bytes: 0,
            allocated: Some(0),
            files: 0,
        }
    }
}

/// One directory being scanned depth-first by a worker.
#[derive(Debug)]
struct Frame {
    node: NodeId,
    path: PathBuf,
    depth: u32,
    entries: std::fs::ReadDir,
    /// Direct files only; children merge themselves when they finalize.
    own: OwnTotals,
}

/// Outcome of advancing a frame by one entry.
enum Step {
    /// Continue with the same frame.
    Continue,
    /// Descend into a child directory.
    ///
    /// Boxed because a platform `ReadDir` can be several hundred bytes on
    /// Windows, and this variant is only produced when the queue is full.
    Descend(Box<Frame>),
    /// The directory's entries are exhausted.
    Finished,
    /// Cancellation was requested.
    Cancelled,
}

fn combine_allocated(left: Option<u64>, right: Option<u64>) -> Option<u64> {
    match (left, right) {
        (Some(left), Some(right)) => left.checked_add(right),
        _ => None,
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Run one read-only scan without collecting directory aggregates.
///
/// # Errors
///
/// Returns [`ScanRequestError`] when the request is invalid. Problems met
/// during traversal are recorded as warnings in the summary, never as errors.
pub fn scan(
    platform: &dyn Platform,
    request: &ScanRequest,
    sink: &dyn ProgressSink,
    cancellation: &CancellationToken,
) -> Result<ScanSummary, ScanRequestError> {
    scan_with(platform, request, &NoopCollector, sink, cancellation)
}

/// Run one read-only scan, offering every finalized directory aggregate to
/// `collector`.
///
/// The collector is the only way discovery can obtain per-directory aggregates
/// without walking the tree again for each adapter.
///
/// # Errors
///
/// Returns [`ScanRequestError`] when the request is invalid. Problems met
/// during traversal are recorded as warnings in the summary, never as errors.
pub fn scan_with(
    platform: &dyn Platform,
    request: &ScanRequest,
    collector: &dyn DirectoryCollector,
    sink: &dyn ProgressSink,
    cancellation: &CancellationToken,
) -> Result<ScanSummary, ScanRequestError> {
    scan_observed(
        platform,
        request,
        collector,
        &NoopObserver,
        sink,
        cancellation,
    )
}

/// Run one read-only scan, reporting directory aggregates and per-entry
/// metadata.
///
/// # Errors
///
/// Returns [`ScanRequestError`] when the request is invalid. Problems met
/// during traversal are recorded as warnings in the summary, never as errors.
pub fn scan_observed(
    platform: &dyn Platform,
    request: &ScanRequest,
    collector: &dyn DirectoryCollector,
    observer: &dyn EntryObserver,
    sink: &dyn ProgressSink,
    cancellation: &CancellationToken,
) -> Result<ScanSummary, ScanRequestError> {
    request.validate()?;

    let root_metadata =
        std::fs::metadata(&request.root).map_err(|source| ScanRequestError::Root {
            path: request.root.clone(),
            kind: source.kind(),
        })?;

    let started_unix_ms = time::now_unix_millis();
    let started = Instant::now();

    let depth_slots = usize::try_from(request.max_depth)
        .unwrap_or(usize::MAX)
        .saturating_add(1);
    let descriptor_budget = platform.fd_limit().map_or(FD_BUDGET, |limit| {
        usize::try_from(limit.saturating_mul(3) / 4)
            .unwrap_or(FD_BUDGET)
            .min(FD_BUDGET)
    });
    let workers = request
        .concurrency
        .clamp(1, MAX_WORKERS)
        .min((descriptor_budget / depth_slots).max(1));
    let queue_capacity = workers * QUEUE_PER_WORKER + QUEUE_BASE;
    let engine = Engine {
        request,
        platform,
        sink,
        cancellation,
        collector,
        observer,
        root_metadata,
        counters: Counters::default(),
        hardlinks: HardlinkTracker::new(HARDLINK_TRACK_LIMIT),
        warnings: Mutex::new(Vec::new()),
        state: Mutex::new(State {
            queue: VecDeque::with_capacity(queue_capacity),
            arena: Arena::default(),
            top: TopDirectories::new(request.top_n),
            in_flight: 0,
            max_queue_len: 0,
        }),
        wake: Condvar::new(),
        queue_capacity,
        workers,
        root_mount: platform.mount_id(&request.root),
    };

    engine.seed_root();
    sink.on_event(ScanEvent::Started {
        root: &request.root,
        max_depth: request.max_depth,
        concurrency: workers,
    });

    std::thread::scope(|scope| {
        for index in 0..workers {
            let worker = &engine;
            scope.spawn(move || worker.worker_loop(index));
        }
        // Scoped threads are joined when the scope ends. Spawning all workers
        // before joining any is what makes the pool concurrent.
    });

    Ok(engine.finish(started, started_unix_ms))
}

/// Bounded hard-link identity tracker.
#[derive(Debug)]
struct HardlinkTracker {
    seen: Mutex<HashSet<(u64, u64)>>,
    truncated: AtomicBool,
    limit: usize,
}

impl HardlinkTracker {
    fn new(limit: usize) -> Self {
        Self {
            seen: Mutex::new(HashSet::new()),
            truncated: AtomicBool::new(false),
            limit,
        }
    }

    /// Whether this identity should contribute to the deduplicated total.
    ///
    /// Returns `false` only for an identity already seen. When the set is full,
    /// later identities are counted (conservative for unique files) and the
    /// summary carries a truncation caveat.
    fn should_count(&self, identity: (u64, u64)) -> bool {
        let mut seen = lock(&self.seen);
        if seen.contains(&identity) {
            return false;
        }
        if seen.len() < self.limit {
            let _inserted = seen.insert(identity);
        } else {
            self.truncated.store(true, Ordering::Relaxed);
        }
        true
    }
}

/// Shared scan state for one run.
struct Engine<'a> {
    request: &'a ScanRequest,
    platform: &'a dyn Platform,
    sink: &'a dyn ProgressSink,
    cancellation: &'a CancellationToken,
    collector: &'a dyn DirectoryCollector,
    observer: &'a dyn EntryObserver,
    root_metadata: std::fs::Metadata,
    counters: Counters,
    /// Bounded identity set for hard-link deduplication in scan totals.
    hardlinks: HardlinkTracker,
    warnings: Mutex<Vec<ScanWarning>>,
    state: Mutex<State>,
    wake: Condvar,
    queue_capacity: usize,
    workers: usize,
    root_mount: Option<u64>,
}

impl Engine<'_> {
    fn seed_root(&self) {
        let mut state = lock(&self.state);
        let id = state
            .arena
            .alloc(Node::new(self.request.root.clone(), None, 0));
        state.queue.push_back(Task { node: id });
        state.max_queue_len = 1;
        state.in_flight = 1;
    }

    fn cancelled(&self) -> bool {
        self.cancellation.is_cancelled()
    }

    fn worker_loop(&self, _index: usize) {
        let mut stack: Vec<Frame> = Vec::new();

        loop {
            if self.cancelled() {
                return;
            }

            if stack.is_empty() {
                match self.next_task() {
                    Some(task) => {
                        if let Some(frame) = self.open_task(task) {
                            self.push_frame(&mut stack, frame);
                        }
                    }
                    None => return,
                }
                continue;
            }

            match self.advance_top(&mut stack) {
                Step::Continue => {}
                Step::Descend(frame) => self.push_frame(&mut stack, *frame),
                Step::Finished => {
                    if let Some(frame) = stack.pop() {
                        self.finish_frame(&frame);
                    }
                }
                Step::Cancelled => return,
            }
        }
    }

    fn push_frame(&self, stack: &mut Vec<Frame>, frame: Frame) {
        stack.push(frame);
        let depth = u64::try_from(stack.len()).unwrap_or(u64::MAX);
        self.counters
            .max_local_stack
            .fetch_max(depth, Ordering::Relaxed);
    }

    /// Pop shared work, waiting while other workers still have work.
    fn next_task(&self) -> Option<Task> {
        let mut state = lock(&self.state);

        loop {
            if self.cancelled() {
                return None;
            }
            if let Some(task) = state.queue.pop_front() {
                return Some(task);
            }
            if state.in_flight == 0 {
                // Nothing queued and nothing in flight anywhere.
                self.wake.notify_all();
                return None;
            }

            let (guard, _timeout) = self
                .wake
                .wait_timeout(state, IDLE_WAIT)
                .unwrap_or_else(PoisonError::into_inner);
            state = guard;
        }
    }

    /// Open a queued directory as a frame.
    fn open_task(&self, task: Task) -> Option<Frame> {
        let (path, depth) = {
            let state = lock(&self.state);
            let node = state.arena.get(task.node)?;
            (node.path.clone(), node.depth)
        };

        self.enter_directory(&path, depth);

        match std::fs::read_dir(&path) {
            Ok(entries) => Some(Frame {
                node: task.node,
                path,
                depth,
                entries,
                own: OwnTotals::default(),
            }),
            Err(source) => {
                self.record_warning(
                    &path,
                    ScanWarningKind::from_io(source.kind()),
                    format!("cannot read directory: {source}"),
                );
                self.finish_empty_node(task.node);
                None
            }
        }
    }

    /// Record that a directory's entries are about to be read.
    fn enter_directory(&self, path: &Path, depth: u32) {
        self.counters.directories.fetch_add(1, Ordering::Relaxed);
        self.counters
            .max_depth_seen
            .fetch_max(depth, Ordering::Relaxed);
        self.sink
            .on_event(ScanEvent::DirectoryEntered { path, depth });
    }

    /// Process one entry of the deepest frame.
    fn advance_top(&self, stack: &mut [Frame]) -> Step {
        let Some(frame) = stack.last_mut() else {
            return Step::Finished;
        };

        loop {
            if self.cancelled() {
                return Step::Cancelled;
            }

            let entry = match frame.entries.next() {
                None => return Step::Finished,
                Some(Ok(entry)) => entry,
                Some(Err(source)) => {
                    // A failing iterator may keep failing; stop this
                    // directory instead of spinning.
                    self.record_warning(
                        &frame.path,
                        ScanWarningKind::from_io(source.kind()),
                        format!("cannot read directory entry: {source}"),
                    );
                    return Step::Finished;
                }
            };

            let path = entry.path();
            let file_type = match entry.file_type() {
                Ok(file_type) => file_type,
                Err(source) => {
                    self.record_warning(
                        &path,
                        ScanWarningKind::from_io(source.kind()),
                        format!("cannot inspect entry: {source}"),
                    );
                    continue;
                }
            };

            if file_type.is_symlink() {
                self.counters
                    .symlinks_skipped
                    .fetch_add(1, Ordering::Relaxed);
                // A symlink is never followed. If its target stays inside
                // the scanned tree it moves with the tree and is recorded
                // as an entry (so a changed target invalidates the
                // fingerprint). Absolute or escaping targets make the
                // tree non-self-contained and are counted separately.
                match std::fs::read_link(&path) {
                    Ok(target) if symlink_stays_inside(&self.request.root, &path, &target) => {
                        if let Ok(metadata) = std::fs::symlink_metadata(&path) {
                            let size = u64::try_from(target.as_os_str().len()).unwrap_or(0);
                            self.observe_sized(&path, EntryKind::Symlink, &metadata, size);
                        }
                    }
                    _ => {
                        self.counters
                            .symlinks_escaping
                            .fetch_add(1, Ordering::Relaxed);
                    }
                }
                continue;
            }
            #[cfg(windows)]
            if entry
                .metadata()
                .is_ok_and(|metadata| self.platform.is_reparse_point(&metadata))
            {
                self.counters
                    .symlinks_skipped
                    .fetch_add(1, Ordering::Relaxed);
                continue;
            }

            if file_type.is_dir() {
                match self.handle_child(frame, &entry, path) {
                    Step::Continue => {}
                    other => return other,
                }
            } else if file_type.is_file() {
                self.count_file(frame, &entry, &path);
            } else {
                self.counters
                    .special_skipped
                    .fetch_add(1, Ordering::Relaxed);
                // Sockets/FIFOs/device nodes are never opened or followed.
                // They move with the directory; record identity so a
                // replaced entry invalidates the fingerprint.
                if let Ok(metadata) = std::fs::symlink_metadata(&path) {
                    self.observe_sized(&path, EntryKind::Special, &metadata, 0);
                }
            }
        }
    }

    /// Decide how a subdirectory is processed: queued or inline.
    fn handle_child(&self, frame: &Frame, entry: &std::fs::DirEntry, path: PathBuf) -> Step {
        if frame.depth >= self.request.max_depth {
            self.counters.depth_limited.fetch_add(1, Ordering::Relaxed);
            return Step::Continue;
        }

        // `DirEntry::metadata` does not follow symlinks; the entry was already
        // classified as a real directory above.
        let metadata = match entry.metadata() {
            Ok(metadata) => metadata,
            Err(source) => {
                self.record_warning(
                    &path,
                    ScanWarningKind::from_io(source.kind()),
                    format!("cannot inspect directory: {source}"),
                );
                return Step::Continue;
            }
        };

        let mount_mismatch = self
            .root_mount
            .zip(self.platform.mount_id(&path))
            .is_some_and(|(root, child)| root != child);
        if self.request.same_filesystem
            && (mount_mismatch
                || !self
                    .platform
                    .same_filesystem(&metadata, &self.root_metadata))
        {
            self.counters
                .mount_boundaries_skipped
                .fetch_add(1, Ordering::Relaxed);
            return Step::Continue;
        }

        self.observe(&path, EntryKind::Directory, &metadata);
        let child_depth = frame.depth + 1;

        // Preferred path: hand the child to another worker, but only while the
        // shared queue has room. This check and the push share one lock, so the
        // queue can never exceed its capacity.
        let queued = {
            let mut state = lock(&self.state);
            if state.queue.len() < self.queue_capacity {
                let id = state
                    .arena
                    .alloc(Node::new(path.clone(), Some(frame.node), child_depth));
                if let Some(parent) = state.arena.get_mut(frame.node) {
                    parent.pending = parent.pending.saturating_add(1);
                }
                state.in_flight = state.in_flight.saturating_add(1);
                state.queue.push_back(Task { node: id });
                state.max_queue_len = state.max_queue_len.max(state.queue.len());
                true
            } else {
                false
            }
        };

        if queued {
            self.wake.notify_all();
            return Step::Continue;
        }

        // Queue is full: descend inline. The child is opened before a node is
        // created, so an unreadable directory costs nothing.
        match std::fs::read_dir(&path) {
            Ok(entries) => {
                let id = {
                    let mut state = lock(&self.state);
                    let id =
                        state
                            .arena
                            .alloc(Node::new(path.clone(), Some(frame.node), child_depth));
                    if let Some(parent) = state.arena.get_mut(frame.node) {
                        parent.pending = parent.pending.saturating_add(1);
                    }
                    state.in_flight = state.in_flight.saturating_add(1);
                    id
                };
                self.enter_directory(&path, child_depth);
                Step::Descend(Box::new(Frame {
                    node: id,
                    path,
                    depth: child_depth,
                    entries,
                    own: OwnTotals::default(),
                }))
            }
            Err(source) => {
                self.record_warning(
                    &path,
                    ScanWarningKind::from_io(source.kind()),
                    format!("cannot read directory: {source}"),
                );
                Step::Continue
            }
        }
    }

    fn observe(&self, path: &Path, kind: EntryKind, metadata: &std::fs::Metadata) {
        let size = if kind == EntryKind::File {
            metadata.len()
        } else {
            0
        };
        self.observe_sized(path, kind, metadata, size);
    }

    fn observe_sized(&self, path: &Path, kind: EntryKind, metadata: &std::fs::Metadata, size: u64) {
        if let Some(identity) = crate::platform::file_identity(metadata) {
            self.observer.observe(EntryMetadata {
                path,
                kind,
                size,
                device: identity.device,
                inode: identity.inode,
                modified_secs: identity.modified_secs,
                modified_nanos: identity.modified_nanos,
            });
        }
    }

    fn count_file(&self, frame: &mut Frame, entry: &std::fs::DirEntry, path: &Path) {
        let metadata = match entry.metadata() {
            Ok(metadata) => metadata,
            Err(source) => {
                self.record_warning(
                    path,
                    ScanWarningKind::from_io(source.kind()),
                    format!("cannot inspect file: {source}"),
                );
                return;
            }
        };

        let size = metadata.len();
        self.observe(path, EntryKind::File, &metadata);
        let allocated = self.platform.allocated_size(&metadata);
        let links = self.platform.hard_link_count(&metadata);
        let shared = links > 1;

        // Directory aggregates always describe every entry below them; only
        // the scan totals deduplicate hard links. This keeps candidate
        // identity checks stable across scans.
        frame.own.bytes = frame.own.bytes.saturating_add(size);
        frame.own.files = frame.own.files.saturating_add(1);
        frame.own.allocated = combine_allocated(frame.own.allocated, allocated);

        self.counters.files.fetch_add(1, Ordering::Relaxed);
        self.counters
            .tree_apparent_bytes
            .fetch_add(size, Ordering::Relaxed);

        if shared {
            self.counters
                .shared_apparent_bytes
                .fetch_add(size, Ordering::Relaxed);
            match allocated {
                Some(bytes) => {
                    self.counters
                        .shared_allocated_bytes
                        .fetch_add(bytes, Ordering::Relaxed);
                }
                None => self
                    .counters
                    .shared_allocated_missing
                    .store(true, Ordering::Relaxed),
            }
        }

        let counted = !shared
            || crate::platform::file_identity(&metadata).is_none_or(|identity| {
                self.hardlinks
                    .should_count((identity.device, identity.inode))
            });

        if counted {
            self.counters
                .apparent_bytes
                .fetch_add(size, Ordering::Relaxed);
            match allocated {
                Some(bytes) => {
                    self.counters
                        .allocated_bytes
                        .fetch_add(bytes, Ordering::Relaxed);
                }
                None => self
                    .counters
                    .allocated_missing
                    .store(true, Ordering::Relaxed),
            }
        } else {
            self.counters
                .duplicate_apparent_bytes
                .fetch_add(size, Ordering::Relaxed);
            match allocated {
                Some(bytes) => {
                    self.counters
                        .duplicate_allocated_bytes
                        .fetch_add(bytes, Ordering::Relaxed);
                }
                None => self
                    .counters
                    .duplicate_allocated_missing
                    .store(true, Ordering::Relaxed),
            }
        }

        self.sink.on_event(ScanEvent::FileProcessed {
            path,
            apparent_bytes: size,
            allocated_bytes: allocated,
        });
    }

    fn record_warning(&self, path: &Path, kind: ScanWarningKind, message: impl Into<String>) {
        self.counters.errors.fetch_add(1, Ordering::Relaxed);

        let warning = ScanWarning {
            path: path.to_path_buf(),
            kind,
            message: message.into(),
        };

        {
            let mut warnings = lock(&self.warnings);
            if warnings.len() < MAX_RETAINED_WARNINGS {
                warnings.push(warning.clone());
            }
        }

        self.sink.on_event(ScanEvent::Warning { warning: &warning });
    }

    /// Fold a finished directory's direct totals into its node.
    fn finish_frame(&self, frame: &Frame) {
        self.sink.on_event(ScanEvent::DirectoryProcessed {
            path: &frame.path,
            depth: frame.depth,
            files: frame.own.files,
            apparent_bytes: frame.own.bytes,
        });

        let mut state = lock(&self.state);

        let mut finished = None;
        if let Some(node) = state.arena.get_mut(frame.node) {
            node.bytes = node.bytes.saturating_add(frame.own.bytes);
            node.files = node.files.saturating_add(frame.own.files);
            node.allocated = combine_allocated(node.allocated, frame.own.allocated);
            node.pending = node.pending.saturating_sub(1);
            if node.pending == 0 {
                finished = state.arena.take(frame.node);
            }
        }

        self.propagate(&mut state, finished);
        drop(state);
        self.wake.notify_all();
    }

    /// Complete a node whose directory could not be opened at all.
    fn finish_empty_node(&self, node_id: NodeId) {
        let mut state = lock(&self.state);

        let mut finished = None;
        if let Some(node) = state.arena.get_mut(node_id) {
            node.pending = node.pending.saturating_sub(1);
            if node.pending == 0 {
                finished = state.arena.take(node_id);
            }
        }

        self.propagate(&mut state, finished);
        drop(state);
        self.wake.notify_all();
    }

    /// Offer a finalized node to the ranking and fold it into its parent,
    /// cascading while parents become complete.
    fn propagate(&self, state: &mut State, mut current: Option<Node>) {
        while let Some(node) = current {
            state.in_flight = state.in_flight.saturating_sub(1);

            self.collector.offer(DirectoryAggregate {
                path: &node.path,
                depth: node.depth,
                apparent_bytes: node.bytes,
                allocated_bytes: node.allocated,
                files: node.files,
                directories: node.dirs,
            });

            if node.depth >= 1 {
                state.top.offer(node.summary());
            }

            let Some(parent_id) = node.parent else {
                break;
            };
            let Some(parent) = state.arena.get_mut(parent_id) else {
                break;
            };

            parent.bytes = parent.bytes.saturating_add(node.bytes);
            parent.files = parent.files.saturating_add(node.files);
            parent.dirs = parent.dirs.saturating_add(node.dirs).saturating_add(1);
            parent.allocated = combine_allocated(parent.allocated, node.allocated);
            parent.pending = parent.pending.saturating_sub(1);

            current = if parent.pending == 0 {
                state.arena.take(parent_id)
            } else {
                None
            };
        }
    }

    fn finish(&self, started: Instant, started_unix_ms: u64) -> ScanSummary {
        let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        let finished_unix_ms = time::now_unix_millis();
        let cancelled = self.cancelled();

        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let top = std::mem::replace(&mut state.top, TopDirectories::new(0)).finish();
        let max_queue_len = state.max_queue_len;
        drop(state);

        let allocated = if self.counters.allocated_missing.load(Ordering::Relaxed) {
            None
        } else {
            Some(self.counters.allocated_bytes.load(Ordering::Relaxed))
        };

        let warnings = lock(&self.warnings).clone();

        let summary = ScanSummary {
            root: self.request.root.clone(),
            max_depth: self.request.max_depth,
            max_observed_depth: self.counters.max_depth_seen.load(Ordering::Relaxed),
            concurrency: self.workers,
            started_unix_ms,
            finished_unix_ms,
            duration_ms,
            files: self.counters.files.load(Ordering::Relaxed),
            directories: self.counters.directories.load(Ordering::Relaxed),
            apparent_bytes: self.counters.apparent_bytes.load(Ordering::Relaxed),
            tree_apparent_bytes: self.counters.tree_apparent_bytes.load(Ordering::Relaxed),
            allocated_bytes: allocated,
            shared_apparent_bytes: self.counters.shared_apparent_bytes.load(Ordering::Relaxed),
            shared_allocated_bytes: if self
                .counters
                .shared_allocated_missing
                .load(Ordering::Relaxed)
            {
                None
            } else {
                Some(self.counters.shared_allocated_bytes.load(Ordering::Relaxed))
            },
            duplicate_apparent_bytes: self
                .counters
                .duplicate_apparent_bytes
                .load(Ordering::Relaxed),
            duplicate_allocated_bytes: if self
                .counters
                .duplicate_allocated_missing
                .load(Ordering::Relaxed)
            {
                None
            } else {
                Some(
                    self.counters
                        .duplicate_allocated_bytes
                        .load(Ordering::Relaxed),
                )
            },
            hardlink_tracking_truncated: self.hardlinks.truncated.load(Ordering::Relaxed),
            errors: self.counters.errors.load(Ordering::Relaxed),
            symlinks_skipped: self.counters.symlinks_skipped.load(Ordering::Relaxed),
            symlinks_escaping: self.counters.symlinks_escaping.load(Ordering::Relaxed),
            special_skipped: self.counters.special_skipped.load(Ordering::Relaxed),
            mount_boundaries_skipped: self
                .counters
                .mount_boundaries_skipped
                .load(Ordering::Relaxed),
            depth_limited: self.counters.depth_limited.load(Ordering::Relaxed),
            max_local_stack: u32::try_from(self.counters.max_local_stack.load(Ordering::Relaxed))
                .unwrap_or(u32::MAX),
            max_queue_len: u32::try_from(max_queue_len).unwrap_or(u32::MAX),
            queue_capacity: u32::try_from(self.queue_capacity).unwrap_or(u32::MAX),
            cancelled,
            top_directories: top,
            warnings,
        };

        if cancelled {
            self.sink
                .on_event(ScanEvent::Cancelled { summary: &summary });
        } else {
            self.sink
                .on_event(ScanEvent::Completed { summary: &summary });
        }

        summary
    }
}

/// Whether a symlink's target stays inside `root` without following it.
///
/// Absolute targets are allowed: moving the directory does not change
/// them. Relative targets that lexically climb out of the tree are
/// rejected, because their meaning would change once the directory is
/// moved. The check is lexical: the link is never resolved on disk.
#[must_use]
fn symlink_stays_inside(root: &Path, link: &Path, target: &Path) -> bool {
    use std::path::Component;
    if target.is_absolute() {
        return true;
    }
    let Some(parent) = link.parent() else {
        return false;
    };
    let mut normalized = parent.to_path_buf();
    for component in target.components() {
        match component {
            Component::Normal(part) => normalized.push(part),
            Component::CurDir => {}
            Component::ParentDir => {
                if !normalized.pop() {
                    return false;
                }
            }
            Component::RootDir | Component::Prefix(_) => return false,
        }
    }
    normalized.starts_with(root)
}

#[cfg(test)]
mod tests {
    use super::HardlinkTracker;

    #[test]
    fn hardlink_tracker_counts_each_identity_once() {
        let tracker = HardlinkTracker::new(8);
        assert!(tracker.should_count((1, 10)));
        assert!(!tracker.should_count((1, 10)));
        assert!(tracker.should_count((1, 11)));
        assert!(!tracker.truncated.load(std::sync::atomic::Ordering::Relaxed));
    }

    #[test]
    fn hardlink_tracker_bound_is_defined_and_reported() {
        let tracker = HardlinkTracker::new(1);
        assert!(tracker.should_count((1, 10)));
        // The bound is reached; a new identity is still counted so a unique
        // file is not silently dropped, and the caveat flag is set.
        assert!(tracker.should_count((1, 11)));
        assert!(tracker.truncated.load(std::sync::atomic::Ordering::Relaxed));
        // Known identities are still deduplicated.
        assert!(!tracker.should_count((1, 10)));
    }
}
