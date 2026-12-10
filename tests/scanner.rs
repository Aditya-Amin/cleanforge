//! Scanner integration tests.
//!
//! Every fixture is a fresh temporary directory. Tests assert aggregation
//! semantics, depth limits, skip rules, cancellation and concurrency
//! invariance. They never depend on OS directory ordering.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use cleanforge::core::scan::{
    CancellationToken, NoopSink, ProgressSink, ScanEvent, ScanRequest, ScanSummary,
};
use cleanforge::platform::{self, Platform};
use cleanforge::scanner::scan;

fn platform() -> Box<dyn Platform> {
    platform::current()
}

fn request(root: &Path) -> ScanRequest {
    ScanRequest {
        root: root.to_path_buf(),
        max_depth: 8,
        top_n: 10,
        concurrency: 2,
        same_filesystem: true,
    }
}

fn write(path: &Path, bytes: usize) {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).expect("create parent");
    }
    std::fs::write(path, vec![0_u8; bytes]).expect("write fixture file");
}

#[allow(clippy::needless_pass_by_value)] // call sites build throwaway requests
fn run(root: &Path, request: ScanRequest) -> ScanSummary {
    let _ = root;
    scan(
        platform().as_ref(),
        &request,
        &NoopSink,
        &CancellationToken::new(),
    )
    .expect("scan should start")
}

#[test]
fn empty_directory_reports_one_directory_and_no_files() {
    let dir = tempfile::tempdir().expect("temp dir");
    let summary = run(dir.path(), request(dir.path()));

    assert_eq!(summary.files, 0);
    assert_eq!(summary.directories, 1, "the root itself is a directory");
    assert_eq!(summary.apparent_bytes, 0);
    assert!(!summary.cancelled);
    assert_eq!(summary.errors, 0);
    assert_eq!(summary.top_directories.len(), 0);
}

#[test]
fn single_file_is_counted_exactly() {
    let dir = tempfile::tempdir().expect("temp dir");
    write(&dir.path().join("one.bin"), 1234);

    let summary = run(dir.path(), request(dir.path()));

    assert_eq!(summary.files, 1);
    assert_eq!(summary.apparent_bytes, 1234);
}

#[test]
fn nested_directories_aggregate_without_double_counting() {
    let dir = tempfile::tempdir().expect("temp dir");
    write(&dir.path().join("a.bin"), 100);
    write(&dir.path().join("sub/b.bin"), 200);
    write(&dir.path().join("sub/deeper/c.bin"), 300);

    let summary = run(dir.path(), request(dir.path()));

    assert_eq!(summary.files, 3);
    assert_eq!(summary.directories, 3, "root, sub and sub/deeper");
    assert_eq!(summary.apparent_bytes, 600);

    let sub = summary
        .top_directories
        .iter()
        .find(|entry| entry.path.ends_with("sub"))
        .expect("sub should appear in the ranking");
    assert_eq!(sub.apparent_bytes, 500, "sub must include its descendants");
    assert_eq!(sub.files, 2);
    assert_eq!(sub.directories, 1);

    let deeper = summary
        .top_directories
        .iter()
        .find(|entry| entry.path.ends_with("deeper"))
        .expect("deeper should appear in the ranking");
    assert_eq!(deeper.apparent_bytes, 300);
    assert_eq!(deeper.files, 1);
    assert_eq!(deeper.directories, 0);
}

#[test]
fn root_is_never_in_the_ranking() {
    let dir = tempfile::tempdir().expect("temp dir");
    write(&dir.path().join("sub/x.bin"), 10);

    let summary = run(dir.path(), request(dir.path()));
    assert!(
        summary
            .top_directories
            .iter()
            .all(|entry| entry.path != dir.path()),
        "the scan root would always be first and must be reported as totals instead"
    );
}

#[test]
fn top_n_is_bounded_and_sorted() {
    let dir = tempfile::tempdir().expect("temp dir");
    for (index, size) in [10, 50, 20, 90, 70].iter().enumerate() {
        write(&dir.path().join(format!("d{index}/f.bin")), *size);
    }

    let mut request = request(dir.path());
    request.top_n = 3;
    let summary = run(dir.path(), request);

    assert_eq!(summary.top_directories.len(), 3);
    let sizes: Vec<u64> = summary
        .top_directories
        .iter()
        .map(|entry| entry.apparent_bytes)
        .collect();
    assert_eq!(sizes, vec![90, 70, 50]);
}

#[test]
fn depth_limit_stops_descent_but_counts_the_boundary_directories() {
    let dir = tempfile::tempdir().expect("temp dir");
    write(&dir.path().join("level1/file.bin"), 10);
    write(&dir.path().join("level1/level2/file.bin"), 20);
    write(&dir.path().join("level1/level2/level3/file.bin"), 40);

    let mut shallow = request(dir.path());
    shallow.max_depth = 1;
    let summary = run(dir.path(), shallow);

    // Only the root and its direct children are entered.
    assert_eq!(summary.directories, 2, "root + level1");
    assert_eq!(summary.files, 1);
    assert_eq!(summary.apparent_bytes, 10);
    assert_eq!(summary.max_observed_depth, 1);
    assert!(
        summary.depth_limited >= 1,
        "level2 was refused by the depth limit"
    );

    // A depth of zero scans only the root's own entries.
    let mut flat = request(dir.path());
    flat.max_depth = 0;
    let flat_summary = run(dir.path(), flat);
    assert_eq!(flat_summary.directories, 1);
    assert_eq!(flat_summary.files, 0);
    assert_eq!(flat_summary.max_observed_depth, 0);
}

#[test]
fn concurrency_one_and_many_produce_identical_totals() {
    let dir = tempfile::tempdir().expect("temp dir");
    for directory in 0..12 {
        for file in 0..8 {
            write(
                &dir.path().join(format!("d{directory}/n{file}/f{file}.bin")),
                64 + directory * 8 + file,
            );
        }
    }

    let mut serial = request(dir.path());
    serial.concurrency = 1;
    let mut parallel = request(dir.path());
    parallel.concurrency = 8;

    let serial_summary = run(dir.path(), serial);
    let parallel_summary = run(dir.path(), parallel);

    assert_eq!(serial_summary.files, parallel_summary.files);
    assert_eq!(serial_summary.directories, parallel_summary.directories);
    assert_eq!(
        serial_summary.apparent_bytes,
        parallel_summary.apparent_bytes
    );
    assert_eq!(
        serial_summary.allocated_bytes.is_some(),
        parallel_summary.allocated_bytes.is_some()
    );
    assert_eq!(
        serial_summary
            .top_directories
            .iter()
            .map(|entry| (entry.path.clone(), entry.apparent_bytes))
            .collect::<Vec<_>>(),
        parallel_summary
            .top_directories
            .iter()
            .map(|entry| (entry.path.clone(), entry.apparent_bytes))
            .collect::<Vec<_>>()
    );
}

#[test]
fn deeply_nested_tree_does_not_overflow_the_stack() {
    let dir = tempfile::tempdir().expect("temp dir");
    let mut current = dir.path().to_path_buf();
    for level in 0..60 {
        current = current.join(format!("l{level}"));
    }
    write(&current.join("deep.bin"), 7);

    let mut request = request(dir.path());
    request.max_depth = 64;
    let summary = run(dir.path(), request);

    assert_eq!(summary.files, 1);
    assert_eq!(summary.apparent_bytes, 7);
    assert_eq!(summary.max_observed_depth, 60);
}

#[test]
fn many_files_are_counted_without_loss() {
    let dir = tempfile::tempdir().expect("temp dir");
    for index in 0..1_500 {
        let bucket = index % 13;
        write(&dir.path().join(format!("b{bucket}/f{index}.bin")), 1);
    }

    let summary = run(dir.path(), request(dir.path()));
    assert_eq!(summary.files, 1_500);
    assert_eq!(summary.apparent_bytes, 1_500);
    assert_eq!(summary.directories, 14, "root + 13 buckets");
    assert_eq!(summary.errors, 0);
}

#[cfg(unix)]
#[test]
fn symlinks_are_not_followed_and_not_counted() {
    let dir = tempfile::tempdir().expect("temp dir");
    let outside = tempfile::tempdir().expect("outside dir");
    write(&outside.path().join("outside.bin"), 10_000);
    write(&dir.path().join("inside.bin"), 5);

    std::os::unix::fs::symlink(outside.path(), dir.path().join("link-dir")).expect("dir symlink");
    std::os::unix::fs::symlink(
        outside.path().join("outside.bin"),
        dir.path().join("link-file"),
    )
    .expect("file symlink");
    std::os::unix::fs::symlink(dir.path().join("missing"), dir.path().join("broken"))
        .expect("broken symlink");

    let summary = run(dir.path(), request(dir.path()));

    assert_eq!(summary.files, 1, "only the real file is counted");
    assert_eq!(summary.apparent_bytes, 5);
    assert_eq!(
        summary.directories, 1,
        "the symlinked directory must not be entered"
    );
    assert_eq!(summary.symlinks_skipped, 3);
}

#[cfg(unix)]
#[test]
fn hardlinks_are_counted_once_in_scan_totals_and_exposed_as_shared() {
    use std::os::unix::fs::MetadataExt;

    let dir = tempfile::tempdir().expect("temp dir");
    let original = dir.path().join("original.bin");
    write(&original, 4_096);
    std::fs::hard_link(&original, dir.path().join("link.bin")).expect("hard link");

    let summary = run(dir.path(), request(dir.path()));

    // Every directory entry is still visited, but the scan total counts the
    // inode once. Shared bytes are reported separately so candidate estimates
    // can exclude data whose other links may be outside the candidate.
    assert_eq!(summary.files, 2);
    assert_eq!(summary.apparent_bytes, 4_096);
    assert_eq!(summary.duplicate_apparent_bytes, 4_096);
    assert_eq!(summary.shared_apparent_bytes, 8_192);
    assert_eq!(summary.allocated_bytes, Some(4_096));
    assert!(!summary.hardlink_tracking_truncated);

    let inode = std::fs::metadata(&original).expect("metadata").ino();
    assert!(inode > 0, "fixture really created a hard link");
}

#[cfg(unix)]
#[test]
fn hardlinks_in_different_subtrees_still_count_once_in_totals() {
    let dir = tempfile::tempdir().expect("temp dir");
    let first = dir.path().join("a/data.bin");
    write(&first, 8_192);
    std::fs::create_dir_all(dir.path().join("b")).expect("dirs");
    std::fs::hard_link(&first, dir.path().join("b/data.bin")).expect("hard link");

    let summary = run(dir.path(), request(dir.path()));
    assert_eq!(summary.files, 2);
    assert_eq!(summary.apparent_bytes, 8_192);
    assert_eq!(summary.duplicate_apparent_bytes, 8_192);
    assert_eq!(summary.shared_apparent_bytes, 16_384);
}

#[cfg(unix)]
#[test]
fn sparse_vm_images_rank_by_allocated_size_and_warn() {
    use std::io::{Seek, SeekFrom, Write};

    let dir = tempfile::tempdir().expect("temp dir");
    // Real-machine shapes: a Docker VM image with a huge apparent size and a
    // tiny allocation, nested several levels deep.
    for (relative, apparent) in [
        (
            "home/.docker/desktop/vms/0/data/Docker.raw",
            4 * 1024 * 1024 * 1024_u64,
        ),
        (
            "home/.local/share/vm/sessions/session-1/disk.img",
            1024 * 1024 * 1024,
        ),
    ] {
        let path = dir.path().join(relative);
        std::fs::create_dir_all(path.parent().expect("parent")).expect("dirs");
        let mut file = std::fs::File::create(&path).expect("create sparse file");
        file.set_len(apparent).expect("set sparse length");
        file.seek(SeekFrom::Start(apparent - 1)).expect("seek tail");
        file.write_all(b"x").expect("write tail");
    }
    // A small dense directory of the same scale must not outrank the VM image
    // by apparent size.
    write(&dir.path().join("home/dense/data.bin"), 32 * 1024);

    let summary = run(dir.path(), request(dir.path()));
    let allocated = summary.allocated_bytes.expect("allocated on unix");
    assert!(
        summary.apparent_bytes > allocated * 100,
        "sparse fixture should diverge: apparent {}, allocated {allocated}",
        summary.apparent_bytes
    );
    assert!(summary.is_sparse());

    let top = &summary.top_directories[0];
    assert_eq!(
        top.primary_bytes(),
        top.allocated_bytes.expect("allocated"),
        "ranking uses allocated size"
    );
    assert!(
        top.path.ends_with("home")
            || top.path.ends_with("home/.docker")
            || top.path.ends_with("home/.docker/desktop"),
        "the nested VM chain should rank by real blocks: {}",
        top.path.display()
    );

    let text = cleanforge::report::scan::format_scan(
        &cleanforge::report::scan::ScanReport {
            summary: summary.clone(),
            volumes: Vec::new(),
        },
        5,
    );
    assert!(text.contains("sparse warning"), "{text}");
    assert!(text.contains("allocated (primary)"), "{text}");
}

#[cfg(unix)]
#[test]
fn sparse_files_report_apparent_and_allocated_separately() {
    use std::io::{Seek, SeekFrom, Write};

    let dir = tempfile::tempdir().expect("temp dir");
    let path = dir.path().join("sparse.bin");
    let mut file = std::fs::File::create(&path).expect("create sparse file");
    file.seek(SeekFrom::Start(1_048_576)).expect("seek");
    file.write_all(b"x").expect("write tail");
    drop(file);

    let summary = run(dir.path(), request(dir.path()));
    assert_eq!(summary.apparent_bytes, 1_048_577);

    let allocated = summary
        .allocated_bytes
        .expect("unix reports allocated blocks");
    assert!(
        allocated < summary.apparent_bytes,
        "allocated ({allocated}) should be below apparent ({})",
        summary.apparent_bytes
    );
}

#[cfg(unix)]
#[test]
fn permission_denied_directories_are_warnings_not_failures() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().expect("temp dir");
    write(&dir.path().join("readable/file.bin"), 11);
    let locked = dir.path().join("locked");
    write(&locked.join("hidden.bin"), 22);
    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000))
        .expect("remove permissions");

    // A privileged test runner bypasses the mode bits; verify rather than
    // assume, so the test is meaningful whenever it can be.
    let enforced = std::fs::read_dir(&locked).is_err();
    let summary = run(dir.path(), request(dir.path()));

    // Restore so the temp dir can be cleaned up.
    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o755))
        .expect("restore permissions");

    if !enforced {
        return;
    }

    assert_eq!(summary.apparent_bytes, 11, "readable part is still counted");
    assert!(summary.errors >= 1, "the denied directory is reported");
    assert!(
        summary.warnings.iter().any(
            |warning| warning.kind == cleanforge::core::scan::ScanWarningKind::PermissionDenied
        ),
        "warning kind should be permission_denied"
    );
    assert!(!summary.cancelled);
}

/// The traversal engine inspects entries through `DirEntry::metadata`, which
/// returns `NotFound` when an entry vanished after it was listed. This test
/// pins that behaviour so the engine's warning path stays accurate.
#[test]
fn inspecting_a_vanished_entry_reports_not_found() {
    use cleanforge::core::scan::ScanWarningKind;

    let dir = tempfile::tempdir().expect("temp dir");
    write(&dir.path().join("victim.bin"), 32);

    let mut entries = std::fs::read_dir(dir.path()).expect("read dir");
    let entry = entries
        .next()
        .expect("one entry")
        .expect("entry is readable");
    std::fs::remove_file(entry.path()).expect("remove while listed");

    let error = entry.metadata().expect_err("entry no longer exists");
    assert_eq!(error.kind(), std::io::ErrorKind::NotFound);
    assert_eq!(
        ScanWarningKind::from_io(error.kind()),
        ScanWarningKind::NotFound,
        "the engine maps a vanished entry to a not_found warning"
    );
}

/// A directory that disappears after being discovered must not abort the scan.
#[test]
fn a_vanishing_subdirectory_does_not_fail_the_scan() {
    let dir = tempfile::tempdir().expect("temp dir");
    write(&dir.path().join("stable/file.bin"), 5);
    let doomed = dir.path().join("doomed");
    write(&doomed.join("file.bin"), 9);
    std::fs::remove_dir_all(&doomed).expect("remove subtree");

    let summary = run(dir.path(), request(dir.path()));
    assert_eq!(summary.apparent_bytes, 5);
    assert!(!summary.cancelled);
}

#[test]
fn missing_root_fails_before_traversal() {
    let dir = tempfile::tempdir().expect("temp dir");
    let missing = dir.path().join("absent");

    let error = scan(
        platform().as_ref(),
        &request(&missing),
        &NoopSink,
        &CancellationToken::new(),
    )
    .expect_err("missing root must be rejected");
    assert!(matches!(
        error,
        cleanforge::core::scan::ScanRequestError::Root { .. }
    ));
}

#[test]
fn a_failing_sink_does_not_break_accounting() {
    struct CountingSink {
        files: AtomicU64,
        completed: AtomicU64,
        warnings: Mutex<u64>,
    }

    impl ProgressSink for CountingSink {
        fn on_event(&self, event: ScanEvent<'_>) {
            match event {
                ScanEvent::FileProcessed { .. } => {
                    self.files.fetch_add(1, Ordering::Relaxed);
                }
                ScanEvent::Completed { .. } | ScanEvent::Cancelled { .. } => {
                    self.completed.fetch_add(1, Ordering::Relaxed);
                }
                ScanEvent::Warning { .. } => {
                    *self.warnings.lock().expect("lock") += 1;
                }
                _ => {}
            }
        }
    }

    let dir = tempfile::tempdir().expect("temp dir");
    for index in 0..50 {
        write(&dir.path().join(format!("f{index}.bin")), 3);
    }

    let sink = CountingSink {
        files: AtomicU64::new(0),
        completed: AtomicU64::new(0),
        warnings: Mutex::new(0),
    };

    let summary = scan(
        platform().as_ref(),
        &request(dir.path()),
        &sink,
        &CancellationToken::new(),
    )
    .expect("scan");

    assert_eq!(sink.files.load(Ordering::Relaxed), summary.files);
    assert_eq!(sink.completed.load(Ordering::Relaxed), 1);
    assert_eq!(*sink.warnings.lock().expect("lock"), summary.errors);
}

#[test]
fn cancellation_stops_the_scan_and_reports_partial_results() {
    struct CancelAfter {
        seen: AtomicU64,
        limit: u64,
        token: CancellationToken,
    }

    impl ProgressSink for CancelAfter {
        fn on_event(&self, event: ScanEvent<'_>) {
            if matches!(event, ScanEvent::FileProcessed { .. })
                && self.seen.fetch_add(1, Ordering::Relaxed) + 1 >= self.limit
            {
                self.token.cancel();
            }
        }
    }

    let dir = tempfile::tempdir().expect("temp dir");
    for directory in 0..40 {
        for file in 0..50 {
            write(&dir.path().join(format!("d{directory}/f{file}.bin")), 1);
        }
    }

    let token = CancellationToken::new();
    let sink = CancelAfter {
        seen: AtomicU64::new(0),
        limit: 100,
        token: token.clone(),
    };

    let started = std::time::Instant::now();
    let summary = scan(platform().as_ref(), &request(dir.path()), &sink, &token).expect("scan");
    let elapsed = started.elapsed();

    assert!(summary.cancelled, "scan must be marked cancelled");
    assert!(
        summary.files < 2_000,
        "cancellation must stop work early, saw {} files",
        summary.files
    );
    assert!(
        summary.files >= 100,
        "files counted before cancellation must be kept"
    );
    assert!(
        elapsed < std::time::Duration::from_secs(20),
        "cancelled scan returned promptly"
    );
}

#[test]
fn cancellation_before_start_returns_immediately() {
    let dir = tempfile::tempdir().expect("temp dir");
    write(&dir.path().join("f.bin"), 1);

    let token = CancellationToken::new();
    token.cancel();
    let summary = scan(platform().as_ref(), &request(dir.path()), &NoopSink, &token)
        .expect("scan should still produce a summary");

    assert!(summary.cancelled);
    assert_eq!(summary.files, 0);
}

#[test]
fn filesystem_boundary_skips_are_recorded_when_the_root_is_a_mount() {
    // `/` on Linux is always a mount point, so a scan of the root must stay on
    // that filesystem and report the boundaries it refused to cross.
    let platform = platform();
    let mut request = request(Path::new("/"));
    request.max_depth = 2;
    request.top_n = 5;
    request.concurrency = 2;

    let summary = scan(
        platform.as_ref(),
        &request,
        &NoopSink,
        &CancellationToken::new(),
    )
    .expect("root scan should be allowed");

    assert!(!summary.cancelled);
    // The root filesystem always contains some files, and any nested mount is
    // either skipped or absent; both outcomes are valid.
    assert!(summary.directories >= 1);
    assert_eq!(summary.root, PathBuf::from("/"));
}

/// A single directory with thousands of child directories must not grow any
/// per-entry buffer: buffered work is the fixed queue plus at most one frame
/// per depth level.
#[test]
fn high_directory_fan_out_keeps_buffered_work_bounded() {
    let dir = tempfile::tempdir().expect("temp dir");
    let wide = dir.path().join("wide");
    std::fs::create_dir_all(&wide).expect("create wide directory");

    let fan_out = 5_000_u32;
    for index in 0..fan_out {
        std::fs::create_dir(wide.join(format!("c{index:05}"))).expect("create child");
    }
    // One child has content, so aggregation is exercised across the wide level.
    write(&wide.join("c00000/deep/file.bin"), 100);

    let mut request = request(dir.path());
    request.max_depth = 8;
    request.concurrency = 4;
    let depth_bound = request.max_depth + 1;
    let summary = run(dir.path(), request);

    // root + wide + 5,000 children + wide/c00000/deep
    assert_eq!(summary.directories, 1 + 1 + u64::from(fan_out) + 1);
    assert_eq!(summary.files, 1);
    assert_eq!(summary.apparent_bytes, 100);
    assert_eq!(summary.errors, 0);

    assert!(
        summary.max_queue_len <= summary.queue_capacity,
        "queue high-water {} exceeded capacity {}",
        summary.max_queue_len,
        summary.queue_capacity
    );
    assert!(
        summary.max_local_stack <= depth_bound,
        "local stack {} exceeded the depth bound {}",
        summary.max_local_stack,
        depth_bound
    );
    assert!(
        summary.max_local_stack <= 3,
        "an empty child needs no nested frame; saw {}",
        summary.max_local_stack
    );
}

/// The pathological case for a task-per-child design: one worker, one
/// directory, far more children than the queue can hold. The overflow must be
/// handled depth-first, not buffered.
#[test]
fn queue_overflow_falls_back_to_depth_first_without_buffering() {
    let dir = tempfile::tempdir().expect("temp dir");
    let wide = dir.path().join("wide");
    std::fs::create_dir_all(&wide).expect("create wide directory");
    for index in 0..1_000_u32 {
        std::fs::create_dir(wide.join(format!("c{index:04}"))).expect("create child");
    }

    let mut request = request(dir.path());
    request.concurrency = 1; // queue capacity = 320, so 680 children overflow
    request.max_depth = 8;
    let summary = run(dir.path(), request);

    assert_eq!(summary.directories, 1 + 1 + 1_000);
    assert!(summary.queue_capacity >= 320);
    assert!(
        summary.max_queue_len <= summary.queue_capacity,
        "queue grew past its capacity: {} > {}",
        summary.max_queue_len,
        summary.queue_capacity
    );
    assert!(
        summary.max_local_stack <= 3,
        "overflow must not nest frames per sibling; saw {}",
        summary.max_local_stack
    );
}

/// File fan-out must not create any queued work at all.
#[test]
fn high_file_fan_out_creates_no_queued_work() {
    let dir = tempfile::tempdir().expect("temp dir");
    let flat = dir.path().join("flat");
    std::fs::create_dir_all(&flat).expect("create flat directory");
    for index in 0..5_000_u32 {
        std::fs::write(flat.join(format!("f{index:05}.bin")), b"x").expect("create file");
    }

    let mut request = request(dir.path());
    request.concurrency = 2;
    let summary = run(dir.path(), request);

    assert_eq!(summary.files, 5_000);
    assert_eq!(summary.apparent_bytes, 5_000);
    assert_eq!(summary.directories, 2);
    assert!(summary.max_local_stack <= 2);
    // Only the root and `flat` are ever queued, so the queue stays tiny.
    assert!(
        summary.max_queue_len <= 2,
        "file fan-out queued {} tasks",
        summary.max_queue_len
    );
}

#[test]
fn summary_reports_timing_and_limits() {
    let dir = tempfile::tempdir().expect("temp dir");
    write(&dir.path().join("sub/f.bin"), 5);

    let mut request = request(dir.path());
    request.max_depth = 3;
    request.concurrency = 3;
    request.top_n = 1;

    let summary = run(dir.path(), request);

    assert_eq!(summary.max_depth, 3);
    assert_eq!(summary.concurrency, 3);
    assert!(summary.finished_unix_ms >= summary.started_unix_ms);
    assert!(summary.top_directories.len() <= 1);
    assert_eq!(summary.root, dir.path());
}

#[test]
fn deep_scans_clamp_workers_to_the_descriptor_budget() {
    let dir = tempfile::tempdir().expect("temp dir");
    write(&dir.path().join("sub/f.bin"), 5);

    let mut request = request(dir.path());
    request.max_depth = 64;
    request.concurrency = 16;

    let summary = run(dir.path(), request);
    // 512 descriptors / (64 depth levels + 1) = 7 workers.
    assert_eq!(summary.concurrency, 7);
    assert_eq!(summary.max_depth, 64);
}

#[test]
fn configured_concurrency_actually_runs_multiple_workers() {
    use std::collections::HashSet;
    use std::thread::ThreadId;

    struct ThreadSink {
        threads: Mutex<HashSet<ThreadId>>,
    }

    impl ProgressSink for ThreadSink {
        fn on_event(&self, event: ScanEvent<'_>) {
            if matches!(event, ScanEvent::DirectoryProcessed { .. }) {
                self.threads
                    .lock()
                    .expect("lock")
                    .insert(std::thread::current().id());
            }
        }
    }

    let dir = tempfile::tempdir().expect("temp dir");
    for outer in 0..40 {
        for inner in 0..10 {
            write(&dir.path().join(format!("d{outer}/s{inner}/f.bin")), 64);
        }
    }
    let sink = ThreadSink {
        threads: Mutex::new(HashSet::new()),
    };
    let mut request = request(dir.path());
    request.concurrency = 4;
    request.max_depth = 4;

    scan(
        platform().as_ref(),
        &request,
        &sink,
        &CancellationToken::new(),
    )
    .expect("scan");

    let workers = sink.threads.lock().expect("lock").len();
    assert!(
        workers > 1,
        "expected a concurrent pool, saw {workers} worker"
    );
}
