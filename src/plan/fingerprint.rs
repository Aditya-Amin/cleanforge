//! Directory content verification without reading file content.
//!
//! A directory's own `mtime` does not change when an existing nested file is
//! modified, and it does not change when a file inside a nested directory is
//! modified. Comparing only the top-level identity therefore misses real
//! changes between planning and execution.
//!
//! This module computes a **streaming metadata fingerprint** over every
//! descended directory and regular file below a candidate:
//!
//! * relative path, entry kind, apparent size, device, inode, mtime;
//! * no file content is read, no hashing of payload bytes;
//! * constant memory: the walk is the shared scanner and the digest is a
//!   fixed-size commutative accumulation;
//! * order-independent, because the scanner processes directories in parallel.
//!
//! It is a change detector, not a cryptographic commitment. A local user who
//! can rewrite metadata can also forge a matching digest; the threat model is
//! accidental modification and ordinary concurrent activity.
//!
//! Symlinks are recorded (never followed) and do not block verification when
//! they either point inside the candidate or are absolute: both keep their
//! meaning when the tree is moved. A *relative* symlink that climbs out of
//! the tree changes meaning after a move and is rejected, as are mount
//! crossings, depth truncation and unreadable entries. Sockets, FIFOs and
//! device nodes are never opened; they are recorded by identity and move
//! with the directory.

use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};

use crate::core::scan::{
    CancellationToken, MAX_SCAN_DEPTH, ProgressSink, ScanRequest, ScanSummary,
};
use crate::platform::Platform;
use crate::scanner::{self, EntryKind, EntryMetadata, EntryObserver, NoopCollector};

/// Number of independent 128-bit accumulators.
const FNV_OFFSET: u128 = 0x6c62_272e_07bb_0142_62b8_2175_6295_c58d;
const FNV_PRIME: u128 = 0x0000_0000_0100_0000_0000_0000_0000_013b;
const FNV_SEED_B: u128 = FNV_OFFSET ^ 0x9e37_79b9_7f4a_7c15_f39c_c060_5ced_c835;

/// Metadata fingerprint of a directory tree.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DirectoryFingerprint {
    /// Number of observed entries (files and descended directories).
    pub entries: u64,
    /// Sum of observed **apparent** file sizes.
    ///
    /// This is an identity value: it must match the discovery-time tree entry
    /// sum even when reporting uses allocated blocks. It is never used as a
    /// reclaimable-space figure.
    pub bytes: u64,
    /// First 128-bit accumulator, hex encoded.
    pub digest_a: String,
    /// Second 128-bit accumulator, hex encoded.
    pub digest_b: String,
}

impl DirectoryFingerprint {
    /// Whether two fingerprints describe the same metadata state.
    #[must_use]
    pub fn matches(&self, other: &Self) -> bool {
        self == other
    }

    /// Canonical comparison key for persisting or comparing across layers.
    #[must_use]
    pub fn canonical(&self) -> String {
        format!(
            "{}:{}:{}:{}",
            self.entries, self.bytes, self.digest_a, self.digest_b
        )
    }
}

/// Result of measuring a directory for verification.
#[derive(Debug, Clone)]
pub struct MeasuredDirectory {
    /// Content fingerprint.
    pub fingerprint: DirectoryFingerprint,
    /// Scan summary the fingerprint was computed from.
    pub summary: ScanSummary,
}

/// Measure a directory and return its metadata fingerprint.
///
/// # Errors
///
/// Returns a human-readable reason when the traversal cannot provide complete
/// evidence: unreadable entries, symlinks, special files, a mount boundary, a
/// tree deeper than the verification limit, or cancellation.
pub fn measure_directory(
    platform: &dyn Platform,
    path: &Path,
    sink: &dyn ProgressSink,
    cancellation: &CancellationToken,
) -> Result<MeasuredDirectory, String> {
    let collector = FingerprintCollector::new(path.to_path_buf());
    let request = ScanRequest {
        root: path.to_path_buf(),
        max_depth: MAX_SCAN_DEPTH,
        top_n: 1,
        concurrency: 2,
        same_filesystem: true,
    };

    let summary = scanner::scan_observed(
        platform,
        &request,
        &NoopCollector,
        &collector,
        sink,
        cancellation,
    )
    .map_err(|error| format!("cannot verify directory contents: {error}"))?;

    if let Some(reason) = incomplete_reason(&summary) {
        return Err(reason.to_owned());
    }

    Ok(MeasuredDirectory {
        fingerprint: collector.finish(),
        summary,
    })
}

/// Why a scan cannot be used as complete evidence, if any.
#[must_use]
pub fn incomplete_reason(summary: &ScanSummary) -> Option<&'static str> {
    if summary.cancelled {
        Some("the verification scan was cancelled")
    } else if summary.errors > 0 {
        Some("some entries could not be read; contents cannot be verified")
    } else if summary.symlinks_escaping > 0 {
        Some("the tree contains a symlink that points outside it; contents are not self-contained")
    } else if summary.mount_boundaries_skipped > 0 {
        // Special files (sockets/FIFOs/devices) are fingerprinted by
        // identity and move with the directory; they do not block.
        Some("the tree crosses a filesystem boundary; contents cannot be verified completely")
    } else if summary.depth_limited > 0 {
        Some("the tree is deeper than the verification limit")
    } else {
        None
    }
}

/// Streaming fingerprint accumulator shared by the scanner observer and
/// adapters that need to prove their complete audit observed the same state.
#[derive(Debug, Default)]
pub struct FingerprintAccumulator {
    entries: u64,
    bytes: u64,
    digest_a: u128,
    digest_b: u128,
}

impl FingerprintAccumulator {
    /// Empty accumulator.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Feed one descended directory or regular file.
    pub fn observe(
        &mut self,
        relative: &Path,
        kind: EntryKind,
        size: u64,
        identity: &crate::platform::FileIdentity,
    ) {
        let mut first = FNV_OFFSET;
        let mut second = FNV_SEED_B;

        feed_path(&mut first, relative);
        feed_path(&mut second, relative);

        let kind = match kind {
            EntryKind::File => 1_u64,
            EntryKind::Directory => 2_u64,
            EntryKind::Symlink => 3_u64,
            EntryKind::Special => 4_u64,
        };
        for value in [
            kind,
            size,
            identity.device,
            identity.inode,
            u64::from_ne_bytes(identity.modified_secs.to_ne_bytes()),
            u64::from_ne_bytes(identity.modified_nanos.to_ne_bytes()),
        ] {
            feed_u64(&mut first, value);
            feed_u64(&mut second, value);
        }

        self.entries = self.entries.saturating_add(1);
        if kind == 1 {
            self.bytes = self.bytes.saturating_add(size);
        }
        // Commutative accumulation keeps the result independent of traversal
        // order, which is parallel and therefore nondeterministic.
        self.digest_a = self.digest_a.wrapping_add(first);
        self.digest_b = self.digest_b.wrapping_add(second);
    }

    /// Finish the accumulator.
    #[must_use]
    pub fn finish(&self) -> DirectoryFingerprint {
        DirectoryFingerprint {
            entries: self.entries,
            bytes: self.bytes,
            digest_a: format!("{:032x}", self.digest_a),
            digest_b: format!("{:032x}", self.digest_b),
        }
    }
}

/// Streaming fingerprint observer.
struct FingerprintCollector {
    root: PathBuf,
    state: Mutex<FingerprintAccumulator>,
}

impl FingerprintCollector {
    fn new(root: PathBuf) -> Self {
        Self {
            root,
            state: Mutex::new(FingerprintAccumulator::new()),
        }
    }

    fn finish(&self) -> DirectoryFingerprint {
        let state = match self.state.lock() {
            Ok(state) => state,
            Err(poisoned) => poisoned.into_inner(),
        };
        state.finish()
    }
}

impl EntryObserver for FingerprintCollector {
    fn observe(&self, entry: EntryMetadata<'_>) {
        let relative = entry.path.strip_prefix(&self.root).unwrap_or(entry.path);
        let identity = crate::platform::FileIdentity {
            device: entry.device,
            inode: entry.inode,
            modified_secs: entry.modified_secs,
            modified_nanos: entry.modified_nanos,
        };
        let mut state = match self.state.lock() {
            Ok(state) => state,
            Err(poisoned) => poisoned.into_inner(),
        };
        state.observe(relative, entry.kind, entry.size, &identity);
    }
}

fn feed_path(hasher: &mut u128, path: &Path) {
    let bytes = path.as_os_str().as_encoded_bytes();
    feed_u64(hasher, u64::try_from(bytes.len()).unwrap_or(u64::MAX));
    for byte in bytes {
        feed_byte(hasher, *byte);
    }
}

fn feed_u64(hasher: &mut u128, value: u64) {
    for byte in value.to_le_bytes() {
        feed_byte(hasher, byte);
    }
}

fn feed_byte(hasher: &mut u128, byte: u8) {
    *hasher ^= u128::from(byte);
    *hasher = hasher.wrapping_mul(FNV_PRIME);
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{DirectoryFingerprint, incomplete_reason, measure_directory};
    use crate::core::scan::{CancellationToken, NoopSink, ScanRequest, ScanSummary};
    use crate::platform;

    fn measure(path: &Path) -> DirectoryFingerprint {
        measure_directory(
            platform::current().as_ref(),
            path,
            &NoopSink,
            &CancellationToken::new(),
        )
        .expect("complete evidence")
        .fingerprint
    }

    fn write(path: &Path, bytes: &[u8]) {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).expect("dirs");
        }
        std::fs::write(path, bytes).expect("write");
    }

    #[test]
    fn identical_trees_have_identical_fingerprints() {
        let dir = tempfile::tempdir().expect("temp dir");
        write(&dir.path().join("a/one"), b"one");
        write(&dir.path().join("a/two"), b"two");
        write(&dir.path().join("b/three"), b"three");

        assert_eq!(measure(dir.path()), measure(dir.path()));
    }

    #[test]
    fn content_modification_changes_the_fingerprint() {
        let dir = tempfile::tempdir().expect("temp dir");
        let file = dir.path().join("a/nested/file");
        write(&file, b"original");
        let before = measure(dir.path());

        std::fs::write(&file, b"modified").expect("modify");
        assert_ne!(before, measure(dir.path()));
    }

    #[test]
    fn an_empty_tree_is_stable() {
        let dir = tempfile::tempdir().expect("temp dir");
        std::fs::create_dir(dir.path().join("empty")).expect("mkdir");
        let fingerprint = measure(dir.path());
        assert_eq!(fingerprint.entries, 1);
        assert_eq!(fingerprint.bytes, 0);
        assert_eq!(fingerprint, measure(dir.path()));
    }

    #[cfg(unix)]
    #[test]
    fn internal_symlinks_are_fingerprinted_not_rejected() {
        // npm's node_modules/.bin entries are relative symlinks inside the
        // tree; they move with it and must not make it unplannable.
        let dir = tempfile::tempdir().expect("temp dir");
        write(&dir.path().join("real/file"), b"x");
        std::os::unix::fs::symlink("../real/file", dir.path().join("bin/tool")).err();
        std::fs::create_dir_all(dir.path().join("bin")).expect("bin");
        std::os::unix::fs::symlink("../real/file", dir.path().join("bin/tool")).expect("symlink");
        let measured = measure_directory(
            platform::current().as_ref(),
            dir.path(),
            &NoopSink,
            &CancellationToken::new(),
        )
        .expect("internal symlinks are self-contained");
        assert_eq!(measured.fingerprint.entries, 4);
        assert_eq!(measured.fingerprint.bytes, 1, "link target size not added");
        // Re-pointing the link changes its metadata and the fingerprint.
        std::fs::remove_file(dir.path().join("bin/tool")).expect("rm");
        std::os::unix::fs::symlink("../real/other", dir.path().join("bin/tool")).expect("relink");
        let changed = measure(dir.path());
        assert_ne!(measured.fingerprint, changed);
    }

    #[cfg(unix)]
    #[test]
    fn absolute_symlinks_are_allowed_but_relative_escapes_are_not() {
        let dir = tempfile::tempdir().expect("temp dir");
        write(&dir.path().join("real/file"), b"x");
        std::os::unix::fs::symlink("/usr/bin/env", dir.path().join("absolute")).expect("symlink");
        let measured = measure_directory(
            platform::current().as_ref(),
            dir.path(),
            &NoopSink,
            &CancellationToken::new(),
        )
        .expect("absolute links keep their meaning when moved");
        assert_eq!(measured.fingerprint.entries, 3);

        std::os::unix::fs::symlink("../../outside", dir.path().join("real/escape"))
            .expect("symlink");
        let error = measure_directory(
            platform::current().as_ref(),
            dir.path(),
            &NoopSink,
            &CancellationToken::new(),
        )
        .expect_err("relative escape cannot be verified");
        assert!(
            error.contains("outside") || error.contains("self-contained"),
            "{error}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn unreadable_nested_content_makes_evidence_incomplete() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().expect("temp dir");
        let locked = dir.path().join("locked");
        write(&locked.join("file"), b"x");
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).expect("chmod");

        let result = measure_directory(
            platform::current().as_ref(),
            dir.path(),
            &NoopSink,
            &CancellationToken::new(),
        );
        let _restored = std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o755));

        // A privileged runner bypasses the mode bits; only assert when enforced.
        if std::fs::read_dir(&locked).is_err() {
            let error = result.expect_err("unreadable contents cannot be verified");
            assert!(error.contains("could not be read"), "{error}");
        }
    }

    #[test]
    fn incomplete_reasons_cover_each_failure_mode() {
        let dir = tempfile::tempdir().expect("temp dir");
        let request = ScanRequest::new(dir.path());
        let mut summary = ScanSummary::empty(&request);
        assert!(incomplete_reason(&summary).is_none());

        summary.cancelled = true;
        assert!(incomplete_reason(&summary).is_some());

        let mut summary = ScanSummary::empty(&request);
        summary.symlinks_skipped = 1;
        assert!(
            incomplete_reason(&summary).is_none(),
            "contained symlinks are accepted"
        );
        summary.symlinks_escaping = 1;
        assert!(incomplete_reason(&summary).is_some());

        let mut summary = ScanSummary::empty(&request);
        summary.depth_limited = 1;
        assert!(incomplete_reason(&summary).is_some());
    }
}
