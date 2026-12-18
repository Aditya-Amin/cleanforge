//! Single-writer lock for quarantine mutations.
//!
//! The manifest is rewritten as a whole file. Two CleanForge instances
//! mutating it at once could lose a record and leave an untracked payload, so
//! every mutating command takes this lock first.
//!
//! The lock is an operating-system advisory lock on a persistent private
//! regular file, held for the lifetime of [`QuarantineLock`]. The kernel
//! releases it when the process exits or the descriptor closes, so a crashed
//! process does not require PID/age-based lock stealing. The lock file itself
//! contains no state and is not a signal that the lock is held.
//!
//! Ownership/mode/no-follow checks protect metadata coordination from
//! accidental or less-privileged tampering. A malicious process running with
//! the same OS account can still unlink/replace files and is outside what an
//! unkeyed local lock or fingerprint can authenticate; see
//! `docs/P26.2_SECURITY.md`.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::path::PathBuf;

use std::fs::File;

use super::metadata_guard;
use super::{QuarantineError, QuarantineLayout};

thread_local! {
    /// Per-thread nesting of the OS lock. The OS lock is still exclusive
    /// across threads/processes; this only lets a locked controller call a
    /// manager entry point that also acquires the mutation guard. A second
    /// thread or process always opens its own descriptor and gets BUSY.
    static HELD: RefCell<BTreeMap<PathBuf, usize>> = const { RefCell::new(BTreeMap::new()) };
}

#[cfg(test)]
#[derive(Default)]
struct TestGateState {
    readers: usize,
    writer: bool,
}

#[cfg(test)]
struct TestForkGate {
    state: std::sync::Mutex<TestGateState>,
    changed: std::sync::Condvar,
}

#[cfg(test)]
#[allow(clippy::field_reassign_with_default)] // explicit field name in static init
static TEST_FORK_GATE: std::sync::OnceLock<TestForkGate> = std::sync::OnceLock::new();

#[cfg(test)]
fn fork_gate() -> &'static TestForkGate {
    TEST_FORK_GATE.get_or_init(|| TestForkGate {
        state: std::sync::Mutex::new(TestGateState::default()),
        changed: std::sync::Condvar::new(),
    })
}

#[cfg(test)]
pub(crate) struct TestReadGuard {
    gate: &'static TestForkGate,
}

#[cfg(test)]
impl Drop for TestReadGuard {
    fn drop(&mut self) {
        let mut state = self
            .gate
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.readers = state.readers.saturating_sub(1);
        self.gate.changed.notify_all();
    }
}

/// Test-only write gate held around `Command::spawn`: waits for all current
/// lock holders to finish and blocks new acquisitions until the child has
/// exec'd, preventing brief fork-window inheritance of another test's flock
/// descriptor. Separate from production lock acquisition semantics.
#[cfg(test)]
pub(crate) struct TestSpawnGuard {
    gate: &'static TestForkGate,
}

#[cfg(test)]
impl Drop for TestSpawnGuard {
    fn drop(&mut self) {
        let mut state = self
            .gate
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.writer = false;
        self.gate.changed.notify_all();
    }
}

#[cfg(test)]
fn test_lock_read_guard() -> TestReadGuard {
    let gate = fork_gate();
    let mut state = gate
        .state
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    while state.writer {
        state = gate
            .changed
            .wait(state)
            .unwrap_or_else(std::sync::PoisonError::into_inner);
    }
    state.readers = state.readers.saturating_add(1);
    TestReadGuard { gate }
}

#[cfg(test)]
pub(crate) fn test_spawn_guard() -> TestSpawnGuard {
    let gate = fork_gate();
    let mut state = gate
        .state
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    while state.writer || state.readers > 0 {
        state = gate
            .changed
            .wait(state)
            .unwrap_or_else(std::sync::PoisonError::into_inner);
    }
    state.writer = true;
    TestSpawnGuard { gate }
}

/// Held for the duration of a mutating quarantine operation.
pub struct QuarantineLock {
    file: Option<File>,
    key: PathBuf,
    #[cfg(unix)]
    identity: Option<(u64, u64)>,
    #[cfg(test)]
    _test_lock_gate: Option<TestReadGuard>,
}

#[allow(clippy::missing_fields_in_debug)] // test gate/file descriptor details intentionally omitted
impl std::fmt::Debug for QuarantineLock {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("QuarantineLock")
            .field("key", &self.key)
            .finish()
    }
}

impl QuarantineLock {
    /// Acquire the exclusive OS mutation lock for `layout`.
    ///
    /// # Errors
    ///
    /// Returns [`QuarantineError::Busy`] when another process or session
    /// holds the lock, and [`QuarantineError::LockError`] when the lock
    /// descriptor cannot be created, opened, validated or locked.
    pub fn acquire(layout: &QuarantineLayout) -> Result<Self, QuarantineError> {
        let path = layout.data_root.join("quarantine").join(".lock");
        if let Some(existing) = HELD.with(|held| held.borrow_mut().get_mut(&path).copied()) {
            HELD.with(|held| {
                held.borrow_mut()
                    .insert(path.clone(), existing.saturating_add(1));
            });
            return Ok(Self {
                file: None,
                key: path,
                #[cfg(unix)]
                identity: None,
                #[cfg(test)]
                _test_lock_gate: None,
            });
        }

        #[cfg(test)]
        let test_lock_gate = Some(test_lock_read_guard());
        ensure_metadata_directory(layout, &layout.data_root)?;
        ensure_metadata_directory(layout, &layout.data_root.join("quarantine"))?;

        let file = metadata_guard::open_lock_file_nofollow(&path).map_err(|source| {
            QuarantineError::LockError(format!(
                "cannot open mutation lock {} without following links: {source}; no data was changed",
                path.display()
            ))
        })?;
        let opened = file.metadata().map_err(|source| {
            QuarantineError::LockError(format!(
                "cannot inspect mutation lock {}: {source}; no data was changed",
                path.display()
            ))
        })?;
        metadata_guard::validate_private_regular_file(
            &opened,
            metadata_guard::expected_owner_uid(),
        )
        .map_err(|reason| {
            QuarantineError::LockError(format!(
                "mutation lock {} metadata refused: {reason}; no data was changed",
                path.display()
            ))
        })?;
        let path_metadata = std::fs::symlink_metadata(&path).map_err(|source| {
            QuarantineError::LockError(format!(
                "mutation lock {} cannot be inspected by path: {source}; no data was changed",
                path.display()
            ))
        })?;
        metadata_guard::validate_private_regular_file(
            &path_metadata,
            metadata_guard::expected_owner_uid(),
        )
        .map_err(|reason| {
            QuarantineError::LockError(format!(
                "mutation lock {} path metadata refused: {reason}; no data was changed",
                path.display()
            ))
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if opened.dev() != path_metadata.dev() || opened.ino() != path_metadata.ino() {
                return Err(QuarantineError::LockError(format!(
                    "mutation lock {} changed during acquisition; no data was changed",
                    path.display()
                )));
            }
        }

        match file.try_lock() {
            Ok(()) => {
                let lock = Self {
                    file: Some(file),
                    key: path,
                    #[cfg(unix)]
                    identity: {
                        #[cfg(unix)]
                        {
                            use std::os::unix::fs::MetadataExt;
                            Some((opened.dev(), opened.ino()))
                        }
                    },
                    #[cfg(test)]
                    _test_lock_gate: test_lock_gate,
                };
                lock.verify_path_identity()?;
                HELD.with(|held| {
                    held.borrow_mut().insert(lock.key.clone(), 1);
                });
                Ok(lock)
            }
            Err(std::fs::TryLockError::WouldBlock) => Err(QuarantineError::Busy(format!(
                "another CleanForge instance is modifying quarantine ({}); the requested action was not executed and no data was changed by this request; inspect current state or retry after the other session finishes",
                path.display()
            ))),
            Err(std::fs::TryLockError::Error(source)) => Err(QuarantineError::LockError(format!(
                "cannot lock {}: {source}; no data was changed",
                path.display()
            ))),
        }
    }

    /// Verify the held descriptor still names the private lock file at the
    /// expected path. Detects replacement/removal of `.lock` after acquisition.
    ///
    /// # Errors
    ///
    /// Returns [`QuarantineError::LockError`] when the lock file was removed,
    /// replaced, made into a symlink, or its ownership/mode changed.
    pub fn verify_path_identity(&self) -> Result<(), QuarantineError> {
        let Some(file) = &self.file else {
            return Ok(());
        };
        let opened = file.metadata().map_err(|source| {
            QuarantineError::LockError(format!(
                "held mutation lock descriptor cannot be inspected: {source}"
            ))
        })?;
        metadata_guard::validate_private_regular_file(
            &opened,
            metadata_guard::expected_owner_uid(),
        )
        .map_err(|reason| {
            QuarantineError::LockError(format!(
                "held mutation lock descriptor metadata refused: {reason}"
            ))
        })?;
        let path_metadata = std::fs::symlink_metadata(&self.key).map_err(|source| {
            QuarantineError::LockError(format!(
                "mutation lock {} is no longer inspectable: {source}; no data was changed",
                self.key.display()
            ))
        })?;
        metadata_guard::validate_private_regular_file(
            &path_metadata,
            metadata_guard::expected_owner_uid(),
        )
        .map_err(|reason| {
            QuarantineError::LockError(format!(
                "mutation lock {} path metadata refused: {reason}; no data was changed",
                self.key.display()
            ))
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let Some((dev, ino)) = self.identity else {
                return Err(QuarantineError::LockError(
                    "held mutation lock identity is unavailable".to_owned(),
                ));
            };
            if opened.dev() != dev
                || opened.ino() != ino
                || path_metadata.dev() != dev
                || path_metadata.ino() != ino
            {
                return Err(QuarantineError::LockError(format!(
                    "mutation lock {} was replaced or removed while held; no data was changed",
                    self.key.display()
                )));
            }
        }
        Ok(())
    }
}

fn ensure_metadata_directory(
    layout: &QuarantineLayout,
    directory: &std::path::Path,
) -> Result<(), QuarantineError> {
    let _ = layout;
    match std::fs::symlink_metadata(directory) {
        Ok(metadata) => {
            if metadata_guard::is_reparse_or_symlink(&metadata) || !metadata.is_dir() {
                return Err(QuarantineError::LockError(format!(
                    "quarantine metadata directory {} is a symlink or not a directory; no data was changed",
                    directory.display()
                )));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                if let Some(expected) = metadata_guard::expected_owner_uid()
                    && metadata.uid() != expected
                {
                    return Err(QuarantineError::LockError(format!(
                        "quarantine metadata directory {} is owned by uid {}, expected {expected}; no data was changed",
                        directory.display(),
                        metadata.uid()
                    )));
                }
            }
            Ok(())
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                let mut builder = std::fs::DirBuilder::new();
                builder.recursive(true).mode(0o700);
                builder.create(directory).map_err(|source| {
                    QuarantineError::LockError(format!(
                        "cannot create quarantine directory {}: {source}; no data was changed",
                        directory.display()
                    ))
                })?;
            }
            #[cfg(not(unix))]
            {
                std::fs::create_dir_all(directory).map_err(|source| {
                    QuarantineError::LockError(format!(
                        "cannot create quarantine directory {}: {source}; no data was changed",
                        directory.display()
                    ))
                })?;
            }
            Ok(())
        }
        Err(source) => Err(QuarantineError::LockError(format!(
            "cannot inspect quarantine metadata directory {}: {source}; no data was changed",
            directory.display()
        ))),
    }
}

impl Drop for QuarantineLock {
    fn drop(&mut self) {
        HELD.with(|held| {
            let mut map = held.borrow_mut();
            if let Some(depth) = map.get_mut(&self.key) {
                if *depth <= 1 {
                    map.remove(&self.key);
                } else {
                    *depth -= 1;
                }
            }
        });
        // The File field drops after this method and releases the OS lock
        // when the outermost guard ends.
    }
}

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;

    use super::QuarantineLock;
    use crate::quarantine::QuarantineLayout;

    fn layout() -> (tempfile::TempDir, QuarantineLayout) {
        let dir = tempfile::tempdir().expect("temp dir");
        let layout = QuarantineLayout::new(dir.path().join("data"));
        std::fs::create_dir_all(layout.payload_root.parent().expect("parent")).expect("dirs");
        (dir, layout)
    }

    #[test]
    fn lock_is_exclusive_and_released_on_drop() {
        let (_dir, layout) = layout();
        let lock = QuarantineLock::acquire(&layout).expect("first lock");
        let other_layout = layout.clone();
        let other = std::thread::spawn(move || QuarantineLock::acquire(&other_layout));
        let error = other
            .join()
            .expect("join")
            .expect_err("second thread must get BUSY");
        assert!(
            matches!(error, crate::quarantine::QuarantineError::Busy(_)),
            "{error:?}"
        );
        assert!(error.to_string().starts_with("BUSY:"), "{error}");
        drop(lock);
        QuarantineLock::acquire(&layout).expect("after release");
    }

    #[test]
    fn same_thread_nested_guard_is_reentrant_but_other_thread_is_busy() {
        let (_dir, layout) = layout();
        let outer = QuarantineLock::acquire(&layout).expect("outer");
        let _inner = QuarantineLock::acquire(&layout).expect("nested same thread");
        let other_layout = layout.clone();
        let err = std::thread::spawn(move || QuarantineLock::acquire(&other_layout))
            .join()
            .expect("join")
            .expect_err("other thread busy");
        assert!(
            matches!(err, crate::quarantine::QuarantineError::Busy(_)),
            "{err:?}"
        );
        drop(outer);
    }

    #[test]
    fn an_existing_private_lock_file_does_not_block_a_new_process() {
        let (_dir, layout) = layout();
        let path = layout.data_root.join("quarantine").join(".lock");
        {
            use std::io::Write as _;
            let mut options = std::fs::OpenOptions::new();
            options.write(true).create(true).truncate(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            let mut file = options.open(&path).expect("seed lock file");
            file.write_all(b"999999").expect("write seed");
        }
        QuarantineLock::acquire(&layout).expect("stray private file is not a held lock");
    }

    #[cfg(unix)]
    #[test]
    fn symlink_and_permissive_lock_files_fail_closed() {
        let (_dir, layout) = layout();
        let quarantine = layout.data_root.join("quarantine");
        let path = quarantine.join(".lock");
        let target = layout.data_root.join("target");
        std::fs::write(&target, b"x").expect("target");
        std::os::unix::fs::symlink(&target, &path).expect("symlink");
        let error = QuarantineLock::acquire(&layout).expect_err("symlink lock refused");
        assert!(matches!(
            error,
            crate::quarantine::QuarantineError::LockError(_)
        ));
        std::fs::remove_file(&path).expect("remove symlink");
        std::fs::write(&path, b"x").expect("write");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).expect("chmod");
        let error = QuarantineLock::acquire(&layout).expect_err("permissive lock refused");
        assert!(matches!(
            error,
            crate::quarantine::QuarantineError::LockError(_)
        ));
    }

    #[cfg(unix)]
    #[test]
    fn replacing_lock_path_while_held_is_detected() {
        let (_dir, layout) = layout();
        let lock = QuarantineLock::acquire(&layout).expect("hold lock");
        lock.verify_path_identity().expect("initial identity");
        let path = layout.data_root.join("quarantine").join(".lock");
        std::fs::remove_file(&path).expect("unlink held lock path");
        {
            use std::os::unix::fs::OpenOptionsExt;
            let mut options = std::fs::OpenOptions::new();
            options.write(true).create(true).truncate(false).mode(0o600);
            options.open(&path).expect("replacement lock");
        }
        // The held guard still references the old descriptor; verification
        // must report the path replacement instead of silently accepting it.
        let error = lock
            .verify_path_identity()
            .expect_err("replacement detected");
        assert!(matches!(
            error,
            crate::quarantine::QuarantineError::LockError(_)
        ));
    }
}
