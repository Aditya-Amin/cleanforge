//! Single-writer lock for quarantine mutations.
//!
//! The manifest is rewritten as a whole file. Two CleanForge instances
//! mutating it at once could lose a record and leave an untracked payload, so
//! every mutating command takes this lock first.
//!
//! The lock is an operating-system advisory lock on a persistent file, held
//! for the lifetime of [`QuarantineLock`]. The kernel releases it when the
//! process exits or the descriptor closes, so a crashed process can never
//! leave a lock that another instance must guess about or steal. The lock file
//! itself remains in place; it contains no state and is not a signal that the
//! lock is held.

use std::fs::{File, OpenOptions};

use super::{QuarantineError, QuarantineLayout};

/// Held for the duration of a mutating quarantine operation.
#[derive(Debug)]
pub struct QuarantineLock {
    _file: File,
}

impl QuarantineLock {
    /// Acquire the lock.
    ///
    /// # Errors
    ///
    /// Returns [`QuarantineError::Unsupported`] when another live instance
    /// holds the lock, and I/O errors when it cannot be opened or locked.
    pub fn acquire(layout: &QuarantineLayout) -> Result<Self, QuarantineError> {
        for directory in [
            layout.data_root.clone(),
            layout.data_root.join("quarantine"),
        ] {
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                let mut builder = std::fs::DirBuilder::new();
                builder.recursive(true).mode(0o700);
                builder
                    .create(&directory)
                    .map_err(|source| QuarantineError::io(&directory, source))?;
            }
            #[cfg(not(unix))]
            {
                std::fs::create_dir_all(&directory)
                    .map_err(|source| QuarantineError::io(&directory, source))?;
            }
        }
        let path = layout.data_root.join("quarantine").join(".lock");

        let mut options = OpenOptions::new();
        options.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let file = options
            .open(&path)
            .map_err(|source| QuarantineError::io(&path, source))?;

        match file.try_lock() {
            Ok(()) => Ok(Self { _file: file }),
            Err(std::fs::TryLockError::WouldBlock) => Err(QuarantineError::Unsupported(
                "another CleanForge instance is modifying quarantine; close it and retry"
                    .to_owned(),
            )),
            Err(std::fs::TryLockError::Error(source)) => Err(QuarantineError::io(&path, source)),
        }
    }
}

#[cfg(test)]
mod tests {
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
        assert!(
            QuarantineLock::acquire(&layout).is_err(),
            "second must fail"
        );
        drop(lock);
        QuarantineLock::acquire(&layout).expect("after release");
    }

    #[test]
    fn an_existing_lock_file_does_not_block_a_new_process() {
        let (_dir, layout) = layout();
        let path = layout.data_root.join("quarantine").join(".lock");
        std::fs::write(&path, b"999999").expect("seed lock file");

        // The file is not the lock; the OS lock is. A stray file from a dead
        // process must not block forever.
        QuarantineLock::acquire(&layout).expect("stray file is not a held lock");
    }
}
