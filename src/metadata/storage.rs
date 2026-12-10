//! Bounded, atomic metadata I/O.
//!
//! Every CleanForge-owned metadata file is written through [`write_atomic`]:
//!
//! 1. the payload is checked against its budget cap before any I/O;
//! 2. a uniquely named temporary file is created next to the target;
//! 3. the bytes are written and flushed to disk;
//! 4. the temporary file atomically replaces the target;
//! 5. on Unix the parent directory entry is flushed as well.
//!
//! A crash can leave a stray temporary file, never a partially written
//! target. Reads are capped with [`Read::take`] so a corrupted or
//! user-enlarged file cannot exhaust memory.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use super::MetadataError;

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Cross-process advisory lock for a metadata read-modify-write sequence.
///
/// The kernel releases the lock when the descriptor closes, so a crash cannot
/// leave a stale lock. The file is persistent and carries no state.
#[derive(Debug)]
pub struct MetadataLock {
    _file: File,
}

impl MetadataLock {
    /// Acquire the lock for `root`.
    ///
    /// # Errors
    ///
    /// Returns [`io::ErrorKind::WouldBlock`] when another process holds it.
    pub fn acquire(root: &Path) -> io::Result<Self> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            let mut builder = fs::DirBuilder::new();
            builder.recursive(true).mode(0o700);
            builder.create(root)?;
        }
        #[cfg(not(unix))]
        {
            fs::create_dir_all(root)?;
        }
        let path = root.join(".metadata.lock");
        let mut options = OpenOptions::new();
        options.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let file = options.open(&path)?;
        match file.try_lock() {
            Ok(()) => Ok(Self { _file: file }),
            Err(std::fs::TryLockError::WouldBlock) => Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "another CleanForge instance is updating metadata; retry",
            )),
            Err(std::fs::TryLockError::Error(error)) => Err(error),
        }
    }
}

/// Atomically replace `path` with `bytes`, refusing payloads above `cap`.
///
/// `label` names the file in budget errors and is not a path.
///
/// # Errors
///
/// Returns [`MetadataError::BudgetExceeded`] when the payload exceeds `cap`,
/// and [`MetadataError::Io`] when the temporary file, the replace, or the
/// parent-directory flush fails.
pub fn write_atomic(
    path: &Path,
    bytes: &[u8],
    cap: u64,
    label: &'static str,
) -> Result<(), MetadataError> {
    let actual = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    if actual > cap {
        return Err(MetadataError::BudgetExceeded {
            file: label,
            cap,
            actual,
        });
    }

    let parent = path.parent().ok_or_else(|| MetadataError::Io {
        path: path.to_path_buf(),
        source: io::Error::new(io::ErrorKind::InvalidInput, "path has no parent directory"),
    })?;
    fs::create_dir_all(parent).map_err(|source| MetadataError::Io {
        path: parent.to_path_buf(),
        source,
    })?;

    let file_name = path.file_name().map_or_else(
        || "metadata".to_owned(),
        |name| name.to_string_lossy().into_owned(),
    );
    let counter = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let temp = parent.join(format!(
        ".{file_name}.{}.{counter}.{}.tmp",
        std::process::id(),
        crate::time::now_unix_millis()
    ));

    let outcome = write_and_replace(&temp, path, bytes, parent);
    if outcome.is_err() {
        // Best effort: the temp file is ours and uniquely named.
        let _removed = fs::remove_file(&temp);
    }
    outcome.map_err(|source| MetadataError::Io {
        path: path.to_path_buf(),
        source,
    })
}

fn write_and_replace(temp: &Path, target: &Path, bytes: &[u8], parent: &Path) -> io::Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(temp)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);

    replace_file(temp, target)?;
    sync_directory(parent)
}

/// Read at most `cap` bytes from `path`.
///
/// Returns `Ok(None)` when the file does not exist. Returns
/// [`MetadataError::BudgetExceeded`] when the file is larger than `cap`
/// instead of reading the remainder.
///
/// # Errors
///
/// Returns [`MetadataError::Io`] for read failures and
/// [`MetadataError::BudgetExceeded`] when the file exceeds `cap`.
pub fn read_bounded(
    path: &Path,
    cap: u64,
    label: &'static str,
) -> Result<Option<Vec<u8>>, MetadataError> {
    // Never follow a symlink or open a special file (FIFO/device) planted at a
    // metadata path: the former could redirect evidence, the latter can block
    // forever. Metadata documents are always regular files.
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_file() => {}
        Ok(_) => {
            return Err(MetadataError::Io {
                path: path.to_path_buf(),
                source: io::Error::new(
                    io::ErrorKind::InvalidData,
                    "metadata path is not a regular file",
                ),
            });
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(source) => {
            return Err(MetadataError::Io {
                path: path.to_path_buf(),
                source,
            });
        }
    }
    let file = File::open(path).map_err(|source| MetadataError::Io {
        path: path.to_path_buf(),
        source,
    })?;

    let mut buffer = Vec::new();
    file.take(cap.saturating_add(1))
        .read_to_end(&mut buffer)
        .map_err(|source| MetadataError::Io {
            path: path.to_path_buf(),
            source,
        })?;

    let actual = u64::try_from(buffer.len()).unwrap_or(u64::MAX);
    if actual > cap {
        return Err(MetadataError::BudgetExceeded {
            file: label,
            cap,
            actual,
        });
    }
    Ok(Some(buffer))
}

#[cfg(unix)]
fn replace_file(source: &Path, target: &Path) -> io::Result<()> {
    fs::rename(source, target)
}

#[cfg(windows)]
#[allow(unsafe_code)]
fn replace_file(source: &Path, target: &Path) -> io::Result<()> {
    use std::os::windows::ffi::OsStrExt;

    use windows_sys::Win32::Storage::FileSystem::{
        MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW,
    };

    fn wide(path: &Path) -> Vec<u16> {
        path.as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    let source = wide(source);
    let target = wide(target);

    // SAFETY: both buffers are NUL-terminated UTF-16 allocations that outlive
    // the call, and MoveFileExW only reads them.
    let replaced = unsafe {
        MoveFileExW(
            source.as_ptr(),
            target.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    };

    if replaced == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

#[cfg(unix)]
fn sync_directory(directory: &Path) -> io::Result<()> {
    File::open(directory)?.sync_all()
}

#[cfg(windows)]
#[allow(clippy::unnecessary_wraps)] // Must match the Unix signature used by the caller.
fn sync_directory(_directory: &Path) -> io::Result<()> {
    // Directory handles are not openable through std on Windows. The replace
    // above uses MOVEFILE_WRITE_THROUGH, which flushes the rename before
    // returning, so there is nothing left to sync here.
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::{read_bounded, write_atomic};
    use crate::metadata::MetadataError;

    #[test]
    fn metadata_lock_is_exclusive_and_released() {
        let dir = tempfile::tempdir().expect("temp dir");
        let lock = super::MetadataLock::acquire(dir.path()).expect("first lock");
        assert!(super::MetadataLock::acquire(dir.path()).is_err());
        drop(lock);
        super::MetadataLock::acquire(dir.path()).expect("after release");
    }

    #[test]
    fn writes_and_reads_back() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("state.json");

        write_atomic(&path, b"{\"ok\":true}", 1024, "state.json").expect("write should succeed");
        let read = read_bounded(&path, 1024, "state.json")
            .expect("read should succeed")
            .expect("file should exist");

        assert_eq!(read, b"{\"ok\":true}");
    }

    #[test]
    fn replaces_existing_content() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("config.toml");

        write_atomic(&path, b"first", 1024, "config.toml").expect("first write");
        write_atomic(&path, b"second", 1024, "config.toml").expect("second write");

        assert_eq!(fs::read(&path).expect("read"), b"second");
    }

    #[cfg(unix)]
    #[test]
    fn metadata_files_are_owner_only() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("state.json");
        write_atomic(&path, b"{}", 1024, "state.json").expect("write");
        let mode = fs::metadata(&path).expect("metadata").permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    #[test]
    fn creates_missing_parent_directories() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("quarantine").join("manifest.json");

        write_atomic(&path, b"{}", 1024, "quarantine/manifest.json").expect("write");
        assert!(path.exists());
    }

    #[test]
    fn refuses_payloads_over_the_cap_before_io() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("state.json");

        let error = write_atomic(&path, &[b'x'; 17], 16, "state.json")
            .expect_err("payload must be refused");
        assert!(matches!(
            error,
            MetadataError::BudgetExceeded {
                file: "state.json",
                cap: 16,
                actual: 17
            }
        ));
        assert!(!path.exists());
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_metadata_is_rejected_without_following() {
        let dir = tempfile::tempdir().expect("temp dir");
        let real = dir.path().join("real");
        fs::write(&real, b"{}").expect("write");
        let link = dir.path().join("state.json");
        std::os::unix::fs::symlink(&real, &link).expect("symlink");

        let error = read_bounded(&link, 1024, "state.json").expect_err("must reject");
        assert!(matches!(error, MetadataError::Io { .. }));
    }

    #[test]
    fn missing_file_reads_as_absent() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("history.jsonl");
        assert!(
            read_bounded(&path, 1024, "history.jsonl")
                .expect("read should succeed")
                .is_none()
        );
    }

    #[test]
    fn oversized_file_is_rejected_without_full_read() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("history.jsonl");
        fs::write(&path, [b'x'; 64]).expect("seed file");

        let error = read_bounded(&path, 16, "history.jsonl").expect_err("must be rejected");
        assert!(matches!(
            error,
            MetadataError::BudgetExceeded {
                file: "history.jsonl",
                cap: 16,
                actual: 17
            }
        ));
    }
}
