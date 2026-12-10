//! Windows stub for the P3 descriptor-relative primitives.
//!
//! Cleanup is Linux-only in this milestone. The types exist so the crate builds
//! on Windows and the cleanup commands report an explicit unsupported error
//! instead of using weaker path semantics.

use std::ffi::{OsStr, OsString};
use std::io;
use std::path::Path;

/// Directory descriptor placeholder.
#[derive(Debug)]
pub struct DirFd;

impl DirFd {
    /// Not supported on Windows.
    ///
    /// # Errors
    ///
    /// Always returns `Unsupported`.
    pub fn open_root(_path: &Path) -> io::Result<Self> {
        Err(unsupported())
    }

    /// Not supported on Windows.
    ///
    /// # Errors
    ///
    /// Always returns `Unsupported`.
    pub fn open_beneath(_root: &Self, _relative: &Path) -> io::Result<Self> {
        Err(unsupported())
    }

    /// Not supported on Windows.
    ///
    /// # Errors
    ///
    /// Always returns `Unsupported`.
    pub fn stat(&self, _name: &OsStr) -> io::Result<FileStat> {
        Err(unsupported())
    }

    /// Not supported on Windows.
    ///
    /// # Errors
    ///
    /// Always returns `Unsupported`.
    pub fn stat_optional(&self, _name: &OsStr) -> io::Result<Option<FileStat>> {
        Err(unsupported())
    }

    /// Not supported on Windows.
    ///
    /// # Errors
    ///
    /// Always returns `Unsupported`.
    pub fn fstat(&self) -> io::Result<FileStat> {
        Err(unsupported())
    }

    /// Not supported on Windows.
    ///
    /// # Errors
    ///
    /// Always returns `Unsupported`.
    pub fn create_dir(&self, _name: &OsStr) -> io::Result<()> {
        Err(unsupported())
    }

    /// Not supported on Windows.
    ///
    /// # Errors
    ///
    /// Always returns `Unsupported`.
    pub fn remove_empty_dir(&self, _name: &OsStr) -> io::Result<()> {
        Err(unsupported())
    }

    /// Not supported on Windows.
    ///
    /// # Errors
    ///
    /// Always returns `Unsupported`.
    pub fn rename_into(&self, _from: &OsStr, _destination: &Self, _to: &OsStr) -> io::Result<()> {
        Err(unsupported())
    }

    /// Not supported on Windows.
    ///
    /// # Errors
    ///
    /// Always returns `Unsupported`.
    pub fn sync(&self) -> io::Result<()> {
        Err(unsupported())
    }
}

/// Metadata placeholder.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileStat {
    /// Device id.
    pub device: u64,
    /// Inode number.
    pub inode: u64,
    /// Raw mode bits.
    pub mode: u32,
    /// Size in bytes.
    pub size: u64,
    /// Allocated bytes; Windows has no std API for this.
    pub allocated_size: Option<u64>,
    /// Modification time, seconds.
    pub modified_secs: i64,
    /// Modification time, nanoseconds.
    pub modified_nanos: i64,
}

impl FileStat {
    /// Whether this is a regular file.
    #[must_use]
    pub fn is_file(&self) -> bool {
        false
    }

    /// Whether this is a directory.
    #[must_use]
    pub fn is_dir(&self) -> bool {
        false
    }

    /// Whether this is a symlink.
    #[must_use]
    pub fn is_symlink(&self) -> bool {
        false
    }
}

/// Unused on Windows; kept for signature parity.
pub type PathBufPart = crate::platform::PathBufPart;

/// Unused on Windows; kept for signature parity.
///
/// # Errors
///
/// Always returns `Unsupported`.
pub fn split_beneath(_root: &Path, _path: &Path) -> io::Result<(PathBufPart, OsString)> {
    Err(unsupported())
}

fn unsupported() -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        "quarantine is not supported on this platform",
    )
}
