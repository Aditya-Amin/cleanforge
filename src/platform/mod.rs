//! Platform abstraction.
//!
//! Platform behaviour must stay inside `platform/linux` or `platform/windows`;
//! no other module may branch on the operating system. The trait is the single
//! boundary between the shared scanner and OS-specific filesystem semantics.

use std::fmt;
use std::path::PathBuf;

#[cfg(target_os = "linux")]
pub mod linux;
#[cfg(target_os = "windows")]
pub mod windows;

#[cfg(target_os = "linux")]
pub use linux::anchored;
#[cfg(target_os = "windows")]
pub use windows::anchored;

/// Parent path relative to an approved root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathBufPart(pub std::path::PathBuf);

/// Split an approved absolute path into `(parent relative to root, final name)`.
///
/// # Errors
///
/// Returns `InvalidInput` when the path is not strictly beneath the root.
pub fn split_beneath(
    root: &std::path::Path,
    path: &std::path::Path,
) -> std::io::Result<(PathBufPart, std::ffi::OsString)> {
    if path == root {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "the approved root itself cannot be a target",
        ));
    }
    let relative = path.strip_prefix(root).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "target is not beneath the approved root",
        )
    })?;
    let name = relative.file_name().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "target has no final component",
        )
    })?;
    let parent = relative
        .parent()
        .unwrap_or_else(|| std::path::Path::new(""));
    Ok((PathBufPart(parent.to_path_buf()), name.to_os_string()))
}

/// Operating-system family CleanForge supports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PlatformKind {
    /// Linux (and compatible distributions).
    Linux,
    /// Windows 10/11, 64-bit.
    Windows,
}

impl PlatformKind {
    /// Stable lowercase identifier used in JSON output and logs.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Linux => "linux",
            Self::Windows => "windows",
        }
    }
}

impl fmt::Display for PlatformKind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Failures when resolving platform-specific locations or volumes.
#[derive(Debug, thiserror::Error)]
pub enum PlatformError {
    /// A required environment variable was not set.
    #[error("required environment variable {0} is not set")]
    MissingEnv(&'static str),
    /// The host reports a path base that is not absolute.
    #[error("platform path base is not absolute: {0}")]
    NotAbsolute(PathBuf),
    /// A platform data source could not be read.
    #[error("cannot read {path}: {source}")]
    Io {
        /// Path that could not be read.
        path: PathBuf,
        /// Underlying operating-system error.
        #[source]
        source: std::io::Error,
    },
}

/// One mounted filesystem or Windows volume, as reported by the OS.
///
/// `used_bytes` is derived as `total_bytes - free_bytes`. `free_bytes` is what
/// the filesystem reports as unallocated; `available_bytes` is what the current
/// user may actually allocate, which on Unix can be smaller because of reserved
/// blocks. Both are kept distinct so reports never overstate free space.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VolumeInfo {
    /// Mount point (Linux) or drive root such as `C:\` (Windows).
    pub root: PathBuf,
    /// Device or volume label when the platform exposes one.
    pub name: Option<String>,
    /// Filesystem type, for example `ext4` or `NTFS`.
    pub fs_type: Option<String>,
    /// Total capacity in bytes.
    pub total_bytes: u64,
    /// Unallocated bytes reported by the filesystem.
    pub free_bytes: u64,
    /// Bytes the current user may allocate.
    pub available_bytes: u64,
    /// Used bytes (`total_bytes - free_bytes`).
    pub used_bytes: u64,
    /// Whether the volume is mounted read-only.
    pub read_only: bool,
    /// Whether the volume is removable, where the platform reports it.
    pub removable: Option<bool>,
}

impl VolumeInfo {
    /// Percentage of capacity in use, as an integer to avoid floating point.
    #[must_use]
    pub fn used_percent(&self) -> u32 {
        if self.total_bytes == 0 {
            return 0;
        }
        // Both operands are bounded below 2^64; the product fits in u128.
        let percent = u128::from(self.used_bytes) * 100 / u128::from(self.total_bytes);
        u32::try_from(percent.min(100)).unwrap_or(100)
    }
}

/// Read-only description of the host plus access to platform locations.
///
/// Implementations must be cheap to construct and free of side effects:
/// creating directories is the metadata layer's responsibility.
pub trait Platform: Send + Sync + fmt::Debug {
    /// Which supported platform this is.
    fn kind(&self) -> PlatformKind;

    /// Per-user application data directory, without trailing separator.
    ///
    /// The directory is not guaranteed to exist.
    ///
    /// # Errors
    ///
    /// Returns [`PlatformError`] when the environment does not describe a
    /// usable absolute location.
    fn data_root(&self) -> Result<PathBuf, PlatformError>;

    /// The user's home directory, used as the default scan scope.
    ///
    /// # Errors
    ///
    /// Returns [`PlatformError`] when the environment does not describe a
    /// usable absolute location.
    fn home_dir(&self) -> Result<PathBuf, PlatformError>;

    /// The user's cache root (XDG cache home on Linux, `%LOCALAPPDATA%` on
    /// Windows).
    ///
    /// # Errors
    ///
    /// Returns [`PlatformError`] when no usable absolute location exists.
    fn cache_dir(&self) -> Result<PathBuf, PlatformError>;

    /// Existing temporary directories relevant to the current user.
    ///
    /// System-wide and user-specific locations are both returned when they
    /// exist. Implementations must not invent paths that do not exist.
    ///
    /// # Errors
    ///
    /// Returns [`PlatformError`] when no temporary location can be resolved.
    fn temp_directories(&self) -> Result<Vec<PathBuf>, PlatformError>;

    /// Enumerate mounted filesystems or volumes with their capacity.
    ///
    /// Entries that cannot be inspected (permissions, unreadable media) are
    /// skipped rather than failing the whole enumeration, because a single
    /// broken mount must not hide the others.
    ///
    /// # Errors
    ///
    /// Returns [`PlatformError`] only when the volume list itself cannot be
    /// obtained.
    fn volumes(&self) -> Result<Vec<VolumeInfo>, PlatformError>;

    /// Whether two directory metadata records live on the same filesystem.
    ///
    /// Used to stop traversal from crossing a mount boundary.
    fn same_filesystem(&self, left: &std::fs::Metadata, right: &std::fs::Metadata) -> bool;

    /// Whether an entry is a reparse point/junction that must not be followed.
    fn is_reparse_point(&self, _metadata: &std::fs::Metadata) -> bool {
        false
    }

    /// Kernel mount id for a path, when the platform exposes one.
    ///
    /// Unlike `st_dev`, a mount id distinguishes bind mounts that share the
    /// same device. Returning `None` falls back to the device comparison.
    fn mount_id(&self, _path: &std::path::Path) -> Option<u64> {
        None
    }

    /// File birth time `(seconds, nanoseconds)` for a path, when the
    /// platform and filesystem report one reliably.
    ///
    /// This is optional defense-in-depth metadata. `None` means unsupported
    /// or unavailable and must not be treated as a failed identity check.
    fn birth_time(&self, _path: &std::path::Path) -> Option<(i64, i64)> {
        None
    }

    /// Soft limit on open file descriptors, when the platform exposes one.
    fn fd_limit(&self) -> Option<u64> {
        None
    }

    /// Bytes available to the current user on the filesystem containing `path`.
    ///
    /// This must query the target path directly; it must not enumerate every
    /// mount, because a stale network mount could otherwise block it.
    fn available_bytes(&self, _path: &std::path::Path) -> Option<u64> {
        None
    }

    /// Allocated size in bytes when the platform exposes it.
    fn allocated_size(&self, metadata: &std::fs::Metadata) -> Option<u64>;

    /// Number of hard links to a regular file.
    ///
    /// Platforms that cannot report it return `1`, which disables hard-link
    /// deduplication rather than guessing. Linux reports `st_nlink`.
    fn hard_link_count(&self, _metadata: &std::fs::Metadata) -> u64 {
        1
    }

    /// Operating-system name as reported by the build target.
    fn os_name(&self) -> &'static str {
        std::env::consts::OS
    }

    /// CPU architecture as reported by the build target.
    fn arch(&self) -> &'static str {
        std::env::consts::ARCH
    }
}

/// Stable filesystem identity used by planning and execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileIdentity {
    /// Device id.
    pub device: u64,
    /// Inode or file index.
    pub inode: u64,
    /// Modification time, seconds part.
    pub modified_secs: i64,
    /// Modification time, nanoseconds part.
    pub modified_nanos: i64,
}

/// Read the stable identity of a file or directory.
///
/// Returns `None` on platforms where P3 has no verified identity primitive.
/// Planning and execution then refuse the operation instead of guessing.
#[cfg(target_os = "linux")]
#[must_use]
pub fn file_identity(metadata: &std::fs::Metadata) -> Option<FileIdentity> {
    use std::os::unix::fs::MetadataExt;
    Some(FileIdentity {
        device: metadata.dev(),
        inode: metadata.ino(),
        modified_secs: metadata.mtime(),
        modified_nanos: metadata.mtime_nsec(),
    })
}

/// Read the stable identity of a file or directory.
#[cfg(target_os = "windows")]
#[must_use]
pub fn file_identity(_metadata: &std::fs::Metadata) -> Option<FileIdentity> {
    // P3 is Linux-only. Cleansing operations stay disabled rather than using a
    // weaker identity check.
    None
}

/// Whether two metadata records are on the same filesystem.
///
/// `None` means the platform cannot establish it, which callers must treat as
/// unsafe.
#[cfg(target_os = "linux")]
#[must_use]
pub fn same_device(left: &std::fs::Metadata, right: &std::fs::Metadata) -> Option<bool> {
    use std::os::unix::fs::MetadataExt;
    Some(left.dev() == right.dev())
}

/// Whether two metadata records are on the same filesystem.
#[cfg(target_os = "windows")]
#[must_use]
pub fn same_device(_left: &std::fs::Metadata, _right: &std::fs::Metadata) -> Option<bool> {
    None
}

/// Verify that no parent component between `root` and `path` is a symlink.
///
/// # Errors
///
/// Returns an error on platforms without the primitive, and an I/O error when a
/// component is missing, not a directory, or a symlink.
#[cfg(target_os = "linux")]
pub fn validate_parent_chain(
    root: &std::path::Path,
    path: &std::path::Path,
) -> std::io::Result<std::path::PathBuf> {
    linux::rename::validate_parent_chain(root, path)
}

/// Verify that no parent component between `root` and `path` is a symlink.
///
/// # Errors
///
/// Always returns [`std::io::ErrorKind::Unsupported`]; P3 is Linux-only.
#[cfg(target_os = "windows")]
pub fn validate_parent_chain(
    _root: &std::path::Path,
    _path: &std::path::Path,
) -> std::io::Result<std::path::PathBuf> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "quarantine is not supported on this platform",
    ))
}

/// Atomic rename that never overwrites the destination.
///
/// # Errors
///
/// Returns an error on platforms where P3 has no such primitive, and the
/// underlying OS error otherwise.
#[cfg(target_os = "linux")]
pub fn rename_noreplace(source: &std::path::Path, target: &std::path::Path) -> std::io::Result<()> {
    linux::rename::rename_noreplace(source, target)
}

/// Atomic rename that never overwrites the destination.
///
/// # Errors
///
/// Always returns [`std::io::ErrorKind::Unsupported`]; P3 is Linux-only.
#[cfg(target_os = "windows")]
pub fn rename_noreplace(
    _source: &std::path::Path,
    _target: &std::path::Path,
) -> std::io::Result<()> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "quarantine is not supported on this platform",
    ))
}

/// Construct the platform implementation for the current build target.
#[must_use]
#[cfg(target_os = "linux")]
pub fn current() -> Box<dyn Platform> {
    Box::new(linux::LinuxPlatform::new())
}

/// Construct the platform implementation for the current build target.
#[must_use]
#[cfg(target_os = "windows")]
pub fn current() -> Box<dyn Platform> {
    Box::new(windows::WindowsPlatform::new())
}

#[cfg(not(any(target_os = "linux", target_os = "windows")))]
compile_error!(
    "CleanForge supports Linux and Windows only (PRD §4). \
     Add an explicit platform module before building for another target."
);

#[cfg(test)]
mod tests {
    use super::VolumeInfo;
    use std::path::PathBuf;

    fn volume(total: u64, free: u64) -> VolumeInfo {
        VolumeInfo {
            root: PathBuf::from("/"),
            name: None,
            fs_type: None,
            total_bytes: total,
            free_bytes: free,
            available_bytes: free,
            used_bytes: total - free,
            read_only: false,
            removable: None,
        }
    }

    #[test]
    fn used_percent_is_integer_arithmetic() {
        assert_eq!(volume(1000, 250).used_percent(), 75);
        assert_eq!(volume(1000, 1000).used_percent(), 0);
        assert_eq!(volume(1000, 0).used_percent(), 100);
    }

    #[test]
    fn used_percent_of_empty_volume_is_zero() {
        assert_eq!(volume(0, 0).used_percent(), 0);
    }

    #[test]
    fn used_percent_of_a_full_disk_does_not_exceed_100() {
        // A filesystem can report free > total in pathological cases; the
        // percentage must still be usable.
        let odd = VolumeInfo {
            used_bytes: 2000,
            ..volume(1000, 1000)
        };
        assert_eq!(odd.used_percent(), 100);
    }
}
