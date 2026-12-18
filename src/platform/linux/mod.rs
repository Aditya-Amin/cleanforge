//! Linux platform implementation.

pub mod anchored;
pub mod paths;
pub mod rename;
pub mod volumes;

use std::path::PathBuf;

use super::{Platform, PlatformError, PlatformKind, VolumeInfo};

/// Linux host.
#[derive(Debug, Default)]
pub struct LinuxPlatform;

impl LinuxPlatform {
    /// Construct the Linux platform adapter.
    #[must_use]
    pub fn new() -> Self {
        Self
    }
}

impl Platform for LinuxPlatform {
    fn kind(&self) -> PlatformKind {
        PlatformKind::Linux
    }

    fn data_root(&self) -> Result<PathBuf, PlatformError> {
        paths::data_dir()
    }

    fn home_dir(&self) -> Result<PathBuf, PlatformError> {
        paths::home_dir()
    }

    fn cache_dir(&self) -> Result<PathBuf, PlatformError> {
        paths::cache_dir()
    }

    fn temp_directories(&self) -> Result<Vec<PathBuf>, PlatformError> {
        paths::temp_directories()
    }

    fn volumes(&self) -> Result<Vec<VolumeInfo>, PlatformError> {
        volumes::volumes()
    }

    fn available_bytes(&self, path: &std::path::Path) -> Option<u64> {
        volumes::available_bytes(path).ok()
    }

    #[allow(unsafe_code)] // confined to documented getrlimit call
    fn fd_limit(&self) -> Option<u64> {
        let mut limit = std::mem::MaybeUninit::<libc::rlimit>::uninit();
        // SAFETY: getrlimit writes into the supplied initialized buffer.
        let result = unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, limit.as_mut_ptr()) };
        if result == 0 {
            // SAFETY: getrlimit returned success.
            Some(unsafe { limit.assume_init() }.rlim_cur)
        } else {
            None
        }
    }

    #[allow(unsafe_code)] // confined to documented statx calls
    fn mount_id(&self, path: &std::path::Path) -> Option<u64> {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;

        let c = CString::new(path.as_os_str().as_bytes()).ok()?;
        let mut statx = std::mem::MaybeUninit::<libc::statx>::zeroed();
        // SAFETY: the path is NUL-terminated, the buffer points to writable
        // memory of the correct type, and statx only writes into it.
        let result = unsafe {
            libc::statx(
                libc::AT_FDCWD,
                c.as_ptr(),
                libc::AT_SYMLINK_NOFOLLOW,
                libc::STATX_MNT_ID,
                statx.as_mut_ptr(),
            )
        };
        if result == 0 {
            // SAFETY: statx returned success and initialized the buffer.
            let statx = unsafe { statx.assume_init() };
            (statx.stx_mask & libc::STATX_MNT_ID != 0).then_some(statx.stx_mnt_id)
        } else {
            None
        }
    }

    #[allow(unsafe_code)] // confined to documented statx call
    fn birth_time(&self, path: &std::path::Path) -> Option<(i64, i64)> {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;

        let c = CString::new(path.as_os_str().as_bytes()).ok()?;
        let mut statx = std::mem::MaybeUninit::<libc::statx>::zeroed();
        // SAFETY: the path is NUL-terminated, the buffer points to writable
        // memory of the correct type, and statx only writes into it.
        let result = unsafe {
            libc::statx(
                libc::AT_FDCWD,
                c.as_ptr(),
                libc::AT_SYMLINK_NOFOLLOW,
                libc::STATX_BTIME,
                statx.as_mut_ptr(),
            )
        };
        if result != 0 {
            return None;
        }
        // SAFETY: statx returned success and initialized the buffer.
        let statx = unsafe { statx.assume_init() };
        if statx.stx_mask & libc::STATX_BTIME == 0 {
            return None;
        }
        Some((statx.stx_btime.tv_sec, i64::from(statx.stx_btime.tv_nsec)))
    }

    fn same_filesystem(&self, left: &std::fs::Metadata, right: &std::fs::Metadata) -> bool {
        use std::os::unix::fs::MetadataExt;
        left.dev() == right.dev()
    }

    fn allocated_size(&self, metadata: &std::fs::Metadata) -> Option<u64> {
        use std::os::unix::fs::MetadataExt;
        // st_blocks is always reported in 512-byte units, regardless of the
        // filesystem block size.
        metadata.blocks().checked_mul(512)
    }

    fn hard_link_count(&self, metadata: &std::fs::Metadata) -> u64 {
        use std::os::unix::fs::MetadataExt;
        metadata.nlink()
    }
}
