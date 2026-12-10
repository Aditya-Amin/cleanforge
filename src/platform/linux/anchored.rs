//! Descriptor-relative filesystem operations for quarantine and restore.
//!
//! Path-based validation followed by a path-based rename leaves a time-of-check
//! to time-of-use window on parent components. This module removes that window
//! for the components leading to the target:
//!
//! 1. open the approved root as a directory descriptor;
//! 2. resolve the target's **parent** beneath that descriptor with
//!    `openat2(2)` and `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS |
//!    RESOLVE_NO_MAGICLINKS`;
//! 3. `fstatat(AT_SYMLINK_NOFOLLOW)` the final name through the opened parent;
//! 4. rename with `renameat2(2)` and `RENAME_NOREPLACE` using the opened
//!    parent and the opened destination directory.
//!
//! The final name is still resolved by the kernel at rename time, so a
//! concurrent replacement of that last component remains possible; the caller
//! verifies the moved object's identity afterwards. Everything above the final
//! component is anchored to the descriptor taken before validation.
//!
//! # Kernel compatibility
//!
//! `openat2` is Linux 5.6+. When it is unavailable (`ENOSYS`) or the kernel
//! rejects the resolve flags (`EINVAL`), a component-by-component `openat`
//! walk with `O_NOFOLLOW | O_DIRECTORY` provides the same property: no symlink
//! is followed and no parent traversal is possible because the input is the
//! root-relative suffix of an already lexically validated path. `renameat2` is
//! Linux 3.15+; there is **no fallback** because a replacing rename would
//! violate the no-overwrite invariant.

#![allow(unsafe_code)] // confined to the libc calls below, each documented.

use std::ffi::{CString, OsStr};
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::io::RawFd;
use std::path::{Component, Path};

/// `RESOLVE_NO_MAGICLINKS` from `openat2(2)`.
const RESOLVE_NO_MAGICLINKS: u64 = 0x02;
/// `RESOLVE_NO_SYMLINKS` from `openat2(2)`.
const RESOLVE_NO_SYMLINKS: u64 = 0x04;
/// `RESOLVE_BENEATH` from `openat2(2)`.
const RESOLVE_BENEATH: u64 = 0x08;

#[repr(C)]
struct OpenHow {
    flags: u64,
    mode: u64,
    resolve: u64,
}

/// Owned directory descriptor.
#[derive(Debug)]
pub struct DirFd {
    fd: RawFd,
}

impl DirFd {
    /// Open an absolute directory as a read-only descriptor.
    ///
    /// `O_NOFOLLOW` rejects a symlink in the final component. Higher components
    /// are resolved by the kernel once and are not re-traversed afterwards.
    ///
    /// # Errors
    ///
    /// Returns an I/O error when the path is not a readable real directory.
    pub fn open_root(path: &Path) -> io::Result<Self> {
        let c = cstring(path.as_os_str())?;
        // SAFETY: `c` is NUL-terminated and outlives the call. `open` only
        // reads the string. O_NOFOLLOW rejects a final symlink.
        let fd = unsafe {
            libc::open(
                c.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { fd })
    }

    /// Resolve `relative` as a directory beneath `root`.
    ///
    /// `relative` must not be absolute or contain `..`; those are rejected
    /// before any syscall.
    ///
    /// # Errors
    ///
    /// Returns an I/O error when a component is missing, not a directory, a
    /// symlink, or when the resolution escapes the root.
    pub fn open_beneath(root: &Self, relative: &Path) -> io::Result<Self> {
        if relative.as_os_str().is_empty() {
            return root.duplicate();
        }
        for component in relative.components() {
            match component {
                Component::Normal(_) | Component::CurDir => {}
                Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "relative path must not contain `..`, a prefix or a root",
                    ));
                }
            }
        }

        match openat2(
            root.fd,
            relative,
            RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS,
        ) {
            Ok(fd) => Ok(Self { fd }),
            Err(error) if matches!(error.raw_os_error(), Some(libc::ENOSYS | libc::EINVAL)) => {
                openat_manual(root.fd, relative).map(|fd| Self { fd })
            }
            Err(error) => Err(error),
        }
    }

    /// `fstatat` the final name without following a symlink.
    ///
    /// # Errors
    ///
    /// Returns the underlying I/O error.
    pub fn stat(&self, name: &OsStr) -> io::Result<FileStat> {
        self.stat_optional(name)?
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "entry does not exist"))
    }

    /// `fstatat` the final name, returning `None` when it does not exist.
    ///
    /// # Errors
    ///
    /// Returns the underlying I/O error for anything other than `ENOENT`.
    pub fn stat_optional(&self, name: &OsStr) -> io::Result<Option<FileStat>> {
        let c = cstring(name)?;
        let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
        // SAFETY: `self.fd` is a valid descriptor, `c` is NUL-terminated, and
        // `stat` points to writable memory of the correct type.
        let result = unsafe {
            libc::fstatat(
                self.fd,
                c.as_ptr(),
                stat.as_mut_ptr(),
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if result == 0 {
            // SAFETY: fstatat returned 0, so the buffer was initialised.
            let stat = unsafe { stat.assume_init() };
            Ok(Some(FileStat::from_libc(&stat)))
        } else {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::NotFound {
                Ok(None)
            } else {
                Err(error)
            }
        }
    }

    /// `fstat` this directory descriptor.
    ///
    /// # Errors
    ///
    /// Returns the underlying I/O error.
    pub fn fstat(&self) -> io::Result<FileStat> {
        let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
        // SAFETY: valid descriptor and writable buffer.
        let result = unsafe { libc::fstat(self.fd, stat.as_mut_ptr()) };
        if result != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: fstat returned 0.
        let stat = unsafe { stat.assume_init() };
        Ok(FileStat::from_libc(&stat))
    }

    /// Create a subdirectory with mode `0700`.
    ///
    /// # Errors
    ///
    /// Returns `AlreadyExists` when the name is taken.
    pub fn create_dir(&self, name: &OsStr) -> io::Result<()> {
        let c = cstring(name)?;
        // SAFETY: valid descriptor and NUL-terminated name.
        let result = unsafe { libc::mkdirat(self.fd, c.as_ptr(), 0o700) };
        if result == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    /// Remove an empty subdirectory.
    ///
    /// # Errors
    ///
    /// Returns `DirectoryNotEmpty` or the underlying I/O error.
    pub fn remove_empty_dir(&self, name: &OsStr) -> io::Result<()> {
        let c = cstring(name)?;
        // SAFETY: valid descriptor and NUL-terminated name.
        let result = unsafe { libc::unlinkat(self.fd, c.as_ptr(), libc::AT_REMOVEDIR) };
        if result == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    /// Atomically rename `from` in this directory to `to` in `destination`.
    ///
    /// `RENAME_NOREPLACE` is mandatory: there is no replacing fallback.
    ///
    /// # Errors
    ///
    /// Returns `AlreadyExists` when the destination name is taken, and
    /// `Unsupported` when the kernel lacks `renameat2`.
    pub fn rename_into(&self, from: &OsStr, destination: &Self, to: &OsStr) -> io::Result<()> {
        let from = cstring(from)?;
        let to = cstring(to)?;
        // SAFETY: both descriptors are valid and the strings are
        // NUL-terminated.
        let result = unsafe {
            libc::renameat2(
                self.fd,
                from.as_ptr(),
                destination.fd,
                to.as_ptr(),
                libc::RENAME_NOREPLACE,
            )
        };
        if result == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    /// Flush this directory's entries to stable storage.
    ///
    /// # Errors
    ///
    /// Returns the underlying I/O error; some filesystems do not support
    /// directory `fsync`.
    pub fn sync(&self) -> io::Result<()> {
        // SAFETY: valid descriptor.
        let result = unsafe { libc::fsync(self.fd) };
        if result == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    fn duplicate(&self) -> io::Result<Self> {
        // SAFETY: valid descriptor; F_DUPFD_CLOEXEC returns a new descriptor.
        let fd = unsafe { libc::fcntl(self.fd, libc::F_DUPFD_CLOEXEC, 0) };
        if fd < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(Self { fd })
        }
    }
}

impl Drop for DirFd {
    fn drop(&mut self) {
        // SAFETY: the descriptor is owned by this struct and closed once.
        let _closed = unsafe { libc::close(self.fd) };
    }
}

/// Metadata captured through a descriptor.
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
    /// Allocated bytes, from `st_blocks * 512`.
    pub allocated_size: Option<u64>,
    /// Modification time, seconds.
    pub modified_secs: i64,
    /// Modification time, nanoseconds.
    pub modified_nanos: i64,
}

impl FileStat {
    // `libc` field widths differ across architectures; the conversions keep
    // this correct if CleanForge ever targets another Linux architecture.
    #[allow(clippy::useless_conversion)]
    fn from_libc(stat: &libc::stat) -> Self {
        Self {
            device: u64::try_from(stat.st_dev).unwrap_or(0),
            inode: u64::try_from(stat.st_ino).unwrap_or(0),
            mode: stat.st_mode,
            size: u64::try_from(stat.st_size.max(0)).unwrap_or(0),
            allocated_size: u64::try_from(stat.st_blocks.max(0))
                .ok()
                .and_then(|blocks| blocks.checked_mul(512)),
            modified_secs: i64::try_from(stat.st_mtime).unwrap_or(0),
            modified_nanos: i64::try_from(stat.st_mtime_nsec).unwrap_or(0),
        }
    }

    /// Whether this is a regular file.
    #[must_use]
    pub fn is_file(&self) -> bool {
        self.mode & libc::S_IFMT == libc::S_IFREG
    }

    /// Whether this is a directory.
    #[must_use]
    pub fn is_dir(&self) -> bool {
        self.mode & libc::S_IFMT == libc::S_IFDIR
    }

    /// Whether this is a symlink.
    #[must_use]
    pub fn is_symlink(&self) -> bool {
        self.mode & libc::S_IFMT == libc::S_IFLNK
    }
}

fn cstring(value: &OsStr) -> io::Result<CString> {
    CString::new(value.as_bytes()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "path contains an interior NUL byte",
        )
    })
}

fn openat2(dirfd: RawFd, relative: &Path, resolve: u64) -> io::Result<RawFd> {
    let c = cstring(relative.as_os_str())?;
    let how = OpenHow {
        flags: u64::try_from(libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC).unwrap_or(0),
        mode: 0,
        resolve,
    };
    // SAFETY: valid descriptor, NUL-terminated path, valid `OpenHow`, correct
    // size. The kernel only reads the buffers.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            dirfd,
            c.as_ptr(),
            std::ptr::from_ref(&how),
            std::mem::size_of::<OpenHow>(),
        )
    };
    if fd < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(RawFd::try_from(fd).unwrap_or(-1))
    }
}

/// Component-by-component fallback for kernels without `openat2`.
///
/// No symlink is followed and `..` is rejected before opening anything.
fn openat_manual(dirfd: RawFd, relative: &Path) -> io::Result<RawFd> {
    // SAFETY: valid descriptor.
    let mut current = unsafe { libc::fcntl(dirfd, libc::F_DUPFD_CLOEXEC, 0) };
    if current < 0 {
        return Err(io::Error::last_os_error());
    }

    for component in relative.components() {
        let Component::Normal(name) = component else {
            if component == Component::CurDir {
                continue;
            }
            // SAFETY: `current` is owned here.
            let _closed = unsafe { libc::close(current) };
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "unsafe relative component",
            ));
        };
        let c = match cstring(name) {
            Ok(c) => c,
            Err(error) => {
                // SAFETY: `current` is owned here.
                let _closed = unsafe { libc::close(current) };
                return Err(error);
            }
        };
        // SAFETY: valid current descriptor and NUL-terminated component.
        let next = unsafe {
            libc::openat(
                current,
                c.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        // SAFETY: `current` is owned here.
        let _closed = unsafe { libc::close(current) };
        if next < 0 {
            return Err(io::Error::last_os_error());
        }
        current = next;
    }

    Ok(current)
}

#[cfg(test)]
mod tests {
    use std::io::ErrorKind;
    use std::os::unix::fs::MetadataExt;
    use std::path::Path;

    use super::DirFd;
    use crate::platform::split_beneath;

    fn setup() -> (tempfile::TempDir, DirFd) {
        let dir = tempfile::tempdir().expect("temp dir");
        std::fs::create_dir_all(dir.path().join("a/b")).expect("dirs");
        std::fs::write(dir.path().join("a/b/file"), b"payload").expect("write");
        let root = DirFd::open_root(dir.path()).expect("root");
        (dir, root)
    }

    #[test]
    fn resolves_relative_directories() {
        let (dir, root) = setup();
        let parent = DirFd::open_beneath(&root, Path::new("a/b")).expect("resolve");
        let stat = parent.stat(std::ffi::OsStr::new("file")).expect("stat");
        assert!(stat.is_file());
        assert_eq!(stat.size, 7);
        let root_stat = root.fstat().expect("fstat");
        assert!(root_stat.is_dir());
        assert_eq!(
            root_stat.inode,
            std::fs::metadata(dir.path()).expect("meta").ino()
        );
    }

    #[test]
    fn rejects_parent_components() {
        let (_dir, root) = setup();
        assert_eq!(
            DirFd::open_beneath(&root, Path::new("../escape"))
                .expect_err("must reject")
                .kind(),
            ErrorKind::InvalidInput
        );
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlinked_components() {
        let (dir, root) = setup();
        std::os::unix::fs::symlink(dir.path().join("a"), dir.path().join("link")).expect("symlink");
        let error = DirFd::open_beneath(&root, Path::new("link/b")).expect_err("must reject");
        // openat2 reports ELOOP for RESOLVE_NO_SYMLINKS; the manual fallback
        // reports ENOTDIR via O_NOFOLLOW. Both are refusals.
        assert!(
            matches!(
                error.raw_os_error(),
                Some(libc::ELOOP | libc::ENOTDIR | libc::EACCES | libc::EXDEV)
            ),
            "unexpected error: {error:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn reports_a_final_symlink_as_a_symlink() {
        let (dir, root) = setup();
        std::os::unix::fs::symlink(dir.path().join("a/b/file"), dir.path().join("a/b/link"))
            .expect("symlink");
        let parent = DirFd::open_beneath(&root, Path::new("a/b")).expect("resolve");
        let stat = parent
            .stat(std::ffi::OsStr::new("link"))
            .expect("lstat through descriptor");
        assert!(stat.is_symlink(), "AT_SYMLINK_NOFOLLOW must be used");
    }

    #[test]
    fn anchored_parent_survives_path_replacement() {
        use std::os::unix::fs::symlink;

        let (dir, root) = setup();
        let parent = DirFd::open_beneath(&root, Path::new("a/b")).expect("resolve");

        // Replace the parent path after the descriptor was taken.
        std::fs::rename(dir.path().join("a"), dir.path().join("a-old")).expect("rename");
        std::fs::create_dir_all(dir.path().join("a/b")).expect("replacement");
        std::fs::write(dir.path().join("a/b/file"), b"replacement").expect("write");
        let _ = symlink(dir.path().join("a"), dir.path().join("a-link"));

        let destination_root = DirFd::open_root(dir.path()).expect("root");
        let destination = DirFd::open_beneath(&destination_root, Path::new("a-old")).expect("dest");

        // The opened parent still points at the original directory.
        parent
            .rename_into(
                std::ffi::OsStr::new("file"),
                &destination,
                std::ffi::OsStr::new("moved"),
            )
            .expect("anchored rename");

        assert_eq!(
            std::fs::read(dir.path().join("a-old/moved")).expect("moved"),
            b"payload"
        );
        assert_eq!(
            std::fs::read(dir.path().join("a/b/file")).expect("replacement untouched"),
            b"replacement"
        );
    }

    #[test]
    fn rename_through_descriptors_never_overwrites() {
        let (dir, root) = setup();
        let parent = DirFd::open_beneath(&root, Path::new("a/b")).expect("resolve");
        std::fs::write(dir.path().join("a/b/existing"), b"other").expect("write");

        let error = parent
            .rename_into(
                std::ffi::OsStr::new("file"),
                &parent,
                std::ffi::OsStr::new("existing"),
            )
            .expect_err("must not overwrite");
        assert_eq!(error.kind(), ErrorKind::AlreadyExists);
        assert_eq!(
            std::fs::read(dir.path().join("a/b/existing")).expect("read"),
            b"other"
        );
        assert!(std::fs::read(dir.path().join("a/b/file")).is_ok());
    }

    #[test]
    fn create_and_remove_directories_through_descriptors() {
        let (_dir, root) = setup();
        let name = std::ffi::OsStr::new("op-test");
        root.create_dir(name).expect("create");
        assert!(root.stat(name).expect("stat").is_dir());
        assert_eq!(
            root.create_dir(name).expect_err("duplicate").kind(),
            ErrorKind::AlreadyExists
        );
        root.remove_empty_dir(name).expect("remove");
        assert!(root.stat_optional(name).expect("stat").is_none());
    }

    #[cfg(unix)]
    #[test]
    fn the_manual_fallback_rejects_symlinks() {
        let (dir, root) = setup();
        std::os::unix::fs::symlink(dir.path().join("a"), dir.path().join("link")).expect("symlink");
        let error = super::openat_manual(root.fd, Path::new("link/b")).expect_err("must reject");
        assert!(
            matches!(
                error.raw_os_error(),
                Some(libc::ELOOP | libc::ENOTDIR | libc::EACCES)
            ),
            "unexpected error: {error:?}"
        );
    }

    #[test]
    fn splitting_rejects_the_root_itself() {
        let (dir, _root) = setup();
        assert!(split_beneath(dir.path(), dir.path()).is_err());
        let (parent, name) = split_beneath(dir.path(), &dir.path().join("a/b")).expect("split");
        assert_eq!(parent.0, Path::new("a"));
        assert_eq!(name, std::ffi::OsString::from("b"));
    }
}
