//! Linux filesystem primitives for the executor.
//!
//! Two operations need guarantees that `std::fs` does not express:
//!
//! * **Atomic, no-overwrite rename** — `fs::rename` silently replaces an
//!   existing destination. Quarantine and restore must never overwrite, so the
//!   executor uses `renameat2(2)` with `RENAME_NOREPLACE`.
//! * **Symlink-free parent chains** — a path is only trustworthy if no parent
//!   component between the approved root and the target is a symlink. Each
//!   component is checked with `lstat` (not `stat`).
//!
//! Both are Linux-only, matching the P3 platform scope.

use std::ffi::CString;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

/// Rename `source` to `target`, failing if `target` already exists.
///
/// Uses `renameat2(RENAME_NOREPLACE)`. If the kernel or filesystem does not
/// support the flag, the call fails rather than falling back to a replacing
/// rename: silently overwriting is never acceptable here.
///
/// # Errors
///
/// Returns the underlying OS error. `EEXIST` means the destination exists.
#[allow(unsafe_code)]
pub fn rename_noreplace(source: &Path, target: &Path) -> io::Result<()> {
    let source_c = CString::new(source.as_os_str().as_bytes()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "source path contains an interior NUL byte",
        )
    })?;
    let target_c = CString::new(target.as_os_str().as_bytes()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "target path contains an interior NUL byte",
        )
    })?;

    // SAFETY: both CStrings are NUL-terminated and outlive the call;
    // renameat2 only reads them. AT_FDCWD is the documented current directory.
    let result = unsafe {
        libc::renameat2(
            libc::AT_FDCWD,
            source_c.as_ptr(),
            libc::AT_FDCWD,
            target_c.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    };

    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Verify that `path` is inside `root` and that no parent component between
/// them is a symlink or a non-directory.
///
/// The target itself is not inspected: callers check it with `lstat` so they
/// can also verify device, inode and type.
///
/// # Errors
///
/// Returns [`io::ErrorKind::InvalidInput`] when `path` is not inside `root`, and
/// [`io::ErrorKind::PermissionDenied`] or another OS error when a component
/// cannot be inspected or is not a real directory.
pub fn validate_parent_chain(root: &Path, path: &Path) -> io::Result<PathBuf> {
    if !path.starts_with(root) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "path {} is outside the approved root {}",
                path.display(),
                root.display()
            ),
        ));
    }

    let mut current = path.parent();
    while let Some(component) = current {
        if component == root {
            break;
        }
        let metadata = std::fs::symlink_metadata(component)?;
        if metadata.file_type().is_symlink() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "path component {} is a symlink and is not trusted",
                    component.display()
                ),
            ));
        }
        if !metadata.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("path component {} is not a directory", component.display()),
            ));
        }
        current = component.parent();
    }

    let root_metadata = std::fs::symlink_metadata(root)?;
    if !root_metadata.is_dir() || root_metadata.file_type().is_symlink() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("approved root {} is not a real directory", root.display()),
        ));
    }

    Ok(path.to_path_buf())
}

/// Remove a directory only if it is empty.
///
/// Used to clean up an operation directory whose payload was never moved. Never
/// removes recursive content.
///
/// # Errors
///
/// Returns an error when the directory is not empty or cannot be removed.
pub fn remove_empty_directory(path: &Path) -> io::Result<()> {
    let mut entries = std::fs::read_dir(path)?;
    if entries.next().is_some() {
        return Err(io::Error::new(
            io::ErrorKind::DirectoryNotEmpty,
            format!("{} is not empty", path.display()),
        ));
    }
    std::fs::remove_dir(path)
}

#[cfg(test)]
mod tests {
    use std::io::ErrorKind;
    use std::path::Path;

    use super::{remove_empty_directory, rename_noreplace, validate_parent_chain};

    #[test]
    fn rename_noreplace_moves_a_file() {
        let dir = tempfile::tempdir().expect("temp dir");
        let source = dir.path().join("source");
        let target = dir.path().join("target");
        std::fs::write(&source, b"payload").expect("write");

        rename_noreplace(&source, &target).expect("rename");
        assert!(!source.exists());
        assert_eq!(std::fs::read(&target).expect("read"), b"payload");
    }

    #[test]
    fn rename_noreplace_refuses_to_overwrite() {
        let dir = tempfile::tempdir().expect("temp dir");
        let source = dir.path().join("source");
        let target = dir.path().join("target");
        std::fs::write(&source, b"source").expect("write");
        std::fs::write(&target, b"target").expect("write");

        let error = rename_noreplace(&source, &target).expect_err("must refuse");
        assert_eq!(error.kind(), ErrorKind::AlreadyExists);
        assert_eq!(std::fs::read(&source).expect("source survives"), b"source");
        assert_eq!(std::fs::read(&target).expect("target unchanged"), b"target");
    }

    #[test]
    fn rename_noreplace_moves_a_directory() {
        let dir = tempfile::tempdir().expect("temp dir");
        let source = dir.path().join("source");
        let target = dir.path().join("target");
        std::fs::create_dir(&source).expect("mkdir");
        std::fs::write(source.join("file"), b"x").expect("write");

        rename_noreplace(&source, &target).expect("rename");
        assert!(target.is_dir());
        assert!(target.join("file").is_file());
    }

    #[test]
    fn parent_chain_accepts_real_directories() {
        let dir = tempfile::tempdir().expect("temp dir");
        std::fs::create_dir_all(dir.path().join("a/b")).expect("mkdir");
        let target = dir.path().join("a/b/item");

        validate_parent_chain(dir.path(), &target).expect("valid chain");
    }

    #[test]
    fn parent_chain_rejects_paths_outside_the_root() {
        let dir = tempfile::tempdir().expect("temp dir");
        let other = tempfile::tempdir().expect("other");
        let target = other.path().join("item");

        let error = validate_parent_chain(dir.path(), &target).expect_err("must reject");
        assert_eq!(error.kind(), ErrorKind::InvalidInput);
    }

    #[cfg(unix)]
    #[test]
    fn parent_chain_rejects_a_symlinked_component() {
        let dir = tempfile::tempdir().expect("temp dir");
        std::fs::create_dir(dir.path().join("real")).expect("mkdir");
        std::os::unix::fs::symlink(dir.path().join("real"), dir.path().join("link"))
            .expect("symlink");
        let target = dir.path().join("link/item");

        let error = validate_parent_chain(dir.path(), &target).expect_err("must reject");
        assert_eq!(error.kind(), ErrorKind::PermissionDenied);
    }

    #[test]
    fn parent_chain_rejects_a_non_directory_component() {
        let dir = tempfile::tempdir().expect("temp dir");
        std::fs::write(dir.path().join("file"), b"x").expect("write");
        let target = dir.path().join("file/item");

        assert!(validate_parent_chain(dir.path(), &target).is_err());
    }

    #[test]
    fn empty_directory_removal_is_conservative() {
        let dir = tempfile::tempdir().expect("temp dir");
        let empty = dir.path().join("empty");
        let full = dir.path().join("full");
        std::fs::create_dir(&empty).expect("mkdir");
        std::fs::create_dir(&full).expect("mkdir");
        std::fs::write(full.join("file"), b"x").expect("write");

        remove_empty_directory(&empty).expect("empty can be removed");
        assert!(!empty.exists());

        let error = remove_empty_directory(&full).expect_err("must refuse");
        assert_eq!(error.kind(), ErrorKind::DirectoryNotEmpty);
        assert!(Path::new(&full).is_dir());
    }
}
