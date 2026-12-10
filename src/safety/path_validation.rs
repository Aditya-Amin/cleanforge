//! Lexical path validation.
//!
//! This is the first of several boundaries described in PRD §13. It is purely
//! lexical: it rejects paths that are structurally unsafe to reason about
//! (relative paths, parent traversal, filesystem roots) without touching the
//! filesystem. Existence, symlink, reparse-point and ownership checks are
//! performed immediately before execution, when the target actually exists.
//!
//! [`ValidatedPath`] is intentionally constructible only through
//! [`validate`] or [`ensure_within`] so that later stages can accept a
//! "somebody already proved this" argument in their signatures.

use std::path::{Component, Path, PathBuf};

/// Reasons a path cannot be trusted as a cleanup or metadata target.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PathValidationError {
    /// The path has no components.
    #[error("path is empty")]
    Empty,

    /// The path does not start at a filesystem root.
    #[error("path is not absolute: {0}")]
    NotAbsolute(PathBuf),

    /// The path contains `.` or `..`, so its resolved location cannot be
    /// reasoned about reliably.
    #[error("path contains a non-canonical component: {0}")]
    Traversal(PathBuf),

    /// The path addresses a filesystem or volume root, which is never a valid
    /// cleanup target.
    #[error("path is a filesystem root and is never a valid target: {0}")]
    Root(PathBuf),

    /// The path is not a strict descendant of the expected base directory.
    #[error("path is not strictly inside the expected base directory: {0}")]
    OutsideBase(PathBuf),
}

/// A path that passed lexical validation.
///
/// Holding one of these means the path was absolute, contained no `..`
/// component, and did not address a filesystem root. It is not a promise that
/// the path exists or that it is still safe to delete; those checks belong to
/// the executor.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ValidatedPath(PathBuf);

impl ValidatedPath {
    /// Borrow the validated path.
    #[must_use]
    pub fn as_path(&self) -> &Path {
        &self.0
    }

    /// Clone the validated path into an owned [`PathBuf`].
    #[must_use]
    pub fn to_path_buf(&self) -> PathBuf {
        self.0.clone()
    }
}

impl AsRef<Path> for ValidatedPath {
    fn as_ref(&self) -> &Path {
        &self.0
    }
}

impl std::fmt::Display for ValidatedPath {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(&self.0.display(), formatter)
    }
}

/// Validate a path lexically.
///
/// # Errors
///
/// Returns [`PathValidationError`] when the path is empty, relative, contains a
/// parent-directory component, or addresses a filesystem root.
pub fn validate(path: impl AsRef<Path>) -> Result<ValidatedPath, PathValidationError> {
    let path = path.as_ref();
    if path.as_os_str().is_empty() {
        return Err(PathValidationError::Empty);
    }
    if !path.is_absolute() {
        return Err(PathValidationError::NotAbsolute(path.to_path_buf()));
    }

    let mut named_components = 0_usize;
    for component in path.components() {
        match component {
            Component::ParentDir | Component::CurDir => {
                return Err(PathValidationError::Traversal(path.to_path_buf()));
            }
            Component::Normal(_) => named_components += 1,
            // RootDir is required for an absolute path; Prefix is the Windows
            // volume prefix and is likewise not a target on its own.
            Component::RootDir | Component::Prefix(_) => {}
        }
    }

    if named_components == 0 {
        return Err(PathValidationError::Root(path.to_path_buf()));
    }

    Ok(ValidatedPath(path.to_path_buf()))
}

/// Validate that `candidate` is a strict descendant of `base`.
///
/// The comparison is component-wise and lexical; symlinks and reparse points
/// are not resolved here.
///
/// # Errors
///
/// Returns [`PathValidationError`] when either path is invalid, or when
/// `candidate` is equal to or outside `base`.
pub fn ensure_within(
    base: impl AsRef<Path>,
    candidate: impl AsRef<Path>,
) -> Result<ValidatedPath, PathValidationError> {
    let base = validate(base)?;
    let candidate = validate(candidate)?;

    if candidate.as_path() == base.as_path() || !candidate.as_path().starts_with(base.as_path()) {
        return Err(PathValidationError::OutsideBase(
            candidate.as_path().to_path_buf(),
        ));
    }
    Ok(candidate)
}

#[cfg(all(test, unix))]
mod tests {
    use std::path::{Path, PathBuf};

    use super::{PathValidationError, ensure_within, validate};

    fn unix(path: &str) -> PathBuf {
        PathBuf::from(path)
    }

    #[test]
    fn accepts_an_absolute_descendant() {
        let validated = validate(unix("/home/dev/.cache/npm")).expect("path should validate");
        assert_eq!(validated.as_path(), Path::new("/home/dev/.cache/npm"));
    }

    #[test]
    fn rejects_relative_paths() {
        assert_eq!(
            validate("cache/npm"),
            Err(PathValidationError::NotAbsolute(unix("cache/npm")))
        );
    }

    #[test]
    fn rejects_empty_paths() {
        assert_eq!(validate(""), Err(PathValidationError::Empty));
    }

    #[test]
    fn rejects_parent_traversal() {
        assert_eq!(
            validate("/home/dev/../etc"),
            Err(PathValidationError::Traversal(unix("/home/dev/../etc")))
        );
    }

    #[test]
    fn rejects_the_filesystem_root() {
        assert_eq!(validate("/"), Err(PathValidationError::Root(unix("/"))));
    }

    #[test]
    fn ensure_within_accepts_strict_descendants() {
        let resolved = ensure_within("/home/dev", "/home/dev/.cache").expect("descendant is fine");
        assert_eq!(resolved.as_path(), Path::new("/home/dev/.cache"));
    }

    #[test]
    fn ensure_within_rejects_the_base_itself() {
        assert_eq!(
            ensure_within("/home/dev", "/home/dev"),
            Err(PathValidationError::OutsideBase(unix("/home/dev")))
        );
    }

    #[test]
    fn ensure_within_rejects_sibling_prefixes() {
        assert_eq!(
            ensure_within("/home/dev", "/home/devil"),
            Err(PathValidationError::OutsideBase(unix("/home/devil")))
        );
    }

    #[test]
    fn ensure_within_rejects_escapes() {
        assert_eq!(
            ensure_within("/home/dev", "/etc/passwd"),
            Err(PathValidationError::OutsideBase(unix("/etc/passwd")))
        );
    }
}

#[cfg(all(test, windows))]
mod windows_tests {
    use std::path::PathBuf;

    use super::{PathValidationError, ensure_within, validate};

    fn windows_path(path: &str) -> PathBuf {
        PathBuf::from(path)
    }

    #[test]
    fn accepts_an_absolute_local_app_data_path() {
        let candidate = windows_path(r"C:\Users\dev\AppData\Local\CleanForge");
        let validated = validate(&candidate).expect("path should validate");
        assert_eq!(validated.as_path(), candidate);
    }

    #[test]
    fn rejects_relative_paths() {
        assert_eq!(
            validate(r"AppData\Local"),
            Err(PathValidationError::NotAbsolute(windows_path(
                r"AppData\Local"
            )))
        );
    }

    #[test]
    fn rejects_parent_traversal() {
        assert_eq!(
            validate(r"C:\Users\dev\..\Windows"),
            Err(PathValidationError::Traversal(windows_path(
                r"C:\Users\dev\..\Windows"
            )))
        );
    }

    #[test]
    fn rejects_a_drive_root() {
        assert_eq!(
            validate(r"C:\"),
            Err(PathValidationError::Root(windows_path(r"C:\")))
        );
    }

    #[test]
    fn ensure_within_accepts_strict_descendants() {
        let base = windows_path(r"C:\Users\dev");
        let candidate = windows_path(r"C:\Users\dev\AppData\Local\CleanForge");
        let resolved = ensure_within(&base, &candidate).expect("descendant is fine");
        assert_eq!(resolved.as_path(), candidate);
    }

    #[test]
    fn ensure_within_rejects_another_drive() {
        let base = windows_path(r"C:\Users\dev");
        let candidate = windows_path(r"D:\Users\dev\cache");
        assert_eq!(
            ensure_within(&base, &candidate),
            Err(PathValidationError::OutsideBase(candidate))
        );
    }

    #[test]
    fn ensure_within_rejects_escapes() {
        let base = windows_path(r"C:\Users\dev");
        let candidate = windows_path(r"C:\Windows\System32");
        assert_eq!(
            ensure_within(&base, &candidate),
            Err(PathValidationError::OutsideBase(candidate))
        );
    }
}
