//! Linux user-directory resolution.
//!
//! Follows the XDG Base Directory specification for the data directory:
//! `$XDG_DATA_HOME/cleanforge`, falling back to `$HOME/.local/share/cleanforge`.
//!
//! Resolution takes an environment lookup function instead of reading the
//! process environment directly so the rules are testable without mutating
//! global state.

use std::ffi::OsString;
use std::path::PathBuf;

use crate::platform::PlatformError;

/// Directory name CleanForge owns inside the XDG data root.
pub const APP_DIR_NAME: &str = "cleanforge";

/// Lookup function used to resolve environment variables.
pub type EnvLookup<'a> = &'a dyn Fn(&str) -> Option<OsString>;

/// Resolve the per-user data directory using the process environment.
///
/// # Errors
///
/// Returns [`PlatformError`] when neither a usable `XDG_DATA_HOME` nor `HOME`
/// is available.
pub fn data_dir() -> Result<PathBuf, PlatformError> {
    data_dir_with(&|key| std::env::var_os(key))
}

/// Resolve the per-user data directory using a supplied environment.
///
/// An empty or relative `XDG_DATA_HOME` is ignored, as the XDG specification
/// requires; the fallback to `$HOME` is then used.
///
/// # Errors
///
/// Returns [`PlatformError::MissingEnv`] when `HOME` is absent and
/// `XDG_DATA_HOME` is unusable.
pub fn data_dir_with(env: EnvLookup<'_>) -> Result<PathBuf, PlatformError> {
    if let Some(value) = non_empty(env("XDG_DATA_HOME")) {
        let candidate = PathBuf::from(value);
        if candidate.is_absolute() {
            return Ok(candidate.join(APP_DIR_NAME));
        }
        tracing::warn!(
            path = %candidate.display(),
            "ignoring relative XDG_DATA_HOME; falling back to HOME"
        );
    }

    let home = non_empty(env("HOME")).ok_or(PlatformError::MissingEnv("HOME"))?;
    let home = PathBuf::from(home);
    if !home.is_absolute() {
        return Err(PlatformError::NotAbsolute(home));
    }
    Ok(home.join(".local").join("share").join(APP_DIR_NAME))
}

fn non_empty(value: Option<OsString>) -> Option<OsString> {
    value.filter(|inner| !inner.is_empty())
}

/// Resolve the user's home directory from `$HOME`.
///
/// # Errors
///
/// Returns [`PlatformError::MissingEnv`] when `HOME` is unset or empty, and
/// [`PlatformError::NotAbsolute`] when it is not absolute.
pub fn home_dir() -> Result<PathBuf, PlatformError> {
    home_dir_with(&|key| std::env::var_os(key))
}

/// Resolve the home directory using a supplied environment.
///
/// # Errors
///
/// Same as [`home_dir`].
pub fn home_dir_with(env: EnvLookup<'_>) -> Result<PathBuf, PlatformError> {
    let home = non_empty(env("HOME")).ok_or(PlatformError::MissingEnv("HOME"))?;
    let home = PathBuf::from(home);
    if !home.is_absolute() {
        return Err(PlatformError::NotAbsolute(home));
    }
    Ok(home)
}

/// Resolve the XDG cache root: `$XDG_CACHE_HOME` or `$HOME/.cache`.
///
/// # Errors
///
/// Returns [`PlatformError`] when neither variable yields an absolute path.
pub fn cache_dir() -> Result<PathBuf, PlatformError> {
    cache_dir_with(&|key| std::env::var_os(key))
}

/// Resolve the cache root using a supplied environment.
///
/// A relative `XDG_CACHE_HOME` is ignored, as the XDG specification requires.
///
/// # Errors
///
/// Same as [`cache_dir`].
pub fn cache_dir_with(env: EnvLookup<'_>) -> Result<PathBuf, PlatformError> {
    if let Some(value) = non_empty(env("XDG_CACHE_HOME")) {
        let candidate = PathBuf::from(value);
        if candidate.is_absolute() {
            return Ok(candidate);
        }
        tracing::warn!(
            path = %candidate.display(),
            "ignoring relative XDG_CACHE_HOME; falling back to HOME"
        );
    }
    Ok(home_dir_with(env)?.join(".cache"))
}

/// Existing temporary directories for the current user.
///
/// `$TMPDIR` is honoured when absolute; `/tmp` is always considered. Only
/// directories that exist are returned, deduplicated in order.
///
/// # Errors
///
/// Returns [`PlatformError`] only when the environment cannot be read.
pub fn temp_directories() -> Result<Vec<PathBuf>, PlatformError> {
    temp_directories_with(&|key| std::env::var_os(key))
}

/// Resolve temporary directories using a supplied environment.
///
/// # Errors
///
/// Same as [`temp_directories`].
pub fn temp_directories_with(env: EnvLookup<'_>) -> Result<Vec<PathBuf>, PlatformError> {
    let mut candidates = Vec::new();

    if let Some(value) = non_empty(env("TMPDIR")) {
        let candidate = PathBuf::from(value);
        if candidate.is_absolute() {
            candidates.push(candidate);
        } else {
            tracing::warn!(
                path = %candidate.display(),
                "ignoring relative TMPDIR"
            );
        }
    }
    candidates.push(PathBuf::from("/tmp"));

    let mut directories = Vec::new();
    for candidate in candidates {
        if directories.contains(&candidate) {
            continue;
        }
        if candidate.is_dir() {
            directories.push(candidate);
        }
    }
    Ok(directories)
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::ffi::OsString;

    use super::data_dir_with;

    fn env(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<OsString> {
        let map: HashMap<String, OsString> = pairs
            .iter()
            .map(|(key, value)| ((*key).to_owned(), OsString::from(value)))
            .collect();
        move |key| map.get(key).cloned()
    }

    #[test]
    fn prefers_xdg_data_home() {
        let lookup = env(&[("XDG_DATA_HOME", "/data/xdg"), ("HOME", "/home/dev")]);
        let resolved = data_dir_with(&lookup).expect("resolution should succeed");
        assert_eq!(resolved, std::path::Path::new("/data/xdg/cleanforge"));
    }

    #[test]
    fn falls_back_to_home_local_share() {
        let lookup = env(&[("HOME", "/home/dev")]);
        let resolved = data_dir_with(&lookup).expect("resolution should succeed");
        assert_eq!(
            resolved,
            std::path::Path::new("/home/dev/.local/share/cleanforge")
        );
    }

    #[test]
    fn ignores_relative_xdg_value() {
        let lookup = env(&[("XDG_DATA_HOME", "relative/path"), ("HOME", "/home/dev")]);
        let resolved = data_dir_with(&lookup).expect("resolution should succeed");
        assert_eq!(
            resolved,
            std::path::Path::new("/home/dev/.local/share/cleanforge")
        );
    }

    #[test]
    fn ignores_empty_xdg_value() {
        let lookup = env(&[("XDG_DATA_HOME", ""), ("HOME", "/home/dev")]);
        let resolved = data_dir_with(&lookup).expect("resolution should succeed");
        assert_eq!(
            resolved,
            std::path::Path::new("/home/dev/.local/share/cleanforge")
        );
    }

    #[test]
    fn missing_home_is_an_explicit_error() {
        let lookup = env(&[]);
        let error = data_dir_with(&lookup).expect_err("resolution must fail");
        assert!(matches!(
            error,
            crate::platform::PlatformError::MissingEnv("HOME")
        ));
    }

    #[test]
    fn relative_home_is_rejected() {
        let lookup = env(&[("HOME", "home/dev")]);
        let error = data_dir_with(&lookup).expect_err("resolution must fail");
        assert!(matches!(
            error,
            crate::platform::PlatformError::NotAbsolute(_)
        ));
    }

    #[test]
    fn home_dir_uses_home() {
        let lookup = env(&[("HOME", "/home/dev")]);
        let resolved = super::home_dir_with(&lookup).expect("resolution should succeed");
        assert_eq!(resolved, std::path::Path::new("/home/dev"));
    }

    #[test]
    fn home_dir_missing_home_is_an_explicit_error() {
        let lookup = env(&[]);
        assert!(matches!(
            super::home_dir_with(&lookup),
            Err(crate::platform::PlatformError::MissingEnv("HOME"))
        ));
    }

    #[test]
    fn home_dir_rejects_relative_home() {
        let lookup = env(&[("HOME", "relative")]);
        assert!(matches!(
            super::home_dir_with(&lookup),
            Err(crate::platform::PlatformError::NotAbsolute(_))
        ));
    }

    #[test]
    fn cache_dir_prefers_xdg_cache_home() {
        let lookup = env(&[("XDG_CACHE_HOME", "/var/cache/user"), ("HOME", "/home/dev")]);
        assert_eq!(
            super::cache_dir_with(&lookup).expect("resolution"),
            std::path::Path::new("/var/cache/user")
        );
    }

    #[test]
    fn cache_dir_falls_back_to_home() {
        let lookup = env(&[("HOME", "/home/dev")]);
        assert_eq!(
            super::cache_dir_with(&lookup).expect("resolution"),
            std::path::Path::new("/home/dev/.cache")
        );
    }

    #[test]
    fn cache_dir_ignores_relative_xdg_value() {
        let lookup = env(&[("XDG_CACHE_HOME", "relative"), ("HOME", "/home/dev")]);
        assert_eq!(
            super::cache_dir_with(&lookup).expect("resolution"),
            std::path::Path::new("/home/dev/.cache")
        );
    }

    #[test]
    fn temp_directories_honour_tmpdir_and_include_tmp() {
        let custom = tempfile::tempdir().expect("temp dir");
        let pairs = [("TMPDIR", custom.path().to_str().expect("utf-8"))];
        let lookup = env(&pairs);
        let dirs = super::temp_directories_with(&lookup).expect("resolution");

        assert!(dirs.contains(&custom.path().to_path_buf()));
        assert!(dirs.iter().all(|path| path.is_dir()));
        // No duplicates even if TMPDIR points at /tmp.
        let mut sorted = dirs.clone();
        sorted.sort();
        sorted.dedup();
        assert_eq!(sorted.len(), dirs.len());
    }

    #[test]
    fn temp_directories_ignore_relative_tmpdir() {
        let lookup = env(&[("TMPDIR", "relative/tmp")]);
        let dirs = super::temp_directories_with(&lookup).expect("resolution");
        assert!(!dirs.iter().any(|path| path.ends_with("relative/tmp")));
    }
}
