//! Windows user-directory resolution.
//!
//! Per-user application data lives under `%LOCALAPPDATA%\CleanForge`. Roaming
//! `%APPDATA%` is deliberately not used: quarantine payloads and scan history
//! must not roam between machines.
//!
//! Resolution takes an environment lookup function instead of reading the
//! process environment directly so the rules are testable without mutating
//! global state.

use std::ffi::OsString;
use std::path::PathBuf;

use crate::platform::PlatformError;

/// Directory name CleanForge owns inside `%LOCALAPPDATA%`.
pub const APP_DIR_NAME: &str = "CleanForge";

/// Lookup function used to resolve environment variables.
pub type EnvLookup<'a> = &'a dyn Fn(&str) -> Option<OsString>;

/// Resolve the per-user data directory using the process environment.
///
/// # Errors
///
/// Returns [`PlatformError`] when `LOCALAPPDATA` is unset or not absolute. The
/// Windows directory is never inferred from another variable, because that
/// would silently place CleanForge data somewhere the user does not expect.
pub fn data_dir() -> Result<PathBuf, PlatformError> {
    data_dir_with(&|key| std::env::var_os(key))
}

/// Resolve the per-user data directory using a supplied environment.
///
/// # Errors
///
/// Returns [`PlatformError::MissingEnv`] when `LOCALAPPDATA` is unset or empty,
/// and [`PlatformError::NotAbsolute`] when it is not an absolute path.
pub fn data_dir_with(env: EnvLookup<'_>) -> Result<PathBuf, PlatformError> {
    let base = env("LOCALAPPDATA")
        .filter(|value| !value.is_empty())
        .ok_or(PlatformError::MissingEnv("LOCALAPPDATA"))?;
    let base = PathBuf::from(base);
    if !base.is_absolute() {
        return Err(PlatformError::NotAbsolute(base));
    }
    Ok(base.join(APP_DIR_NAME))
}

/// Resolve the user's home directory from `USERPROFILE`, falling back to
/// `HOMEDRIVE` + `HOMEPATH`.
///
/// # Errors
///
/// Returns [`PlatformError::MissingEnv`] when neither source is available, and
/// [`PlatformError::NotAbsolute`] when the result is not absolute.
pub fn home_dir() -> Result<PathBuf, PlatformError> {
    home_dir_with(&|key| std::env::var_os(key))
}

/// Resolve the home directory using a supplied environment.
///
/// # Errors
///
/// Same as [`home_dir`].
pub fn home_dir_with(env: EnvLookup<'_>) -> Result<PathBuf, PlatformError> {
    if let Some(profile) = env("USERPROFILE").filter(|value| !value.is_empty()) {
        let profile = PathBuf::from(profile);
        if !profile.is_absolute() {
            return Err(PlatformError::NotAbsolute(profile));
        }
        return Ok(profile);
    }

    let drive = env("HOMEDRIVE").filter(|value| !value.is_empty());
    let path = env("HOMEPATH").filter(|value| !value.is_empty());
    match (drive, path) {
        (Some(drive), Some(path)) => {
            let mut home = PathBuf::from(drive);
            home.push(path);
            if !home.is_absolute() {
                return Err(PlatformError::NotAbsolute(home));
            }
            Ok(home)
        }
        _ => Err(PlatformError::MissingEnv("USERPROFILE")),
    }
}

/// Resolve the OS installation drive root from `SystemDrive`.
///
/// The value must be a single drive letter with a colon (for example
/// `C:`); anything else is rejected rather than guessed. The result is
/// the drive root (`C:\`) used as the outer discovery boundary on
/// Windows — a boundary, never permission to touch system content.
///
/// # Errors
///
/// Returns [`PlatformError`] when `SystemDrive` is unset or malformed.
pub fn system_drive() -> Result<PathBuf, PlatformError> {
    system_drive_with(&|key| std::env::var_os(key))
}

/// Resolve the OS installation drive root using a supplied environment.
///
/// # Errors
///
/// Same as [`system_drive`].
pub fn system_drive_with(env: EnvLookup<'_>) -> Result<PathBuf, PlatformError> {
    let raw = env("SystemDrive")
        .filter(|value| !value.is_empty())
        .ok_or(PlatformError::MissingEnv("SystemDrive"))?;
    let text = raw.to_string_lossy();
    let mut chars = text.chars();
    let valid = matches!(chars.next(), Some(letter) if letter.is_ascii_alphabetic())
        && chars.next() == Some(':')
        && chars.next().is_none();
    if !valid {
        return Err(PlatformError::NotAbsolute(PathBuf::from(raw)));
    }
    let mut root = PathBuf::from(text.as_ref());
    root.push("");
    Ok(root)
}

/// Resolve the per-user cache root, `%LOCALAPPDATA%`.
///
/// # Errors
///
/// Returns [`PlatformError`] when `LOCALAPPDATA` is unset or not absolute.
pub fn cache_dir() -> Result<PathBuf, PlatformError> {
    cache_dir_with(&|key| std::env::var_os(key))
}

/// Resolve the cache root using a supplied environment.
///
/// # Errors
///
/// Same as [`cache_dir`].
pub fn cache_dir_with(env: EnvLookup<'_>) -> Result<PathBuf, PlatformError> {
    let base = env("LOCALAPPDATA")
        .filter(|value| !value.is_empty())
        .ok_or(PlatformError::MissingEnv("LOCALAPPDATA"))?;
    let base = PathBuf::from(base);
    if !base.is_absolute() {
        return Err(PlatformError::NotAbsolute(base));
    }
    Ok(base)
}

/// Existing temporary directories for the current user.
///
/// `%TEMP%` and `%TMP%` are honoured, plus `%LOCALAPPDATA%\Temp`. Only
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

    for key in ["TEMP", "TMP"] {
        if let Some(value) = env(key).filter(|value| !value.is_empty()) {
            let candidate = PathBuf::from(value);
            if candidate.is_absolute() {
                candidates.push(candidate);
            } else {
                tracing::warn!(path = %candidate.display(), "ignoring relative {key}");
            }
        }
    }

    if let Some(local) = env("LOCALAPPDATA").filter(|value| !value.is_empty()) {
        let local = PathBuf::from(local);
        if local.is_absolute() {
            candidates.push(local.join("Temp"));
        }
    }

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
    use std::path::Path;

    use super::data_dir_with;

    fn env(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<OsString> {
        let map: HashMap<String, OsString> = pairs
            .iter()
            .map(|(key, value)| ((*key).to_owned(), OsString::from(value)))
            .collect();
        move |key| map.get(key).cloned()
    }

    #[test]
    fn resolves_under_local_app_data() {
        let lookup = env(&[("LOCALAPPDATA", r"C:\Users\dev\AppData\Local")]);
        let resolved = data_dir_with(&lookup).expect("resolution should succeed");
        assert_eq!(
            resolved,
            Path::new(r"C:\Users\dev\AppData\Local\CleanForge")
        );
    }

    #[test]
    fn missing_local_app_data_is_an_explicit_error() {
        let lookup = env(&[("APPDATA", r"C:\Users\dev\AppData\Roaming")]);
        let error = data_dir_with(&lookup).expect_err("resolution must fail");
        assert!(matches!(
            error,
            crate::platform::PlatformError::MissingEnv("LOCALAPPDATA")
        ));
    }

    #[test]
    fn relative_local_app_data_is_rejected() {
        let lookup = env(&[("LOCALAPPDATA", r"AppData\Local")]);
        let error = data_dir_with(&lookup).expect_err("resolution must fail");
        assert!(matches!(
            error,
            crate::platform::PlatformError::NotAbsolute(_)
        ));
    }

    #[test]
    fn home_dir_prefers_user_profile() {
        let lookup = env(&[
            ("USERPROFILE", r"C:\Users\dev"),
            ("HOMEDRIVE", r"D:"),
            ("HOMEPATH", r"\Fallback"),
        ]);
        let resolved = super::home_dir_with(&lookup).expect("resolution should succeed");
        assert_eq!(resolved, Path::new(r"C:\Users\dev"));
    }

    #[test]
    fn home_dir_falls_back_to_drive_and_path() {
        let lookup = env(&[("HOMEDRIVE", r"D:"), ("HOMEPATH", r"\Users\dev")]);
        let resolved = super::home_dir_with(&lookup).expect("resolution should succeed");
        assert_eq!(resolved, Path::new(r"D:\Users\dev"));
    }

    #[test]
    fn home_dir_without_any_source_is_an_explicit_error() {
        let lookup = env(&[("HOMEDRIVE", r"C:")]);
        assert!(matches!(
            super::home_dir_with(&lookup),
            Err(crate::platform::PlatformError::MissingEnv("USERPROFILE"))
        ));
    }

    #[test]
    fn system_drive_resolves_drive_letter_only() {
        let resolved = super::system_drive_with(&env(&[("SystemDrive", "C:")]))
            .expect("resolution should succeed");
        assert_eq!(resolved, Path::new(r"C:\"));
        assert!(super::system_drive_with(&env(&[])).is_err());
        assert!(super::system_drive_with(&env(&[("SystemDrive", r"\\share\os")])).is_err());
        assert!(super::system_drive_with(&env(&[("SystemDrive", "1:")])).is_err());
        assert!(super::system_drive_with(&env(&[("SystemDrive", "CC:")])).is_err());
    }

    #[test]
    fn cache_dir_uses_local_app_data() {
        let lookup = env(&[("LOCALAPPDATA", r"C:\Users\dev\AppData\Local")]);
        assert_eq!(
            super::cache_dir_with(&lookup).expect("resolution"),
            Path::new(r"C:\Users\dev\AppData\Local")
        );
    }

    #[test]
    fn cache_dir_missing_local_app_data_is_an_explicit_error() {
        assert!(matches!(
            super::cache_dir_with(&env(&[])),
            Err(crate::platform::PlatformError::MissingEnv("LOCALAPPDATA"))
        ));
    }

    #[test]
    fn temp_directories_include_existing_candidates() {
        let custom = tempfile::tempdir().expect("temp dir");
        let local = tempfile::tempdir().expect("local dir");
        let pairs = [
            ("TEMP", custom.path().to_str().expect("utf-8")),
            ("LOCALAPPDATA", local.path().to_str().expect("utf-8")),
        ];
        let lookup = env(&pairs);
        let dirs = super::temp_directories_with(&lookup).expect("resolution");

        assert!(dirs.contains(&custom.path().to_path_buf()));
        assert!(dirs.iter().all(|path| path.is_dir()));
        let mut sorted = dirs.clone();
        sorted.sort();
        sorted.dedup();
        assert_eq!(sorted.len(), dirs.len());
    }
}
