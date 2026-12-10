//! Bounded, read-only structure probes used to verify candidates.
//!
//! Every helper here is deliberately cheap and bounded:
//!
//! * known names are probed with a single `symlink_metadata`, never by walking;
//! * symlinks are rejected, so a link cannot make an unrelated directory look
//!   like a cache;
//! * directory listings used for evidence are capped;
//! * only small files are read, and only to check project context.
//!
//! A probe failure means "no evidence", never a panic or a mutation.

use std::fs;
use std::io::Read;
use std::path::Path;

/// Maximum entries inspected when looking for a pattern.
pub const MAX_LISTED_ENTRIES: usize = 200;
/// Maximum bytes read from a small configuration file.
pub const MAX_CONTEXT_FILE_BYTES: u64 = 64 * 1024;

/// Result of a bounded directory listing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listing {
    /// Entry names, in filesystem order.
    pub names: Vec<String>,
    /// Whether the listing stopped at the cap.
    pub truncated: bool,
}

/// Whether `dir/name` exists and is a real directory (not a symlink).
#[must_use]
pub fn real_dir_exists(dir: &Path, name: &str) -> bool {
    probe(dir, name).is_some_and(|metadata| metadata.file_type().is_dir())
}

/// Whether `dir/name` exists and is a real regular file (not a symlink).
#[must_use]
pub fn real_file_exists(dir: &Path, name: &str) -> bool {
    probe(dir, name).is_some_and(|metadata| metadata.file_type().is_file())
}

fn probe(dir: &Path, name: &str) -> Option<fs::Metadata> {
    fs::symlink_metadata(dir.join(name)).ok()
}

/// List up to `limit` entry names.
///
/// # Errors
///
/// Returns the underlying error when the directory cannot be read.
pub fn list_names(dir: &Path, limit: usize) -> std::io::Result<Listing> {
    let mut names = Vec::new();
    let mut truncated = false;

    for entry in fs::read_dir(dir)? {
        let Ok(entry) = entry else {
            continue;
        };
        if names.len() >= limit {
            truncated = true;
            break;
        }
        names.push(entry.file_name().to_string_lossy().into_owned());
    }

    Ok(Listing { names, truncated })
}

/// Whether any real directory directly inside `dir` has a name matching
/// `predicate`. Bounded by [`MAX_LISTED_ENTRIES`].
#[must_use]
pub fn any_real_dir(dir: &Path, predicate: impl Fn(&str) -> bool) -> bool {
    any_entry(dir, true, predicate)
}

/// Whether any real file directly inside `dir` has a name matching
/// `predicate`. Bounded by [`MAX_LISTED_ENTRIES`].
#[must_use]
pub fn any_real_file(dir: &Path, predicate: impl Fn(&str) -> bool) -> bool {
    any_entry(dir, false, predicate)
}

fn any_entry(dir: &Path, want_dir: bool, predicate: impl Fn(&str) -> bool) -> bool {
    let Ok(entries) = fs::read_dir(dir) else {
        return false;
    };

    for (index, entry) in entries.enumerate() {
        if index >= MAX_LISTED_ENTRIES {
            return false;
        }
        let Ok(entry) = entry else {
            continue;
        };
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        if !predicate(name) {
            continue;
        }
        let Ok(metadata) = entry.metadata() else {
            continue;
        };
        let is_dir = metadata.file_type().is_dir();
        if is_dir == want_dir {
            return true;
        }
    }
    false
}

/// Whether any real file directly inside `dir` ends with `suffix`
/// (ASCII case-insensitive).
#[must_use]
pub fn any_file_with_suffix(dir: &Path, suffix: &str) -> bool {
    any_real_file(dir, |name| {
        name.len() >= suffix.len()
            && name
                .to_ascii_lowercase()
                .ends_with(&suffix.to_ascii_lowercase())
    })
}

/// Whether any real directory directly inside `dir` is named `v<digits>`,
/// as used by Yarn and pnpm caches.
#[must_use]
pub fn any_versioned_dir(dir: &Path) -> bool {
    any_real_dir(dir, |name| {
        let Some(rest) = name.strip_prefix('v') else {
            return false;
        };
        !rest.is_empty() && rest.chars().all(|character| character.is_ascii_digit())
    })
}

/// Whether any real file directly inside `dir` starts with `prefix`.
#[must_use]
pub fn any_file_with_prefix(dir: &Path, prefix: &str) -> bool {
    any_real_file(dir, |name| {
        name.len() >= prefix.len()
            && name
                .to_ascii_lowercase()
                .starts_with(&prefix.to_ascii_lowercase())
    })
}

/// Open a regular file without following symlinks or blocking on a FIFO.
///
/// Returns `None` for symlinks, directories, devices and other special files.
#[must_use]
pub fn open_regular(path: &Path) -> Option<fs::File> {
    let metadata = fs::symlink_metadata(path).ok()?;
    if !metadata.is_file() {
        return None;
    }
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = options.open(path).ok()?;
    file.metadata().ok()?.is_file().then_some(file)
}

/// Read at most [`MAX_CONTEXT_FILE_BYTES`] of a small file as UTF-8 lossy text.
#[must_use]
pub fn read_context_file(path: &Path) -> Option<String> {
    let file = open_regular(path)?;
    let metadata = file.metadata().ok()?;
    if metadata.len() > MAX_CONTEXT_FILE_BYTES {
        return None;
    }

    let mut bytes = Vec::new();
    file.take(MAX_CONTEXT_FILE_BYTES)
        .read_to_end(&mut bytes)
        .ok()?;
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

/// Directory and file names that must never be treated as disposable.
const PROTECTED_COMPONENTS: &[&str] = &[
    ".ssh",
    ".gnupg",
    ".aws",
    ".azure",
    ".kube",
    ".docker",
    ".config",
    ".password-store",
    ".mozilla",
    ".thunderbird",
    "keyrings",
    "keychains",
    "protect",
    "credentials",
];

/// Suffixes of files that carry credentials, configuration or application
/// state.
const PROTECTED_SUFFIXES: &[&str] = &[
    ".db",
    ".db-wal",
    ".db-shm",
    ".db-journal",
    ".sqlite",
    ".sqlite-wal",
    ".sqlite-shm",
    ".sqlite-journal",
    ".sqlite3",
    ".sqlite3-wal",
    ".sqlite3-shm",
    ".sqlite3-journal",
    ".journal",
    ".kdbx",
    ".pem",
    ".key",
    ".p12",
    ".pfx",
    ".env",
    ".cookies",
];

/// Exact file names that carry credentials or sessions.
const PROTECTED_NAMES: &[&str] = &[
    "cookies",
    "login data",
    "id_rsa",
    "id_ed25519",
    "credentials",
    "credentials.json",
    "keyring",
    ".netrc",
    ".pgpass",
];

/// Whether a path component is a protected location.
///
/// Applied to informational large directories: a large directory under
/// configuration, credentials or browser profile storage is not reported as a
/// cleanup candidate at all.
#[must_use]
pub fn is_protected_location(path: &Path) -> bool {
    path.components().any(|component| {
        let name = component.as_os_str().to_string_lossy();
        PROTECTED_COMPONENTS
            .iter()
            .any(|protected| name.eq_ignore_ascii_case(protected))
    })
}

/// Whether a top-level entry name looks like protected content.
#[must_use]
pub fn is_protected_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    if PROTECTED_NAMES.contains(&lower.as_str()) {
        return true;
    }
    PROTECTED_SUFFIXES
        .iter()
        .any(|suffix| lower.ends_with(suffix))
}

/// Protected entry names at the top level of a directory, bounded by
/// [`MAX_LISTED_ENTRIES`].
#[must_use]
pub fn protected_entries(dir: &Path) -> Vec<String> {
    let Ok(listing) = list_names(dir, MAX_LISTED_ENTRIES) else {
        return Vec::new();
    };
    listing
        .names
        .into_iter()
        .filter(|name| is_protected_name(name))
        .collect()
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{
        any_file_with_prefix, any_file_with_suffix, any_real_dir, any_versioned_dir,
        is_protected_location, is_protected_name, list_names, protected_entries, read_context_file,
        real_dir_exists, real_file_exists,
    };

    fn write(path: &Path, bytes: &[u8]) {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).expect("create parent");
        }
        std::fs::write(path, bytes).expect("write file");
    }

    #[test]
    fn real_dir_and_file_probes_reject_symlinks() {
        let dir = tempfile::tempdir().expect("temp dir");
        std::fs::create_dir(dir.path().join("real")).expect("mkdir");
        write(&dir.path().join("file.txt"), b"x");

        assert!(real_dir_exists(dir.path(), "real"));
        assert!(real_file_exists(dir.path(), "file.txt"));
        assert!(!real_dir_exists(dir.path(), "missing"));
        assert!(!real_file_exists(dir.path(), "real"));

        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(dir.path().join("real"), dir.path().join("link"))
                .expect("symlink");
            assert!(
                !real_dir_exists(dir.path(), "link"),
                "a symlinked directory must not satisfy a structure probe"
            );
        }
    }

    #[test]
    fn suffix_and_prefix_probes_are_bounded_and_case_insensitive() {
        let dir = tempfile::tempdir().expect("temp dir");
        write(&dir.path().join("module.PYC"), b"x");
        write(&dir.path().join("npm-abc.zip"), b"x");

        assert!(any_file_with_suffix(dir.path(), ".pyc"));
        assert!(any_file_with_prefix(dir.path(), "npm-"));
        assert!(!any_file_with_suffix(dir.path(), ".pyo"));
    }

    #[test]
    fn versioned_directories_are_recognized() {
        let dir = tempfile::tempdir().expect("temp dir");
        std::fs::create_dir(dir.path().join("v6")).expect("mkdir");
        std::fs::create_dir(dir.path().join("version")).expect("mkdir");

        assert!(any_versioned_dir(dir.path()));
        assert!(!any_real_dir(dir.path(), |name| name == "v7"));
    }

    #[test]
    fn listings_are_capped() {
        let dir = tempfile::tempdir().expect("temp dir");
        for index in 0..10 {
            write(&dir.path().join(format!("f{index}")), b"x");
        }

        let listing = list_names(dir.path(), 4).expect("list");
        assert_eq!(listing.names.len(), 4);
        assert!(listing.truncated);

        let complete = list_names(dir.path(), 100).expect("list");
        assert_eq!(complete.names.len(), 10);
        assert!(!complete.truncated);
    }

    #[test]
    fn context_files_are_size_limited() {
        let dir = tempfile::tempdir().expect("temp dir");
        let small = dir.path().join("package.json");
        write(&small, br#"{"dependencies":{"next":"1"}}"#);
        assert!(read_context_file(&small).expect("read").contains("next"));

        let large = dir.path().join("large.json");
        let oversize = usize::try_from(super::MAX_CONTEXT_FILE_BYTES + 1).expect("fits");
        std::fs::write(&large, vec![b'x'; oversize]).expect("write");
        assert!(read_context_file(&large).is_none());
    }

    #[test]
    fn suffix_and_prefix_checks_handle_non_ascii_names() {
        let dir = tempfile::tempdir().expect("temp dir");
        write(&dir.path().join("a🙂b"), b"x");
        write(&dir.path().join("🙂.pyc"), b"x");
        write(&dir.path().join("🙂-index"), b"x");
        assert!(any_file_with_suffix(dir.path(), ".pyc"));
        assert!(any_file_with_prefix(dir.path(), "🙂-"));
        assert!(!any_file_with_suffix(dir.path(), ".missing"));
    }

    #[cfg(unix)]
    #[test]
    fn context_files_do_not_follow_symlinks() {
        let dir = tempfile::tempdir().expect("temp dir");
        let real = dir.path().join("real.json");
        write(&real, b"{}");
        let link = dir.path().join("package.json");
        std::os::unix::fs::symlink(&real, &link).expect("symlink");
        assert!(read_context_file(&link).is_none());
    }

    #[test]
    fn protected_names_are_detected() {
        assert!(is_protected_name("app.db"));
        assert!(is_protected_name("app.db-journal"));
        assert!(is_protected_name("app.sqlite-wal"));
        assert!(is_protected_name("APP.SQLITE3"));
        assert!(is_protected_name(".env"));
        assert!(is_protected_name("Cookies"));
        assert!(is_protected_name("credentials.json"));
        assert!(!is_protected_name("_cacache"));
        assert!(!is_protected_name("package.json"));
    }

    #[test]
    fn protected_locations_are_detected_lexically() {
        assert!(is_protected_location(Path::new("/home/dev/.ssh")));
        assert!(is_protected_location(Path::new("/home/dev/.config/app")));
        #[cfg(windows)]
        assert!(is_protected_location(Path::new(
            r"C:\Users\dev\AppData\Roaming\Keychains"
        )));
        assert!(!is_protected_location(Path::new("/home/dev/.cache")));
        assert!(!is_protected_location(Path::new("/home/dev/project")));
    }

    #[test]
    fn protected_entries_lists_only_protected_names() {
        let dir = tempfile::tempdir().expect("temp dir");
        write(&dir.path().join("state.db"), b"x");
        write(&dir.path().join(".env"), b"x");
        write(&dir.path().join("package.json"), b"{}");

        let mut found = protected_entries(dir.path());
        found.sort();
        assert_eq!(found, vec![".env".to_owned(), "state.db".to_owned()]);
    }

    #[test]
    fn missing_directories_produce_no_evidence() {
        let dir = tempfile::tempdir().expect("temp dir");
        let missing = dir.path().join("absent");
        assert!(!any_versioned_dir(&missing));
        assert!(!any_file_with_suffix(&missing, ".pyc"));
        assert_eq!(protected_entries(&missing).len(), 0);
    }
}
