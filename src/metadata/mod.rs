//! Bounded persistent metadata.
//!
//! The layer owns everything CleanForge writes outside quarantine payloads:
//! configuration, state, cleanup history and (from the quarantine milestone)
//! the quarantine manifest. It has three jobs:
//!
//! * keep every file inside its budget cap (`limits`);
//! * never leave a partially written file (`storage`);
//! * refuse to guess when something on disk is malformed.
//!
//! It owns no deletion logic and never touches paths outside the metadata root.

pub mod batch_audit;
pub mod config;
pub mod history;
pub mod limits;
pub mod state;
pub mod storage;

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

pub use config::{Config, ConfigError, ConfigSource, LogLevel};
pub use history::{History, HistoryEntry};
pub use limits::{METADATA_TOTAL_MAX, MetadataFile};
pub use state::{STATE_SCHEMA_VERSION, State};

use crate::safety::{self, PathValidationError, ValidatedPath};

/// Failures reading or writing CleanForge metadata.
#[derive(Debug, thiserror::Error)]
pub enum MetadataError {
    /// A filesystem operation failed.
    #[error("i/o error for {path}: {source}")]
    Io {
        /// Path the operation was working on.
        path: PathBuf,
        /// Underlying operating-system error.
        #[source]
        source: io::Error,
    },

    /// A file would exceed its metadata budget.
    #[error("{file} would be {actual} bytes, above its {cap}-byte budget")]
    BudgetExceeded {
        /// File label, not a full path.
        file: &'static str,
        /// Allowed size in bytes.
        cap: u64,
        /// Attempted or observed size in bytes.
        actual: u64,
    },

    /// A JSON document could not be decoded.
    #[error("{path} contains invalid JSON: {source}")]
    JsonParse {
        /// File path.
        path: PathBuf,
        /// Decoder error.
        #[source]
        source: serde_json::Error,
    },

    /// One line of a JSON Lines document could not be decoded.
    #[error("{path} contains invalid JSON on line {line}: {source}")]
    JsonParseAtLine {
        /// File path.
        path: PathBuf,
        /// One-based line number.
        line: usize,
        /// Decoder error.
        #[source]
        source: serde_json::Error,
    },

    /// A JSON document could not be encoded.
    #[error("cannot encode {what}: {source}")]
    JsonEncode {
        /// Document label.
        what: &'static str,
        /// Encoder error.
        #[source]
        source: serde_json::Error,
    },

    /// The document declares a schema this build does not understand.
    #[error("unsupported {what} schema version {found}; this build supports {supported}")]
    SchemaVersion {
        /// Document label.
        what: &'static str,
        /// Version found on disk.
        found: u32,
        /// Version this build supports.
        supported: u32,
    },
}

/// Locations of the files CleanForge owns.
#[derive(Debug, Clone)]
pub struct MetadataPaths {
    root: ValidatedPath,
}

impl MetadataPaths {
    /// Bind the metadata layout to a validated root directory.
    ///
    /// # Errors
    ///
    /// Returns [`PathValidationError`] when the root is not an absolute,
    /// non-root path without parent traversal.
    pub fn new(root: impl AsRef<Path>) -> Result<Self, PathValidationError> {
        Ok(Self {
            root: safety::validate(root)?,
        })
    }

    /// Metadata root directory.
    #[must_use]
    pub fn root(&self) -> &Path {
        self.root.as_path()
    }

    /// Absolute path of a budgeted file.
    #[must_use]
    pub fn path_of(&self, file: MetadataFile) -> PathBuf {
        let mut path = self.root.to_path_buf();
        for segment in file.relative_path().split('/') {
            path.push(segment);
        }
        path
    }

    /// Absolute path of `config.toml`.
    #[must_use]
    pub fn config(&self) -> PathBuf {
        self.path_of(MetadataFile::Config)
    }

    /// Absolute path of `state.json`.
    #[must_use]
    pub fn state(&self) -> PathBuf {
        self.path_of(MetadataFile::State)
    }

    /// Absolute path of `history.jsonl`.
    #[must_use]
    pub fn history(&self) -> PathBuf {
        self.path_of(MetadataFile::History)
    }

    /// Absolute path of `quarantine/manifest.json`.
    #[must_use]
    pub fn manifest(&self) -> PathBuf {
        self.path_of(MetadataFile::Manifest)
    }

    /// Absolute path of `plans.json`.
    #[must_use]
    pub fn plans(&self) -> PathBuf {
        self.path_of(MetadataFile::Plans)
    }

    /// Absolute path of `sqlite-operations.json`.
    #[must_use]
    pub fn sqlite_operations(&self) -> PathBuf {
        self.path_of(MetadataFile::Sqlite)
    }

    /// Absolute path of the quarantine payload root.
    #[must_use]
    pub fn payload_root(&self) -> PathBuf {
        self.quarantine_dir().join("payloads")
    }

    /// Absolute path of the quarantine directory.
    #[must_use]
    pub fn quarantine_dir(&self) -> PathBuf {
        self.root.to_path_buf().join("quarantine")
    }

    /// Create the metadata root, quarantine directory and payload root if missing.
    ///
    /// # Errors
    ///
    /// Returns [`MetadataError::Io`] when a directory cannot be created.
    pub fn ensure_layout(&self) -> Result<(), MetadataError> {
        for directory in [
            self.root.to_path_buf(),
            self.quarantine_dir(),
            self.payload_root(),
        ] {
            create_private_dir_all(&directory).map_err(|source| MetadataError::Io {
                path: directory.clone(),
                source,
            })?;
        }

        // Persist the new directory entries before any payload is moved into
        // them. Leaf-to-root ordering keeps the chain that links a payload to
        // its metadata durable.
        #[cfg(unix)]
        for directory in [
            self.payload_root(),
            self.quarantine_dir(),
            self.root.to_path_buf(),
        ] {
            std::fs::File::open(&directory)
                .and_then(|file| file.sync_all())
                .map_err(|source| MetadataError::Io {
                    path: directory,
                    source,
                })?;
        }
        // Drop abandoned atomic-write temporaries. They are never valid
        // metadata and can otherwise accumulate invisibly after crashes.
        for directory in [self.root().to_path_buf(), self.quarantine_dir()] {
            remove_stale_temps(&directory);
        }

        #[cfg(unix)]
        if let Some(parent) = self.root().parent() {
            // The data root's own entry may live in a directory we do not own.
            // Best effort: a failure here must not make cleanup unusable.
            let _synced = std::fs::File::open(parent).and_then(|file| file.sync_all());
        }
        Ok(())
    }

    /// Verify the metadata root accepts file creation and removal.
    ///
    /// This creates and immediately removes a uniquely named probe file inside
    /// the metadata root. It never touches user data.
    ///
    /// # Errors
    ///
    /// Returns [`MetadataError::Io`] when the probe cannot be created, written
    /// or removed.
    pub fn check_writable(&self) -> Result<(), MetadataError> {
        let probe = self.root.to_path_buf().join(format!(
            ".write-probe.{}.{}",
            std::process::id(),
            crate::time::now_unix_millis()
        ));

        let io_error = |source: io::Error| MetadataError::Io {
            path: probe.clone(),
            source,
        };

        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&probe).map_err(io_error)?;
        let written = file.write_all(b"cleanforge").and_then(|()| file.sync_all());
        drop(file);
        let removal = fs::remove_file(&probe);
        written.map_err(io_error)?;
        removal.map_err(io_error)
    }

    /// Measure the current size of every budgeted file.
    ///
    /// # Errors
    ///
    /// Returns [`MetadataError::Io`] when an existing entry cannot be inspected
    /// or is not a regular file.
    pub fn usage(&self) -> Result<MetadataUsage, MetadataError> {
        let mut files = Vec::with_capacity(MetadataFile::ALL.len());
        let mut total_bytes = 0_u64;

        for file in MetadataFile::ALL {
            let path = self.path_of(file);
            let bytes = match fs::symlink_metadata(&path) {
                Ok(metadata) if metadata.is_file() => {
                    total_bytes = total_bytes.saturating_add(metadata.len());
                    Some(metadata.len())
                }
                Ok(_) => {
                    return Err(MetadataError::Io {
                        path,
                        source: io::Error::new(
                            io::ErrorKind::InvalidData,
                            "metadata path exists but is not a regular file",
                        ),
                    });
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => None,
                Err(source) => return Err(MetadataError::Io { path, source }),
            };

            files.push(MetadataFileUsage { file, path, bytes });
        }

        Ok(MetadataUsage {
            files,
            total_bytes,
            total_cap: METADATA_TOTAL_MAX,
            over_budget: total_bytes > METADATA_TOTAL_MAX,
        })
    }
}

fn remove_stale_temps(directory: &Path) {
    const STALE: std::time::Duration = std::time::Duration::from_secs(3_600);
    let Ok(entries) = fs::read_dir(directory) else {
        return;
    };
    let now = std::time::SystemTime::now();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        if !name.starts_with('.') || !name.to_ascii_lowercase().ends_with(".tmp") {
            continue;
        }
        let stale = entry
            .metadata()
            .and_then(|metadata| metadata.modified())
            .ok()
            .and_then(|modified| now.duration_since(modified).ok())
            .is_some_and(|age| age >= STALE);
        if stale {
            let _removed = fs::remove_file(entry.path());
        }
    }
}

/// Create a CleanForge-owned directory tree with owner-only permissions where
/// the platform supports them. Existing modes are left unchanged.
fn create_private_dir_all(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true).mode(0o700);
        builder.create(path)
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(path)
    }
}

/// Size of one budgeted file.
#[derive(Debug, Clone)]
pub struct MetadataFileUsage {
    /// Which file this is.
    pub file: MetadataFile,
    /// Absolute path.
    pub path: PathBuf,
    /// Size in bytes, or `None` when the file does not exist.
    pub bytes: Option<u64>,
}

impl MetadataFileUsage {
    /// The file's budget cap.
    #[must_use]
    pub fn cap(&self) -> u64 {
        self.file.cap()
    }
}

/// Current metadata footprint against the 500 KiB budget.
#[derive(Debug, Clone)]
pub struct MetadataUsage {
    /// One entry per budgeted file.
    pub files: Vec<MetadataFileUsage>,
    /// Sum of existing file sizes.
    pub total_bytes: u64,
    /// Total budget.
    pub total_cap: u64,
    /// Whether the total exceeds the budget.
    pub over_budget: bool,
}

#[cfg(test)]
mod tests {
    use super::{MetadataFile, MetadataPaths};
    use crate::safety::PathValidationError;

    #[test]
    fn rejects_relative_root() {
        assert!(matches!(
            MetadataPaths::new("relative/dir"),
            Err(PathValidationError::NotAbsolute(_))
        ));
    }

    #[test]
    fn rejects_filesystem_root() {
        assert!(matches!(
            MetadataPaths::new("/"),
            Err(PathValidationError::Root(_))
        ));
    }

    #[test]
    fn resolves_budgeted_paths_under_root() {
        let paths = MetadataPaths::new("/home/dev/.local/share/cleanforge").expect("valid root");
        assert_eq!(
            paths.state(),
            std::path::Path::new("/home/dev/.local/share/cleanforge/state.json")
        );
        assert_eq!(
            paths.manifest(),
            std::path::Path::new("/home/dev/.local/share/cleanforge/quarantine/manifest.json")
        );
    }

    #[cfg(unix)]
    #[test]
    fn metadata_directories_are_owner_only() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().expect("temp dir");
        let paths = MetadataPaths::new(dir.path().join("cleanforge")).expect("valid root");
        paths.ensure_layout().expect("layout");
        for directory in [paths.quarantine_dir(), paths.payload_root()] {
            let mode = std::fs::metadata(&directory)
                .expect("metadata")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o700, "{}", directory.display());
        }
    }

    #[test]
    fn stale_atomic_write_temporaries_are_removed() {
        let dir = tempfile::tempdir().expect("temp dir");
        let paths = MetadataPaths::new(dir.path().join("cleanforge")).expect("valid root");
        paths.ensure_layout().expect("layout");
        let stale = paths.root().join(".state.json.1.0.1.tmp");
        std::fs::write(&stale, b"partial").expect("write");
        let file = std::fs::OpenOptions::new()
            .write(true)
            .open(&stale)
            .expect("open");
        let old = std::time::SystemTime::now() - std::time::Duration::from_secs(7_200);
        file.set_times(std::fs::FileTimes::new().set_modified(old))
            .expect("mtime");
        drop(file);

        paths.ensure_layout().expect("layout");
        assert!(!stale.exists(), "stale temp must be reclaimed");
    }

    #[test]
    fn usage_counts_only_existing_files() {
        let dir = tempfile::tempdir().expect("temp dir");
        let paths = MetadataPaths::new(dir.path()).expect("valid root");

        let usage = paths.usage().expect("usage");
        assert_eq!(usage.total_bytes, 0);
        assert!(!usage.over_budget);
        assert_eq!(usage.files.len(), MetadataFile::ALL.len());
        assert!(usage.files.iter().all(|file| file.bytes.is_none()));
    }

    #[test]
    fn ensure_layout_creates_quarantine_directory() {
        let dir = tempfile::tempdir().expect("temp dir");
        let root = dir.path().join("cleanforge");
        let paths = MetadataPaths::new(&root).expect("valid root");

        paths.ensure_layout().expect("layout");
        assert!(paths.quarantine_dir().is_dir());
        assert!(paths.root().is_dir());
    }

    #[test]
    fn check_writable_leaves_no_probe_files() {
        let dir = tempfile::tempdir().expect("temp dir");
        let paths = MetadataPaths::new(dir.path()).expect("valid root");

        paths.check_writable().expect("writable");
        let leftovers: Vec<_> = std::fs::read_dir(dir.path())
            .expect("read dir")
            .filter_map(Result::ok)
            .map(|entry| entry.file_name())
            .collect();
        assert!(leftovers.is_empty(), "probe file was not removed");
    }
}
