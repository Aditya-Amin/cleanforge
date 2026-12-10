//! Top-level error type shared by the CLI and application controller.
//!
//! Lower layers keep their own typed errors; this enum exists so `main` has a
//! single failure type to render and map to an exit code.

use std::path::PathBuf;

use crate::core::scan::ScanRequestError;
use crate::discovery::DiscoveryError;
use crate::executor::ExecutionError;
use crate::metadata::{ConfigError, MetadataError};
use crate::plan::PlanError;
use crate::platform::PlatformError;
use crate::quarantine::QuarantineError;
use crate::safety::PathValidationError;

/// Result alias used across the crate.
pub type Result<T, E = CleanforgeError> = std::result::Result<T, E>;

/// Any failure that can reach the user.
#[derive(Debug, thiserror::Error)]
pub enum CleanforgeError {
    /// The platform layer could not describe the host environment.
    #[error("platform error: {0}")]
    Platform(#[from] PlatformError),

    /// Metadata storage failed: I/O, budget, or a corrupt file.
    #[error("metadata error: {0}")]
    Metadata(#[from] MetadataError),

    /// The resolved metadata root failed safety validation.
    #[error("unsafe path: {0}")]
    UnsafePath(#[from] PathValidationError),

    /// The configuration file exists but was rejected.
    #[error("configuration error: {0}")]
    Config(#[from] ConfigError),

    /// The scan request is invalid (missing path, bad limits, symlinked root).
    #[error("{0}")]
    ScanRequest(#[from] ScanRequestError),

    /// Candidate discovery could not start.
    #[error("{0}")]
    Discovery(#[from] DiscoveryError),

    /// Plan construction or storage failed.
    #[error("{0}")]
    Plan(#[from] PlanError),

    /// Plan execution failed.
    #[error("{0}")]
    Execution(#[from] ExecutionError),

    /// Quarantine, restore or recovery failed.
    #[error("{0}")]
    Quarantine(#[from] QuarantineError),

    /// Optional SQLite inspection or maintenance failed.
    #[cfg(all(target_os = "linux", feature = "sqlite"))]
    #[error("{0}")]
    Sqlite(#[from] crate::sqlite::SqliteError),

    /// Plain I/O failed outside the metadata layer.
    #[error("i/o error for {path}: {source}")]
    Io {
        /// Path the failed operation was working on.
        path: PathBuf,
        /// Underlying operating-system error.
        #[source]
        source: std::io::Error,
    },
}
