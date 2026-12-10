//! Windows platform implementation.

pub mod anchored;
pub mod paths;
pub mod volumes;

use std::path::PathBuf;

use super::{Platform, PlatformError, PlatformKind, VolumeInfo};

/// Windows host.
#[derive(Debug, Default)]
pub struct WindowsPlatform;

impl WindowsPlatform {
    /// Construct the Windows platform adapter.
    #[must_use]
    pub fn new() -> Self {
        Self
    }
}

impl Platform for WindowsPlatform {
    fn kind(&self) -> PlatformKind {
        PlatformKind::Windows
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

    fn same_filesystem(&self, _left: &std::fs::Metadata, _right: &std::fs::Metadata) -> bool {
        // Reparse points and junctions are rejected before traversal, so every
        // reachable directory remains on the scanned volume.
        true
    }

    fn is_reparse_point(&self, metadata: &std::fs::Metadata) -> bool {
        use std::os::windows::fs::MetadataExt;

        // FILE_ATTRIBUTE_REPARSE_POINT
        metadata.file_attributes() & 0x400 != 0
    }

    fn allocated_size(&self, _metadata: &std::fs::Metadata) -> Option<u64> {
        // No allocated-size API is exposed through std; reporting `None` is
        // honest, while guessing from apparent size would be wrong for sparse
        // and compressed files.
        None
    }
}
