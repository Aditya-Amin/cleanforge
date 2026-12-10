//! Metadata budget constants from PRD §15.
//!
//! CleanForge-owned persistent metadata must stay within 500 KiB total.
//! Quarantine payloads are excluded but are accounted for separately by the
//! quarantine manager once it exists.
//!
//! Every write path enforces its file cap; nothing may grow silently.

/// Maximum size of `config.toml`.
pub const CONFIG_MAX: u64 = 16 * 1024;

/// Maximum size of `state.json`.
pub const STATE_MAX: u64 = 16 * 1024;

/// Maximum size of `history.jsonl`.
pub const HISTORY_MAX: u64 = 128 * 1024;

/// Maximum size of `quarantine/manifest.json`.
pub const MANIFEST_MAX: u64 = 256 * 1024;

/// Maximum size of `plans.json`.
///
/// Carved out of the original reserved headroom so the global budget is
/// unchanged. Plans are transient and are pruned before quarantine metadata.
pub const PLANS_MAX: u64 = 64 * 1024;

/// Maximum size of `sqlite-operations.json`.
pub const SQLITE_MAX: u64 = 16 * 1024;

/// Reserved headroom so the files can never sum above the total budget.
pub const RESERVED_MAX: u64 = 4 * 1024;

/// Maximum size of all CleanForge-owned persistent metadata.
pub const METADATA_TOTAL_MAX: u64 = 500 * 1024;

/// A file whose size counts against the metadata budget.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MetadataFile {
    /// `config.toml`
    Config,
    /// `state.json`
    State,
    /// `history.jsonl`
    History,
    /// `quarantine/manifest.json`
    Manifest,
    /// `plans.json`
    Plans,
    /// `sqlite-operations.json`
    Sqlite,
}

impl MetadataFile {
    /// Every budgeted file, in budget order.
    pub const ALL: [Self; 6] = [
        Self::Config,
        Self::State,
        Self::History,
        Self::Manifest,
        Self::Plans,
        Self::Sqlite,
    ];

    /// Relative path inside the metadata root.
    #[must_use]
    pub fn relative_path(self) -> &'static str {
        match self {
            Self::Config => "config.toml",
            Self::State => "state.json",
            Self::History => "history.jsonl",
            Self::Manifest => "quarantine/manifest.json",
            Self::Plans => "plans.json",
            Self::Sqlite => "sqlite-operations.json",
        }
    }

    /// Per-file size cap in bytes.
    #[must_use]
    pub fn cap(self) -> u64 {
        match self {
            Self::Config => CONFIG_MAX,
            Self::State => STATE_MAX,
            Self::History => HISTORY_MAX,
            Self::Manifest => MANIFEST_MAX,
            Self::Plans => PLANS_MAX,
            Self::Sqlite => SQLITE_MAX,
        }
    }
}

/// Sum of the per-file caps plus reserved headroom.
///
/// This must equal [`METADATA_TOTAL_MAX`]; a unit test in `lib.rs` enforces it
/// so the documented budget cannot drift from the code.
#[must_use]
pub const fn declared_total() -> u64 {
    CONFIG_MAX + STATE_MAX + HISTORY_MAX + MANIFEST_MAX + PLANS_MAX + SQLITE_MAX + RESERVED_MAX
}

#[cfg(test)]
mod tests {
    use super::{METADATA_TOTAL_MAX, MetadataFile, declared_total};

    #[test]
    fn caps_match_the_documented_budget() {
        assert_eq!(declared_total(), METADATA_TOTAL_MAX);
    }

    #[test]
    fn manifest_cap_is_larger_than_state_cap() {
        assert!(MetadataFile::Manifest.cap() > MetadataFile::State.cap());
    }

    #[test]
    fn relative_paths_are_stable() {
        assert_eq!(MetadataFile::Config.relative_path(), "config.toml");
        assert_eq!(MetadataFile::State.relative_path(), "state.json");
        assert_eq!(MetadataFile::History.relative_path(), "history.jsonl");
        assert_eq!(
            MetadataFile::Manifest.relative_path(),
            "quarantine/manifest.json"
        );
        assert_eq!(
            MetadataFile::Sqlite.relative_path(),
            "sqlite-operations.json"
        );
    }
}
