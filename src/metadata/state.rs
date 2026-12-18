//! Small persistent state (`state.json`).
//!
//! State is limited to facts needed to render the next session's dashboard:
//! when CleanForge was first run and what the last invocation was. Scan
//! results, file listings and candidate metadata are never persisted.

use std::path::Path;

use serde::{Deserialize, Serialize};

use super::MetadataError;
use super::limits::STATE_MAX;
use super::storage;

/// Schema version written by this build.
pub const STATE_SCHEMA_VERSION: u32 = 1;

/// Root state document.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct State {
    /// Schema version of this document.
    pub schema_version: u32,
    /// Milliseconds since the Unix epoch of the first recorded run.
    pub first_seen_unix_ms: u64,
    /// The most recent command that completed its startup checks.
    pub last_run: Option<RunRecord>,
    /// Summary of the most recent AI investigation, when one has run.
    ///
    /// Additive and optional: documents written before AI investigations
    /// existed simply have no such field. Contains no transcript and no
    /// secret — see `agent::config::RunSummary`.
    #[serde(default)]
    pub last_agent_run: Option<crate::agent::config::RunSummary>,
}

/// One recorded invocation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunRecord {
    /// Command label, for example `doctor`.
    pub command: String,
    /// Milliseconds since the Unix epoch.
    pub at_unix_ms: u64,
    /// CleanForge version that performed the run.
    pub version: String,
}

impl State {
    /// Create the initial state document.
    #[must_use]
    pub fn new(first_seen_unix_ms: u64) -> Self {
        Self {
            schema_version: STATE_SCHEMA_VERSION,
            first_seen_unix_ms,
            last_run: None,
            last_agent_run: None,
        }
    }

    /// Record a completed invocation.
    pub fn record_run(&mut self, command: &str, version: &str, at_unix_ms: u64) {
        self.last_run = Some(RunRecord {
            command: command.to_owned(),
            at_unix_ms,
            version: version.to_owned(),
        });
    }

    /// Load state, returning `None` when the file does not exist.
    ///
    /// # Errors
    ///
    /// Returns [`MetadataError`] when the file exceeds its budget, cannot be
    /// read, is not valid JSON for this schema, or declares an unsupported
    /// schema version.
    pub fn load(path: &Path) -> Result<Option<Self>, MetadataError> {
        let Some(bytes) = storage::read_bounded(path, STATE_MAX, "state.json")? else {
            return Ok(None);
        };

        let state: Self =
            serde_json::from_slice(&bytes).map_err(|source| MetadataError::JsonParse {
                path: path.to_path_buf(),
                source,
            })?;

        if state.schema_version != STATE_SCHEMA_VERSION {
            return Err(MetadataError::SchemaVersion {
                what: "state.json",
                found: state.schema_version,
                supported: STATE_SCHEMA_VERSION,
            });
        }
        Ok(Some(state))
    }

    /// Write state atomically within its budget.
    ///
    /// # Errors
    ///
    /// Returns [`MetadataError`] when serialization fails or the document
    /// exceeds [`STATE_MAX`].
    pub fn save(&self, path: &Path) -> Result<(), MetadataError> {
        let bytes = serde_json::to_vec(self).map_err(|source| MetadataError::JsonEncode {
            what: "state.json",
            source,
        })?;
        storage::write_atomic(path, &bytes, STATE_MAX, "state.json")
    }
}

#[cfg(test)]
mod tests {
    use super::{STATE_SCHEMA_VERSION, State};
    use crate::metadata::MetadataError;

    #[test]
    fn a_state_without_an_agent_run_still_loads() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("state.json");
        std::fs::write(
            &path,
            br#"{"schema_version": 1, "first_seen_unix_ms": 5, "last_run": null}"#,
        )
        .expect("seed");
        let loaded = State::load(&path).expect("load").expect("present");
        assert_eq!(loaded.first_seen_unix_ms, 5);
        assert!(loaded.last_agent_run.is_none());
    }

    #[test]
    fn new_state_has_no_last_run() {
        let state = State::new(1_700_000_000_000);
        assert_eq!(state.schema_version, STATE_SCHEMA_VERSION);
        assert!(state.last_run.is_none());
    }

    #[test]
    fn save_and_load_round_trip() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("state.json");

        let mut state = State::new(1_700_000_000_000);
        state.record_run("doctor", "0.1.0", 1_700_000_001_000);
        state.save(&path).expect("save");

        let loaded = State::load(&path).expect("load").expect("present");
        assert_eq!(loaded, state);
        let last_run = loaded.last_run.expect("last run");
        assert_eq!(last_run.command, "doctor");
        assert_eq!(last_run.version, "0.1.0");
    }

    #[test]
    fn missing_state_is_absent_not_an_error() {
        let dir = tempfile::tempdir().expect("temp dir");
        assert!(
            State::load(&dir.path().join("state.json"))
                .expect("load")
                .is_none()
        );
    }

    #[test]
    fn corrupt_state_is_reported() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("state.json");
        std::fs::write(&path, b"{\"schema_version\": 1, ").expect("seed");

        assert!(matches!(
            State::load(&path),
            Err(MetadataError::JsonParse { .. })
        ));
    }

    #[test]
    fn unsupported_schema_is_reported() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("state.json");
        std::fs::write(
            &path,
            br#"{"schema_version": 2, "first_seen_unix_ms": 0, "last_run": null}"#,
        )
        .expect("seed");

        assert!(matches!(
            State::load(&path),
            Err(MetadataError::SchemaVersion {
                what: "state.json",
                found: 2,
                ..
            })
        ));
    }

    #[test]
    fn unknown_fields_are_rejected() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("state.json");
        std::fs::write(
            &path,
            br#"{"schema_version": 1, "first_seen_unix_ms": 0, "last_run": null, "extra": true}"#,
        )
        .expect("seed");

        assert!(matches!(
            State::load(&path),
            Err(MetadataError::JsonParse { .. })
        ));
    }
}
