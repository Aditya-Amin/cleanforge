//! Bounded cleanup history (`history.jsonl`).
//!
//! History is append-only in intent but physically rewritten atomically as a
//! whole file: at most 128 KiB, oldest entries dropped first. This is the only
//! metadata file allowed to discard records automatically, and it never holds
//! anything that is needed to restore files — quarantine manifests do that and
//! must never be pruned.
//!
//! Accounting rules encoded in the record shape:
//!
//! * `bytes_quarantined` is apparent space that moved aside, not reclaimed
//!   space; `bytes_quarantined_allocated` is the allocated (primary) figure;
//! * `bytes_recovered` is the measured free-space delta and never includes
//!   quarantined or database-freed bytes.

use std::collections::VecDeque;
use std::path::Path;

use serde::{Deserialize, Serialize};

use super::MetadataError;
use super::limits::HISTORY_MAX;
use super::storage;

/// One cleanup or restore event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HistoryEntry {
    /// Operation identifier, unique per cleanup.
    pub id: String,
    /// Milliseconds since the Unix epoch.
    pub at_unix_ms: u64,
    /// Cleanup source, for example an adapter id or `manual`.
    pub source: String,
    /// Number of items processed.
    pub items: u32,
    /// Bytes physically removed from the filesystem.
    pub bytes_deleted: u64,
    /// Apparent bytes moved into quarantine. Not reclaimed space.
    ///
    /// New records also carry [`HistoryEntry::bytes_quarantined_allocated`];
    /// this apparent field remains for older records and as secondary detail.
    pub bytes_quarantined: u64,
    /// Allocated bytes moved into quarantine, when measured.
    #[serde(default)]
    pub bytes_quarantined_allocated: Option<u64>,
    /// Measured free-space gain attributable to this operation.
    pub bytes_recovered: u64,
    /// Items that failed and need user attention.
    pub failures: u32,
    /// Items restored from quarantine during this operation.
    pub restores: u32,
}

/// Result of persisting the history.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SaveOutcome {
    /// Entries written after pruning.
    pub written: usize,
    /// Oldest entries dropped to stay within the budget.
    pub pruned: usize,
}

/// In-memory bounded history.
#[derive(Debug, Default, Clone)]
pub struct History {
    entries: VecDeque<HistoryEntry>,
}

impl History {
    /// Load history from disk, returning an empty history when absent.
    ///
    /// # Errors
    ///
    /// Returns [`MetadataError`] when the file exceeds its budget, cannot be
    /// read, or contains a line that is not a valid entry.
    pub fn load(path: &Path) -> Result<Self, MetadataError> {
        let Some(bytes) = storage::read_bounded(path, HISTORY_MAX, "history.jsonl")? else {
            return Ok(Self::default());
        };

        let mut entries = VecDeque::new();
        for (index, line) in bytes.split(|byte| *byte == b'\n').enumerate() {
            let line = line.trim_ascii();
            if line.is_empty() {
                continue;
            }
            let entry: HistoryEntry =
                serde_json::from_slice(line).map_err(|source| MetadataError::JsonParseAtLine {
                    path: path.to_path_buf(),
                    line: index + 1,
                    source,
                })?;
            entries.push_back(entry);
        }
        Ok(Self { entries })
    }

    /// Number of in-memory entries.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether no entries are held.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Iterate entries oldest first.
    pub fn entries(&self) -> impl Iterator<Item = &HistoryEntry> {
        self.entries.iter()
    }

    /// Append an entry in memory. Persistence happens on [`History::save`].
    pub fn push(&mut self, entry: HistoryEntry) {
        self.entries.push_back(entry);
    }

    /// Serialize the history, dropping oldest entries until it fits.
    ///
    /// # Errors
    ///
    /// Returns [`MetadataError::BudgetExceeded`] when a single entry cannot fit
    /// within [`HISTORY_MAX`], and [`MetadataError`] for write failures.
    pub fn save(&self, path: &Path) -> Result<SaveOutcome, MetadataError> {
        let mut encoded: VecDeque<Vec<u8>> = self
            .entries
            .iter()
            .map(|entry| {
                let mut line =
                    serde_json::to_vec(entry).map_err(|source| MetadataError::JsonEncode {
                        what: "history.jsonl",
                        source,
                    })?;
                line.push(b'\n');
                Ok(line)
            })
            .collect::<Result<_, MetadataError>>()?;

        let cap = usize::try_from(HISTORY_MAX).unwrap_or(usize::MAX);
        let mut total: usize = encoded.iter().map(Vec::len).sum();
        let mut pruned = 0_usize;

        while total > cap {
            if encoded.len() <= 1 {
                return Err(MetadataError::BudgetExceeded {
                    file: "history.jsonl",
                    cap: HISTORY_MAX,
                    actual: u64::try_from(total).unwrap_or(u64::MAX),
                });
            }
            if let Some(removed) = encoded.pop_front() {
                total -= removed.len();
                pruned += 1;
            }
        }

        let mut bytes = Vec::with_capacity(total);
        for line in &encoded {
            bytes.extend_from_slice(line);
        }
        storage::write_atomic(path, &bytes, HISTORY_MAX, "history.jsonl")?;

        Ok(SaveOutcome {
            written: encoded.len(),
            pruned,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{HISTORY_MAX, History, HistoryEntry};
    use crate::metadata::MetadataError;

    fn entry(index: usize) -> HistoryEntry {
        HistoryEntry {
            id: format!("op-{index}"),
            at_unix_ms: 1_700_000_000_000 + u64::try_from(index).unwrap_or(0),
            source: "test".to_owned(),
            items: 1,
            bytes_deleted: 1024,
            bytes_quarantined: 0,
            bytes_quarantined_allocated: None,
            bytes_recovered: 1024,
            failures: 0,
            restores: 0,
        }
    }

    #[test]
    fn save_and_load_preserves_order() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("history.jsonl");

        let mut history = History::default();
        history.push(entry(1));
        history.push(entry(2));
        let outcome = history.save(&path).expect("save");
        assert_eq!(outcome.written, 2);
        assert_eq!(outcome.pruned, 0);

        let loaded = History::load(&path).expect("load");
        assert_eq!(loaded.len(), 2);
        assert_eq!(loaded.entries().next().expect("first").id, "op-1");
    }

    #[test]
    fn missing_history_is_empty() {
        let dir = tempfile::tempdir().expect("temp dir");
        let loaded = History::load(&dir.path().join("history.jsonl")).expect("load");
        assert!(loaded.is_empty());
    }

    #[test]
    fn save_prunes_oldest_entries_to_stay_in_budget() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("history.jsonl");

        let mut history = History::default();
        // Each entry is well over 100 bytes; 4000 entries exceed 128 KiB.
        for index in 0..4_000 {
            history.push(entry(index));
        }

        let outcome = history.save(&path).expect("save should prune, not fail");
        assert!(outcome.pruned > 0);
        assert!(outcome.written < 4_000);

        let metadata = std::fs::metadata(&path).expect("metadata");
        assert!(metadata.len() <= HISTORY_MAX);
        assert!(metadata.len() > 0);

        let loaded = History::load(&path).expect("load");
        assert_eq!(loaded.len(), outcome.written);
        // The newest entry must survive pruning.
        assert_eq!(
            loaded.entries().last().expect("newest").id,
            "op-3999".to_owned()
        );
    }

    #[test]
    fn a_single_oversized_entry_is_an_error_not_silent_loss() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("history.jsonl");

        let mut history = History::default();
        history.push(HistoryEntry {
            id: "x".repeat(200 * 1024),
            ..entry(0)
        });

        assert!(matches!(
            history.save(&path),
            Err(MetadataError::BudgetExceeded {
                file: "history.jsonl",
                ..
            })
        ));
    }

    #[test]
    fn corrupt_line_is_reported_with_line_number() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("history.jsonl");
        std::fs::write(&path, b"{}\nnot json\n").expect("seed");

        assert!(matches!(
            History::load(&path),
            Err(MetadataError::JsonParseAtLine { line: 1, .. })
        ));
    }

    #[test]
    fn blank_lines_are_tolerated() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("history.jsonl");
        let line = serde_json::to_vec(&entry(1)).expect("serialize");
        let mut content = line.clone();
        content.push(b'\n');
        content.extend_from_slice(b"\n");
        content.extend_from_slice(&line);
        content.push(b'\n');
        std::fs::write(&path, content).expect("seed");

        let loaded = History::load(&path).expect("load");
        assert_eq!(loaded.len(), 2);
    }

    #[test]
    fn crlf_edited_history_is_tolerated() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("history.jsonl");
        let line = serde_json::to_vec(&entry(1)).expect("serialize");
        let mut content = line.clone();
        content.extend_from_slice(b"\r\n");
        content.extend_from_slice(&line);
        content.extend_from_slice(b"\r\n");
        std::fs::write(&path, content).expect("seed");

        let loaded = History::load(&path).expect("load");
        assert_eq!(loaded.len(), 2);
    }
}
