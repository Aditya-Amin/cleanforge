//! Persisted plan store (`plans.json`).
//!
//! Plans are transient. When capacity is needed, executed or expired plans are
//! dropped first; a plan owns no payload, so pruning one is always safe.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::metadata::limits::PLANS_MAX;
use crate::metadata::storage;

use super::{MAX_PLANS, PLAN_SCHEMA_VERSION, PlanRecord};

/// Failures loading, saving or resolving plans.
#[derive(Debug, thiserror::Error)]
pub enum PlanError {
    /// An I/O operation failed.
    #[error("i/o error for {path}: {source}")]
    Io {
        /// Path involved.
        path: PathBuf,
        /// Underlying error.
        #[source]
        source: std::io::Error,
    },
    /// The document is structurally invalid.
    #[error("plan store is invalid: {0}")]
    Corrupt(String),
    /// The plan store would exceed its budget.
    #[error("plan metadata capacity exhausted; execute or discard existing plans first")]
    BudgetExceeded,
    /// The plan does not exist.
    #[error("plan `{0}` was not found")]
    NotFound(String),
    /// The plan expired.
    #[error("plan `{0}` has expired; build a new plan")]
    Expired(String),
    /// The plan was already executed.
    #[error("plan `{0}` was already executed; build a new plan")]
    AlreadyExecuted(String),
    /// The plan is empty.
    #[error("plan contains no executable candidates")]
    Empty,
}

/// The persisted document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlanStore {
    /// Schema version.
    pub schema_version: u32,
    /// Plans, oldest first.
    pub plans: Vec<PlanRecord>,
}

impl Default for PlanStore {
    fn default() -> Self {
        Self {
            schema_version: PLAN_SCHEMA_VERSION,
            plans: Vec::new(),
        }
    }
}

impl PlanStore {
    /// Load the store; a missing file is empty.
    ///
    /// # Errors
    ///
    /// Returns [`PlanError::Corrupt`] for unreadable or invalid documents.
    pub fn load(path: &Path) -> Result<Self, PlanError> {
        let Some(bytes) = storage::read_bounded(path, PLANS_MAX, "plans.json")
            .map_err(|error| PlanError::Corrupt(format!("cannot read plans: {error}")))?
        else {
            return Ok(Self::default());
        };

        let store: Self = serde_json::from_slice(&bytes)
            .map_err(|error| PlanError::Corrupt(format!("cannot parse plans: {error}")))?;
        if store.schema_version != PLAN_SCHEMA_VERSION {
            return Err(PlanError::Corrupt(format!(
                "unsupported plan schema version {}",
                store.schema_version
            )));
        }
        store.validate()?;
        Ok(store)
    }

    /// Find a plan by id.
    #[must_use]
    pub fn find(&self, plan_id: &str) -> Option<&PlanRecord> {
        self.plans.iter().find(|plan| plan.plan_id == plan_id)
    }

    /// Find a plan mutably.
    pub fn find_mut(&mut self, plan_id: &str) -> Option<&mut PlanRecord> {
        self.plans.iter_mut().find(|plan| plan.plan_id == plan_id)
    }

    /// Add a plan, rejecting duplicate ids.
    ///
    /// # Errors
    ///
    /// Returns [`PlanError::Corrupt`] for duplicate ids.
    pub fn insert(&mut self, plan: PlanRecord) -> Result<(), PlanError> {
        if self.find(&plan.plan_id).is_some() {
            return Err(PlanError::Corrupt(format!(
                "duplicate plan id `{}`",
                plan.plan_id
            )));
        }
        self.plans.push(plan);
        Ok(())
    }

    /// Persist the store after pruning.
    ///
    /// `keep` protects one plan from pruning during this write.
    ///
    /// # Errors
    ///
    /// Returns [`PlanError::BudgetExceeded`] when the plan cannot fit, and I/O
    /// errors when the write fails.
    pub fn save(&mut self, path: &Path, keep: Option<&str>, now_ms: u64) -> Result<(), PlanError> {
        self.validate()?;
        self.prune(keep, now_ms)?;
        let bytes = serde_json::to_vec(self)
            .map_err(|error| PlanError::Corrupt(format!("cannot encode plans: {error}")))?;
        storage::write_atomic(path, &bytes, PLANS_MAX, "plans.json").map_err(|error| {
            if matches!(error, crate::metadata::MetadataError::BudgetExceeded { .. }) {
                PlanError::BudgetExceeded
            } else {
                PlanError::Corrupt(format!("cannot write plans: {error}"))
            }
        })
    }

    /// Validate every persisted plan before it can be executed or extended.
    ///
    /// Plans are user-owned metadata, but a corrupted or hand-edited store
    /// must not be able to redirect a destructive operation outside its
    /// recorded root. Any inconsistent plan blocks the whole store.
    ///
    /// # Errors
    ///
    /// Returns [`PlanError::Corrupt`] for duplicate ids, invalid roots, paths
    /// outside the root, inconsistent identities, or overlapping candidates.
    pub fn validate(&self) -> Result<(), PlanError> {
        let mut plan_ids = HashSet::new();
        for plan in &self.plans {
            if plan.plan_id.is_empty() || !plan_ids.insert(plan.plan_id.as_str()) {
                return Err(PlanError::Corrupt(format!(
                    "duplicate or empty plan id `{}`",
                    plan.plan_id
                )));
            }
            if plan.candidates.len() > crate::plan::MAX_PLAN_CANDIDATES {
                return Err(PlanError::Corrupt(format!(
                    "plan `{}` exceeds the {}-candidate limit",
                    plan.plan_id,
                    crate::plan::MAX_PLAN_CANDIDATES
                )));
            }
            let root = crate::safety::validate(&plan.root).map_err(|error| {
                PlanError::Corrupt(format!("invalid plan root for `{}`: {error}", plan.plan_id))
            })?;

            let mut candidate_ids = HashSet::new();
            let mut candidate_paths = HashSet::new();
            for candidate in &plan.candidates {
                if candidate.candidate_id.is_empty()
                    || !candidate_ids.insert(candidate.candidate_id.as_str())
                {
                    return Err(PlanError::Corrupt(format!(
                        "duplicate or empty candidate id in plan `{}`",
                        plan.plan_id
                    )));
                }
                let path = crate::safety::validate(&candidate.path).map_err(|error| {
                    PlanError::Corrupt(format!(
                        "candidate `{}` has an invalid path: {error}",
                        candidate.candidate_id
                    ))
                })?;
                // Equality is tolerated for plans written before the planner
                // rejected root candidates. The executor refuses it; loading
                // must not brick every other plan in the store.
                if path.as_path() != root.as_path() && !path.as_path().starts_with(root.as_path()) {
                    return Err(PlanError::Corrupt(format!(
                        "candidate `{}` is outside its plan root",
                        candidate.candidate_id
                    )));
                }
                if !candidate_paths.insert(path.to_path_buf()) {
                    return Err(PlanError::Corrupt(format!(
                        "duplicate candidate path in plan `{}`",
                        plan.plan_id
                    )));
                }

                match candidate.identity.kind {
                    crate::quarantine::SourceKind::File => {
                        if candidate.fingerprint.is_some()
                            || candidate.identity.file_size != Some(candidate.apparent_size)
                        {
                            return Err(PlanError::Corrupt(format!(
                                "file candidate `{}` has an inconsistent identity",
                                candidate.candidate_id
                            )));
                        }
                    }
                    crate::quarantine::SourceKind::Directory => {
                        if candidate.fingerprint.is_none() || candidate.identity.file_size.is_some()
                        {
                            return Err(PlanError::Corrupt(format!(
                                "directory candidate `{}` is missing content verification",
                                candidate.candidate_id
                            )));
                        }
                    }
                }
            }

            for (index, left) in plan.candidates.iter().enumerate() {
                for right in plan.candidates.iter().skip(index + 1) {
                    if left.path == right.path
                        || Path::new(&left.path).starts_with(Path::new(&right.path))
                        || Path::new(&right.path).starts_with(Path::new(&left.path))
                    {
                        return Err(PlanError::Corrupt(format!(
                            "overlapping candidates in plan `{}`",
                            plan.plan_id
                        )));
                    }
                }
            }
        }
        Ok(())
    }

    fn prune(&mut self, keep: Option<&str>, now_ms: u64) -> Result<(), PlanError> {
        let cap = usize::try_from(PLANS_MAX).unwrap_or(usize::MAX);

        while self.plans.len() > MAX_PLANS || self.encoded_len() > cap {
            let candidate = self
                .plans
                .iter()
                .position(|plan| {
                    Some(plan.plan_id.as_str()) != keep
                        && (plan.is_executed() || plan.is_expired(now_ms))
                })
                .or_else(|| {
                    if self.plans.len() > MAX_PLANS {
                        self.plans
                            .iter()
                            .position(|plan| Some(plan.plan_id.as_str()) != keep)
                    } else {
                        None
                    }
                });

            match candidate {
                Some(index) => {
                    let _removed = self.plans.remove(index);
                }
                None => return Err(PlanError::BudgetExceeded),
            }
        }
        Ok(())
    }

    fn encoded_len(&self) -> usize {
        serde_json::to_vec(self).map_or(usize::MAX, |bytes| bytes.len())
    }
}

/// Generate an id that is unique within the store.
#[must_use]
pub fn next_plan_id(store: &PlanStore, now_ms: u64) -> String {
    for sequence in 0..1_000_u32 {
        let candidate = format!("plan-{now_ms}-{sequence:03}");
        if store.find(&candidate).is_none() {
            return candidate;
        }
    }
    format!("plan-{now_ms}-overflow")
}

#[cfg(test)]
mod tests {
    use super::{PlanError, PlanStore, next_plan_id};
    use crate::plan::{DirectoryFingerprint, PlanCandidate, PlanRecord, SourceIdentity};
    use crate::quarantine::SourceKind;

    fn plan(id: &str, created: u64, expires: u64, executed: bool) -> PlanRecord {
        PlanRecord {
            plan_id: id.to_owned(),
            created_at_unix_ms: created,
            expires_at_unix_ms: expires,
            root: "/home/dev".to_owned(),
            candidates: Vec::new(),
            estimated_apparent_bytes: 0,
            estimated_allocated_bytes: Some(0),
            warnings: Vec::new(),
            executed_at_unix_ms: executed.then_some(created),
        }
    }

    #[test]
    fn missing_store_is_empty() {
        let dir = tempfile::tempdir().expect("temp dir");
        let store = PlanStore::load(&dir.path().join("plans.json")).expect("load");
        assert_eq!(store.plans.len(), 0);
    }

    #[test]
    fn insert_and_load_round_trip() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("plans.json");
        let mut store = PlanStore::default();
        store
            .insert(plan("plan-1", 100, 200, false))
            .expect("insert");
        store.save(&path, None, 150).expect("save");

        let loaded = PlanStore::load(&path).expect("load");
        assert_eq!(loaded.plans.len(), 1);
        assert_eq!(loaded.plans[0].plan_id, "plan-1");
    }

    #[test]
    fn duplicate_ids_are_rejected() {
        let mut store = PlanStore::default();
        store.insert(plan("plan-1", 1, 2, false)).expect("first");
        assert!(store.insert(plan("plan-1", 1, 2, false)).is_err());
    }

    #[test]
    fn executed_and_expired_plans_are_pruned_first() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("plans.json");
        let mut store = PlanStore::default();
        for index in 0..30 {
            let id = format!("plan-{index:03}");
            store
                .insert(plan(&id, 100, 200, index % 2 == 0))
                .expect("insert");
        }
        let live: Vec<String> = store
            .plans
            .iter()
            .filter(|plan| !plan.is_executed() && !plan.is_expired(150))
            .map(|plan| plan.plan_id.clone())
            .collect();
        store.save(&path, None, 150).expect("prune to fit");

        assert!(store.plans.len() <= crate::plan::MAX_PLANS);
        for id in live {
            assert!(
                store.find(&id).is_some(),
                "pruning must never drop executable plans while executed ones remain"
            );
        }
    }

    fn candidate(path: &str, kind: SourceKind) -> PlanCandidate {
        PlanCandidate {
            candidate_id: format!("cf-{path}"),
            path: path.to_owned(),
            category: "test".to_owned(),
            application: None,
            apparent_size: 1,
            allocated_size: None,
            shared_apparent_size: 0,
            shared_allocated_size: Some(0),
            identity: SourceIdentity {
                device: 1,
                inode: 2,
                kind,
                file_size: (kind == SourceKind::File).then_some(1),
                modified_secs: 1,
                modified_nanos: 0,
            },
            fingerprint: (kind == SourceKind::Directory).then(|| DirectoryFingerprint {
                entries: 0,
                bytes: 0,
                digest_a: "0".repeat(32),
                digest_b: "0".repeat(32),
            }),
        }
    }

    #[test]
    fn old_plan_shape_without_shared_fields_loads_unchanged() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("plans.json");
        let mut record = plan("plan-old", 1, u64::MAX, false);
        record
            .candidates
            .push(candidate("/home/dev/.npm", SourceKind::Directory));
        let mut store = PlanStore::default();
        store.plans.push(record);
        let mut value = serde_json::to_value(&store).expect("encode");
        let fields = value["plans"][0]["candidates"][0]
            .as_object_mut()
            .expect("candidate object");
        assert!(fields.remove("shared_apparent_size").is_some());
        assert!(fields.remove("shared_allocated_size").is_some());
        std::fs::write(&path, serde_json::to_vec(&value).expect("encode old")).expect("write");

        let loaded = PlanStore::load(&path).expect("old plan must load");
        let candidate = &loaded.plans[0].candidates[0];
        assert_eq!(candidate.shared_apparent_size, 0);
        assert_eq!(candidate.shared_allocated_size, None);
        assert_eq!(candidate.reclaimable_apparent_size(), 1);
    }

    #[test]
    fn unsafe_roots_and_paths_fail_closed_on_load() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("plans.json");

        let mut root_plan = plan("plan-root", 1, u64::MAX, false);
        root_plan.root = "/".to_owned();
        let mut store = PlanStore::default();
        store.plans.push(root_plan);
        std::fs::write(&path, serde_json::to_vec(&store).expect("encode")).expect("write");
        assert!(matches!(PlanStore::load(&path), Err(PlanError::Corrupt(_))));

        let mut outside_plan = plan("plan-outside", 1, u64::MAX, false);
        outside_plan
            .candidates
            .push(candidate("/etc/passwd", SourceKind::Directory));
        let mut store = PlanStore::default();
        store.plans.push(outside_plan);
        std::fs::write(&path, serde_json::to_vec(&store).expect("encode")).expect("write");
        assert!(matches!(PlanStore::load(&path), Err(PlanError::Corrupt(_))));
    }

    #[test]
    fn duplicate_plan_ids_fail_closed_on_load() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("plans.json");
        let mut store = PlanStore::default();
        store.plans.push(plan("plan-dup", 1, u64::MAX, false));
        store.plans.push(plan("plan-dup", 2, u64::MAX, false));
        std::fs::write(&path, serde_json::to_vec(&store).expect("encode")).expect("write");
        assert!(matches!(PlanStore::load(&path), Err(PlanError::Corrupt(_))));
    }

    #[test]
    fn overlapping_or_inconsistent_candidates_fail_closed_on_load() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("plans.json");

        let mut plan_record = plan("plan-overlap", 1, u64::MAX, false);
        plan_record.root = "/home/dev".to_owned();
        plan_record
            .candidates
            .push(candidate("/home/dev/.cache", SourceKind::Directory));
        plan_record
            .candidates
            .push(candidate("/home/dev/.cache/npm", SourceKind::Directory));
        let mut store = PlanStore::default();
        store.plans.push(plan_record);
        std::fs::write(&path, serde_json::to_vec(&store).expect("encode")).expect("write");
        assert!(matches!(PlanStore::load(&path), Err(PlanError::Corrupt(_))));

        let mut inconsistent = plan("plan-inconsistent", 1, u64::MAX, false);
        inconsistent.root = "/home/dev".to_owned();
        let mut file = candidate("/home/dev/file", SourceKind::File);
        file.identity.file_size = Some(999);
        inconsistent.candidates.push(file);
        let mut store = PlanStore::default();
        store.plans.push(inconsistent);
        std::fs::write(&path, serde_json::to_vec(&store).expect("encode")).expect("write");
        assert!(matches!(PlanStore::load(&path), Err(PlanError::Corrupt(_))));
    }

    #[test]
    fn corrupt_store_is_an_error() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("plans.json");
        std::fs::write(&path, b"{nope").expect("write");
        assert!(matches!(PlanStore::load(&path), Err(PlanError::Corrupt(_))));
    }

    #[test]
    fn ids_are_unique_and_ordered() {
        let mut store = PlanStore::default();
        let first = next_plan_id(&store, 42);
        store.insert(plan(&first, 42, 1000, false)).expect("insert");
        let second = next_plan_id(&store, 42);
        assert_ne!(first, second);
        assert!(first.starts_with("plan-42-"));
    }
}
