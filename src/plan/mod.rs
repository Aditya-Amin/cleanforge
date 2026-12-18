//! Cleanup plans.
//!
//! A plan is a bounded, persisted snapshot of candidates that were
//! `planning_eligible` at plan time, together with the filesystem identity each
//! target had at that moment. The executor revalidates every identity against
//! live state; a plan is never permission to skip checks.
//!
//! Plans are transient metadata: they expire, are pruned, and never own
//! quarantine payloads.

pub mod fingerprint;
pub mod planner;
pub mod store;

use serde::{Deserialize, Serialize};

pub use fingerprint::{
    DirectoryFingerprint, FingerprintAccumulator, MeasuredDirectory, measure_directory,
};
pub use planner::{ExcludedCandidate, ExclusionReason, PlanBuild, build_plan, build_plan_approved};
pub use store::{PlanError, PlanStore, next_plan_id};

use crate::quarantine::SourceKind;

/// Plan schema version written by this build.
pub const PLAN_SCHEMA_VERSION: u32 = 1;
/// Maximum candidates in one plan.
pub const MAX_PLAN_CANDIDATES: usize = 100;
/// Maximum retained plans.
pub const MAX_PLANS: usize = 20;
/// How long a plan may be executed after creation.
pub const PLAN_TTL_MS: u64 = 24 * 60 * 60 * 1000;

/// Filesystem identity captured at plan time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceIdentity {
    /// Device id.
    pub device: u64,
    /// Inode number.
    pub inode: u64,
    /// Object kind.
    pub kind: SourceKind,
    /// Apparent file length (`st_size`) for regular files; `None` for
    /// directories. Identity only, never a reporting size.
    pub file_size: Option<u64>,
    /// Modification time, seconds part.
    pub modified_secs: i64,
    /// Modification time, nanoseconds part.
    pub modified_nanos: i64,
}

/// One planned target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlanCandidate {
    /// Candidate id from discovery.
    pub candidate_id: String,
    /// Absolute path, valid UTF-8.
    pub path: String,
    /// Stable category identifier.
    pub category: String,
    /// Application identifier derived from the adapter, when applicable.
    #[serde(default)]
    pub application: Option<String>,
    /// Apparent bytes measured by discovery.
    pub apparent_size: u64,
    /// Allocated bytes measured by discovery/planning.
    pub allocated_size: Option<u64>,
    /// Apparent bytes of multi-link files in this candidate.
    ///
    /// Candidate estimates exclude these bytes because the other links may lie
    /// outside the candidate, so moving it may not free them. Old plans decode
    /// this as `0`, which preserves their original estimates.
    #[serde(default)]
    pub shared_apparent_size: u64,
    /// Allocated bytes of the same multi-link files, when all were reported.
    #[serde(default)]
    pub shared_allocated_size: Option<u64>,
    /// Identity captured when the plan was built.
    pub identity: SourceIdentity,
    /// Metadata fingerprint for directory targets.
    #[serde(default)]
    pub fingerprint: Option<DirectoryFingerprint>,
}

/// A persisted plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlanRecord {
    /// Unique plan id.
    pub plan_id: String,
    /// Creation timestamp.
    pub created_at_unix_ms: u64,
    /// Expiry timestamp.
    pub expires_at_unix_ms: u64,
    /// Discovery root the candidates came from.
    pub root: String,
    /// Planned candidates, sorted by path.
    pub candidates: Vec<PlanCandidate>,
    /// Conservative reclaimable apparent bytes: candidate tree minus shared
    /// hard-link data. Old plans retain their original stored value.
    pub estimated_apparent_bytes: u64,
    /// Conservative reclaimable allocated bytes when every candidate reported
    /// them. This is the primary estimate; shared hard-link data is excluded.
    pub estimated_allocated_bytes: Option<u64>,
    /// Human-readable warnings collected while planning.
    pub warnings: Vec<String>,
    /// When the plan was executed, if it has been.
    #[serde(default)]
    pub executed_at_unix_ms: Option<u64>,
}

impl PlanCandidate {
    /// Conservative reclaimable apparent bytes: full tree minus shared data.
    #[must_use]
    pub fn reclaimable_apparent_size(&self) -> u64 {
        self.apparent_size.saturating_sub(self.shared_apparent_size)
    }

    /// Conservative reclaimable allocated bytes, falling back to apparent.
    #[must_use]
    pub fn reclaimable_allocated_size(&self) -> u64 {
        self.allocated_size.map_or_else(
            || self.reclaimable_apparent_size(),
            |allocated| {
                allocated.saturating_sub(
                    self.shared_allocated_size
                        .unwrap_or(self.shared_apparent_size),
                )
            },
        )
    }

    /// Allocated bytes when available, otherwise apparent bytes.
    #[must_use]
    pub fn primary_size(&self) -> u64 {
        crate::core::scan::primary_bytes(self.apparent_size, self.allocated_size)
    }
}

impl PlanRecord {
    /// Whether the plan has expired at `now_ms`.
    #[must_use]
    pub fn is_expired(&self, now_ms: u64) -> bool {
        now_ms >= self.expires_at_unix_ms
    }

    /// Whether the plan was already executed.
    #[must_use]
    pub fn is_executed(&self) -> bool {
        self.executed_at_unix_ms.is_some()
    }

    /// Root as a path.
    #[must_use]
    pub fn root_path(&self) -> std::path::PathBuf {
        std::path::PathBuf::from(&self.root)
    }
}

#[cfg(test)]
mod tests {
    use super::{PlanRecord, SourceIdentity};
    use crate::quarantine::SourceKind;

    fn plan() -> PlanRecord {
        PlanRecord {
            plan_id: "plan-1".to_owned(),
            created_at_unix_ms: 100,
            expires_at_unix_ms: 200,
            root: "/home/dev".to_owned(),
            candidates: Vec::new(),
            estimated_apparent_bytes: 0,
            estimated_allocated_bytes: Some(0),
            warnings: Vec::new(),
            executed_at_unix_ms: None,
        }
    }

    #[test]
    fn expiry_and_execution_are_reported() {
        let plan = plan();
        assert!(!plan.is_expired(199));
        assert!(plan.is_expired(200));
        assert!(!plan.is_executed());
    }

    #[test]
    fn old_plan_candidates_default_shared_bytes_to_zero() {
        let candidate = serde_json::json!({
            "candidate_id": "cf-old",
            "path": "/home/dev/.npm",
            "category": "npm_cache",
            "apparent_size": 1000,
            "allocated_size": 400,
            "identity": {
                "device": 1,
                "inode": 2,
                "kind": "directory",
                "file_size": null,
                "modified_secs": 3,
                "modified_nanos": 4
            }
        });
        let decoded: super::PlanCandidate =
            serde_json::from_value(candidate).expect("old candidate must load");
        assert_eq!(decoded.shared_apparent_size, 0);
        assert_eq!(decoded.shared_allocated_size, None);
        assert_eq!(decoded.reclaimable_apparent_size(), 1000);
        assert_eq!(decoded.reclaimable_allocated_size(), 400);
    }

    #[test]
    fn shared_bytes_are_excluded_from_reclaimable_estimates() {
        let candidate = super::PlanCandidate {
            candidate_id: "cf-new".to_owned(),
            path: "/home/dev/.npm".to_owned(),
            category: "npm_cache".to_owned(),
            application: None,
            apparent_size: 1000,
            allocated_size: Some(400),
            shared_apparent_size: 600,
            shared_allocated_size: Some(100),
            identity: SourceIdentity {
                device: 1,
                inode: 2,
                kind: SourceKind::Directory,
                file_size: None,
                modified_secs: 3,
                modified_nanos: 4,
            },
            fingerprint: None,
        };
        assert_eq!(candidate.reclaimable_apparent_size(), 400);
        assert_eq!(candidate.reclaimable_allocated_size(), 300);
    }

    #[test]
    fn identity_round_trips_through_json() {
        let identity = SourceIdentity {
            device: 1,
            inode: 2,
            kind: SourceKind::Directory,
            file_size: None,
            modified_secs: 3,
            modified_nanos: 4,
        };
        let json = serde_json::to_string(&identity).expect("encode");
        let decoded: SourceIdentity = serde_json::from_str(&json).expect("decode");
        assert_eq!(decoded, identity);
    }
}
