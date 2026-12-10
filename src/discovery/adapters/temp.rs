//! Temporary directory adapter.
//!
//! Temporary directories are always `review`: contents are not classified,
//! active-file detection is not performed in P2, and a later planner must not
//! treat them as automatically removable. Protected entries inside the
//! directory downgrade the whole candidate to `protected`.

use std::path::Path;

use crate::core::candidate::{
    Candidate, CandidateCategory, CandidateConfidence, CandidateDraft, CandidateRisk,
    CandidateSource, CleanupEligibility, Evidence, EvidenceKind,
};
use crate::core::scan::DirectorySummary;
use crate::discovery::adapters::{finalize, mark_protected, protected_entries, size_evidence};

/// Build a temporary-directory candidate.
#[must_use]
pub fn candidate(path: &Path, summary: &DirectorySummary, in_home: bool) -> Option<Candidate> {
    if summary.apparent_bytes == 0 {
        return None;
    }

    let mut evidence = vec![
        Evidence::new(
            EvidenceKind::PlatformDefault,
            if in_home {
                "user temporary directory"
            } else {
                "system temporary directory"
            },
        ),
        size_evidence(summary),
        Evidence::new(
            EvidenceKind::Structure,
            "contents are unclassified and active files are not detected",
        ),
    ];
    let mut risk = CandidateRisk::Review;
    let mut eligibility = CleanupEligibility::ReviewRequired;
    mark_protected(
        &mut evidence,
        &mut risk,
        &mut eligibility,
        &protected_entries(path),
    );

    finalize(CandidateDraft {
        path: path.to_path_buf(),
        category: CandidateCategory::Temp,
        source: CandidateSource::TempDirectories,
        apparent_size: summary.apparent_bytes,
        allocated_size: summary.allocated_bytes,
        file_count: Some(summary.files),
        directory_count: Some(summary.directories),
        description: "Temporary directory; contents are not classified".to_owned(),
        evidence,
        risk,
        confidence: CandidateConfidence::High,
        eligibility,
    })
    .ok()
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::candidate;
    use crate::core::candidate::{CandidateCategory, CandidateRisk, CleanupEligibility};
    use crate::core::scan::DirectorySummary;

    fn summary(path: &Path, bytes: u64) -> DirectorySummary {
        DirectorySummary {
            path: path.to_path_buf(),
            depth: 0,
            apparent_bytes: bytes,
            allocated_bytes: Some(bytes),
            files: 1,
            directories: 0,
        }
    }

    #[test]
    fn temp_candidates_require_review() {
        let dir = tempfile::tempdir().expect("temp dir");
        std::fs::write(dir.path().join("f"), b"x").expect("write");

        let candidate = candidate(dir.path(), &summary(dir.path(), 10), false).expect("candidate");
        assert_eq!(candidate.category, CandidateCategory::Temp);
        assert_eq!(candidate.risk, CandidateRisk::Review);
        assert_eq!(candidate.eligibility, CleanupEligibility::ReviewRequired);
        assert!(!candidate.informational);
    }

    #[test]
    fn empty_temp_directories_are_not_reported() {
        let dir = tempfile::tempdir().expect("temp dir");
        assert!(candidate(dir.path(), &summary(dir.path(), 0), false).is_none());
    }

    #[test]
    fn protected_entries_downgrade_the_candidate() {
        let dir = tempfile::tempdir().expect("temp dir");
        std::fs::write(dir.path().join("session.db"), b"x").expect("write");

        let candidate = candidate(dir.path(), &summary(dir.path(), 10), false).expect("candidate");
        assert_eq!(candidate.risk, CandidateRisk::Protected);
        assert_eq!(candidate.eligibility, CleanupEligibility::Protected);
        assert!(candidate.evidence.iter().any(
            |evidence| evidence.kind == crate::core::candidate::EvidenceKind::ProtectedContent
        ));
    }
}
