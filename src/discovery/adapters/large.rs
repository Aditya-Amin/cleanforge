//! Informational large-directory adapter.
//!
//! Large directories are reported so users can see where space goes, but they
//! are never classified as removable. Protected locations and directories with
//! protected top-level entries are skipped entirely: an informational entry is
//! not worth normalizing a database or credential directory.

use crate::core::candidate::{
    Candidate, CandidateCategory, CandidateConfidence, CandidateDraft, CandidateRisk,
    CandidateSource, CleanupEligibility, Evidence, EvidenceKind,
};
use crate::core::scan::DirectorySummary;
use crate::discovery::adapters::finalize;
use crate::discovery::verify;

/// Build a large-directory candidate.
#[must_use]
pub fn candidate(summary: &DirectorySummary, min_size: u64) -> Option<Candidate> {
    if summary.depth == 0 || summary.primary_bytes() == 0 || summary.primary_bytes() < min_size {
        return None;
    }
    if verify::is_protected_location(&summary.path) {
        return None;
    }
    if !verify::protected_entries(&summary.path).is_empty() {
        return None;
    }

    let evidence = vec![
        Evidence::new(
            EvidenceKind::Size,
            format!(
                "{} bytes on disk, ranked among the largest directories",
                summary.primary_bytes()
            ),
        ),
        Evidence::new(
            EvidenceKind::Structure,
            "contents are not classified by any specific adapter",
        ),
    ];

    finalize(CandidateDraft {
        path: summary.path.clone(),
        category: CandidateCategory::LargeDirectory,
        source: CandidateSource::LargeDirectories,
        apparent_size: summary.apparent_bytes,
        allocated_size: summary.allocated_bytes,
        file_count: Some(summary.files),
        directory_count: Some(summary.directories),
        description: "Large directory; contents are not classified".to_owned(),
        evidence,
        risk: CandidateRisk::Review,
        confidence: CandidateConfidence::High,
        eligibility: CleanupEligibility::ReviewRequired,
    })
    .ok()
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::candidate;
    use crate::core::candidate::CandidateCategory;
    use crate::core::scan::DirectorySummary;

    fn summary(path: &Path, bytes: u64) -> DirectorySummary {
        DirectorySummary {
            path: path.to_path_buf(),
            depth: 2,
            apparent_bytes: bytes,
            allocated_bytes: Some(bytes),
            files: 5,
            directories: 1,
        }
    }

    #[test]
    fn large_directories_are_informational() {
        let dir = tempfile::tempdir().expect("temp dir");
        let candidate = candidate(&summary(dir.path(), 1000), 100).expect("candidate");
        assert_eq!(candidate.category, CandidateCategory::LargeDirectory);
        assert!(candidate.informational);
    }

    #[test]
    fn minimum_size_is_enforced() {
        let dir = tempfile::tempdir().expect("temp dir");
        assert!(candidate(&summary(dir.path(), 100), 1000).is_none());
        assert!(candidate(&summary(dir.path(), 0), 0).is_none());
    }

    #[test]
    fn protected_locations_are_skipped() {
        let dir = tempfile::tempdir().expect("temp dir");
        let config = dir.path().join(".config").join("app");
        std::fs::create_dir_all(&config).expect("mkdir");
        assert!(candidate(&summary(&config, 1000), 0).is_none());
    }

    #[test]
    fn directories_with_protected_entries_are_skipped() {
        let dir = tempfile::tempdir().expect("temp dir");
        std::fs::write(dir.path().join("app.sqlite"), b"x").expect("write");
        assert!(candidate(&summary(dir.path(), 1000), 0).is_none());
    }
}
