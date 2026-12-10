//! Generic user cache adapter.
//!
//! `~/.cache` (or `%LOCALAPPDATA%`) mixes known caches with unknown
//! application data. It is therefore reported as `review`, never as a verified
//! cache. Known cache subdirectories are reported by their own adapters with
//! stronger evidence.

use std::path::Path;

use crate::core::candidate::{
    Candidate, CandidateCategory, CandidateConfidence, CandidateDraft, CandidateRisk,
    CandidateSource, CleanupEligibility, Evidence, EvidenceKind,
};
use crate::core::scan::DirectorySummary;
use crate::discovery::adapters::{finalize, mark_protected, protected_entries, size_evidence};
use crate::discovery::verify;

/// Directory names that are recognizable cache implementations.
const RECOGNIZED_CACHES: &[&str] = &[
    "chromium",
    "electron",
    "fontconfig",
    "go-build",
    "google-chrome",
    "mesa_shader_cache",
    "mozilla",
    "npm",
    "pip",
    "pnpm",
    "thumbnails",
    "uv",
    "yarn",
];

/// Build a user-cache candidate.
#[must_use]
pub fn candidate(path: &Path, summary: &DirectorySummary) -> Option<Candidate> {
    if summary.apparent_bytes == 0 {
        return None;
    }

    let listing = verify::list_names(path, verify::MAX_LISTED_ENTRIES);
    let (recognized, total, truncated) = match &listing {
        Ok(listing) => {
            let recognized = listing
                .names
                .iter()
                .filter(|name| {
                    RECOGNIZED_CACHES
                        .iter()
                        .any(|known| name.eq_ignore_ascii_case(known))
                })
                .count();
            (recognized, listing.names.len(), listing.truncated)
        }
        Err(_) => (0, 0, false),
    };

    let mut evidence = vec![
        Evidence::new(
            EvidenceKind::PlatformDefault,
            "user cache root for the current platform",
        ),
        Evidence::new(
            EvidenceKind::Structure,
            format!(
                "top-level entries: {total}{}, {recognized} recognized cache name(s)",
                if truncated {
                    " (listing truncated)"
                } else {
                    ""
                }
            ),
        ),
        size_evidence(summary),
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
        category: CandidateCategory::Cache,
        source: CandidateSource::UserCache,
        apparent_size: summary.apparent_bytes,
        allocated_size: summary.allocated_bytes,
        file_count: Some(summary.files),
        directory_count: Some(summary.directories),
        description: "User cache root; mixes known caches with unknown application data".to_owned(),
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
            directories: 2,
        }
    }

    #[test]
    fn cache_root_requires_review() {
        let dir = tempfile::tempdir().expect("temp dir");
        std::fs::create_dir(dir.path().join("pip")).expect("mkdir");
        std::fs::create_dir(dir.path().join("unknown-app")).expect("mkdir");

        let candidate = candidate(dir.path(), &summary(dir.path(), 100)).expect("candidate");
        assert_eq!(candidate.category, CandidateCategory::Cache);
        assert_eq!(candidate.risk, CandidateRisk::Review);
        assert_eq!(candidate.eligibility, CleanupEligibility::ReviewRequired);
        assert!(
            candidate
                .evidence
                .iter()
                .any(|evidence| evidence.detail.contains("1 recognized"))
        );
    }

    #[test]
    fn cache_root_is_protected_when_it_contains_state() {
        let dir = tempfile::tempdir().expect("temp dir");
        std::fs::write(dir.path().join("state.sqlite"), b"x").expect("write");

        let candidate = candidate(dir.path(), &summary(dir.path(), 100)).expect("candidate");
        assert_eq!(candidate.risk, CandidateRisk::Protected);
        assert_eq!(candidate.eligibility, CleanupEligibility::Protected);
    }

    #[test]
    fn empty_cache_root_is_not_reported() {
        let dir = tempfile::tempdir().expect("temp dir");
        assert!(candidate(dir.path(), &summary(dir.path(), 0)).is_none());
    }
}
