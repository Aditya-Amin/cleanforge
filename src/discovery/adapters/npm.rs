//! npm cache adapter.
//!
//! The cache is recognized by its `_cacache` directory, which npm creates for
//! its content-addressable store. A directory merely named `npm` is never
//! accepted. No npm command is executed and no file content is mutated.
//!
//! P4 hardening:
//!
//! * the `_cacache` layout (`content-v2` / `index-v5`) must be present before
//!   the cache can be planned automatically;
//! * one bounded `index-v5` entry may be read to corroborate registry
//!   request-cache evidence (at most 8 KiB, never followed through a symlink);
//! * top-level entries are inspected, bounded by the shared listing cap;
//! * recognized regenerable entries (`_logs`, `_npx`, legacy `_locks`, npm
//!   internal state files) keep the cache planning-eligible;
//! * unrecognized entries, symlinks, special files, a truncated listing or an
//!   unreadable top level downgrade the whole candidate to `review_required`,
//!   because the adapter cannot prove what would move;
//! * protected content (databases, credentials, `.env`, …) forces `protected`.
//!
//! Full-tree completeness (symlinks, special files, mount crossings, unreadable
//! entries and depth truncation) is enforced again by the planner's P3.1
//! fingerprint verification before anything is quarantined.

use std::io::Read as _;
use std::path::Path;

use crate::core::candidate::{
    CandidateCategory, CandidateConfidence, CandidateDraft, CandidateRisk, CandidateSource,
    CleanupEligibility, Evidence, EvidenceKind,
};
use crate::core::scan::DirectorySummary;
use crate::discovery::DiscoveryWarningKind;
use crate::discovery::adapters::{
    AdapterOutcome, mark_protected, origin_evidence, protected_entries, size_evidence,
};
use crate::discovery::env::LocatedPath;
use crate::discovery::verify;

/// Maximum entries inspected when parsing one `index-v5` entry.
const MAX_INDEX_ENTRIES: usize = 64;
/// Maximum directory depth walked below `index-v5`.
const MAX_INDEX_DEPTH: usize = 3;
/// Maximum bytes read from one index entry.
const MAX_INDEX_READ_BYTES: u64 = 8 * 1024;

/// Top-level entries that are known npm cache components or npm-internal
/// state. They are regenerable and never user content.
///
/// Anything not in this list is treated as unknown and forces review. The list
/// is intentionally small; adding an entry is a safety decision, not a
/// convenience.
const KNOWN_ENTRIES: &[&str] = &[
    "_cacache",
    "_logs",
    "_npx",
    "_locks",
    "_timing.json",
    "_update-notifier-last-checked",
    "anonymous-cli-metrics.json",
];

/// Verify and build an npm cache candidate.
///
/// Returns no candidate when `_cacache` is absent. A configured path that
/// exists but fails verification produces a warning; a default path is only
/// logged, because it is normal for a machine to have a partial npm directory.
#[must_use]
#[allow(clippy::too_many_lines)] // linear evidence assembly keeps the policy auditable
pub fn candidate(located: &LocatedPath, summary: &DirectorySummary) -> AdapterOutcome {
    let path = located.path.as_path();
    let mut outcome = AdapterOutcome::new();

    if !verify::real_dir_exists(path, "_cacache") {
        let message = "directory does not contain the npm _cacache store";
        if located.origin == crate::discovery::env::PathOrigin::Configuration {
            outcome.warn(path, DiscoveryWarningKind::VerificationFailed, message);
        } else {
            tracing::debug!(path = %path.display(), "{message}");
        }
        return outcome;
    }

    let cacache = path.join("_cacache");
    let has_content = verify::real_dir_exists(&cacache, "content-v2");
    let has_index = verify::real_dir_exists(&cacache, "index-v5");
    let layout_symlink =
        is_symlink(&cacache.join("content-v2")) || is_symlink(&cacache.join("index-v5"));

    let mut evidence = vec![
        origin_evidence(located.origin, "npm cache"),
        Evidence::new(EvidenceKind::Structure, "contains the npm _cacache store"),
        size_evidence(summary),
    ];

    let mut risk = CandidateRisk::Low;
    let mut eligibility = CleanupEligibility::PlanningEligible;
    let mut confidence = CandidateConfidence::High;

    if has_content || has_index {
        evidence.push(Evidence::new(
            EvidenceKind::Structure,
            format!(
                "_cacache layout: {}{}",
                if has_content { "content-v2" } else { "" },
                if has_index {
                    if has_content {
                        ", index-v5"
                    } else {
                        "index-v5"
                    }
                } else {
                    ""
                }
            ),
        ));
    } else {
        // `_cacache` exists but neither half of the documented layout does.
        // The path may be a cache that was never populated, or it may not be
        // an npm cache at all; do not plan it automatically.
        evidence.push(Evidence::new(
            EvidenceKind::Structure,
            "_cacache contains neither content-v2 nor index-v5",
        ));
        require_review(&mut risk, &mut eligibility);
        confidence = CandidateConfidence::Medium;
    }

    if layout_symlink {
        evidence.push(Evidence::new(
            EvidenceKind::Structure,
            "_cacache layout contains a symlink; contents cannot be verified",
        ));
        require_review(&mut risk, &mut eligibility);
    }

    if has_index && let Some(detail) = index_evidence(&cacache.join("index-v5")) {
        evidence.push(Evidence::new(EvidenceKind::Structure, detail));
    }

    let top = inspect_top_level(path);
    if top.unreadable {
        evidence.push(Evidence::new(
            EvidenceKind::Structure,
            "top level could not be inspected; contents cannot be verified",
        ));
        require_review(&mut risk, &mut eligibility);
    }
    if top.truncated {
        evidence.push(Evidence::new(
            EvidenceKind::Structure,
            "top-level listing was truncated; not every entry could be verified",
        ));
        require_review(&mut risk, &mut eligibility);
    }
    if !top.unknown.is_empty() {
        evidence.push(Evidence::new(
            EvidenceKind::Structure,
            format!(
                "unrecognized top-level entries require review: {}",
                summarize_names(&top.unknown)
            ),
        ));
        require_review(&mut risk, &mut eligibility);
    }
    if !top.symlinks.is_empty() {
        evidence.push(Evidence::new(
            EvidenceKind::Structure,
            format!(
                "top level contains symlinks whose targets cannot be verified: {}",
                summarize_names(&top.symlinks)
            ),
        ));
        require_review(&mut risk, &mut eligibility);
    }
    if !top.special.is_empty() {
        evidence.push(Evidence::new(
            EvidenceKind::Structure,
            format!(
                "top level contains special files that cannot be verified: {}",
                summarize_names(&top.special)
            ),
        ));
        require_review(&mut risk, &mut eligibility);
    }

    mark_protected(
        &mut evidence,
        &mut risk,
        &mut eligibility,
        &protected_entries(path),
    );

    outcome.push(CandidateDraft {
        path: path.to_path_buf(),
        category: CandidateCategory::NpmCache,
        source: CandidateSource::NpmCache,
        apparent_size: summary.apparent_bytes,
        allocated_size: summary.allocated_bytes,
        file_count: Some(summary.files),
        directory_count: Some(summary.directories),
        description: "Verified npm cache (content-addressable store)".to_owned(),
        evidence,
        risk,
        confidence,
        eligibility,
    });
    outcome
}

/// Whether a directory contains the npm cache structure, used by tests.
#[must_use]
pub fn is_verified(path: &Path) -> bool {
    verify::real_dir_exists(path, "_cacache")
}

/// Whether a path exists as a symlink, without following it.
fn is_symlink(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|metadata| metadata.file_type().is_symlink())
}

/// Downgrade planning eligibility to review without weakening a stronger
/// classification (protected stays protected).
fn require_review(risk: &mut CandidateRisk, eligibility: &mut CleanupEligibility) {
    if *risk == CandidateRisk::Low {
        *risk = CandidateRisk::Review;
    }
    if *eligibility == CleanupEligibility::PlanningEligible {
        *eligibility = CleanupEligibility::ReviewRequired;
    }
}

/// Bounded summary of entry names for evidence.
fn summarize_names(names: &[String]) -> String {
    const SHOWN: usize = 4;
    let mut text = names
        .iter()
        .take(SHOWN)
        .cloned()
        .collect::<Vec<_>>()
        .join(", ");
    if names.len() > SHOWN {
        use std::fmt::Write as _;
        let _ignored = write!(text, " (+{} more)", names.len() - SHOWN);
    }
    text
}

/// Top-level entries observed during a bounded inspection.
#[derive(Debug, Default)]
struct TopLevel {
    unknown: Vec<String>,
    symlinks: Vec<String>,
    special: Vec<String>,
    truncated: bool,
    unreadable: bool,
}

/// Inspect the top level of the cache root without following links.
fn inspect_top_level(path: &Path) -> TopLevel {
    let mut top = TopLevel::default();
    let Ok(listing) = verify::list_names(path, verify::MAX_LISTED_ENTRIES) else {
        top.unreadable = true;
        return top;
    };
    top.truncated = listing.truncated;

    for name in listing.names {
        if verify::is_protected_name(&name) {
            // Protected entries are classified by the shared policy below.
            continue;
        }
        match std::fs::symlink_metadata(path.join(&name)) {
            Ok(metadata) if metadata.file_type().is_symlink() => top.symlinks.push(name),
            Ok(metadata) if metadata.file_type().is_dir() || metadata.file_type().is_file() => {
                if !KNOWN_ENTRIES
                    .iter()
                    .any(|known| name.eq_ignore_ascii_case(known))
                {
                    top.unknown.push(name);
                }
            }
            Ok(_) => top.special.push(name),
            Err(_) => top.unknown.push(name),
        }
    }

    top
}

/// Read at most one small `index-v5` entry for registry evidence.
///
/// The walk is bounded by [`MAX_INDEX_ENTRIES`] and [`MAX_INDEX_DEPTH`]; the
/// read is bounded by [`MAX_INDEX_READ_BYTES`]. Symlinks and non-regular files
/// are skipped. Failure produces no evidence, never a warning.
fn index_evidence(index: &Path) -> Option<&'static str> {
    let mut pending = vec![(index.to_path_buf(), 0_usize)];
    let mut inspected = 0_usize;

    while let Some((directory, depth)) = pending.pop() {
        let Ok(entries) = std::fs::read_dir(&directory) else {
            continue;
        };
        for entry in entries.flatten() {
            inspected += 1;
            if inspected > MAX_INDEX_ENTRIES {
                return None;
            }
            let Ok(file_type) = entry.file_type() else {
                continue;
            };
            if file_type.is_symlink() {
                continue;
            }
            if file_type.is_dir() {
                if depth < MAX_INDEX_DEPTH {
                    pending.push((entry.path(), depth + 1));
                }
                continue;
            }
            if !file_type.is_file() {
                continue;
            }
            let Some(file) = verify::open_regular(&entry.path()) else {
                continue;
            };
            let mut buffer = Vec::new();
            if file
                .take(MAX_INDEX_READ_BYTES)
                .read_to_end(&mut buffer)
                .is_err()
            {
                continue;
            }
            let text = String::from_utf8_lossy(&buffer);
            return Some(
                if text.contains("request-cache") || text.contains("registry.npmjs.org") {
                    "index-v5 contains registry request-cache entries"
                } else if text.contains("integrity") {
                    "index-v5 contains package integrity entries"
                } else {
                    "index-v5 contains package index entries"
                },
            );
        }
    }

    None
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use super::candidate;
    use crate::core::candidate::{CandidateCategory, CandidateRisk, CleanupEligibility};
    use crate::core::scan::DirectorySummary;
    use crate::discovery::env::{LocatedPath, PathOrigin};

    fn summary(path: &Path) -> DirectorySummary {
        DirectorySummary {
            path: path.to_path_buf(),
            depth: 0,
            apparent_bytes: 100,
            allocated_bytes: Some(100),
            files: 3,
            directories: 2,
        }
    }

    fn located(path: &Path, origin: PathOrigin) -> LocatedPath {
        LocatedPath {
            path: path.to_path_buf(),
            origin,
        }
    }

    fn verified(dir: &tempfile::TempDir) {
        std::fs::create_dir_all(dir.path().join("_cacache/content-v2")).expect("mkdir");
        std::fs::create_dir_all(dir.path().join("_cacache/index-v5")).expect("mkdir");
    }

    #[test]
    fn verified_npm_cache_is_low_risk() {
        let dir = tempfile::tempdir().expect("temp dir");
        verified(&dir);

        let outcome = candidate(
            &located(dir.path(), PathOrigin::PlatformDefault),
            &summary(dir.path()),
        );
        assert_eq!(outcome.candidates.len(), 1);
        let candidate = &outcome.candidates[0];
        assert_eq!(candidate.category, CandidateCategory::NpmCache);
        assert_eq!(candidate.risk, CandidateRisk::Low);
        assert_eq!(candidate.eligibility, CleanupEligibility::PlanningEligible);
        assert!(
            candidate
                .evidence
                .iter()
                .any(|evidence| evidence.detail.contains("content-v2"))
        );
    }

    #[test]
    fn a_directory_named_npm_without_cacache_is_not_a_candidate() {
        let dir = tempfile::tempdir().expect("temp dir");
        std::fs::create_dir(dir.path().join("_logs")).expect("mkdir");

        let outcome = candidate(
            &located(dir.path(), PathOrigin::PlatformDefault),
            &summary(dir.path()),
        );
        assert!(outcome.candidates.is_empty());
        assert!(outcome.warnings.is_empty(), "default paths do not warn");
    }

    #[test]
    fn a_bad_configured_path_produces_a_warning() {
        let dir = tempfile::tempdir().expect("temp dir");
        std::fs::create_dir(dir.path().join("_logs")).expect("mkdir");

        let outcome = candidate(
            &located(dir.path(), PathOrigin::Configuration),
            &summary(dir.path()),
        );
        assert!(outcome.candidates.is_empty());
        assert_eq!(outcome.warnings.len(), 1);
        assert_eq!(
            outcome.warnings[0].kind,
            crate::discovery::DiscoveryWarningKind::VerificationFailed
        );
    }

    #[test]
    fn protected_content_downgrades_a_verified_cache() {
        let dir = tempfile::tempdir().expect("temp dir");
        std::fs::create_dir_all(dir.path().join("_cacache")).expect("mkdir");
        std::fs::write(dir.path().join("auth.db"), b"x").expect("write");

        let outcome = candidate(
            &located(dir.path(), PathOrigin::PlatformDefault),
            &summary(dir.path()),
        );
        let candidate = &outcome.candidates[0];
        assert_eq!(candidate.risk, CandidateRisk::Protected);
        assert_eq!(candidate.eligibility, CleanupEligibility::Protected);
    }

    #[test]
    fn is_verified_requires_cacache() {
        let dir = tempfile::tempdir().expect("temp dir");
        assert!(!super::is_verified(dir.path()));
        std::fs::create_dir(dir.path().join("_cacache")).expect("mkdir");
        assert!(super::is_verified(dir.path()));
    }

    #[test]
    fn path_origin_is_carried_into_evidence() {
        let dir = tempfile::tempdir().expect("temp dir");
        std::fs::create_dir(dir.path().join("_cacache")).expect("mkdir");
        let outcome = candidate(
            &LocatedPath {
                path: PathBuf::from(dir.path()),
                origin: PathOrigin::Configuration,
            },
            &summary(dir.path()),
        );
        assert!(
            outcome.candidates[0].evidence.iter().any(
                |evidence| evidence.kind == crate::core::candidate::EvidenceKind::Configuration
            )
        );
    }

    #[test]
    fn cacache_without_the_documented_layout_requires_review() {
        let dir = tempfile::tempdir().expect("temp dir");
        std::fs::create_dir(dir.path().join("_cacache")).expect("mkdir");

        let outcome = candidate(
            &located(dir.path(), PathOrigin::PlatformDefault),
            &summary(dir.path()),
        );
        let candidate = &outcome.candidates[0];
        assert_eq!(candidate.risk, CandidateRisk::Review);
        assert_eq!(candidate.eligibility, CleanupEligibility::ReviewRequired);
        assert_eq!(
            candidate.confidence,
            crate::core::candidate::CandidateConfidence::Medium
        );
    }

    #[test]
    fn known_regenerable_entries_stay_planning_eligible() {
        let dir = tempfile::tempdir().expect("temp dir");
        verified(&dir);
        std::fs::create_dir(dir.path().join("_logs")).expect("mkdir");
        std::fs::create_dir(dir.path().join("_npx")).expect("mkdir");
        std::fs::write(dir.path().join("_update-notifier-last-checked"), b"x").expect("write");

        let outcome = candidate(
            &located(dir.path(), PathOrigin::PlatformDefault),
            &summary(dir.path()),
        );
        let candidate = &outcome.candidates[0];
        assert_eq!(candidate.risk, CandidateRisk::Low);
        assert_eq!(candidate.eligibility, CleanupEligibility::PlanningEligible);
    }

    #[test]
    fn unrecognized_top_level_entries_require_review() {
        let dir = tempfile::tempdir().expect("temp dir");
        verified(&dir);
        std::fs::write(dir.path().join("notes.txt"), b"user content").expect("write");

        let outcome = candidate(
            &located(dir.path(), PathOrigin::PlatformDefault),
            &summary(dir.path()),
        );
        let candidate = &outcome.candidates[0];
        assert_eq!(candidate.risk, CandidateRisk::Review);
        assert_eq!(candidate.eligibility, CleanupEligibility::ReviewRequired);
        assert!(
            candidate
                .evidence
                .iter()
                .any(|evidence| evidence.detail.contains("notes.txt"))
        );
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_top_level_entries_require_review() {
        let dir = tempfile::tempdir().expect("temp dir");
        verified(&dir);
        std::os::unix::fs::symlink("/tmp", dir.path().join("link")).expect("symlink");

        let outcome = candidate(
            &located(dir.path(), PathOrigin::PlatformDefault),
            &summary(dir.path()),
        );
        let candidate = &outcome.candidates[0];
        assert_eq!(candidate.risk, CandidateRisk::Review);
        assert_eq!(candidate.eligibility, CleanupEligibility::ReviewRequired);
        assert!(
            candidate
                .evidence
                .iter()
                .any(|evidence| evidence.detail.contains("symlink"))
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_symlinked_cacache_layout_requires_review() {
        let dir = tempfile::tempdir().expect("temp dir");
        let target = tempfile::tempdir().expect("target");
        std::fs::create_dir(dir.path().join("_cacache")).expect("mkdir");
        std::fs::create_dir(dir.path().join("_cacache/index-v5")).expect("mkdir");
        std::os::unix::fs::symlink(target.path(), dir.path().join("_cacache/content-v2"))
            .expect("symlink");

        let outcome = candidate(
            &located(dir.path(), PathOrigin::PlatformDefault),
            &summary(dir.path()),
        );
        let candidate = &outcome.candidates[0];
        assert_eq!(candidate.risk, CandidateRisk::Review);
        assert_eq!(candidate.eligibility, CleanupEligibility::ReviewRequired);
        assert!(
            candidate
                .evidence
                .iter()
                .any(|evidence| evidence.detail.contains("layout contains a symlink"))
        );
    }

    #[cfg(unix)]
    #[test]
    fn special_top_level_entries_require_review() {
        use std::os::unix::net::UnixListener;

        let dir = tempfile::tempdir().expect("temp dir");
        verified(&dir);
        let _socket = UnixListener::bind(dir.path().join("socket")).expect("socket");

        let outcome = candidate(
            &located(dir.path(), PathOrigin::PlatformDefault),
            &summary(dir.path()),
        );
        let candidate = &outcome.candidates[0];
        assert_eq!(candidate.risk, CandidateRisk::Review);
        assert_eq!(candidate.eligibility, CleanupEligibility::ReviewRequired);
        assert!(
            candidate
                .evidence
                .iter()
                .any(|evidence| evidence.detail.contains("special file"))
        );
    }

    #[test]
    fn a_truncated_top_level_listing_requires_review() {
        let dir = tempfile::tempdir().expect("temp dir");
        verified(&dir);
        for index in 0..crate::discovery::verify::MAX_LISTED_ENTRIES + 5 {
            std::fs::write(dir.path().join(format!("f{index}")), b"x").expect("write");
        }

        let outcome = candidate(
            &located(dir.path(), PathOrigin::PlatformDefault),
            &summary(dir.path()),
        );
        let candidate = &outcome.candidates[0];
        assert_eq!(candidate.risk, CandidateRisk::Review);
        assert_eq!(candidate.eligibility, CleanupEligibility::ReviewRequired);
        assert!(
            candidate
                .evidence
                .iter()
                .any(|evidence| evidence.detail.contains("truncated"))
        );
    }

    #[test]
    fn index_entries_supply_bounded_registry_evidence() {
        let dir = tempfile::tempdir().expect("temp dir");
        verified(&dir);
        let entry = dir.path().join("_cacache/index-v5/ab/cd/entry");
        std::fs::create_dir_all(entry.parent().expect("parent")).expect("mkdir");
        std::fs::write(
            &entry,
            br#"{"key":"make-fetch-happen:request-cache:https://registry.npmjs.org/left-pad"}"#,
        )
        .expect("write");

        let outcome = candidate(
            &located(dir.path(), PathOrigin::PlatformDefault),
            &summary(dir.path()),
        );
        let candidate = &outcome.candidates[0];
        assert!(
            candidate
                .evidence
                .iter()
                .any(|evidence| evidence.detail.contains("request-cache"))
        );
    }
}
