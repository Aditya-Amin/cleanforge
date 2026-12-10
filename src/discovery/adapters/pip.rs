//! pip cache adapter.
//!
//! pip's cache is recognized by its HTTP cache or locally built wheel
//! directories (`http-v2`, `http`, `wheels`). A directory merely named `pip`
//! is never accepted, and no pip command is executed.
//!
//! P4 hardening:
//!
//! * the documented layouts are inspected with a bounded walk (entry count,
//!   depth and read size are capped);
//! * `selfcheck/` is recognized as pip's version-check state and its small
//!   hashed JSON file is read for `last_check` / `pypi_version` evidence;
//! * top-level entries are inspected, bounded by the shared listing cap;
//! * unknown entries, symlinks, special files, a truncated top-level listing,
//!   unreadable entries and an empty/unrecognized layout downgrade the
//!   candidate to `review_required`;
//! * the deep layout probe is a bounded sample; reaching its cap is recorded as
//!   evidence, while the planner's P3.1 fingerprint performs the full-tree
//!   completeness check before anything is quarantined;
//! * configuration, credentials, databases and Python source files force
//!   `protected`.

use std::io::Read as _;
use std::path::Path;

use crate::core::candidate::{
    CandidateCategory, CandidateConfidence, CandidateDraft, CandidateRisk, CandidateSource,
    CleanupEligibility, Evidence, EvidenceKind,
};
use crate::core::scan::DirectorySummary;
use crate::discovery::DiscoveryWarningKind;
use crate::discovery::adapters::{AdapterOutcome, mark_protected, origin_evidence, size_evidence};
use crate::discovery::env::{LocatedPath, PathOrigin};
use crate::discovery::verify;

/// Recognized pip cache layout directories.
const KNOWN_ENTRIES: &[&str] = &["http-v2", "http", "wheels", "selfcheck"];
/// Maximum entries inspected below one layout directory.
const MAX_LAYOUT_ENTRIES: usize = 1024;
/// Maximum depth walked below `http-v2` / `http`.
const MAX_HTTP_DEPTH: usize = 3;
/// Maximum depth walked below `wheels` (four hash directories plus the wheel).
const MAX_WHEELS_DEPTH: usize = 6;
/// Maximum entries inspected inside `selfcheck`.
const MAX_SELFCHECK_ENTRIES: usize = 8;
/// Maximum bytes read from one self-check state file.
const MAX_SELFCHECK_BYTES: u64 = 16 * 1024;

/// Configuration and project files that must never be treated as cache.
const PIP_PROTECTED_NAMES: &[&str] = &[
    "pip.conf",
    "pip.ini",
    ".pypirc",
    "pypirc",
    ".pydistutils.cfg",
    "pyproject.toml",
    "setup.py",
    "setup.cfg",
    "pipfile",
    "pipfile.lock",
    "poetry.lock",
    "uv.lock",
];

/// Python source/bytecode suffixes that indicate user content rather than
/// pip-managed cache data.
const PIP_PROTECTED_SUFFIXES: &[&str] = &[".py", ".pyw", ".pyi", ".pyc", ".pyo"];

/// Build a pip cache candidate.
#[must_use]
#[allow(clippy::too_many_lines)] // linear evidence assembly keeps the policy auditable
pub fn candidate(located: &LocatedPath, summary: &DirectorySummary) -> AdapterOutcome {
    let path = located.path.as_path();
    let mut outcome = AdapterOutcome::new();

    let markers: Vec<&str> = ["http-v2", "http", "wheels"]
        .into_iter()
        .filter(|marker| verify::real_dir_exists(path, marker))
        .collect();

    if markers.is_empty() {
        let message = "directory does not contain pip cache markers (http-v2, http, wheels)";
        if located.origin == PathOrigin::Configuration {
            outcome.warn(path, DiscoveryWarningKind::VerificationFailed, message);
        } else {
            tracing::debug!(path = %path.display(), "{message}");
        }
        return outcome;
    }

    let mut evidence = vec![
        origin_evidence(located.origin, "pip cache"),
        Evidence::new(
            EvidenceKind::Structure,
            format!("pip cache layout: {}", markers.join(", ")),
        ),
        size_evidence(summary),
        Evidence::new(
            EvidenceKind::Structure,
            "candidate covers the whole pip cache root: HTTP response cache, locally built wheels and pip self-check state; configuration, project files, databases and unknown entries are protected or excluded",
        ),
    ];

    let mut risk = CandidateRisk::Low;
    let mut eligibility = CleanupEligibility::PlanningEligible;
    let confidence = CandidateConfidence::High;

    // Bounded content probe across every recognized layout directory.
    let mut layout = Probe::default();
    let mut layout_details = Vec::with_capacity(markers.len());
    for marker in &markers {
        let depth = if *marker == "wheels" {
            MAX_WHEELS_DEPTH
        } else {
            MAX_HTTP_DEPTH
        };
        let probe = probe_layout(&path.join(marker), depth, MAX_LAYOUT_ENTRIES);
        let sample = if probe.sample_capped {
            " (bounded sample)"
        } else {
            ""
        };
        if probe.files == 0 {
            layout_details.push(format!("{marker}: no files within the bounded probe"));
        } else if probe.wheels == 0 {
            layout_details.push(format!("{marker}: {} file(s){sample}", probe.files));
        } else {
            layout_details.push(format!(
                "{marker}: {} file(s), {} wheel(s){sample}",
                probe.files, probe.wheels
            ));
        }
        layout.absorb(probe);
    }
    evidence.push(Evidence::new(
        EvidenceKind::Structure,
        format!("layout content: {}", layout_details.join("; ")),
    ));

    if layout.files == 0 {
        evidence.push(Evidence::new(
            EvidenceKind::Structure,
            "recognized layout directories contain no cached files within the bounded probe",
        ));
        require_review(&mut risk, &mut eligibility);
    }
    if layout.sample_capped {
        evidence.push(Evidence::new(
            EvidenceKind::Structure,
            "layout sample reached its bounded cap; deeper content is verified by the planner's full-tree fingerprint",
        ));
    }
    if layout.unreadable {
        evidence.push(Evidence::new(
            EvidenceKind::Structure,
            "some layout entries could not be read; contents cannot be verified",
        ));
        require_review(&mut risk, &mut eligibility);
    }
    if !layout.symlinks.is_empty() {
        evidence.push(Evidence::new(
            EvidenceKind::Structure,
            format!(
                "cache layout contains symlinks whose targets cannot be verified: {}",
                summarize_names(&layout.symlinks)
            ),
        ));
        require_review(&mut risk, &mut eligibility);
    }
    if !layout.special.is_empty() {
        evidence.push(Evidence::new(
            EvidenceKind::Structure,
            format!(
                "cache layout contains special files that cannot be verified: {}",
                summarize_names(&layout.special)
            ),
        ));
        require_review(&mut risk, &mut eligibility);
    }
    if !layout.protected.is_empty() {
        mark_protected_names(
            &mut evidence,
            &mut risk,
            &mut eligibility,
            &layout.protected,
            "cache layout",
        );
    }

    // pip's self-check state is a small hashed JSON file. Recognize it only
    // when the content corroborates the documented keys.
    if verify::real_dir_exists(path, "selfcheck") {
        let selfcheck = probe_layout(&path.join("selfcheck"), 1, MAX_SELFCHECK_ENTRIES);
        if selfcheck.files == 0 {
            evidence.push(Evidence::new(
                EvidenceKind::Structure,
                "selfcheck directory is empty; pip version-check state cannot be verified",
            ));
            require_review(&mut risk, &mut eligibility);
        }
        if selfcheck.sample_capped {
            evidence.push(Evidence::new(
                EvidenceKind::Structure,
                "selfcheck contains more entries than the bounded inspection allows",
            ));
            require_review(&mut risk, &mut eligibility);
        }
        if selfcheck.uncertain() {
            evidence.push(Evidence::new(
                EvidenceKind::Structure,
                "selfcheck state could not be fully inspected",
            ));
            require_review(&mut risk, &mut eligibility);
        }
        if !selfcheck.protected.is_empty() {
            mark_protected_names(
                &mut evidence,
                &mut risk,
                &mut eligibility,
                &selfcheck.protected,
                "selfcheck state",
            );
        }
        if selfcheck.files > 0 && !selfcheck.uncertain() && selfcheck.protected.is_empty() {
            if let Some(detail) = selfcheck_evidence(&path.join("selfcheck")) {
                evidence.push(Evidence::new(EvidenceKind::Structure, detail));
            } else {
                evidence.push(Evidence::new(
                    EvidenceKind::Structure,
                    "selfcheck state could not be verified as pip version-check data",
                ));
                require_review(&mut risk, &mut eligibility);
            }
        }
    }

    // Top-level inspection is the primary protection boundary.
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
    mark_protected(&mut evidence, &mut risk, &mut eligibility, &top.protected);

    outcome.push(CandidateDraft {
        path: path.to_path_buf(),
        category: CandidateCategory::PipCache,
        source: CandidateSource::PipCache,
        apparent_size: summary.apparent_bytes,
        allocated_size: summary.allocated_bytes,
        file_count: Some(summary.files),
        directory_count: Some(summary.directories),
        description: "Verified pip cache (HTTP cache, locally built wheels and self-check state)"
            .to_owned(),
        evidence,
        risk,
        confidence,
        eligibility,
    });
    outcome
}

/// Whether a directory contains pip cache structure.
#[must_use]
pub fn is_verified(path: &Path) -> bool {
    verify::real_dir_exists(path, "http-v2")
        || verify::real_dir_exists(path, "http")
        || verify::real_dir_exists(path, "wheels")
}

/// Whether a name is protected pip configuration, project or source content.
fn is_pip_protected_name(name: &str) -> bool {
    if verify::is_protected_name(name) {
        return true;
    }
    let lower = name.to_ascii_lowercase();
    if PIP_PROTECTED_NAMES
        .iter()
        .any(|protected| lower == *protected)
    {
        return true;
    }
    if PIP_PROTECTED_SUFFIXES
        .iter()
        .any(|suffix| lower.ends_with(suffix))
    {
        return true;
    }
    let is_text = std::path::Path::new(&lower)
        .extension()
        .is_some_and(|extension| extension.eq_ignore_ascii_case("txt"));
    (lower.starts_with("requirements") || lower.starts_with("constraints")) && is_text
}

/// Downgrade planning eligibility to review without weakening protection.
fn require_review(risk: &mut CandidateRisk, eligibility: &mut CleanupEligibility) {
    if *risk == CandidateRisk::Low {
        *risk = CandidateRisk::Review;
    }
    if *eligibility == CleanupEligibility::PlanningEligible {
        *eligibility = CleanupEligibility::ReviewRequired;
    }
}

/// Add protected-content evidence for a named part of the candidate.
fn mark_protected_names(
    evidence: &mut Vec<Evidence>,
    risk: &mut CandidateRisk,
    eligibility: &mut CleanupEligibility,
    names: &[String],
    location: &str,
) {
    if names.is_empty() {
        return;
    }
    *risk = CandidateRisk::Protected;
    *eligibility = CleanupEligibility::Protected;
    evidence.push(Evidence::new(
        EvidenceKind::ProtectedContent,
        format!(
            "{location} contains protected entries: {}",
            summarize_names(names)
        ),
    ));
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

/// Result of one bounded layout walk.
#[derive(Debug, Default)]
struct Probe {
    files: usize,
    wheels: usize,
    protected: Vec<String>,
    symlinks: Vec<String>,
    special: Vec<String>,
    unreadable: bool,
    sample_capped: bool,
}

impl Probe {
    fn absorb(&mut self, other: Self) {
        self.files = self.files.saturating_add(other.files);
        self.wheels = self.wheels.saturating_add(other.wheels);
        self.protected.extend(other.protected);
        self.symlinks.extend(other.symlinks);
        self.special.extend(other.special);
        self.unreadable |= other.unreadable;
        self.sample_capped |= other.sample_capped;
    }

    fn uncertain(&self) -> bool {
        self.unreadable || !self.symlinks.is_empty() || !self.special.is_empty()
    }
}

/// Walk a layout directory with hard caps, never following links.
fn probe_layout(dir: &Path, max_depth: usize, max_entries: usize) -> Probe {
    let mut probe = Probe::default();
    let mut pending = vec![(dir.to_path_buf(), 0_usize)];
    let mut inspected = 0_usize;

    while let Some((current, depth)) = pending.pop() {
        let Ok(entries) = std::fs::read_dir(&current) else {
            probe.unreadable = true;
            continue;
        };
        for entry in entries {
            let Ok(entry) = entry else {
                probe.unreadable = true;
                continue;
            };
            inspected = inspected.saturating_add(1);
            if inspected > max_entries {
                probe.sample_capped = true;
                return probe;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            if is_pip_protected_name(&name) {
                probe.protected.push(name);
                continue;
            }
            let Ok(file_type) = entry.file_type() else {
                probe.unreadable = true;
                continue;
            };
            if file_type.is_symlink() {
                probe.symlinks.push(name);
            } else if file_type.is_dir() {
                if depth < max_depth {
                    pending.push((entry.path(), depth + 1));
                } else {
                    probe.sample_capped = true;
                }
            } else if file_type.is_file() {
                probe.files = probe.files.saturating_add(1);
                if std::path::Path::new(&name)
                    .extension()
                    .is_some_and(|extension| extension.eq_ignore_ascii_case("whl"))
                {
                    probe.wheels = probe.wheels.saturating_add(1);
                }
            } else {
                probe.special.push(name);
            }
        }
    }

    probe
}

/// Read one bounded self-check state file for documented keys.
fn selfcheck_evidence(dir: &Path) -> Option<&'static str> {
    let entries = std::fs::read_dir(dir).ok()?;
    let mut inspected = 0_usize;
    for entry in entries {
        let Ok(entry) = entry else {
            continue;
        };
        inspected = inspected.saturating_add(1);
        if inspected > MAX_SELFCHECK_ENTRIES {
            break;
        }
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        if file_type.is_symlink() || !file_type.is_file() {
            continue;
        }
        let Some(file) = verify::open_regular(&entry.path()) else {
            continue;
        };
        let mut buffer = Vec::new();
        if file
            .take(MAX_SELFCHECK_BYTES)
            .read_to_end(&mut buffer)
            .is_err()
        {
            continue;
        }
        let text = String::from_utf8_lossy(&buffer);
        if text.contains("last_check") || text.contains("pypi_version") {
            return Some("selfcheck contains pip version-check state");
        }
    }
    None
}

/// Top-level entries observed during a bounded inspection.
#[derive(Debug, Default)]
struct TopLevel {
    protected: Vec<String>,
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
        if is_pip_protected_name(&name) {
            top.protected.push(name);
            continue;
        }
        match std::fs::symlink_metadata(path.join(&name)) {
            Ok(metadata) if metadata.file_type().is_symlink() => top.symlinks.push(name),
            Ok(metadata) if metadata.file_type().is_dir() => {
                if !KNOWN_ENTRIES
                    .iter()
                    .any(|known| name.eq_ignore_ascii_case(known))
                {
                    top.unknown.push(name);
                }
            }
            Ok(metadata) if metadata.file_type().is_file() => top.unknown.push(name),
            Ok(_) => top.special.push(name),
            Err(_) => top.unknown.push(name),
        }
    }

    top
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
            apparent_bytes: 50,
            allocated_bytes: Some(50),
            files: 2,
            directories: 1,
        }
    }

    fn located(path: &Path, origin: PathOrigin) -> LocatedPath {
        LocatedPath {
            path: path.to_path_buf(),
            origin,
        }
    }

    fn write(path: &Path, bytes: &[u8]) {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).expect("create parent");
        }
        std::fs::write(path, bytes).expect("write file");
    }

    #[test]
    fn http_v2_cache_is_verified() {
        let dir = tempfile::tempdir().expect("temp dir");
        write(&dir.path().join("http-v2/ab/entry"), b"x");

        let outcome = candidate(
            &located(dir.path(), PathOrigin::PlatformDefault),
            &summary(dir.path()),
        );
        assert_eq!(outcome.candidates.len(), 1);
        let candidate = &outcome.candidates[0];
        assert_eq!(candidate.category, CandidateCategory::PipCache);
        assert_eq!(candidate.risk, CandidateRisk::Low);
        assert_eq!(candidate.eligibility, CleanupEligibility::PlanningEligible);
        assert!(
            candidate
                .evidence
                .iter()
                .any(|evidence| evidence.detail.contains("http-v2"))
        );
    }

    #[test]
    fn legacy_http_cache_is_verified() {
        let dir = tempfile::tempdir().expect("temp dir");
        write(&dir.path().join("http/ab/entry"), b"x");

        let outcome = candidate(
            &located(dir.path(), PathOrigin::PlatformDefault),
            &summary(dir.path()),
        );
        assert_eq!(outcome.candidates.len(), 1);
        assert!(
            outcome.candidates[0]
                .evidence
                .iter()
                .any(|evidence| evidence.detail.contains("http"))
        );
    }

    #[test]
    fn wheels_cache_is_verified() {
        let dir = tempfile::tempdir().expect("temp dir");
        write(
            &dir.path()
                .join("wheels/aa/bb/cc/dd/pkg-1.0-py3-none-any.whl"),
            b"wheel",
        );
        assert!(super::is_verified(dir.path()));

        let outcome = candidate(
            &located(dir.path(), PathOrigin::PlatformDefault),
            &summary(dir.path()),
        );
        assert_eq!(outcome.candidates.len(), 1);
        assert!(
            outcome.candidates[0]
                .evidence
                .iter()
                .any(|evidence| evidence.detail.contains("wheel(s)"))
        );
    }

    #[test]
    fn multiple_layout_components_are_reported() {
        let dir = tempfile::tempdir().expect("temp dir");
        write(&dir.path().join("http-v2/ab/entry"), b"x");
        write(&dir.path().join("http/ab/entry"), b"x");
        write(
            &dir.path()
                .join("wheels/aa/bb/cc/dd/pkg-1.0-py3-none-any.whl"),
            b"wheel",
        );
        write(
            &dir.path().join("selfcheck/state"),
            br#"{"last_check":"2026-01-01T00:00:00Z","pypi_version":"25.1"}"#,
        );

        let outcome = candidate(
            &located(dir.path(), PathOrigin::PlatformDefault),
            &summary(dir.path()),
        );
        let candidate = &outcome.candidates[0];
        assert_eq!(candidate.eligibility, CleanupEligibility::PlanningEligible);
        assert!(
            candidate
                .evidence
                .iter()
                .any(|evidence| evidence.detail.contains("http-v2")
                    && evidence.detail.contains("wheels"))
        );
        assert!(
            candidate
                .evidence
                .iter()
                .any(|evidence| evidence.detail.contains("selfcheck"))
        );
    }

    #[test]
    fn empty_layout_requires_review() {
        let dir = tempfile::tempdir().expect("temp dir");
        std::fs::create_dir(dir.path().join("http-v2")).expect("mkdir");

        let outcome = candidate(
            &located(dir.path(), PathOrigin::PlatformDefault),
            &summary(dir.path()),
        );
        let candidate = &outcome.candidates[0];
        assert_eq!(candidate.risk, CandidateRisk::Review);
        assert_eq!(candidate.eligibility, CleanupEligibility::ReviewRequired);
    }

    #[test]
    fn generic_pip_named_directory_is_rejected() {
        let dir = tempfile::tempdir().expect("temp dir");
        std::fs::create_dir(dir.path().join("selfcheck")).expect("mkdir");

        let outcome = candidate(
            &located(dir.path(), PathOrigin::PlatformDefault),
            &summary(dir.path()),
        );
        assert!(outcome.candidates.is_empty());
    }

    #[test]
    fn configured_invalid_path_warns() {
        let dir = tempfile::tempdir().expect("temp dir");
        let outcome = candidate(
            &located(dir.path(), PathOrigin::Configuration),
            &summary(dir.path()),
        );
        assert_eq!(outcome.warnings.len(), 1);
        assert_eq!(
            outcome.warnings[0].kind,
            crate::discovery::DiscoveryWarningKind::VerificationFailed
        );
    }

    #[test]
    fn unknown_top_level_entries_require_review() {
        let dir = tempfile::tempdir().expect("temp dir");
        write(&dir.path().join("http-v2/ab/entry"), b"x");
        write(&dir.path().join("notes.txt"), b"user");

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

    #[test]
    fn protected_content_downgrades_the_cache() {
        let dir = tempfile::tempdir().expect("temp dir");
        write(&dir.path().join("http-v2/ab/entry"), b"x");
        std::fs::write(dir.path().join("credentials.json"), b"{}").expect("write");

        let outcome = candidate(
            &located(dir.path(), PathOrigin::PlatformDefault),
            &summary(dir.path()),
        );
        let candidate = &outcome.candidates[0];
        assert_eq!(candidate.risk, CandidateRisk::Protected);
        assert_eq!(candidate.eligibility, CleanupEligibility::Protected);
    }

    #[test]
    fn pip_configuration_and_source_are_protected() {
        for name in ["pip.conf", "pip.ini", ".pypirc", "setup.py", "script.py"] {
            let dir = tempfile::tempdir().expect("temp dir");
            write(&dir.path().join("http-v2/ab/entry"), b"x");
            write(&dir.path().join(name), b"user");

            let outcome = candidate(
                &located(dir.path(), PathOrigin::PlatformDefault),
                &summary(dir.path()),
            );
            let candidate = &outcome.candidates[0];
            assert_eq!(
                candidate.risk,
                CandidateRisk::Protected,
                "{name} must be protected"
            );
            assert_eq!(candidate.eligibility, CleanupEligibility::Protected);
        }
    }

    #[test]
    fn database_files_are_protected() {
        for name in ["state.sqlite3", "state.db-wal", "state.db-journal"] {
            let dir = tempfile::tempdir().expect("temp dir");
            write(&dir.path().join("http-v2/ab/entry"), b"x");
            write(&dir.path().join(name), b"db");

            let outcome = candidate(
                &located(dir.path(), PathOrigin::PlatformDefault),
                &summary(dir.path()),
            );
            assert_eq!(
                outcome.candidates[0].risk,
                CandidateRisk::Protected,
                "{name} must be protected"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_top_level_entries_require_review() {
        let dir = tempfile::tempdir().expect("temp dir");
        write(&dir.path().join("http-v2/ab/entry"), b"x");
        std::os::unix::fs::symlink("/tmp", dir.path().join("link")).expect("symlink");

        let outcome = candidate(
            &located(dir.path(), PathOrigin::PlatformDefault),
            &summary(dir.path()),
        );
        let candidate = &outcome.candidates[0];
        assert_eq!(candidate.risk, CandidateRisk::Review);
        assert_eq!(candidate.eligibility, CleanupEligibility::ReviewRequired);
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_layout_entries_require_review() {
        let dir = tempfile::tempdir().expect("temp dir");
        let target = tempfile::tempdir().expect("target");
        write(&target.path().join("entry"), b"x");
        write(&dir.path().join("http-v2/ab/entry"), b"x");
        std::os::unix::fs::symlink(target.path(), dir.path().join("wheels")).expect("symlink");

        let outcome = candidate(
            &located(dir.path(), PathOrigin::PlatformDefault),
            &summary(dir.path()),
        );
        let candidate = &outcome.candidates[0];
        assert_eq!(candidate.risk, CandidateRisk::Review);
        assert_eq!(candidate.eligibility, CleanupEligibility::ReviewRequired);
    }

    #[cfg(unix)]
    #[test]
    fn special_layout_entries_require_review() {
        use std::os::unix::net::UnixListener;

        let dir = tempfile::tempdir().expect("temp dir");
        write(&dir.path().join("http-v2/ab/entry"), b"x");
        let _socket = UnixListener::bind(dir.path().join("http-v2/socket")).expect("socket");

        let outcome = candidate(
            &located(dir.path(), PathOrigin::PlatformDefault),
            &summary(dir.path()),
        );
        let candidate = &outcome.candidates[0];
        assert_eq!(candidate.risk, CandidateRisk::Review);
        assert_eq!(candidate.eligibility, CleanupEligibility::ReviewRequired);
    }

    #[test]
    fn truncated_top_level_listing_requires_review() {
        let dir = tempfile::tempdir().expect("temp dir");
        write(&dir.path().join("http-v2/ab/entry"), b"x");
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
    }

    #[test]
    fn capped_layout_sample_remains_eligible() {
        let dir = tempfile::tempdir().expect("temp dir");
        for index in 0..super::MAX_LAYOUT_ENTRIES + 5 {
            write(&dir.path().join(format!("http-v2/f{index}")), b"x");
        }

        let outcome = candidate(
            &located(dir.path(), PathOrigin::PlatformDefault),
            &summary(dir.path()),
        );
        let candidate = &outcome.candidates[0];
        // The deep sample is capped, but cached content was found and the
        // planner's full-tree fingerprint verifies the rest.
        assert_eq!(candidate.risk, CandidateRisk::Low);
        assert_eq!(candidate.eligibility, CleanupEligibility::PlanningEligible);
        assert!(
            candidate
                .evidence
                .iter()
                .any(|evidence| evidence.detail.contains("bounded cap"))
        );
    }

    #[test]
    fn selfcheck_state_is_verified() {
        let dir = tempfile::tempdir().expect("temp dir");
        write(&dir.path().join("http-v2/ab/entry"), b"x");
        write(
            &dir.path().join("selfcheck/state"),
            br#"{"last_check":"2026-01-01T00:00:00Z","pypi_version":"25.1"}"#,
        );

        let outcome = candidate(
            &located(dir.path(), PathOrigin::PlatformDefault),
            &summary(dir.path()),
        );
        let candidate = &outcome.candidates[0];
        assert_eq!(candidate.eligibility, CleanupEligibility::PlanningEligible);
        assert!(
            candidate
                .evidence
                .iter()
                .any(|evidence| evidence.detail.contains("version-check"))
        );
    }

    #[test]
    fn unrecognized_selfcheck_state_requires_review() {
        let dir = tempfile::tempdir().expect("temp dir");
        write(&dir.path().join("http-v2/ab/entry"), b"x");
        write(&dir.path().join("selfcheck/state"), br#"{"foo":1}"#);

        let outcome = candidate(
            &located(dir.path(), PathOrigin::PlatformDefault),
            &summary(dir.path()),
        );
        let candidate = &outcome.candidates[0];
        assert_eq!(candidate.risk, CandidateRisk::Review);
        assert_eq!(candidate.eligibility, CleanupEligibility::ReviewRequired);
    }

    #[test]
    fn empty_selfcheck_requires_review() {
        let dir = tempfile::tempdir().expect("temp dir");
        write(&dir.path().join("http-v2/ab/entry"), b"x");
        std::fs::create_dir(dir.path().join("selfcheck")).expect("mkdir");

        let outcome = candidate(
            &located(dir.path(), PathOrigin::PlatformDefault),
            &summary(dir.path()),
        );
        let candidate = &outcome.candidates[0];
        assert_eq!(candidate.risk, CandidateRisk::Review);
        assert_eq!(candidate.eligibility, CleanupEligibility::ReviewRequired);
    }

    #[test]
    fn traversal_paths_are_rejected_with_a_warning() {
        let dir = tempfile::tempdir().expect("temp dir");
        write(&dir.path().join("http-v2/ab/entry"), b"x");
        let traversal = dir
            .path()
            .join("..")
            .join(dir.path().file_name().expect("name"));

        let outcome = candidate(
            &located(&traversal, PathOrigin::PlatformDefault),
            &summary(dir.path()),
        );
        assert!(outcome.candidates.is_empty());
        assert_eq!(outcome.warnings.len(), 1);
        assert_eq!(
            outcome.warnings[0].kind,
            crate::discovery::DiscoveryWarningKind::Io
        );
    }

    #[test]
    fn an_unreadable_layout_directory_is_recorded() {
        let dir = tempfile::tempdir().expect("temp dir");
        let probe = super::probe_layout(&dir.path().join("missing"), 1, 8);
        assert!(probe.unreadable);
    }

    #[test]
    fn path_origin_is_carried_into_evidence() {
        let dir = tempfile::tempdir().expect("temp dir");
        write(&dir.path().join("http-v2/ab/entry"), b"x");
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
}
