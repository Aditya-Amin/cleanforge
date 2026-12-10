//! Python artifact adapter.
//!
//! * `__pycache__` directories containing bytecode are regenerable and may
//!   enter a future plan.
//! * Virtual environments are always `review`: they may hold the only copy of
//!   an environment, local state and editable installs.
//! * A standalone `.pyc` is `review`, because it may be shipped without source.
//!
//! No Python interpreter is executed and no environment variables are read.

use std::path::Path;

use crate::core::candidate::{
    Candidate, CandidateCategory, CandidateConfidence, CandidateDraft, CandidateRisk,
    CandidateSource, CleanupEligibility, Evidence, EvidenceKind,
};
use crate::core::scan::DirectorySummary;
use crate::discovery::adapters::{finalize, mark_protected, protected_entries, size_evidence};
use crate::discovery::verify;

/// Directory names treated as virtual environments.
const VENV_NAMES: &[&str] = &[".venv", "venv"];

/// Whether a directory name is a recognized virtual-environment name.
#[must_use]
pub fn is_venv_name(name: &str) -> bool {
    VENV_NAMES
        .iter()
        .any(|candidate| name.eq_ignore_ascii_case(candidate))
}

/// Build a `__pycache__` candidate.
#[must_use]
pub fn pycache_candidate(summary: &DirectorySummary) -> Option<Candidate> {
    if summary.apparent_bytes == 0 || !verify::any_file_with_suffix(&summary.path, ".pyc") {
        return None;
    }

    let mut evidence = vec![
        Evidence::new(EvidenceKind::Name, "directory named __pycache__"),
        Evidence::new(EvidenceKind::Structure, "contains compiled .pyc files"),
        size_evidence(summary),
    ];
    let mut risk = CandidateRisk::Low;
    let mut eligibility = CleanupEligibility::PlanningEligible;
    mark_protected(
        &mut evidence,
        &mut risk,
        &mut eligibility,
        &protected_entries(&summary.path),
    );

    finalize(CandidateDraft {
        path: summary.path.clone(),
        category: CandidateCategory::PythonBytecode,
        source: CandidateSource::PythonArtifacts,
        apparent_size: summary.apparent_bytes,
        allocated_size: summary.allocated_bytes,
        file_count: Some(summary.files),
        directory_count: Some(summary.directories),
        description: "Python bytecode cache; regenerated on import".to_owned(),
        evidence,
        risk,
        confidence: CandidateConfidence::High,
        eligibility,
    })
    .ok()
}

/// Build a virtual-environment candidate.
#[must_use]
pub fn venv_candidate(summary: &DirectorySummary) -> Option<Candidate> {
    if summary.apparent_bytes == 0 {
        return None;
    }

    let (confidence, detail) = if verify::real_file_exists(&summary.path, "pyvenv.cfg") {
        (
            CandidateConfidence::High,
            "pyvenv.cfg present in the directory",
        )
    } else if verify::any_file_with_prefix(&summary.path.join("bin"), "python")
        || verify::any_file_with_prefix(&summary.path.join("Scripts"), "python")
    {
        (
            CandidateConfidence::Medium,
            "interpreter binary present in bin/ or Scripts/",
        )
    } else {
        return None;
    };

    let project = summary.path.parent().map_or_else(
        || "unknown".to_owned(),
        |parent| parent.display().to_string(),
    );

    let mut evidence = vec![
        Evidence::new(
            EvidenceKind::Name,
            format!(
                "directory named {}",
                summary
                    .path
                    .file_name()
                    .map_or("(unknown)", |name| name.to_str().unwrap_or("(non-utf8)"))
            ),
        ),
        Evidence::new(EvidenceKind::Structure, detail),
        Evidence::new(
            EvidenceKind::ProjectContext,
            format!("project directory: {project}"),
        ),
        size_evidence(summary),
    ];
    let mut risk = CandidateRisk::Review;
    let mut eligibility = CleanupEligibility::ReviewRequired;
    mark_protected(
        &mut evidence,
        &mut risk,
        &mut eligibility,
        &protected_entries(&summary.path),
    );

    finalize(CandidateDraft {
        path: summary.path.clone(),
        category: CandidateCategory::PythonVenv,
        source: CandidateSource::PythonArtifacts,
        apparent_size: summary.apparent_bytes,
        allocated_size: summary.allocated_bytes,
        file_count: Some(summary.files),
        directory_count: Some(summary.directories),
        description: "Python virtual environment; may be required by the project".to_owned(),
        evidence,
        risk,
        confidence,
        eligibility,
    })
    .ok()
}

/// Build a standalone `.pyc` candidate.
#[must_use]
pub fn pyc_candidate(path: &Path, apparent_bytes: u64) -> Option<Candidate> {
    if apparent_bytes == 0
        || path.extension().and_then(|extension| extension.to_str()) != Some("pyc")
    {
        return None;
    }

    let mut evidence = vec![
        Evidence::new(EvidenceKind::Name, "file has the .pyc extension"),
        Evidence::new(
            EvidenceKind::Structure,
            "outside a __pycache__ directory; the source may not be present",
        ),
        Evidence::new(
            EvidenceKind::Size,
            format!("{apparent_bytes} bytes apparent"),
        ),
    ];
    let mut risk = CandidateRisk::Review;
    let mut eligibility = CleanupEligibility::ReviewRequired;
    mark_protected(
        &mut evidence,
        &mut risk,
        &mut eligibility,
        &protected_entries(path.parent().unwrap_or(path)),
    );

    finalize(CandidateDraft {
        path: path.to_path_buf(),
        category: CandidateCategory::PythonBytecodeFile,
        source: CandidateSource::PythonArtifacts,
        apparent_size: apparent_bytes,
        allocated_size: None,
        file_count: Some(1),
        directory_count: Some(0),
        description: "Standalone compiled Python file".to_owned(),
        evidence,
        risk,
        confidence: CandidateConfidence::Medium,
        eligibility,
    })
    .ok()
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{is_venv_name, pyc_candidate, pycache_candidate, venv_candidate};
    use crate::core::candidate::{CandidateCategory, CandidateRisk, CleanupEligibility};
    use crate::core::scan::DirectorySummary;

    fn summary(path: &Path, bytes: u64) -> DirectorySummary {
        DirectorySummary {
            path: path.to_path_buf(),
            depth: 2,
            apparent_bytes: bytes,
            allocated_bytes: Some(bytes),
            files: 3,
            directories: 1,
        }
    }

    #[test]
    fn pycache_requires_bytecode() {
        let dir = tempfile::tempdir().expect("temp dir");
        let cache = dir.path().join("__pycache__");
        std::fs::create_dir(&cache).expect("mkdir");

        assert!(
            pycache_candidate(&summary(&cache, 10)).is_none(),
            "an empty __pycache__ is not evidence"
        );

        std::fs::write(cache.join("module.cpython-312.pyc"), b"x").expect("write");
        let candidate = pycache_candidate(&summary(&cache, 10)).expect("candidate");
        assert_eq!(candidate.category, CandidateCategory::PythonBytecode);
        assert_eq!(candidate.risk, CandidateRisk::Low);
        assert_eq!(candidate.eligibility, CleanupEligibility::PlanningEligible);
    }

    #[test]
    fn venv_requires_structural_evidence() {
        let dir = tempfile::tempdir().expect("temp dir");
        let venv = dir.path().join(".venv");
        std::fs::create_dir(&venv).expect("mkdir");
        assert!(
            venv_candidate(&summary(&venv, 100)).is_none(),
            "a directory named .venv alone is not evidence"
        );

        std::fs::write(venv.join("pyvenv.cfg"), b"home = /usr/bin").expect("write");
        let candidate = venv_candidate(&summary(&venv, 100)).expect("candidate");
        assert_eq!(candidate.category, CandidateCategory::PythonVenv);
        assert_eq!(candidate.risk, CandidateRisk::Review);
        assert_eq!(candidate.eligibility, CleanupEligibility::ReviewRequired);
        assert_eq!(
            candidate.confidence,
            crate::core::candidate::CandidateConfidence::High
        );
    }

    #[test]
    fn venv_with_only_an_interpreter_is_medium_confidence() {
        let dir = tempfile::tempdir().expect("temp dir");
        let venv = dir.path().join("venv");
        std::fs::create_dir_all(venv.join("bin")).expect("mkdir");
        std::fs::write(venv.join("bin/python3"), b"x").expect("write");

        let candidate = venv_candidate(&summary(&venv, 100)).expect("candidate");
        assert_eq!(
            candidate.confidence,
            crate::core::candidate::CandidateConfidence::Medium
        );
    }

    #[test]
    fn standalone_pyc_is_review() {
        let dir = tempfile::tempdir().expect("temp dir");
        let file = dir.path().join("shipped.pyc");
        std::fs::write(&file, b"x").expect("write");

        let candidate = pyc_candidate(&file, 1).expect("candidate");
        assert_eq!(candidate.category, CandidateCategory::PythonBytecodeFile);
        assert_eq!(candidate.risk, CandidateRisk::Review);
        assert_eq!(candidate.eligibility, CleanupEligibility::ReviewRequired);
        assert!(pyc_candidate(&file, 0).is_none());
        assert!(pyc_candidate(&dir.path().join("module.py"), 10).is_none());
    }

    #[test]
    fn venv_names_are_recognized() {
        assert!(is_venv_name(".venv"));
        assert!(is_venv_name("venv"));
        assert!(is_venv_name("VENV"));
        assert!(!is_venv_name("env"));
    }
}
