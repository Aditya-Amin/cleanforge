//! Discovery adapters.
//!
//! Each adapter turns measured directories into candidates with explicit
//! evidence. Adapters never decide that something is safe: they classify what
//! it is, how strong the evidence is, and what a later planner may do with it.
//!
//! Verification helpers live in [`crate::discovery::verify`]; the shared
//! traversal lives in the P1 scanner, so adapters do not walk the tree
//! themselves.

pub mod cache;
pub mod claude;
pub mod large;
pub mod node;
pub mod npm;
pub mod opencode;
pub mod pip;
pub mod python;
pub mod temp;

use std::path::Path;

use crate::core::candidate::{
    Candidate, CandidateDraft, CandidateError, CandidateRisk, CleanupEligibility, Evidence,
    EvidenceKind,
};
use crate::core::scan::DirectorySummary;
use crate::discovery::env::PathOrigin;
use crate::discovery::{DiscoveryWarning, DiscoveryWarningKind};

/// Candidates and warnings produced by one adapter call.
#[derive(Debug, Default)]
pub struct AdapterOutcome {
    /// Candidates discovered.
    pub candidates: Vec<Candidate>,
    /// Problems met while verifying or classifying.
    pub warnings: Vec<DiscoveryWarning>,
}

impl AdapterOutcome {
    /// Empty outcome.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Add a candidate, dropping drafts that fail validation with a warning.
    pub fn push(&mut self, draft: CandidateDraft) {
        self.push_with_audit_fingerprint(draft, None);
    }

    /// Add a candidate with a canonical audit fingerprint.
    ///
    /// The planner requires this fingerprint to match its plan-time fingerprint
    /// before an audited candidate may enter a plan.
    pub fn push_with_audit_fingerprint(
        &mut self,
        draft: CandidateDraft,
        audit_fingerprint: Option<String>,
    ) {
        match finalize(draft) {
            Ok(mut candidate) => {
                candidate.audit_fingerprint = audit_fingerprint;
                self.candidates.push(candidate);
            }
            Err(CandidateError::Path(error)) => self.warn(
                Path::new("."),
                DiscoveryWarningKind::Io,
                format!("candidate path rejected: {error}"),
            ),
            Err(CandidateError::MissingEvidence) => {
                tracing::debug!("adapter produced a candidate without evidence");
            }
        }
    }

    /// Add a warning.
    pub fn warn(
        &mut self,
        path: impl Into<std::path::PathBuf>,
        kind: DiscoveryWarningKind,
        message: impl Into<String>,
    ) {
        self.warnings
            .push(DiscoveryWarning::new(path, kind, message));
    }
}

/// Evidence describing a measured directory.
#[must_use]
pub fn size_evidence(summary: &DirectorySummary) -> Evidence {
    Evidence::new(
        EvidenceKind::Size,
        format!(
            "{} files and {} directories, {} bytes on disk, {} bytes apparent",
            summary.files,
            summary.directories,
            summary.primary_bytes(),
            summary.apparent_bytes
        ),
    )
}

/// Evidence describing where a fixed location came from.
#[must_use]
pub fn origin_evidence(origin: PathOrigin, what: &str) -> Evidence {
    match origin {
        PathOrigin::PlatformDefault => Evidence::new(
            EvidenceKind::PlatformDefault,
            format!("{what} is a documented platform default"),
        ),
        PathOrigin::Configuration => Evidence::new(
            EvidenceKind::Configuration,
            format!("{what} comes from an explicit environment override"),
        ),
    }
}

/// Validate a draft and apply location-level protection.
///
/// A candidate inside configuration, credential or browser-profile storage is
/// downgraded to `protected` even if its own structure looks safe.
///
/// # Errors
///
/// Returns [`CandidateError`] when the path is invalid or evidence is missing.
pub fn finalize(mut draft: CandidateDraft) -> Result<Candidate, CandidateError> {
    if crate::discovery::verify::is_protected_location(&draft.path) {
        draft.risk = CandidateRisk::Protected;
        draft.eligibility = CleanupEligibility::Protected;
        draft.evidence.push(Evidence::new(
            EvidenceKind::ProtectedContent,
            "path is inside a protected location",
        ));
    }
    Candidate::build(draft)
}

/// Protected entry names found at the top level of a path.
#[must_use]
pub fn protected_entries(path: &Path) -> Vec<String> {
    crate::discovery::verify::protected_entries(path)
}

/// Add protected-content evidence and force the most restrictive flags.
pub fn mark_protected(
    evidence: &mut Vec<Evidence>,
    risk: &mut crate::core::candidate::CandidateRisk,
    eligibility: &mut crate::core::candidate::CleanupEligibility,
    entries: &[String],
) {
    if entries.is_empty() {
        return;
    }
    *risk = crate::core::candidate::CandidateRisk::Protected;
    *eligibility = crate::core::candidate::CleanupEligibility::Protected;
    evidence.push(Evidence::new(
        EvidenceKind::ProtectedContent,
        format!(
            "top level contains protected entries: {}",
            entries.join(", ")
        ),
    ));
}
