//! Discovery reporting: a stable JSON document and human-readable text.
//!
//! The JSON shape is built from explicit DTOs so internal candidate structures
//! are never an accidental API. Candidate ids are deterministic and the schema
//! is versioned by the envelope.

use std::fmt::Write as _;

use serde::Serialize;

use crate::core::candidate::{Candidate, CandidateApplication};
use crate::discovery::{DiscoveryReport, DiscoveryWarning};
use crate::report::format_bytes;
use crate::time::format_rfc3339_millis;

/// Machine-readable discovery document.
#[derive(Debug, Clone, Serialize)]
pub struct DiscoveryJson {
    /// Root that was walked.
    pub root: String,
    /// Whether the run was cancelled.
    pub cancelled: bool,
    /// RFC 3339 start timestamp.
    pub started_at: String,
    /// RFC 3339 finish timestamp.
    pub finished_at: String,
    /// Wall-clock duration.
    pub duration_ms: u64,
    /// Candidate totals.
    pub summary: DiscoverySummaryJson,
    /// Candidates, largest first.
    pub candidates: Vec<CandidateJson>,
    /// Retained warnings.
    pub warnings: Vec<WarningJson>,
    /// Traversal diagnostics.
    pub diagnostics: DiscoveryDiagnosticsJson,
}

/// Candidate totals.
#[derive(Debug, Clone, Serialize)]
pub struct DiscoverySummaryJson {
    /// Number of candidates.
    pub candidates: u64,
    /// Informational candidates.
    pub informational: u64,
    /// Candidates eligible for future planning.
    pub planning_eligible: u64,
    /// Candidates requiring review.
    pub review_required: u64,
    /// Candidates that must never be planned.
    pub protected: u64,
    /// Union of non-informational candidate paths; not a reclaimable figure.
    pub unique_apparent_bytes: u64,
    /// Union allocated bytes, `null` when any counted candidate lacked them.
    pub unique_allocated_bytes: Option<u64>,
    /// Union of planning-eligible candidate paths; not a reclaimable figure.
    pub eligible_apparent_bytes: u64,
    /// Union allocated bytes of planning-eligible candidates.
    pub eligible_allocated_bytes: Option<u64>,
    /// Primary union size: allocated when available, otherwise apparent.
    pub primary_unique_bytes: u64,
    /// Primary planning-eligible union size.
    pub primary_eligible_bytes: u64,
    /// `allocated` or `apparent`.
    pub size_basis: &'static str,
    /// Total warnings raised.
    pub warnings: u64,
    /// Whether warnings were dropped by the cap.
    pub warnings_truncated: bool,
    /// Whether a candidate or directory cap was reached.
    pub truncated: bool,
}

/// One candidate.
#[derive(Debug, Clone, Serialize)]
pub struct CandidateJson {
    /// Deterministic id.
    pub id: String,
    /// Absolute path.
    pub path: String,
    /// Category identifier.
    pub category: &'static str,
    /// Source adapter identifier.
    pub source: &'static str,
    /// Application identifier, when the source is application-specific.
    pub application: Option<&'static str>,
    /// Apparent bytes.
    pub apparent_bytes: u64,
    /// Allocated bytes when available.
    pub allocated_bytes: Option<u64>,
    /// Primary reporting size: allocated when available, else apparent.
    pub primary_bytes: u64,
    /// `allocated` or `apparent`.
    pub size_basis: &'static str,
    /// Whether apparent size is far above allocated size.
    pub sparse: bool,
    /// Files below the path.
    pub file_count: Option<u64>,
    /// Directories below the path.
    pub directory_count: Option<u64>,
    /// Why the path qualifies.
    pub description: String,
    /// Evidence items.
    pub evidence: Vec<EvidenceJson>,
    /// Risk identifier.
    pub risk: &'static str,
    /// Confidence identifier.
    pub confidence: &'static str,
    /// Eligibility identifier.
    pub eligibility: &'static str,
    /// Whether the candidate is informational only.
    pub informational: bool,
    /// Nearest ancestor candidate id.
    pub contained_by: Option<String>,
    /// Direct child candidate ids.
    pub contains: Vec<String>,
}

/// One evidence item.
#[derive(Debug, Clone, Serialize)]
pub struct EvidenceJson {
    /// Stable evidence kind.
    pub kind: &'static str,
    /// Human-readable detail.
    pub detail: String,
}

/// One discovery warning.
#[derive(Debug, Clone, Serialize)]
pub struct WarningJson {
    /// Affected path.
    pub path: String,
    /// Stable warning kind.
    pub kind: &'static str,
    /// Human-readable detail.
    pub message: String,
}

/// Traversal diagnostics.
#[derive(Debug, Clone, Serialize)]
pub struct DiscoveryDiagnosticsJson {
    /// Files scanned across all measurements.
    pub files_scanned: u64,
    /// Directories scanned across all measurements.
    pub directories_scanned: u64,
    /// Non-fatal scan errors.
    pub errors: u64,
    /// Number of scans performed.
    pub scans: u32,
    /// Deepest local frame stack observed.
    pub max_local_stack: u32,
    /// Shared queue high-water mark.
    pub max_queue_len: u32,
    /// Shared queue capacity.
    pub queue_capacity: u32,
}

impl DiscoveryReport {
    /// Build the JSON DTO.
    #[must_use]
    pub fn to_json(&self) -> DiscoveryJson {
        DiscoveryJson {
            root: self.root.display().to_string(),
            cancelled: self.cancelled,
            started_at: format_rfc3339_millis(self.started_unix_ms),
            finished_at: format_rfc3339_millis(self.finished_unix_ms),
            duration_ms: self.duration_ms,
            summary: DiscoverySummaryJson {
                candidates: self.summary.candidates,
                informational: self.summary.informational,
                planning_eligible: self.summary.planning_eligible,
                review_required: self.summary.review_required,
                protected: self.summary.protected,
                unique_apparent_bytes: self.summary.unique_apparent_bytes,
                unique_allocated_bytes: self.summary.unique_allocated_bytes,
                eligible_apparent_bytes: self.summary.eligible_apparent_bytes,
                eligible_allocated_bytes: self.summary.eligible_allocated_bytes,
                primary_unique_bytes: crate::core::scan::primary_bytes(
                    self.summary.unique_apparent_bytes,
                    self.summary.unique_allocated_bytes,
                ),
                primary_eligible_bytes: crate::core::scan::primary_bytes(
                    self.summary.eligible_apparent_bytes,
                    self.summary.eligible_allocated_bytes,
                ),
                size_basis: crate::core::scan::size_basis(self.summary.unique_allocated_bytes),
                warnings: self.summary.warnings,
                warnings_truncated: self.warnings_truncated(),
                truncated: self.summary.truncated,
            },
            candidates: self.candidates.iter().map(candidate_json).collect(),
            warnings: self.warnings.iter().map(warning_json).collect(),
            diagnostics: DiscoveryDiagnosticsJson {
                files_scanned: self.stats.files_scanned,
                directories_scanned: self.stats.directories_scanned,
                errors: self.stats.errors,
                scans: self.stats.scans,
                max_local_stack: self.stats.max_local_stack,
                max_queue_len: self.stats.max_queue_len,
                queue_capacity: self.stats.queue_capacity,
            },
        }
    }
}

fn candidate_json(candidate: &Candidate) -> CandidateJson {
    CandidateJson {
        id: candidate.id.to_string(),
        path: candidate.path().display().to_string(),
        category: candidate.category.as_str(),
        source: candidate.source.as_str(),
        application: candidate.application.map(CandidateApplication::as_str),
        apparent_bytes: candidate.apparent_size,
        allocated_bytes: candidate.allocated_size,
        primary_bytes: candidate.primary_size(),
        size_basis: candidate.size_basis(),
        sparse: candidate.is_sparse(),
        file_count: candidate.file_count,
        directory_count: candidate.directory_count,
        description: candidate.description.clone(),
        evidence: candidate
            .evidence
            .iter()
            .map(|evidence| EvidenceJson {
                kind: evidence.kind.as_str(),
                detail: evidence.detail.clone(),
            })
            .collect(),
        risk: candidate.risk.as_str(),
        confidence: candidate.confidence.as_str(),
        eligibility: candidate.eligibility.as_str(),
        informational: candidate.informational,
        contained_by: candidate.contained_by.as_ref().map(ToString::to_string),
        contains: candidate.contains.iter().map(ToString::to_string).collect(),
    }
}

fn warning_json(warning: &DiscoveryWarning) -> WarningJson {
    WarningJson {
        path: warning.path.display().to_string(),
        kind: warning.kind.as_str(),
        message: warning.message.clone(),
    }
}

/// Render the human-readable discovery summary.
#[must_use]
#[allow(clippy::too_many_lines)] // linear report layout
pub fn format_discovery(report: &DiscoveryReport, limit: usize) -> String {
    let mut text = String::new();

    let _ignored = writeln!(text, "CleanForge discovery");
    let _ignored = writeln!(text, "  root               {}", report.root.display());
    let _ignored = writeln!(
        text,
        "  status             {}",
        if report.cancelled {
            "cancelled (partial results)"
        } else {
            "complete"
        }
    );
    let _ignored = writeln!(text, "  duration           {} ms", report.duration_ms);
    let _ignored = writeln!(text, "  candidates         {}", report.summary.candidates);
    let _ignored = writeln!(
        text,
        "  eligibility        {} planning, {} review, {} protected",
        report.summary.planning_eligible, report.summary.review_required, report.summary.protected
    );
    let _ignored = writeln!(
        text,
        "  union of paths     {} {} (not reclaimable)",
        format_bytes(crate::core::scan::primary_bytes(
            report.summary.unique_apparent_bytes,
            report.summary.unique_allocated_bytes,
        )),
        crate::core::scan::size_basis(report.summary.unique_allocated_bytes)
    );
    let _ignored = writeln!(
        text,
        "  eligible union     {} {} (not reclaimable)",
        format_bytes(crate::core::scan::primary_bytes(
            report.summary.eligible_apparent_bytes,
            report.summary.eligible_allocated_bytes,
        )),
        crate::core::scan::size_basis(report.summary.eligible_allocated_bytes)
    );
    let _ignored = writeln!(
        text,
        "  apparent union     {} (secondary)",
        format_bytes(report.summary.unique_apparent_bytes)
    );
    if report.summary.informational > 0 {
        let _ignored = writeln!(
            text,
            "  informational      {} large directories (excluded from the union)",
            report.summary.informational
        );
    }
    let _ignored = writeln!(text, "  warnings           {}", report.summary.warnings);
    let _ignored = writeln!(text);

    let _ignored = writeln!(text, "Candidates");
    if report.candidates.is_empty() {
        let _ignored = writeln!(text, "  (nothing discovered in scope)");
    } else {
        let _ignored = writeln!(
            text,
            "  {:<10} {:<9} {:<17} {:<10} {:<12} path",
            "size", "risk", "eligibility", "category", "app"
        );
        for candidate in report.candidates.iter().take(limit) {
            let _ignored = writeln!(
                text,
                "  {:<10} {:<9} {:<17} {:<10} {:<12} {}",
                format!(
                    "{}{}",
                    format_bytes(candidate.primary_size()),
                    if candidate.is_sparse() {
                        " *sparse"
                    } else {
                        ""
                    }
                ),
                candidate.risk.as_str(),
                candidate.eligibility.as_str(),
                candidate.category.as_str(),
                candidate
                    .application
                    .map_or("-", CandidateApplication::as_str),
                candidate.path().display()
            );
        }
        if report.candidates.len() > limit {
            let _ignored = writeln!(
                text,
                "  ... {} more (see --json for the full list)",
                report.candidates.len() - limit
            );
        }
    }

    if !report.warnings.is_empty() {
        let _ignored = writeln!(text);
        let _ignored = writeln!(text, "Warnings");
        for warning in report.warnings.iter().take(10) {
            let _ignored = writeln!(
                text,
                "  [{}] {}: {}",
                warning.kind.as_str(),
                warning.path.display(),
                warning.message
            );
        }
        if report.warnings_truncated() {
            let _ignored = writeln!(
                text,
                "  ... {} warnings not shown",
                report.summary.warnings - u64::try_from(report.warnings.len()).unwrap_or(0)
            );
        }
    }

    let _ignored = writeln!(text);
    let _ignored = writeln!(
        text,
        "Discovery is read-only. Risk is not permission to delete; planning and\
         \napproval are separate milestones."
    );

    text
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::format_discovery;
    use crate::core::candidate::{
        Candidate, CandidateCategory, CandidateConfidence, CandidateDraft, CandidateRisk,
        CandidateSource, CleanupEligibility, Evidence, EvidenceKind,
    };
    use crate::discovery::{DiscoveryReport, DiscoveryStats, DiscoverySummary};

    fn candidate(path: &str, size: u64) -> Candidate {
        Candidate::build(CandidateDraft {
            path: PathBuf::from(path),
            category: CandidateCategory::NpmCache,
            source: CandidateSource::NpmCache,
            apparent_size: size,
            allocated_size: Some(size),
            file_count: Some(2),
            directory_count: Some(1),
            description: "test candidate".to_owned(),
            evidence: vec![Evidence::new(EvidenceKind::Structure, "_cacache")],
            risk: CandidateRisk::Low,
            confidence: CandidateConfidence::High,
            eligibility: CleanupEligibility::PlanningEligible,
        })
        .expect("candidate")
    }

    fn report() -> DiscoveryReport {
        DiscoveryReport {
            root: PathBuf::from("/home/dev"),
            candidates: vec![candidate("/home/dev/.npm", 100)],
            warnings: Vec::new(),
            summary: DiscoverySummary {
                candidates: 1,
                planning_eligible: 1,
                unique_apparent_bytes: 100,
                unique_allocated_bytes: Some(100),
                ..DiscoverySummary::default()
            },
            stats: DiscoveryStats {
                files_scanned: 2,
                directories_scanned: 1,
                scans: 1,
                ..DiscoveryStats::default()
            },
            started_unix_ms: 0,
            finished_unix_ms: 5,
            duration_ms: 5,
            cancelled: false,
        }
    }

    #[test]
    fn json_contains_every_documented_field() {
        let json = serde_json::to_value(report().to_json()).expect("serialize");
        assert_eq!(json["root"], "/home/dev");
        assert_eq!(json["cancelled"], false);
        assert_eq!(json["summary"]["candidates"], 1);
        assert_eq!(json["summary"]["planning_eligible"], 1);
        assert_eq!(json["candidates"][0]["category"], "npm_cache");
        assert_eq!(json["candidates"][0]["risk"], "low");
        assert_eq!(json["candidates"][0]["eligibility"], "planning_eligible");
        assert_eq!(json["candidates"][0]["evidence"][0]["kind"], "structure");
        assert!(
            json["candidates"][0]["id"]
                .as_str()
                .unwrap()
                .starts_with("cf-")
        );
        assert!(json["diagnostics"]["scans"].is_u64());
        assert!(json["started_at"].is_string());
    }

    #[test]
    fn text_output_contains_the_important_sections() {
        let text = format_discovery(&report(), 10);
        assert!(text.contains("CleanForge discovery"));
        assert!(text.contains("Candidates"));
        assert!(text.contains("union of paths"));
        assert!(text.contains("not reclaimable"));
        assert!(text.contains("npm_cache"));
    }

    #[test]
    fn text_limits_the_listing() {
        let mut report = report();
        for index in 0..5 {
            report
                .candidates
                .push(candidate(&format!("/home/dev/c{index}"), 10));
        }
        let text = format_discovery(&report, 2);
        assert!(text.contains("4 more"));
    }

    #[test]
    fn empty_reports_are_explicit() {
        let mut report = report();
        report.candidates.clear();
        report.summary = DiscoverySummary::default();
        let text = format_discovery(&report, 10);
        assert!(text.contains("nothing discovered"));
    }
}
