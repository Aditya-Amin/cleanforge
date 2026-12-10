//! Plain-language grouping of discovered cleanup candidates.
//!
//! This is a presentation model. It never changes eligibility; it only groups
//! candidates into application-level buckets and separates safe, review-needed
//! and protected bytes so the default screen cannot aggregate anything unsafe
//! into the cleanup total.

use crate::core::candidate::{Candidate, CandidateCategory, CleanupEligibility};
use crate::discovery::DiscoveryReport;

/// Application-level bucket shown on the cleanup screens.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CleanupGroup {
    /// npm package cache.
    Npm,
    /// pip cache, bytecode and Python environments.
    Python,
    /// Node.js dependencies, build output and package caches.
    Node,
    /// `OpenCode` cache and protected application data.
    OpenCode,
    /// Claude Code cache and protected application data.
    ClaudeCode,
    /// Temporary directories and generic app caches.
    Temporary,
    /// Other supported cleanup categories.
    Other,
}

impl CleanupGroup {
    /// Human-readable name.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Npm => "npm",
            Self::Python => "Python / pip",
            Self::Node => "Node.js builds",
            Self::OpenCode => "OpenCode",
            Self::ClaudeCode => "Claude Code",
            Self::Temporary => "Temporary files",
            Self::Other => "Other",
        }
    }

    /// Short explanation in plain language.
    #[must_use]
    pub fn explanation(self) -> &'static str {
        match self {
            Self::Npm => "Downloaded npm packages. npm recreates them.",
            Self::Python => "pip downloads and Python caches; regenerated as needed.",
            Self::Node => "Dependencies and build output; rebuild to restore.",
            Self::OpenCode => "OpenCode caches; app data and sessions are kept safe.",
            Self::ClaudeCode => "Claude Code caches; app data stays kept safe.",
            Self::Temporary => "Temporary files and app caches; recreated as needed.",
            Self::Other => "Other supported cleanup items.",
        }
    }
}

/// Aggregated bytes and item counts for one group.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupSummary {
    /// Group identity.
    pub group: CleanupGroup,
    /// Safe, planning-eligible bytes.
    pub safe_bytes: u64,
    /// Review-required bytes (never included in safe totals).
    pub review_bytes: u64,
    /// Protected bytes (never included in safe totals).
    pub protected_bytes: u64,
    /// Safe candidate count.
    pub safe_items: usize,
    /// Review-required candidate count.
    pub review_items: usize,
    /// Protected candidate count.
    pub protected_items: usize,
}

impl GroupSummary {
    fn new(group: CleanupGroup) -> Self {
        Self {
            group,
            safe_bytes: 0,
            review_bytes: 0,
            protected_bytes: 0,
            safe_items: 0,
            review_items: 0,
            protected_items: 0,
        }
    }

    /// Whether this group has anything worth showing.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.safe_items == 0 && self.review_items == 0 && self.protected_items == 0
    }

    /// Short status phrase for the default view.
    #[must_use]
    pub fn status_label(&self) -> String {
        if self.safe_items > 0 && self.review_items == 0 && self.protected_items == 0 {
            "safe".to_owned()
        } else if self.safe_items > 0 {
            let mut parts = vec!["safe".to_owned()];
            if self.review_items > 0 {
                parts.push(crate::tui::guided::decision_phrase(self.review_items));
            }
            if self.protected_items > 0 {
                parts.push(format!(
                    "{} kept safe",
                    crate::tui::guided::format_count(self.protected_items)
                ));
            }
            parts.join(" · ")
        } else if self.review_items > 0 {
            crate::tui::guided::decision_phrase(self.review_items)
        } else {
            format!(
                "{} kept safe",
                crate::tui::guided::format_count(self.protected_items)
            )
        }
    }

    /// Status phrase that fits `width` cells without losing counts.
    ///
    /// Counts are preserved as long as possible: the `safe` label goes first,
    /// then the decision count. The kept-safe count is never dropped before the
    /// decision count, and no count is ever truncated through a column edge.
    #[must_use]
    pub fn status_text(&self, width: usize, ascii: bool) -> String {
        let safe = self.safe_items > 0;
        let decision = self.review_items > 0;
        let kept = self.protected_items > 0;
        let decision_count = crate::tui::guided::format_count(self.review_items);
        let kept_count = crate::tui::guided::format_count(self.protected_items);
        let decision_long = if self.review_items == 1 {
            format!("{decision_count} needs your decision")
        } else {
            format!("{decision_count} need your decision")
        };
        let decision_short = if self.review_items == 1 {
            format!("{decision_count} needs decision")
        } else {
            format!("{decision_count} need decision")
        };
        let kept_text = format!("{kept_count} kept");

        let separator = if ascii { " | " } else { " · " };
        let join = |parts: Vec<String>| parts.join(separator);
        let mut variants = Vec::new();

        let mut full = Vec::new();
        if safe {
            full.push("safe".to_owned());
        }
        if decision {
            full.push(decision_long);
        }
        if kept {
            full.push(format!("{kept_count} kept safe"));
        }
        variants.push(join(full));

        if decision || kept {
            let mut medium = Vec::new();
            if safe {
                medium.push("safe".to_owned());
            }
            if decision {
                medium.push(decision_short.clone());
            }
            if kept {
                medium.push(kept_text.clone());
            }
            variants.push(join(medium));

            if safe {
                let mut without_safe = Vec::new();
                if decision {
                    without_safe.push(decision_short);
                }
                if kept {
                    without_safe.push(kept_text.clone());
                }
                variants.push(join(without_safe));
            }
        }

        if decision && kept {
            variants.push(kept_text);
        }

        if let Some(fits) = variants.iter().find(|text| text.chars().count() <= width) {
            return fits.clone();
        }
        truncate_with_ellipsis(variants.last().map_or("", String::as_str), width, ascii)
    }
}

fn truncate_with_ellipsis(text: &str, width: usize, ascii: bool) -> String {
    if text.chars().count() <= width {
        return text.to_owned();
    }
    let marker = if ascii { "..." } else { "…" };
    let marker_len = marker.chars().count();
    if width <= marker_len {
        return marker.chars().take(width).collect();
    }
    let mut out: String = text.chars().take(width - marker_len).collect();
    out.push_str(marker);
    out
}

/// The user-facing cleanup summary.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CleanupSummary {
    /// Safe bytes eligible for planning.
    pub safe_bytes: u64,
    /// Review-required bytes.
    pub review_bytes: u64,
    /// Protected bytes.
    pub protected_bytes: u64,
    /// Safe candidate count.
    pub safe_items: usize,
    /// Review-required candidate count.
    pub review_items: usize,
    /// Protected candidate count.
    pub protected_items: usize,
    /// Non-empty groups in display order.
    pub groups: Vec<GroupSummary>,
}

impl CleanupSummary {
    /// Whether anything at all was found.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.safe_items == 0 && self.review_items == 0 && self.protected_items == 0
    }

    /// Whether there is at least one safely cleanable item.
    #[must_use]
    pub fn has_safe_items(&self) -> bool {
        self.safe_items > 0
    }
}

/// Group one candidate category into its application bucket.
#[must_use]
pub fn group_for(category: CandidateCategory) -> CleanupGroup {
    match category {
        CandidateCategory::NpmCache => CleanupGroup::Npm,
        CandidateCategory::PipCache
        | CandidateCategory::PythonBytecode
        | CandidateCategory::PythonBytecodeFile
        | CandidateCategory::PythonVenv => CleanupGroup::Python,
        CandidateCategory::NodeModules
        | CandidateCategory::NodeBuild
        | CandidateCategory::NodeCache => CleanupGroup::Node,
        CandidateCategory::OpenCodeCache | CandidateCategory::OpenCodeData => {
            CleanupGroup::OpenCode
        }
        CandidateCategory::ClaudeCodeCache | CandidateCategory::ClaudeCodeData => {
            CleanupGroup::ClaudeCode
        }
        CandidateCategory::Temp | CandidateCategory::Cache => CleanupGroup::Temporary,
        CandidateCategory::LargeDirectory => CleanupGroup::Other,
    }
}

fn has_ancestor_with(
    candidate: &Candidate,
    candidates: &[Candidate],
    eligibility: CleanupEligibility,
) -> bool {
    candidates.iter().any(|other| {
        other.id != candidate.id
            && !other.informational
            && other.eligibility == eligibility
            && candidate.path() != other.path()
            && candidate.path().starts_with(other.path())
    })
}

/// Map a stable candidate-category identifier back into its group.
#[must_use]
pub fn group_for_name(value: &str) -> Option<CleanupGroup> {
    let category = match value {
        "temp" => CandidateCategory::Temp,
        "cache" => CandidateCategory::Cache,
        "npm_cache" => CandidateCategory::NpmCache,
        "pip_cache" => CandidateCategory::PipCache,
        "python_bytecode" => CandidateCategory::PythonBytecode,
        "python_bytecode_file" => CandidateCategory::PythonBytecodeFile,
        "python_venv" => CandidateCategory::PythonVenv,
        "node_modules" => CandidateCategory::NodeModules,
        "node_build" => CandidateCategory::NodeBuild,
        "node_cache" => CandidateCategory::NodeCache,
        "opencode_cache" => CandidateCategory::OpenCodeCache,
        "opencode_data" => CandidateCategory::OpenCodeData,
        "claude_code_cache" => CandidateCategory::ClaudeCodeCache,
        "claude_code_data" => CandidateCategory::ClaudeCodeData,
        "large_directory" => CandidateCategory::LargeDirectory,
        _ => return None,
    };
    Some(group_for(category))
}

/// Planning-eligible candidate ids that make up the safe scope.
#[must_use]
pub fn safe_candidate_ids(report: &DiscoveryReport) -> Vec<String> {
    report
        .candidates
        .iter()
        .filter(|candidate| {
            candidate.eligibility == CleanupEligibility::PlanningEligible
                && !candidate.informational
                && !has_ancestor_with(
                    candidate,
                    &report.candidates,
                    CleanupEligibility::PlanningEligible,
                )
        })
        .map(|candidate| candidate.id.as_str().to_owned())
        .collect()
}

/// Build the grouped summary from a discovery report.
#[must_use]
pub fn summarize(report: &DiscoveryReport) -> CleanupSummary {
    let mut groups = std::collections::BTreeMap::new();
    let mut summary = CleanupSummary::default();
    for candidate in &report.candidates {
        if candidate.informational {
            continue;
        }
        let group = group_for(candidate.category);
        let entry = groups
            .entry(group)
            .or_insert_with(|| GroupSummary::new(group));
        let bytes = candidate.primary_size();
        match candidate.eligibility {
            CleanupEligibility::PlanningEligible => {
                if !has_ancestor_with(
                    candidate,
                    &report.candidates,
                    CleanupEligibility::PlanningEligible,
                ) {
                    entry.safe_bytes = entry.safe_bytes.saturating_add(bytes);
                    entry.safe_items = entry.safe_items.saturating_add(1);
                    summary.safe_bytes = summary.safe_bytes.saturating_add(bytes);
                    summary.safe_items = summary.safe_items.saturating_add(1);
                }
            }
            CleanupEligibility::ReviewRequired => {
                if !has_ancestor_with(
                    candidate,
                    &report.candidates,
                    CleanupEligibility::ReviewRequired,
                ) {
                    entry.review_bytes = entry.review_bytes.saturating_add(bytes);
                    entry.review_items = entry.review_items.saturating_add(1);
                    summary.review_bytes = summary.review_bytes.saturating_add(bytes);
                    summary.review_items = summary.review_items.saturating_add(1);
                }
            }
            CleanupEligibility::Protected => {
                if !has_ancestor_with(candidate, &report.candidates, CleanupEligibility::Protected)
                {
                    entry.protected_bytes = entry.protected_bytes.saturating_add(bytes);
                    entry.protected_items = entry.protected_items.saturating_add(1);
                    summary.protected_bytes = summary.protected_bytes.saturating_add(bytes);
                    summary.protected_items = summary.protected_items.saturating_add(1);
                }
            }
        }
    }
    summary.groups = groups
        .into_values()
        .filter(|group| !group.is_empty())
        .collect();
    summary
}

#[cfg(test)]
mod tests {
    use super::{CleanupGroup, GroupSummary, summarize};
    use crate::core::candidate::{
        Candidate, CandidateCategory, CandidateConfidence, CandidateDraft, CandidateRisk,
        CandidateSource, CleanupEligibility, Evidence, EvidenceKind,
    };
    use crate::discovery::{DiscoveryReport, DiscoveryStats, DiscoverySummary};
    use std::path::PathBuf;

    fn candidate(
        name: &str,
        category: CandidateCategory,
        eligibility: CleanupEligibility,
        bytes: u64,
    ) -> Candidate {
        Candidate::build(CandidateDraft {
            path: PathBuf::from(format!("/home/dev/{name}")),
            category,
            source: CandidateSource::NpmCache,
            apparent_size: bytes,
            allocated_size: Some(bytes),
            file_count: Some(1),
            directory_count: Some(0),
            description: "test".to_owned(),
            evidence: vec![Evidence::new(EvidenceKind::Name, name)],
            risk: if eligibility == CleanupEligibility::PlanningEligible {
                CandidateRisk::Low
            } else if eligibility == CleanupEligibility::ReviewRequired {
                CandidateRisk::Review
            } else {
                CandidateRisk::Protected
            },
            confidence: CandidateConfidence::High,
            eligibility,
        })
        .expect("candidate")
    }

    fn report(candidates: Vec<Candidate>) -> DiscoveryReport {
        DiscoveryReport {
            root: PathBuf::from("/home/dev"),
            candidates,
            warnings: Vec::new(),
            summary: DiscoverySummary::default(),
            stats: DiscoveryStats::default(),
            started_unix_ms: 0,
            finished_unix_ms: 1,
            duration_ms: 1,
            cancelled: false,
        }
    }

    #[test]
    fn groups_by_application_and_separates_eligibility() {
        let report = report(vec![
            candidate(
                ".npm",
                CandidateCategory::NpmCache,
                CleanupEligibility::PlanningEligible,
                100,
            ),
            candidate(
                ".cache/pip",
                CandidateCategory::PipCache,
                CleanupEligibility::PlanningEligible,
                200,
            ),
            candidate(
                "node_modules",
                CandidateCategory::NodeModules,
                CleanupEligibility::ReviewRequired,
                300,
            ),
            candidate(
                "opencode-data",
                CandidateCategory::OpenCodeData,
                CleanupEligibility::Protected,
                400,
            ),
        ]);
        let summary = summarize(&report);
        assert_eq!(summary.safe_bytes, 300);
        assert_eq!(summary.safe_items, 2);
        assert_eq!(summary.review_bytes, 300);
        assert_eq!(summary.protected_bytes, 400);
        assert_eq!(summary.groups.len(), 4);
        assert_eq!(summary.groups[0].group, CleanupGroup::Npm);
        assert_eq!(summary.groups[0].safe_bytes, 100);
        assert_eq!(summary.groups[1].group, CleanupGroup::Python);
        assert_eq!(summary.groups[1].safe_bytes, 200);
        assert_eq!(summary.groups[2].group, CleanupGroup::Node);
        assert_eq!(summary.groups[2].review_bytes, 300);
        assert_eq!(summary.groups[3].group, CleanupGroup::OpenCode);
        assert_eq!(summary.groups[3].protected_bytes, 400);
        assert_eq!(
            summary.safe_bytes,
            summary
                .groups
                .iter()
                .map(|group| group.safe_bytes)
                .sum::<u64>()
        );
        assert_eq!(
            summary.review_bytes,
            summary
                .groups
                .iter()
                .map(|group| group.review_bytes)
                .sum::<u64>()
        );
        assert_eq!(
            summary.protected_bytes,
            summary
                .groups
                .iter()
                .map(|group| group.protected_bytes)
                .sum::<u64>()
        );
    }

    #[test]
    fn safe_total_excludes_review_and_protected() {
        let report = report(vec![
            candidate(
                "npm",
                CandidateCategory::NpmCache,
                CleanupEligibility::PlanningEligible,
                10,
            ),
            candidate(
                "review",
                CandidateCategory::NodeBuild,
                CleanupEligibility::ReviewRequired,
                20,
            ),
            candidate(
                "protected",
                CandidateCategory::ClaudeCodeData,
                CleanupEligibility::Protected,
                30,
            ),
        ]);
        let summary = summarize(&report);
        assert_eq!(summary.safe_bytes, 10);
        assert_eq!(summary.safe_items, 1);
        assert_eq!(summary.review_bytes, 20);
        assert_eq!(summary.protected_bytes, 30);
    }

    #[test]
    fn header_counts_equal_the_sum_of_group_counts() {
        let parent = candidate(
            "node_modules",
            CandidateCategory::NodeModules,
            CleanupEligibility::ReviewRequired,
            300,
        );
        let mut child = candidate(
            "node_modules/pkg",
            CandidateCategory::NodeModules,
            CleanupEligibility::ReviewRequired,
            100,
        );
        child.contained_by = Some(parent.id.clone());
        let report = report(vec![
            parent,
            child,
            candidate(
                "opencode-data",
                CandidateCategory::OpenCodeData,
                CleanupEligibility::Protected,
                400,
            ),
            candidate(
                "npm",
                CandidateCategory::NpmCache,
                CleanupEligibility::PlanningEligible,
                50,
            ),
        ]);
        let summary = summarize(&report);
        let review: usize = summary.groups.iter().map(|group| group.review_items).sum();
        let protected: usize = summary
            .groups
            .iter()
            .map(|group| group.protected_items)
            .sum();
        let safe: usize = summary.groups.iter().map(|group| group.safe_items).sum();
        assert_eq!(review, summary.review_items);
        assert_eq!(protected, summary.protected_items);
        assert_eq!(safe, summary.safe_items);
        assert_eq!(summary.review_items, 1, "nested review rows count once");
    }

    #[test]
    fn nested_safe_candidates_are_counted_once() {
        let parent = candidate(
            "npm",
            CandidateCategory::NpmCache,
            CleanupEligibility::PlanningEligible,
            100,
        );
        let mut child = candidate(
            "npm/child",
            CandidateCategory::NpmCache,
            CleanupEligibility::PlanningEligible,
            40,
        );
        child.contained_by = Some(parent.id.clone());
        let report = report(vec![parent, child]);
        let summary = summarize(&report);
        assert_eq!(summary.safe_bytes, 100);
        assert_eq!(summary.safe_items, 1);
    }

    #[test]
    fn status_text_fits_and_keeps_counts() {
        let group = GroupSummary {
            group: CleanupGroup::Node,
            safe_bytes: 1,
            review_bytes: 1,
            protected_bytes: 1,
            safe_items: 1,
            review_items: 65,
            protected_items: 328,
        };
        for width in 8..60 {
            let text = group.status_text(width, false);
            assert!(
                text.chars().count() <= width,
                "{width}: {text:?} must fit its column"
            );
        }
        let text = group.status_text(40, false);
        assert!(text.contains("65"), "{text}");
        assert!(text.contains("328"), "{text}");
        assert!(!text.contains('…'), "{text}");
    }

    #[test]
    fn ascii_status_text_is_ascii() {
        let group = GroupSummary {
            group: CleanupGroup::Node,
            safe_bytes: 1,
            review_bytes: 1,
            protected_bytes: 1,
            safe_items: 1,
            review_items: 7,
            protected_items: 9,
        };
        for width in 8..60 {
            let text = group.status_text(width, true);
            assert!(text.is_ascii(), "{text:?}");
        }
    }

    #[test]
    fn empty_report_has_no_safe_total() {
        let summary = summarize(&report(Vec::new()));
        assert!(summary.is_empty());
        assert!(!summary.has_safe_items());
        assert_eq!(summary.safe_bytes, 0);
    }
}
