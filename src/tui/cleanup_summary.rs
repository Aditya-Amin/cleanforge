//! Plain-language grouping of discovered cleanup candidates.
//!
//! This is a presentation model. It never changes eligibility; it only groups
//! candidates into application-level buckets and separates safe, review-needed
//! and protected bytes so the default screen cannot aggregate anything unsafe
//! into the cleanup total.

use crate::core::candidate::{Candidate, CandidateCategory, CandidateRisk, CleanupEligibility};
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
    /// Every internal group, for callers that want the unfiltered set.
    pub const ALL: [Self; 7] = [
        Self::Npm,
        Self::Python,
        Self::Node,
        Self::OpenCode,
        Self::ClaudeCode,
        Self::Temporary,
        Self::Other,
    ];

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
            Self::OpenCode => "OpenCode caches; app data and sessions are left alone.",
            Self::ClaudeCode => "Claude Code caches; app data is left alone.",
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

/// User-facing category row. Several internal groups can share one row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CategoryRow {
    /// Display name.
    pub name: &'static str,
    /// Internal groups aggregated into this row.
    pub groups: &'static [CleanupGroup],
    /// Safe bytes.
    pub safe_bytes: u64,
    /// Review-required bytes.
    pub review_bytes: u64,
    /// Protected bytes.
    pub protected_bytes: u64,
    /// Safe item count.
    pub safe_items: usize,
    /// Review-required item count.
    pub review_items: usize,
    /// Protected item count.
    pub protected_items: usize,
}

impl CategoryRow {
    /// Whether the row can be selected for ordinary cleanup.
    #[must_use]
    pub fn has_safe(&self) -> bool {
        self.safe_items > 0 && self.safe_bytes > 0
    }

    /// Whether the row contains anything that needs attention.
    #[must_use]
    pub fn needs_attention(&self) -> bool {
        self.review_items > 0 || self.protected_items > 0
    }

    /// Whether the row has any evidence at all.
    #[must_use]
    pub fn has_evidence(&self) -> bool {
        self.has_safe() || self.needs_attention()
    }
}

const NPM_NODE_GROUPS: &[CleanupGroup] = &[CleanupGroup::Npm, CleanupGroup::Node];
const PYTHON_GROUPS: &[CleanupGroup] = &[CleanupGroup::Python];
const TEMPORARY_GROUPS: &[CleanupGroup] = &[CleanupGroup::Temporary];
const OPENCODE_GROUPS: &[CleanupGroup] = &[CleanupGroup::OpenCode];
const CLAUDE_GROUPS: &[CleanupGroup] = &[CleanupGroup::ClaudeCode];
const OTHER_GROUPS: &[CleanupGroup] = &[CleanupGroup::Other];

/// Rows shown by the guided flow, in display order.
pub const CATEGORY_ROWS: &[(&str, &[CleanupGroup])] = &[
    // Meaningful reclaimable storage first (P9 hierarchy): the big
    // application stores lead; small regenerable caches follow.
    ("OpenCode", OPENCODE_GROUPS),
    ("Claude Code", CLAUDE_GROUPS),
    ("Temporary files", TEMPORARY_GROUPS),
    ("npm / Node.js", NPM_NODE_GROUPS),
    ("Python caches", PYTHON_GROUPS),
    ("Other", OTHER_GROUPS),
];

/// Aggregate the summary into the guided category rows. Empty rows are kept so
/// the Disk Overview can say "Not scanned" or "No cleanup found".
#[must_use]
pub fn category_rows(summary: &CleanupSummary) -> Vec<CategoryRow> {
    CATEGORY_ROWS
        .iter()
        .map(|(name, groups)| {
            let mut row = CategoryRow {
                name,
                groups,
                safe_bytes: 0,
                review_bytes: 0,
                protected_bytes: 0,
                safe_items: 0,
                review_items: 0,
                protected_items: 0,
            };
            for group in summary
                .groups
                .iter()
                .filter(|group| groups.contains(&group.group))
            {
                row.safe_bytes = row.safe_bytes.saturating_add(group.safe_bytes);
                row.review_bytes = row.review_bytes.saturating_add(group.review_bytes);
                row.protected_bytes = row.protected_bytes.saturating_add(group.protected_bytes);
                row.safe_items = row.safe_items.saturating_add(group.safe_items);
                row.review_items = row.review_items.saturating_add(group.review_items);
                row.protected_items = row.protected_items.saturating_add(group.protected_items);
            }
            row
        })
        .collect()
}

/// Selected safe bytes and selected safe item count.
#[must_use]
pub fn selected_totals(
    summary: &CleanupSummary,
    selected: &std::collections::BTreeSet<CleanupGroup>,
) -> (u64, usize) {
    summary
        .groups
        .iter()
        .filter(|group| selected.contains(&group.group))
        .fold((0_u64, 0_usize), |(bytes, items), group| {
            (
                bytes.saturating_add(group.safe_bytes),
                items.saturating_add(group.safe_items),
            )
        })
}

/// Planning-eligible candidate ids limited to the selected category groups.
#[must_use]
pub fn safe_candidate_ids_for_groups(
    report: &DiscoveryReport,
    selected: &std::collections::BTreeSet<CleanupGroup>,
) -> Vec<String> {
    report
        .candidates
        .iter()
        .filter(|candidate| {
            candidate.eligibility == CleanupEligibility::PlanningEligible
                && !candidate.informational
                && selected.contains(&group_for(candidate.category))
                && !has_ancestor_with(
                    candidate,
                    &report.candidates,
                    CleanupEligibility::PlanningEligible,
                )
        })
        .map(|candidate| candidate.id.as_str().to_owned())
        .collect()
}

/// Review-required candidate ids in the given groups that a user may
/// explicitly approve for cleanup review (Class B).
///
/// Only `ReviewRequired` candidates with `Review` risk qualify — never
/// `Protected`, never `Low`-risk planning-eligible ones (those need no
/// extra approval) — and nested candidates are skipped when an
/// ancestor in either cleanup class already covers them, so totals
/// never double-count.
#[must_use]
pub fn review_candidate_ids_for_groups(
    report: &DiscoveryReport,
    selected: &std::collections::BTreeSet<CleanupGroup>,
) -> Vec<String> {
    report
        .candidates
        .iter()
        .filter(|candidate| {
            candidate.eligibility == CleanupEligibility::ReviewRequired
                && candidate.risk == CandidateRisk::Review
                && !candidate.informational
                && selected.contains(&group_for(candidate.category))
                && !has_ancestor_with(
                    candidate,
                    &report.candidates,
                    CleanupEligibility::ReviewRequired,
                )
                && !has_ancestor_with(
                    candidate,
                    &report.candidates,
                    CleanupEligibility::PlanningEligible,
                )
        })
        .map(|candidate| candidate.id.as_str().to_owned())
        .collect()
}

/// Measured bytes and item count for an explicit set of approved
/// review-required ids (ancestor-deduplicated like [`summarize`]).
#[must_use]
pub fn approved_review_totals(
    report: &DiscoveryReport,
    approved: &std::collections::BTreeSet<String>,
) -> (u64, usize) {
    report
        .candidates
        .iter()
        .filter(|candidate| {
            approved.contains(candidate.id.as_str())
                && candidate.eligibility == CleanupEligibility::ReviewRequired
                && candidate.risk == CandidateRisk::Review
                && !candidate.informational
                && !has_ancestor_with(
                    candidate,
                    &report.candidates,
                    CleanupEligibility::ReviewRequired,
                )
                && !has_ancestor_with(
                    candidate,
                    &report.candidates,
                    CleanupEligibility::PlanningEligible,
                )
        })
        .fold((0_u64, 0_usize), |(bytes, items), candidate| {
            (
                bytes.saturating_add(candidate.primary_size()),
                items.saturating_add(1),
            )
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
    let selected: std::collections::BTreeSet<CleanupGroup> =
        CleanupGroup::ALL.iter().copied().collect();
    safe_candidate_ids_for_groups(report, &selected)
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
    use super::{CleanupGroup, CleanupSummary, category_rows, summarize};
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
    fn category_rows_lead_with_the_biggest_stores() {
        // P9 hierarchy: OpenCode and Claude Code first, small
        // regenerable caches after — npm must not dominate by position.
        let rows = category_rows(&CleanupSummary::default());
        let names: Vec<&str> = rows.iter().map(|row| row.name).collect();
        assert_eq!(
            names,
            vec![
                "OpenCode",
                "Claude Code",
                "Temporary files",
                "npm / Node.js",
                "Python caches",
                "Other",
            ]
        );
    }

    #[test]
    fn category_rows_aggregate_npm_and_node_without_double_counting() {
        let summary = summarize(&report(vec![
            candidate(
                ".npm",
                CandidateCategory::NpmCache,
                CleanupEligibility::PlanningEligible,
                100,
            ),
            candidate(
                "node_modules",
                CandidateCategory::NodeModules,
                CleanupEligibility::PlanningEligible,
                200,
            ),
            candidate(
                "node-build",
                CandidateCategory::NodeBuild,
                CleanupEligibility::ReviewRequired,
                50,
            ),
        ]));
        let rows = super::category_rows(&summary);
        let npm_node = rows
            .iter()
            .find(|row| row.name == "npm / Node.js")
            .expect("npm/node row");
        assert_eq!(npm_node.safe_bytes, 300);
        assert_eq!(npm_node.safe_items, 2);
        assert_eq!(npm_node.review_bytes, 50);
        assert_eq!(sum_safe(&rows), summary.safe_bytes);
        assert_eq!(sum_review(&rows), summary.review_bytes);
        assert_eq!(sum_protected(&rows), summary.protected_bytes);
    }

    fn sum_safe(rows: &[super::CategoryRow]) -> u64 {
        rows.iter().map(|row| row.safe_bytes).sum()
    }
    fn sum_review(rows: &[super::CategoryRow]) -> u64 {
        rows.iter().map(|row| row.review_bytes).sum()
    }
    fn sum_protected(rows: &[super::CategoryRow]) -> u64 {
        rows.iter().map(|row| row.protected_bytes).sum()
    }

    #[test]
    fn selection_only_counts_safe_groups() {
        let summary = summarize(&report(vec![
            candidate(
                ".npm",
                CandidateCategory::NpmCache,
                CleanupEligibility::PlanningEligible,
                10,
            ),
            candidate(
                "node_modules",
                CandidateCategory::NodeModules,
                CleanupEligibility::ReviewRequired,
                20,
            ),
        ]));
        let selected = [CleanupGroup::Npm].into_iter().collect();
        assert_eq!(super::selected_totals(&summary, &selected), (10, 1));
        let all_safe: std::collections::BTreeSet<CleanupGroup> =
            [CleanupGroup::Npm, CleanupGroup::Node]
                .into_iter()
                .collect();
        assert_eq!(super::selected_totals(&summary, &all_safe), (10, 1));
    }

    #[test]
    fn safe_ids_for_groups_skip_review_and_unselected_groups() {
        let report = report(vec![
            candidate(
                ".npm",
                CandidateCategory::NpmCache,
                CleanupEligibility::PlanningEligible,
                10,
            ),
            candidate(
                "pip",
                CandidateCategory::PipCache,
                CleanupEligibility::PlanningEligible,
                20,
            ),
            candidate(
                "node_modules",
                CandidateCategory::NodeModules,
                CleanupEligibility::ReviewRequired,
                30,
            ),
        ]);
        let selected = [CleanupGroup::Npm].into_iter().collect();
        let ids = super::safe_candidate_ids_for_groups(&report, &selected);
        assert_eq!(ids.len(), 1);
        assert_eq!(ids[0], report.candidates[0].id.as_str());
        let all: std::collections::BTreeSet<CleanupGroup> =
            [CleanupGroup::Npm, CleanupGroup::Python, CleanupGroup::Node]
                .into_iter()
                .collect();
        assert_eq!(super::safe_candidate_ids_for_groups(&report, &all).len(), 2);
    }

    #[test]
    fn review_ids_only_include_review_risk_review_candidates() {
        let low_risk_review = {
            let mut candidate = candidate(
                "low-review",
                CandidateCategory::Cache,
                CleanupEligibility::ReviewRequired,
                40,
            );
            candidate.risk = CandidateRisk::Low;
            candidate
        };
        let report = report(vec![
            candidate(
                "npm",
                CandidateCategory::NpmCache,
                CleanupEligibility::PlanningEligible,
                10,
            ),
            candidate(
                "node_modules",
                CandidateCategory::NodeModules,
                CleanupEligibility::ReviewRequired,
                20,
            ),
            candidate(
                "state",
                CandidateCategory::ClaudeCodeData,
                CleanupEligibility::Protected,
                30,
            ),
            low_risk_review,
        ]);
        let selected: std::collections::BTreeSet<CleanupGroup> =
            CleanupGroup::ALL.iter().copied().collect();
        let ids = super::review_candidate_ids_for_groups(&report, &selected);
        assert_eq!(ids.len(), 1, "only the Review-risk review candidate");
        assert_eq!(ids[0], report.candidates[1].id.as_str());
        let approved: std::collections::BTreeSet<String> = ids.iter().cloned().collect();
        assert_eq!(super::approved_review_totals(&report, &approved), (20, 1));
        // A protected id in the set never counts.
        let mut approved = approved;
        approved.insert(report.candidates[2].id.as_str().to_owned());
        assert_eq!(super::approved_review_totals(&report, &approved), (20, 1));
    }

    #[test]
    fn empty_report_has_no_safe_total() {
        let summary = summarize(&report(Vec::new()));
        assert!(summary.is_empty());
        assert!(!summary.has_safe_items());
        assert_eq!(summary.safe_bytes, 0);
    }
}
