//! Schema-driven UI specification for investigation results.
//!
//! The model never emits a `UiSpec`. It emits findings (the existing
//! result document); Rust then composes a validated `UiSpec` from the
//! structured [`AgentReport`], its tool-attributed evidence, and — for
//! the disk card — measured platform volume data supplied by the TUI
//! layer. The dashboard renderer whitelists exactly the component
//! variants defined here: no executable content, no actions, no
//! arbitrary markup. Composition varies with the findings; statuses,
//! icons, sizes and protection states are all decided in Rust from
//! validated report data, never from model text alone.

use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::agent::conditions::StopReason;
use crate::agent::report::{
    AgentReport, Confidence, EvidenceEntry, Finding, FindingStatus, MAX_ACTION_CHARS,
    MAX_DETAIL_CHARS, MAX_EVIDENCE, MAX_EVIDENCE_CHARS, MAX_EVIDENCE_ENTRIES, MAX_RAW_FINAL_CHARS,
    MAX_SUMMARY_CHARS, MAX_TITLE_CHARS, ResultStatus,
};
use crate::agent::usage::{Cost, TokenUsage};
use crate::report::format_bytes;

/// Maximum components in one spec.
pub const MAX_UI_COMPONENTS: usize = 32;
/// Maximum total characters across a spec's strings.
pub const MAX_UI_TOTAL_CHARS: usize = 20_000;
/// Maximum characters in a spec title.
pub const MAX_UI_TITLE_CHARS: usize = 120;

/// Human-readable overall/finding state for non-technical users.
///
/// Mapped deterministically from validated report statuses. There is
/// deliberately no mapping from any unverified state to a positive
/// label: unknown or insufficient evidence always lands on
/// `UnableToVerify` or `Incomplete`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PresentationStatus {
    /// The deterministic planner found reviewable items.
    ReadyForReview,
    /// Something needs the user's attention first.
    ReviewNeeded,
    /// Protected by safety checks; not removable through cleanup.
    Protected,
    /// The investigation stopped before a usable result existed.
    Incomplete,
    /// Evidence was insufficient to verify.
    UnableToVerify,
    /// Nothing verified as an issue.
    NoIssuesFound,
}

impl PresentationStatus {
    /// User-facing label.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::ReadyForReview => "Ready for review",
            Self::ReviewNeeded => "Needs checking",
            Self::Protected => "Kept safe",
            Self::Incomplete => "Investigation incomplete",
            Self::UnableToVerify => "Unable to verify",
            Self::NoIssuesFound => "No issues found",
        }
    }

    /// Map an overall report to its presentation status.
    #[must_use]
    pub fn for_report(report: &AgentReport) -> Self {
        match report.status {
            ResultStatus::SafeToReview => Self::ReadyForReview,
            ResultStatus::NeedsAttention | ResultStatus::NeedsInvestigation => Self::ReviewNeeded,
            ResultStatus::Blocked => Self::Protected,
            ResultStatus::Cancelled => Self::Incomplete,
            ResultStatus::CannotVerify => {
                if report.parse_ok && matches!(report.stop, StopReason::Completed) {
                    if report.findings.is_empty()
                        && report.evidence.is_empty()
                        && report.raw_final_text.trim().is_empty()
                    {
                        Self::NoIssuesFound
                    } else {
                        Self::UnableToVerify
                    }
                } else {
                    Self::Incomplete
                }
            }
        }
    }

    /// Map one finding to its presentation status.
    ///
    /// Protection (blocked cleanup) always wins over review labels —
    /// a protected item is never presented as reviewable.
    #[must_use]
    pub fn for_finding(finding: &Finding) -> Self {
        if finding.cleanup_blocked || finding.status == FindingStatus::Blocked {
            return Self::Protected;
        }
        match finding.status {
            FindingStatus::NeedsAttention | FindingStatus::NeedsInvestigation => Self::ReviewNeeded,
            FindingStatus::CannotVerify | FindingStatus::Blocked => Self::UnableToVerify,
        }
    }
}

/// Friendly category for a finding, derived deterministically from its
/// title/detail keywords and protection state. Never invented beyond
/// the evidence: unrecognised items are generic storage items.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingCategory {
    /// Application cache data.
    ApplicationCache,
    /// Node/build/virtual-environment artefacts.
    DevelopmentBuildFiles,
    /// Temporary files and folders.
    TemporaryFiles,
    /// An application's database file(s).
    ApplicationDatabase,
    /// Protected application data.
    ProtectedApplicationData,
    /// Whole-disk capacity findings.
    DiskSpace,
    /// Diagnostic-command output findings.
    SystemDiagnostics,
    /// Storage the investigation could not verify.
    UnverifiedStorage,
    /// Anything else (generic, honest label).
    StorageItem,
}

impl FindingCategory {
    /// User-facing label.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::ApplicationCache => "Application Cache",
            Self::DevelopmentBuildFiles => "Development Build Files",
            Self::TemporaryFiles => "Temporary Files",
            Self::ApplicationDatabase => "Application Database",
            Self::ProtectedApplicationData => "Protected Application Data",
            Self::DiskSpace => "Disk Space",
            Self::SystemDiagnostics => "System Diagnostics",
            Self::UnverifiedStorage => "Unverified Storage",
            Self::StorageItem => "Storage Item",
        }
    }

    /// Derive the category from a finding's text and protection state.
    #[must_use]
    pub fn for_finding(finding: &Finding) -> Self {
        if finding.cleanup_blocked || finding.status == FindingStatus::Blocked {
            return Self::ProtectedApplicationData;
        }
        let haystack = format!("{} {}", finding.title, finding.detail).to_ascii_lowercase();
        let has = |needle: &str| haystack.contains(needle);
        if has("opencode") || has("claude") || has("database") || has(".db") || has("sqlite") {
            return Self::ApplicationDatabase;
        }
        if has("node_modules") || has("node.js") || has("npm") && has("build") {
            return Self::DevelopmentBuildFiles;
        }
        if has("temporary") || has("temp folder") || has("tmp") {
            return Self::TemporaryFiles;
        }
        if finding.status == FindingStatus::CannotVerify {
            return Self::UnverifiedStorage;
        }
        if has("disk") && (has("full") || has("space") || has("capacity")) {
            return Self::DiskSpace;
        }
        if has("diagnostic") {
            return Self::SystemDiagnostics;
        }
        if has("cache") {
            return Self::ApplicationCache;
        }
        if has("npm") || has("pip") || has("python cache") {
            return Self::ApplicationCache;
        }
        Self::StorageItem
    }
}

/// Measured disk usage for the volume containing the scanned area.
///
/// Every value comes from the platform volume probe (deterministic
/// engine data), never from model text. The percentage uses the same
/// definition as `df`'s Use% column — `used / (used + available)` —
/// computed in tenths of a percent from the one measured snapshot, so
/// the card, its bar, and any scrubbed narrative always agree. (The
/// platform `used` is `total - free(bfree)`; blocks reserved for the
/// superuser sit in neither used nor available, which is exactly why
/// `used / total` understates utilisation versus `df`.)
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiskUsage {
    /// Mount point or drive root (shown only in advanced details).
    pub mount: String,
    /// Usage in tenths of a percent (`685` = 68.5%).
    pub used_tenths: u32,
    /// Formatted used size, when measurable.
    pub used_text: Option<String>,
    /// Formatted available size, when measurable.
    pub available_text: Option<String>,
    /// Short plain-language reading of the percentage.
    pub explanation_text: String,
}

impl DiskUsage {
    /// Build from measured volume figures; `None` when nothing usable
    /// was measured (the card is then omitted, never guessed).
    #[must_use]
    pub fn from_volume(
        mount: &Path,
        used_bytes: u64,
        total_bytes: u64,
        available_bytes: u64,
    ) -> Option<Self> {
        if total_bytes == 0 {
            return None;
        }
        let denominator = u128::from(used_bytes) + u128::from(available_bytes);
        if denominator == 0 {
            return None;
        }
        let tenths = u32::try_from(u128::from(used_bytes) * 1000 / denominator).unwrap_or(1000);
        Some(Self {
            mount: mount.display().to_string(),
            used_tenths: tenths,
            used_text: Some(format_bytes(used_bytes)),
            available_text: Some(format_bytes(available_bytes)),
            explanation_text: explanation_for(tenths).to_owned(),
        })
    }

    /// Canonical percentage label, e.g. `68.5%`.
    #[must_use]
    pub fn percent_label(&self) -> String {
        format!("{}.{}%", self.used_tenths / 10, self.used_tenths % 10)
    }

    /// Short plain-language reading of the percentage.
    #[must_use]
    pub fn explanation(&self) -> &str {
        &self.explanation_text
    }
}

fn explanation_for(tenths: u32) -> &'static str {
    if tenths >= 950 {
        "Your disk is nearly full. Reviewing the items below may help."
    } else if tenths >= 850 {
        "Your disk is getting full. Some application data may be worth reviewing."
    } else if tenths >= 500 {
        "Your disk is not full. Some application data may be worth reviewing."
    } else {
        "Your disk has plenty of space available."
    }
}

/// Replace percentage figures that contradict the measured value.
///
/// Any `NN.N%` token differing from the canonical measured tenths by
/// more than one percentage point is rewritten to the canonical label;
/// figures within rounding tolerance are left untouched. Returns the
/// rewritten text and whether anything changed.
fn scrub_percentages(text: &str, canonical_tenths: u32) -> (String, bool) {
    let label = format!("{}.{}", canonical_tenths / 10, canonical_tenths % 10);
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut changed = false;
    let mut index = 0usize;
    while index < bytes.len() {
        if bytes[index].is_ascii_digit() {
            let start = index;
            let mut seen_dot = false;
            while index < bytes.len()
                && (bytes[index].is_ascii_digit() || (bytes[index] == b'.' && !seen_dot))
            {
                if bytes[index] == b'.' {
                    seen_dot = true;
                }
                index += 1;
            }
            let skip_spaces = {
                let mut probe = index;
                while probe < bytes.len() && bytes[probe] == b' ' {
                    probe += 1;
                }
                probe
            };
            if skip_spaces < bytes.len() && bytes[skip_spaces] == b'%' {
                let number = &text[start..index];
                if let Some(tenths) = parse_percent_tenths(number)
                    && tenths.abs_diff(canonical_tenths) > 10
                {
                    out.push_str(&label);
                    index = skip_spaces;
                    changed = true;
                    continue;
                }
            }
            out.push_str(&text[start..index]);
        } else {
            // Copy one UTF-8 char verbatim.
            let ch_len = text[index..].chars().next().map_or(1, char::len_utf8);
            out.push_str(&text[index..index + ch_len]);
            index += ch_len;
        }
    }
    (out, changed)
}

fn parse_percent_tenths(number: &str) -> Option<u32> {
    let (whole, fraction) = number.split_once('.').unwrap_or((number, ""));
    let whole: u32 = whole.parse().ok().or(Some(0))?;
    let digit = fraction
        .chars()
        .next()
        .and_then(|c| c.to_digit(10))
        .unwrap_or(0);
    whole.checked_mul(10)?.checked_add(digit)
}

/// One component of a generated result screen.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum UiComponent {
    /// Header: overall status, summary, confidence.
    SummaryPanel {
        /// Overall presentation status.
        status: PresentationStatus,
        /// Plain-language summary.
        summary: String,
        /// Strongest finding confidence, when there are findings.
        confidence: Option<Confidence>,
    },
    /// Measured disk-space overview (only when reliably measured).
    DiskUsageCard {
        /// Measured usage for the scanned volume.
        usage: DiskUsage,
    },
    /// Prominent planner-approved recovery amount with its categories.
    ///
    /// Amounts come exclusively from the deterministic planner summary
    /// supplied by the TUI layer — never from model text.
    RecoveryCard {
        /// Planner-approved recovery summary.
        summary: RecoverySummary,
    },
    /// One finding as a friendly card.
    FindingCard {
        /// Friendly category.
        category: FindingCategory,
        /// Presentation status for this finding.
        status: PresentationStatus,
        /// Short title from the validated report.
        title: String,
        /// Plain-language explanation.
        detail: String,
        /// Evidence-backed size text, when a check measured one.
        size_text: Option<String>,
        /// Item count quoted by a check, when present.
        item_count: Option<u64>,
        /// Evidence lines carried by the finding, bounded.
        evidence: Vec<String>,
        /// Indices into the spec's evidence entries supporting this
        /// finding (matched by quoted tool output; may be empty).
        evidence_refs: Vec<usize>,
        /// Why this item is protected, when it is.
        protected_reason: Option<String>,
        /// The finding's recommended next step, verbatim-bounded.
        next_action: Option<String>,
    },
    /// Tool-attributed evidence collected during the run.
    /// Collapsed by default to a count; raw entries are advanced detail.
    EvidenceList {
        /// Entries in execution order.
        entries: Vec<EvidenceEntry>,
    },
    /// Live progress while a run is in flight.
    ProgressPanel {
        /// Task being investigated.
        task: String,
        /// Model serving the run.
        model: String,
        /// Current step.
        step: u32,
        /// Current activity line.
        activity: String,
        /// Elapsed wall-clock time.
        elapsed_ms: u64,
        /// Tokens so far.
        tokens: TokenUsage,
        /// Cost so far, with provenance.
        cost: Option<Cost>,
    },
    /// Suggested next action with optional rationale.
    RecommendationPanel {
        /// The suggested action.
        action: String,
        /// Why, when the report gives one.
        rationale: Option<String>,
        /// Whether acting on it goes through the deterministic review.
        requires_review: bool,
    },
    /// Honest warning: cannot verify, blocked cleanup, cancellation.
    WarningPanel {
        /// Plain-language reason.
        message: String,
        /// The model's unusable final reply (bounded, redacted), shown
        /// only in the expanded Details view.
        detail: Option<String>,
    },
    /// Run usage accounting.
    UsagePanel {
        /// Model serving the run.
        model: String,
        /// Model calls made.
        steps: u32,
        /// Input tokens.
        tokens_in: u64,
        /// Output tokens.
        tokens_out: u64,
        /// Cost with provenance.
        cost: Option<Cost>,
        /// Wall-clock duration.
        elapsed_ms: u64,
    },
}

/// Why a spec failed validation.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum UiSpecError {
    /// Too many components.
    #[error("the UI spec has {0} components; at most {MAX_UI_COMPONENTS} are allowed")]
    TooManyComponents(usize),
    /// A string exceeded its bound.
    #[error("a UI text field exceeded its size limit")]
    TextTooLong,
    /// Too many evidence lines or entries.
    #[error("the UI spec carries too much evidence")]
    TooMuchEvidence,
    /// An evidence reference points outside the evidence list.
    #[error("evidence reference {reference} is outside the {entries} available entries")]
    BadEvidenceRef {
        /// The offending reference.
        reference: usize,
        /// Entries actually present.
        entries: usize,
    },
    /// Total content exceeded the overall bound.
    #[error("the UI spec is larger than {MAX_UI_TOTAL_CHARS} characters")]
    TooLarge,
}

/// Planner-approved recovery totals shown on the result screen.
///
/// Supplied by the TUI layer from the deterministic cleanup summary;
/// the agent report alone never carries recoverable amounts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoverySummary {
    /// Total planner-approved recoverable bytes (deduplicated).
    pub safe_bytes: u64,
    /// Per-category recoverable bytes (only categories with bytes > 0).
    pub categories: Vec<(String, u64)>,
}

/// A validated, bounded description of one result screen.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UiSpec {
    /// Screen title.
    pub title: String,
    /// Overall status (`None` while a run is still in flight).
    pub status: Option<ResultStatus>,
    /// Ordered components to render.
    pub components: Vec<UiComponent>,
}

impl UiSpec {
    /// Compose a spec from a finished report (no disk card, no recovery).
    #[must_use]
    pub fn from_report(report: &AgentReport) -> Self {
        Self::from_report_full(report, None, None)
    }

    /// Plain-language screen heading for a presentation status.
    #[must_use]
    pub fn heading_for(status: PresentationStatus) -> &'static str {
        match status {
            PresentationStatus::ReadyForReview => "Your computer is ready for cleanup",
            PresentationStatus::ReviewNeeded => "Some items need checking first",
            PresentationStatus::Protected => "Some items are kept safe",
            PresentationStatus::Incomplete => "Investigation incomplete",
            PresentationStatus::UnableToVerify => "Unable to verify",
            PresentationStatus::NoIssuesFound => "Your computer is already clean",
        }
    }

    /// Compose a spec, including a measured disk card when supplied.
    #[must_use]
    pub fn from_report_with_disk(report: &AgentReport, disk: Option<DiskUsage>) -> Self {
        Self::from_report_full(report, disk, None)
    }

    /// Compose a spec with measured disk data and planner recovery data.
    #[must_use]
    #[allow(clippy::too_many_lines)] // one ordered composition per report section
    pub fn from_report_full(
        report: &AgentReport,
        disk: Option<DiskUsage>,
        recovery: Option<RecoverySummary>,
    ) -> Self {
        let presentation = PresentationStatus::for_report(report);
        let mut components = Vec::new();
        // Measured disk data is authoritative: model percentages that
        // contradict it are rewritten to the canonical value (within
        // rounding tolerance they are left alone).
        let disk_tenths = disk.as_ref().map(|usage| usage.used_tenths);
        let (summary_text, summary_scrubbed) = match disk_tenths {
            Some(tenths) => scrub_percentages(&report.summary, tenths),
            None => (report.summary.clone(), false),
        };
        let cleaned_details: Vec<String> = report
            .findings
            .iter()
            .map(|finding| match disk_tenths {
                Some(tenths) => scrub_percentages(&finding.detail, tenths).0,
                None => finding.detail.clone(),
            })
            .collect();
        let details_scrubbed = report
            .findings
            .iter()
            .zip(&cleaned_details)
            .any(|(finding, cleaned)| cleaned != &finding.detail);
        let scrubbed_any = summary_scrubbed || details_scrubbed;
        components.push(UiComponent::SummaryPanel {
            status: presentation,
            summary: truncate(&summary_text, MAX_SUMMARY_CHARS),
            confidence: strongest_confidence(report),
        });

        if let Some(mut usage) = disk {
            if scrubbed_any {
                usage.explanation_text.push_str(
                    " This measured value is the correct one if the summary                      mentions a different percentage.",
                );
            }
            components.push(UiComponent::DiskUsageCard { usage });
            if let Some(summary) = recovery
                && summary.safe_bytes > 0
            {
                components.push(UiComponent::RecoveryCard { summary });
            }
        }

        if report.status == ResultStatus::Cancelled {
            components.push(UiComponent::WarningPanel {
                message: "The investigation was cancelled before it finished.".to_owned(),
                detail: None,
            });
        } else if !report.parse_ok {
            let diagnostics = &report.final_diagnostics;
            let reason = diagnostics
                .semantic_error
                .as_deref()
                .or(diagnostics.parser_error.as_deref())
                .unwrap_or("no usable result document");
            components.push(UiComponent::WarningPanel {
                message: truncate(
                    &format!("The AI could not produce a usable result: {reason}"),
                    MAX_SUMMARY_CHARS,
                ),
                detail: (!report.raw_final_text.trim().is_empty())
                    .then(|| truncate(&report.raw_final_text, MAX_RAW_FINAL_CHARS)),
            });
        } else if report.status == ResultStatus::CannotVerify && report.findings.is_empty() {
            components.push(UiComponent::WarningPanel {
                message: "Nothing could be verified from the evidence collected.".to_owned(),
                detail: None,
            });
        }

        let blocked_count = report
            .findings
            .iter()
            .filter(|finding| finding.cleanup_blocked)
            .count();
        for (finding_index, finding) in report.findings.iter().enumerate() {
            let evidence_refs = report
                .evidence
                .iter()
                .enumerate()
                .filter(|(_index, entry)| {
                    finding.evidence.iter().any(|line| {
                        let probe: String = line.chars().take(40).collect();
                        !probe.trim().is_empty()
                            && (entry.text.contains(&probe) || line.contains(&entry.text))
                    })
                })
                .map(|(index, _entry)| index)
                .collect::<Vec<usize>>();
            let status = PresentationStatus::for_finding(finding);
            let protected_reason = if status == PresentationStatus::Protected {
                Some(truncate(
                    finding
                        .cleanup_blocked_reason
                        .as_deref()
                        .filter(|reason| !reason.trim().is_empty())
                        .unwrap_or("Protected by CleanForge safety checks."),
                    MAX_DETAIL_CHARS,
                ))
            } else {
                None
            };
            components.push(UiComponent::FindingCard {
                category: FindingCategory::for_finding(finding),
                status,
                title: truncate(&finding.title, MAX_TITLE_CHARS),
                detail: truncate(&cleaned_details[finding_index], MAX_DETAIL_CHARS),
                size_text: extract_size_bytes(&finding.evidence).map(format_bytes),
                item_count: extract_item_count(&finding.evidence),
                evidence: finding
                    .evidence
                    .iter()
                    .take(MAX_EVIDENCE)
                    .map(|line| truncate(line, MAX_EVIDENCE_CHARS))
                    .collect(),
                evidence_refs,
                protected_reason,
                next_action: (!finding.recommended_next_action.trim().is_empty())
                    .then(|| truncate(&finding.recommended_next_action, MAX_ACTION_CHARS)),
            });
        }

        if blocked_count > 0 {
            components.push(UiComponent::WarningPanel {
                message:
                    "Some files were kept safe. CleanForge found files that should not be removed right now. They will not be included in cleanup."
                        .to_owned(),
                detail: None,
            });
        }

        if !report.evidence.is_empty() {
            components.push(UiComponent::EvidenceList {
                entries: report
                    .evidence
                    .iter()
                    .take(MAX_EVIDENCE_ENTRIES)
                    .map(|entry| EvidenceEntry {
                        tool: truncate(&entry.tool, MAX_TITLE_CHARS),
                        text: truncate(&entry.text, MAX_EVIDENCE_CHARS),
                    })
                    .collect(),
            });
        }

        if !report.next_action.trim().is_empty() {
            let rationale = report
                .findings
                .first()
                .map(|finding| finding.recommended_next_action.trim())
                .filter(|action| !action.is_empty() && *action != report.next_action.trim())
                .map(|action| truncate(action, MAX_ACTION_CHARS));
            components.push(UiComponent::RecommendationPanel {
                action: truncate(&report.next_action, MAX_ACTION_CHARS),
                rationale,
                requires_review: report.status == ResultStatus::SafeToReview,
            });
        }

        components.push(UiComponent::UsagePanel {
            model: truncate(&report.model, MAX_TITLE_CHARS),
            steps: report.steps,
            tokens_in: report.usage.tokens.prompt_tokens,
            tokens_out: report.usage.tokens.completion_tokens,
            cost: report.usage.cost,
            elapsed_ms: report.duration_ms,
        });

        Self {
            title: Self::heading_for(presentation).to_owned(),
            status: Some(report.status),
            components,
        }
    }

    /// Compose the single-panel spec used while a run is in flight.
    #[must_use]
    pub fn progress(
        task: &str,
        model: &str,
        step: u32,
        activity: &str,
        elapsed_ms: u64,
        tokens: TokenUsage,
        cost: Option<Cost>,
    ) -> Self {
        Self {
            title: "Checking with AI".to_owned(),
            status: None,
            components: vec![UiComponent::ProgressPanel {
                task: truncate(task, MAX_TITLE_CHARS),
                model: truncate(model, MAX_TITLE_CHARS),
                step,
                activity: truncate(activity, MAX_DETAIL_CHARS),
                elapsed_ms,
                tokens,
                cost,
            }],
        }
    }

    /// Check every bound: counts, string lengths, evidence references
    /// and total size.
    ///
    /// # Errors
    ///
    /// Returns [`UiSpecError`] describing the first bound violated.
    #[allow(clippy::too_many_lines)] // one ordered check per component kind
    pub fn validate(&self) -> Result<(), UiSpecError> {
        if self.title.chars().count() > MAX_UI_TITLE_CHARS {
            return Err(UiSpecError::TextTooLong);
        }
        if self.components.len() > MAX_UI_COMPONENTS {
            return Err(UiSpecError::TooManyComponents(self.components.len()));
        }
        let evidence_total: usize = self
            .components
            .iter()
            .map(|component| match component {
                UiComponent::EvidenceList { entries } => entries.len(),
                _ => 0,
            })
            .sum();
        let mut total = self.title.chars().count();
        for component in &self.components {
            total += component_chars(component);
            match component {
                UiComponent::SummaryPanel { summary, .. } => {
                    fits(summary, MAX_SUMMARY_CHARS)?;
                }
                UiComponent::DiskUsageCard { usage } => {
                    fits(&usage.mount, MAX_TITLE_CHARS)?;
                    fits(&usage.explanation_text, MAX_SUMMARY_CHARS)?;
                }
                UiComponent::FindingCard {
                    title,
                    detail,
                    evidence,
                    evidence_refs,
                    protected_reason,
                    next_action,
                    size_text,
                    ..
                } => {
                    fits(title, MAX_TITLE_CHARS)?;
                    fits(detail, MAX_DETAIL_CHARS)?;
                    if let Some(size) = size_text {
                        fits(size, MAX_TITLE_CHARS)?;
                    }
                    if evidence.len() > MAX_EVIDENCE {
                        return Err(UiSpecError::TooMuchEvidence);
                    }
                    for line in evidence {
                        fits(line, MAX_EVIDENCE_CHARS)?;
                    }
                    if let Some(reason) = protected_reason {
                        fits(reason, MAX_DETAIL_CHARS)?;
                    }
                    if let Some(action) = next_action {
                        fits(action, MAX_ACTION_CHARS)?;
                    }
                    for reference in evidence_refs {
                        if *reference >= evidence_total {
                            return Err(UiSpecError::BadEvidenceRef {
                                reference: *reference,
                                entries: evidence_total,
                            });
                        }
                    }
                }
                UiComponent::EvidenceList { entries } => {
                    if entries.len() > MAX_EVIDENCE_ENTRIES {
                        return Err(UiSpecError::TooMuchEvidence);
                    }
                    for entry in entries {
                        fits(&entry.tool, MAX_TITLE_CHARS)?;
                        fits(&entry.text, MAX_EVIDENCE_CHARS)?;
                    }
                }
                UiComponent::ProgressPanel {
                    task,
                    model,
                    activity,
                    ..
                } => {
                    fits(task, MAX_TITLE_CHARS)?;
                    fits(model, MAX_TITLE_CHARS)?;
                    fits(activity, MAX_DETAIL_CHARS)?;
                }
                UiComponent::RecommendationPanel {
                    action, rationale, ..
                } => {
                    fits(action, MAX_ACTION_CHARS)?;
                    if let Some(rationale) = rationale {
                        fits(rationale, MAX_ACTION_CHARS)?;
                    }
                }
                UiComponent::WarningPanel { message, detail } => {
                    fits(message, MAX_SUMMARY_CHARS)?;
                    if let Some(detail) = detail {
                        fits(detail, MAX_RAW_FINAL_CHARS)?;
                    }
                }
                UiComponent::RecoveryCard { summary } => {
                    if summary.categories.len() > 16 {
                        return Err(UiSpecError::TooManyComponents(summary.categories.len()));
                    }
                    for (name, _bytes) in &summary.categories {
                        fits(name, MAX_TITLE_CHARS)?;
                    }
                }
                UiComponent::UsagePanel { model, .. } => {
                    fits(model, MAX_TITLE_CHARS)?;
                }
            }
        }
        if total > MAX_UI_TOTAL_CHARS {
            return Err(UiSpecError::TooLarge);
        }
        Ok(())
    }
}

fn fits(text: &str, max: usize) -> Result<(), UiSpecError> {
    if text.chars().count() > max {
        Err(UiSpecError::TextTooLong)
    } else {
        Ok(())
    }
}

fn component_chars(component: &UiComponent) -> usize {
    match component {
        UiComponent::SummaryPanel { summary, .. } => summary.chars().count(),
        UiComponent::DiskUsageCard { usage } => {
            usage.mount.chars().count()
                + usage.explanation_text.chars().count()
                + usage.used_text.as_ref().map_or(0, |t| t.chars().count())
                + usage
                    .available_text
                    .as_ref()
                    .map_or(0, |t| t.chars().count())
        }
        UiComponent::RecoveryCard { summary } => summary
            .categories
            .iter()
            .map(|(name, _)| name.chars().count())
            .sum(),
        UiComponent::FindingCard {
            title,
            detail,
            evidence,
            protected_reason,
            next_action,
            size_text,
            ..
        } => {
            title.chars().count()
                + detail.chars().count()
                + evidence
                    .iter()
                    .map(|line| line.chars().count())
                    .sum::<usize>()
                + protected_reason.as_ref().map_or(0, |t| t.chars().count())
                + next_action.as_ref().map_or(0, |t| t.chars().count())
                + size_text.as_ref().map_or(0, |t| t.chars().count())
        }
        UiComponent::EvidenceList { entries } => entries
            .iter()
            .map(|entry| entry.tool.chars().count() + entry.text.chars().count())
            .sum(),
        UiComponent::ProgressPanel {
            task,
            model,
            activity,
            ..
        } => task.chars().count() + model.chars().count() + activity.chars().count(),
        UiComponent::RecommendationPanel {
            action, rationale, ..
        } => action.chars().count() + rationale.as_ref().map_or(0, |text| text.chars().count()),
        UiComponent::WarningPanel { message, detail } => {
            message.chars().count() + detail.as_ref().map_or(0, |text| text.chars().count())
        }
        UiComponent::UsagePanel { .. } => 0,
    }
}

/// Largest size (in bytes) quoted by any evidence line, if present.
///
/// Deterministic scan of `number unit` pairs (`11 bytes`, `9.2 GB`,
/// `300 KiB`); SI units are decimal, `iB` units binary. Lines without a
/// recognisable size contribute nothing — never a fabricated zero.
fn extract_size_bytes(lines: &[String]) -> Option<u64> {
    let mut best: Option<u128> = None;
    for line in lines {
        let lower = line.to_ascii_lowercase();
        let bytes = lower.as_bytes();
        let mut index = 0usize;
        while index < bytes.len() {
            if bytes[index].is_ascii_digit() {
                let start = index;
                let mut seen_dot = false;
                while index < bytes.len()
                    && (bytes[index].is_ascii_digit()
                        || bytes[index] == b','
                        || (bytes[index] == b'.' && !seen_dot))
                {
                    if bytes[index] == b'.' {
                        seen_dot = true;
                    }
                    index += 1;
                }
                let number: String = lower[start..index]
                    .chars()
                    .filter(|character| *character != ',')
                    .collect();
                let rest = lower[index..].trim_start();
                let unit_end = rest
                    .find(|character: char| !character.is_ascii_alphabetic())
                    .unwrap_or(rest.len());
                let unit = &rest[..unit_end];
                if let (Some(scaled), Some(multiplier)) =
                    (parse_scaled(&number), unit_multiplier(unit))
                {
                    let (numerator, denominator) = scaled;
                    if let Some(size) = numerator
                        .checked_mul(u128::from(multiplier))
                        .map(|value| value / denominator)
                        && best.is_none_or(|current| size > current)
                    {
                        best = Some(size);
                    }
                }
            } else {
                index += 1;
            }
        }
    }
    best.and_then(|size| u64::try_from(size).ok())
}

/// Parse a decimal string into `(numerator, denominator)` exact
/// integers (digits are capped so the arithmetic cannot overflow).
fn parse_scaled(number: &str) -> Option<(u128, u128)> {
    let (whole, fraction) = number.split_once('.').unwrap_or((number, ""));
    if whole.is_empty() && fraction.is_empty() {
        return None;
    }
    let digits: String = format!("{whole}{fraction}").chars().take(18).collect();
    let numerator: u128 = digits.parse().ok()?;
    let denominator: u128 = 10u128.checked_pow(u32::try_from(fraction.len()).ok()?)?;
    Some((numerator, denominator))
}

fn unit_multiplier(unit: &str) -> Option<u64> {
    Some(match unit {
        "b" | "byte" | "bytes" => 1,
        "kb" => 1_000,
        "kib" => 1 << 10,
        "mb" => 1_000_000,
        "mib" => 1 << 20,
        "gb" => 1_000_000_000,
        "gib" => 1 << 30,
        "tb" => 1_000_000_000_000,
        "tib" => 1 << 40,
        _ => return None,
    })
}

/// Largest item/file count quoted by any evidence line, if present.
fn extract_item_count(lines: &[String]) -> Option<u64> {
    let mut best: Option<u64> = None;
    for line in lines {
        let lower = line.to_ascii_lowercase();
        let bytes = lower.as_bytes();
        let mut index = 0usize;
        while index < bytes.len() {
            if bytes[index].is_ascii_digit() {
                let start = index;
                while index < bytes.len() && (bytes[index].is_ascii_digit() || bytes[index] == b',')
                {
                    index += 1;
                }
                let number: String = lower[start..index]
                    .chars()
                    .filter(|character| *character != ',')
                    .collect();
                let rest = lower[index..].trim_start();
                if (rest.starts_with("item") || rest.starts_with("file"))
                    && let Ok(value) = number.parse::<u64>()
                    && best.is_none_or(|current| value > current)
                {
                    best = Some(value);
                }
            } else {
                index += 1;
            }
        }
    }
    best
}

fn strongest_confidence(report: &AgentReport) -> Option<Confidence> {
    let rank = |confidence: Confidence| match confidence {
        Confidence::High => 3,
        Confidence::Medium => 2,
        Confidence::Low => 1,
    };
    report
        .findings
        .iter()
        .map(|finding| finding.root_cause_confidence)
        .max_by_key(|confidence| rank(*confidence))
}

/// Truncate to at most `max` characters on a char boundary.
fn truncate(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        return text.to_owned();
    }
    let mut out: String = text.chars().take(max.saturating_sub(1)).collect();
    out.push('…');
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent::RunId;
    use crate::agent::conditions::StopReason;
    use crate::agent::report::{Finding, FindingStatus};
    use crate::agent::usage::{Cost, CostSource, RunUsage, TokenUsage};

    fn finding(status: FindingStatus, evidence: Vec<String>) -> Finding {
        Finding {
            title: "Large cache".to_owned(),
            status,
            detail: "It grew quickly.".to_owned(),
            evidence,
            root_cause_confidence: Confidence::High,
            recommended_next_action: "Review the cache entries.".to_owned(),
            cleanup_blocked: false,
            cleanup_blocked_reason: None,
            status_corrected: false,
        }
    }

    fn report(findings: Vec<Finding>, status: ResultStatus, parse_ok: bool) -> AgentReport {
        AgentReport {
            run: RunId::next(),
            task: "Check".to_owned(),
            model: "meta/muse-ember-1.1:free".to_owned(),
            summary: "One cache is large.".to_owned(),
            findings,
            status,
            next_action: "Open the review.".to_owned(),
            stop: StopReason::Completed,
            steps: 3,
            usage: RunUsage {
                requests: Vec::new(),
                tokens: TokenUsage {
                    prompt_tokens: 100,
                    completion_tokens: 40,
                    total_tokens: 140,
                },
                cost: Some(Cost {
                    usd: 0.0,
                    source: CostSource::Provider,
                }),
            },
            duration_ms: 65_000,
            started_unix_ms: 0,
            parse_ok,
            raw_final_text: String::new(),
            evidence: vec![EvidenceEntry {
                tool: "fs_stat".to_owned(),
                text: "type: file".to_owned(),
            }],
            final_diagnostics: crate::agent::report::FinalDiagnostics::default(),
        }
    }

    #[test]
    fn a_finished_report_composes_a_valid_spec() {
        let report = report(
            vec![finding(
                FindingStatus::NeedsInvestigation,
                vec!["type: file".to_owned()],
            )],
            ResultStatus::NeedsInvestigation,
            true,
        );
        let spec = UiSpec::from_report(&report);
        spec.validate().expect("valid spec");
        assert_eq!(spec.status, Some(ResultStatus::NeedsInvestigation));
        assert!(matches!(
            spec.components[0],
            UiComponent::SummaryPanel { .. }
        ));
        assert!(
            spec.components
                .iter()
                .any(|component| matches!(component, UiComponent::FindingCard { .. }))
        );
        assert!(
            spec.components
                .iter()
                .any(|component| matches!(component, UiComponent::EvidenceList { .. }))
        );
        assert!(
            spec.components
                .iter()
                .any(|component| matches!(component, UiComponent::RecommendationPanel { .. }))
        );
        assert!(matches!(
            spec.components.last(),
            Some(UiComponent::UsagePanel { .. })
        ));
        let card = spec
            .components
            .iter()
            .find_map(|component| match component {
                UiComponent::FindingCard { evidence_refs, .. } if !evidence_refs.is_empty() => {
                    Some(evidence_refs.clone())
                }
                _ => None,
            });
        assert_eq!(card, Some(vec![0]));
    }

    #[test]
    fn an_unusable_result_composes_a_warning_without_findings() {
        let report = report(Vec::new(), ResultStatus::CannotVerify, false);
        let spec = UiSpec::from_report(&report);
        spec.validate().expect("valid spec");
        assert!(
            spec.components
                .iter()
                .any(|component| matches!(component, UiComponent::WarningPanel { .. }))
        );
        assert!(
            !spec
                .components
                .iter()
                .any(|component| matches!(component, UiComponent::FindingCard { .. }))
        );
    }

    #[test]
    fn an_unusable_report_carries_its_raw_reply_for_details_only() {
        let mut report = report(Vec::new(), ResultStatus::CannotVerify, false);
        report.raw_final_text = "prose answer without json".to_owned();
        report.final_diagnostics.parser_error = Some("no result document found".to_owned());
        let spec = UiSpec::from_report(&report);
        spec.validate().expect("valid spec");
        let warning = spec
            .components
            .iter()
            .find_map(|component| match component {
                UiComponent::WarningPanel { message, detail } => {
                    Some((message.clone(), detail.clone()))
                }
                _ => None,
            });
        let (message, detail) = warning.expect("warning panel");
        assert!(message.contains("no result document"), "{message}");
        assert_eq!(detail.as_deref(), Some("prose answer without json"));
    }

    #[test]
    fn invalid_specs_are_rejected() {
        let mut spec = UiSpec::from_report(&report(Vec::new(), ResultStatus::CannotVerify, true));
        spec.components = (0..=MAX_UI_COMPONENTS)
            .map(|_| UiComponent::WarningPanel {
                message: "x".to_owned(),
                detail: None,
            })
            .collect();
        assert!(matches!(
            spec.validate(),
            Err(UiSpecError::TooManyComponents(_))
        ));

        let mut spec = UiSpec::from_report(&report(Vec::new(), ResultStatus::CannotVerify, true));
        spec.components[0] = UiComponent::SummaryPanel {
            status: PresentationStatus::UnableToVerify,
            summary: "x".repeat(MAX_SUMMARY_CHARS + 1),
            confidence: None,
        };
        assert_eq!(spec.validate(), Err(UiSpecError::TextTooLong));

        let mut spec = UiSpec::from_report(&report(
            vec![finding(FindingStatus::NeedsAttention, Vec::new())],
            ResultStatus::NeedsAttention,
            true,
        ));
        for component in &mut spec.components {
            if let UiComponent::FindingCard { evidence_refs, .. } = component {
                *evidence_refs = vec![99];
            }
        }
        assert!(matches!(
            spec.validate(),
            Err(UiSpecError::BadEvidenceRef { .. })
        ));

        let json = r#"{"title":"t","status":null,"components":[{"type":"NukeEverything"}]}"#;
        assert!(serde_json::from_str::<UiSpec>(json).is_err());
    }

    #[test]
    fn a_spec_round_trips_through_json() {
        let spec = UiSpec::from_report(&report(
            vec![finding(FindingStatus::NeedsInvestigation, Vec::new())],
            ResultStatus::NeedsInvestigation,
            true,
        ));
        let text = serde_json::to_string(&spec).expect("serialise");
        let decoded: UiSpec = serde_json::from_str(&text).expect("parse");
        assert_eq!(decoded, spec);
        decoded.validate().expect("decoded spec stays valid");
    }

    #[test]
    fn presentation_status_mapping_is_conservative() {
        let safe = report(Vec::new(), ResultStatus::SafeToReview, true);
        assert_eq!(
            PresentationStatus::for_report(&safe),
            PresentationStatus::ReadyForReview
        );
        let unverified = report(Vec::new(), ResultStatus::CannotVerify, true);
        assert_eq!(
            PresentationStatus::for_report(&unverified),
            PresentationStatus::UnableToVerify
        );
        let mut unusable = report(Vec::new(), ResultStatus::CannotVerify, false);
        assert_eq!(
            PresentationStatus::for_report(&unusable),
            PresentationStatus::Incomplete
        );
        unusable.stop = crate::agent::conditions::StopReason::Cancelled;
        unusable.status = ResultStatus::Cancelled;
        assert_eq!(
            PresentationStatus::for_report(&unusable),
            PresentationStatus::Incomplete
        );

        let mut protected = finding(FindingStatus::NeedsAttention, Vec::new());
        protected.cleanup_blocked = true;
        assert_eq!(
            PresentationStatus::for_finding(&protected),
            PresentationStatus::Protected,
            "protection always wins over review labels"
        );
        assert_eq!(
            FindingCategory::for_finding(&protected),
            FindingCategory::ProtectedApplicationData
        );
        let mut opencode = finding(FindingStatus::NeedsAttention, Vec::new());
        opencode.title = "OpenCode database is locked by a running process".to_owned();
        assert_eq!(
            FindingCategory::for_finding(&opencode),
            FindingCategory::ApplicationDatabase
        );
    }

    #[test]
    fn sizes_and_counts_are_extracted_only_from_evidence() {
        assert_eq!(extract_size_bytes(&["size: 11 bytes".to_owned()]), Some(11));
        let big = extract_size_bytes(&["database is 9.2 GB in total".to_owned()]).expect("size");
        assert!((9_000_000_000..9_400_000_000).contains(&big), "{big}");
        assert_eq!(
            extract_size_bytes(&["no numbers here".to_owned()]),
            None,
            "missing evidence must stay unknown, never zero"
        );
        assert_eq!(
            extract_item_count(&["contains 42 items".to_owned()]),
            Some(42)
        );
        assert_eq!(extract_item_count(&["no counts".to_owned()]), None);
    }

    #[test]
    fn disk_usage_comes_from_measured_volume_figures() {
        let gib = 1 << 30;
        let usage =
            DiskUsage::from_volume(Path::new("/"), 69 * gib, 100 * gib, 31 * gib).expect("usage");
        assert_eq!(usage.used_tenths, 690);
        assert_eq!(usage.percent_label(), "69.0%");
        assert_eq!(usage.used_text.as_deref(), Some("69.0 GiB"));
        assert_eq!(usage.available_text.as_deref(), Some("31.0 GiB"));
        assert!(usage.explanation().contains("not full"));
        assert!(DiskUsage::from_volume(Path::new("/"), 0, 0, 0).is_none());
    }

    #[test]
    fn contradictory_model_percentages_are_scrubbed_to_the_measured_value() {
        // Live inconsistency: card showed 64% (used/total incl. reserved
        // blocks) while narrative said 69% (df-style). Canonical is now
        // used/(used+available) from one snapshot, and narrative figures
        // that disagree beyond rounding are rewritten to it.
        let gib: u64 = 1 << 30;
        let usage = DiskUsage::from_volume(
            Path::new("/"),
            127 * gib + gib / 5,
            198u64 * gib,
            58 * gib + (gib * 3) / 5,
        )
        .expect("usage");
        // 127.2 / (127.2 + 58.6) = 68.46% -> 68.4% (tenths, truncated)
        assert_eq!(usage.percent_label(), "68.4%");
        let mut report = report(Vec::new(), ResultStatus::NeedsInvestigation, true);
        report.summary = "Disk is 69% full; the card previously said 64% used.".to_owned();
        let spec = UiSpec::from_report_with_disk(&report, Some(usage));
        let summary = spec
            .components
            .iter()
            .find_map(|component| match component {
                UiComponent::SummaryPanel { summary, .. } => Some(summary.clone()),
                _ => None,
            });
        let summary = summary.expect("summary panel");
        assert!(!summary.contains("64%"), "{summary}");
        // 69% is within rounding tolerance of the measured 68.4% (df-style
        // rounding), so it is left as the model wrote it.
        assert!(summary.contains("68.4%"), "{summary}");
        // The card explains the measured value is authoritative.
        let card_text = spec
            .components
            .iter()
            .find_map(|component| match component {
                UiComponent::DiskUsageCard { usage } => Some(usage.explanation().to_owned()),
                _ => None,
            });
        assert!(
            card_text
                .expect("card")
                .contains("measured value is the correct one"),
            "{summary}"
        );
    }

    #[test]
    fn a_disk_card_is_included_only_when_measured() {
        let report = report(Vec::new(), ResultStatus::CannotVerify, true);
        assert!(
            !UiSpec::from_report(&report)
                .components
                .iter()
                .any(|component| matches!(component, UiComponent::DiskUsageCard { .. }))
        );
        let gib = 1 << 30;
        let usage = DiskUsage::from_volume(Path::new("/"), 10 * gib, 100 * gib, 90 * gib);
        let spec = UiSpec::from_report_with_disk(&report, usage);
        spec.validate().expect("valid");
        assert!(matches!(
            spec.components[1],
            UiComponent::DiskUsageCard { .. }
        ));
    }
}
