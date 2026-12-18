//! The structured result of a run.
//!
//! The model's final message must be a single JSON document. This module
//! parses it, bounds it, and — crucially — **coerces** it: the vocabulary the
//! model may use contains no "safe" status at all, so an item can never be
//! declared safe by the model. "Safe to review" is produced only by
//! [`ResultStatus::derive`] from CleanForge's own deterministic scan, never
//! from model text.

use serde::{Deserialize, Serialize};

use crate::agent::RunId;
use crate::agent::conditions::StopReason;
use crate::agent::usage::RunUsage;

/// Maximum findings kept from one result document.
pub const MAX_FINDINGS: usize = 20;
/// Maximum evidence lines kept per finding.
pub const MAX_EVIDENCE: usize = 12;
/// Maximum characters kept in a summary.
pub const MAX_SUMMARY_CHARS: usize = 1200;
/// Maximum characters kept in a finding title.
pub const MAX_TITLE_CHARS: usize = 120;
/// Maximum characters kept in a finding detail.
pub const MAX_DETAIL_CHARS: usize = 800;
/// Maximum characters kept in one evidence line.
pub const MAX_EVIDENCE_CHARS: usize = 400;
/// Maximum characters kept in a recommendation.
pub const MAX_ACTION_CHARS: usize = 600;
/// Maximum tool-evidence entries kept with a report.
pub const MAX_EVIDENCE_ENTRIES: usize = 24;
/// Maximum characters of the model's final text retained for the
/// Details view. Display-only: parsing always uses the full text.
pub const MAX_RAW_FINAL_CHARS: usize = 4000;

/// One piece of evidence attributable to the tool that produced it.
///
/// Collected by the runner from actual tool executions (never from model
/// text), bounded and redacted like all tool output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceEntry {
    /// Name of the read-only tool that produced this evidence.
    pub tool: String,
    /// Bounded, redacted evidence text.
    pub text: String,
}

/// How seriously an item should be taken.
///
/// The serialised form is the dashboard label: this document is written for
/// the person reading it, and the same string appears on screen and in JSON.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum FindingStatus {
    /// Something needs a closer look before anything else.
    #[serde(rename = "Needs investigation")]
    NeedsInvestigation,
    /// Something is wrong and the user should know now.
    #[serde(rename = "Needs attention")]
    NeedsAttention,
    /// The evidence does not support a conclusion.
    #[serde(rename = "Cannot verify")]
    CannotVerify,
    /// Cleanup for this item is blocked by a safety rule.
    #[serde(rename = "Blocked")]
    Blocked,
}

impl FindingStatus {
    /// Label shown in the dashboard.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::NeedsInvestigation => "Needs investigation",
            Self::NeedsAttention => "Needs attention",
            Self::CannotVerify => "Cannot verify",
            Self::Blocked => "Blocked",
        }
    }

    /// Parse the model's status vocabulary.
    ///
    /// Anything outside the vocabulary — including any claim that an item is
    /// safe — returns `None`, and the caller coerces it to
    /// [`FindingStatus::CannotVerify`].
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        let normalized = raw.trim().to_ascii_lowercase().replace([' ', '-', '_'], "");
        match normalized.as_str() {
            "needsinvestigation" | "investigate" | "investigation" | "review" => {
                Some(Self::NeedsInvestigation)
            }
            "needsattention" | "attention" | "problem" | "issue" => Some(Self::NeedsAttention),
            "cannotverify" | "unverifiable" | "unknown" | "unclear" => Some(Self::CannotVerify),
            "blocked" | "cleanupblocked" => Some(Self::Blocked),
            // Deliberately no arm for "safe", "ok", "healthy" or "cleared".
            _ => None,
        }
    }
}

/// Confidence the model claims for a root cause.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Confidence {
    /// Strong evidence.
    #[serde(rename = "high")]
    High,
    /// Some evidence.
    #[serde(rename = "medium")]
    Medium,
    /// Little evidence.
    #[serde(rename = "low")]
    Low,
}

impl Confidence {
    /// Label shown in the dashboard.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::High => "high",
            Self::Medium => "medium",
            Self::Low => "low",
        }
    }

    /// Parse `high` / `medium` / `low`, defaulting to low.
    #[must_use]
    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "high" => Self::High,
            "medium" | "mid" => Self::Medium,
            _ => Self::Low,
        }
    }
}

/// Overall status of a run's result.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ResultStatus {
    /// There is something to review and the deterministic engine already
    /// classified it as review-eligible. Produced by CleanForge, not by the
    /// model.
    #[serde(rename = "Safe to review")]
    SafeToReview,
    /// Items need a closer look.
    #[serde(rename = "Needs investigation")]
    NeedsInvestigation,
    /// Something needs attention now.
    #[serde(rename = "Needs attention")]
    NeedsAttention,
    /// The run could not verify its findings.
    #[serde(rename = "Cannot verify")]
    CannotVerify,
    /// Cleanup is blocked for at least one item.
    #[serde(rename = "Blocked")]
    Blocked,
    /// The run was cancelled before it finished.
    #[serde(rename = "Cancelled")]
    Cancelled,
}

impl ResultStatus {
    /// Label shown in the dashboard.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::SafeToReview => "Safe to review",
            Self::NeedsInvestigation => "Needs investigation",
            Self::NeedsAttention => "Needs attention",
            Self::CannotVerify => "Cannot verify",
            Self::Blocked => "Blocked",
            Self::Cancelled => "Cancelled",
        }
    }

    /// Derive the overall status from findings plus the deterministic scan.
    ///
    /// `has_reviewable_candidates` comes from CleanForge's own planner, which
    /// is the only authority that may call something safe to review.
    #[must_use]
    pub fn derive(findings: &[Finding], has_reviewable_candidates: bool) -> Self {
        if findings
            .iter()
            .any(|finding| finding.status == FindingStatus::Blocked)
        {
            return Self::Blocked;
        }
        if findings
            .iter()
            .any(|finding| finding.status == FindingStatus::NeedsAttention)
        {
            return Self::NeedsAttention;
        }
        if findings
            .iter()
            .any(|finding| finding.status == FindingStatus::NeedsInvestigation)
        {
            return Self::NeedsInvestigation;
        }
        if findings
            .iter()
            .any(|finding| finding.status == FindingStatus::CannotVerify)
        {
            return Self::CannotVerify;
        }
        if has_reviewable_candidates {
            Self::SafeToReview
        } else {
            Self::CannotVerify
        }
    }
}

/// One finding of a run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    /// Short human title.
    pub title: String,
    /// Status assigned after coercion.
    pub status: FindingStatus,
    /// Plain-language explanation.
    pub detail: String,
    /// Supporting facts observed by the run.
    pub evidence: Vec<String>,
    /// Claimed root-cause confidence.
    pub root_cause_confidence: Confidence,
    /// What the user should do next.
    pub recommended_next_action: String,
    /// Whether cleanup for this item is blocked.
    pub cleanup_blocked: bool,
    /// Why cleanup is blocked, when known.
    pub cleanup_blocked_reason: Option<String>,
    /// Whether the model's status was outside the allowed vocabulary and had
    /// to be coerced.
    pub status_corrected: bool,
}

/// The structured result of one run.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AgentReport {
    /// Run identifier.
    pub run: RunId,
    /// Task the run was given.
    pub task: String,
    /// Model that served the run.
    pub model: String,
    /// One-paragraph plain-language summary.
    pub summary: String,
    /// Findings, bounded to [`MAX_FINDINGS`].
    pub findings: Vec<Finding>,
    /// Overall status, derived (never taken from model text).
    pub status: ResultStatus,
    /// Recommended next action for the run as a whole.
    pub next_action: String,
    /// Why the run stopped.
    pub stop: StopReason,
    /// Model calls made.
    pub steps: u32,
    /// Usage accumulated over the run.
    pub usage: RunUsage,
    /// Wall-clock duration of the run in milliseconds.
    pub duration_ms: u64,
    /// Milliseconds since the Unix epoch when the run started.
    pub started_unix_ms: u64,
    /// Whether the final answer parsed as a result document.
    pub parse_ok: bool,
    /// The model's final text, bounded and redacted, kept so the dashboard
    /// can show it behind "Show details" when it did not parse.
    #[serde(default)]
    pub raw_final_text: String,
    /// Tool-attributed evidence collected during the run, in execution
    /// order. Empty for reports constructed elsewhere (tests, failures
    /// before any tool ran).
    #[serde(default)]
    pub evidence: Vec<EvidenceEntry>,
    /// Bounded classification of how the final reply was received and
    /// judged — enough to diagnose a failed run from the Details view
    /// without persisting any transcript.
    #[serde(default)]
    pub final_diagnostics: FinalDiagnostics,
}

/// How the model's final text classified before parsing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContentClass {
    /// No text at all.
    #[default]
    Empty,
    /// Text with no JSON result document in it.
    Prose,
    /// A JSON document was present (usable or semantically empty).
    Json,
    /// A JSON object was present but malformed.
    MalformedJson,
}

/// Outcome of the one bounded repair turn.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RepairOutcome {
    /// No repair was sent.
    #[default]
    NotAttempted,
    /// The repair reply parsed as a usable resulted document.
    Usable,
    /// The repair reply also failed validation.
    Unusable,
}

/// Bounded diagnostics about the final reply and its validation.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct FinalDiagnostics {
    /// Wire finish reason of the final model call (`stop`, `tool_calls`, …).
    #[serde(default)]
    pub finish_reason: Option<String>,
    /// Classification of the final text.
    #[serde(default)]
    pub content_class: ContentClass,
    /// Parser error category/message, when parsing failed.
    #[serde(default)]
    pub parser_error: Option<String>,
    /// Semantic validation failure (parsed JSON, unusable content).
    #[serde(default)]
    pub semantic_error: Option<String>,
    /// Whether a repair turn was eligible when the reply was judged.
    #[serde(default)]
    pub repair_eligible: bool,
    /// Whether a repair turn was actually sent.
    #[serde(default)]
    pub repair_attempted: bool,
    /// How the repair turn ended, when attempted.
    #[serde(default)]
    pub repair_outcome: RepairOutcome,
    /// Whether the final reply was a usable result document.
    #[serde(default)]
    pub usable: bool,
}

/// Classify final-model text for diagnostics and precise failure reasons.
///
/// Returns `(class, parser_error, semantic_error)` with messages bounded
/// to 200 characters. This never invents content: classification mirrors
/// exactly what [`RawResult::parse`] does with the same text.
#[must_use]
pub fn classify_final_text(text: &str) -> (ContentClass, Option<String>, Option<String>) {
    if text.trim().is_empty() {
        return (ContentClass::Empty, Some("empty response".to_owned()), None);
    }
    match RawResult::parse(text) {
        Ok(_) => (ContentClass::Json, None, None),
        Err(ReportError::Missing) => {
            if text.contains('{') {
                (
                    ContentClass::MalformedJson,
                    Some("result document was incomplete".to_owned()),
                    None,
                )
            } else {
                (
                    ContentClass::Prose,
                    Some("no result document found".to_owned()),
                    None,
                )
            }
        }
        Err(ReportError::Invalid(message)) => {
            let bounded: String = message.chars().take(200).collect();
            if message.contains("neither a summary nor a finding") {
                (ContentClass::Json, None, Some(bounded))
            } else {
                (ContentClass::MalformedJson, Some(bounded), None)
            }
        }
    }
}

/// Why a final answer could not be used.
#[derive(Debug, thiserror::Error)]
pub enum ReportError {
    /// No JSON object was found in the final message.
    #[error("the final answer contained no result document")]
    Missing,

    /// The document did not match the expected shape.
    #[error("the result document could not be read: {0}")]
    Invalid(String),
}

/// One finding as the model wrote it, before coercion.
#[derive(Debug, Clone, Deserialize)]
pub struct RawFinding {
    /// Title.
    #[serde(default)]
    pub title: String,
    /// Status string from the model.
    #[serde(default)]
    pub status: String,
    /// Detail.
    #[serde(default)]
    pub detail: String,
    /// Evidence lines.
    #[serde(default)]
    pub evidence: Vec<String>,
    /// Confidence string from the model.
    #[serde(default)]
    pub root_cause_confidence: String,
    /// Recommendation.
    #[serde(default)]
    pub recommended_next_action: String,
    /// Whether cleanup is blocked.
    #[serde(default)]
    pub cleanup_blocked: bool,
    /// Why cleanup is blocked.
    #[serde(default)]
    pub cleanup_blocked_reason: Option<String>,
}

/// The result document as the model wrote it.
#[derive(Debug, Clone, Deserialize)]
pub struct RawResult {
    /// Summary paragraph.
    #[serde(default)]
    pub summary: String,
    /// Findings.
    #[serde(default)]
    pub findings: Vec<RawFinding>,
    /// Next action.
    #[serde(default)]
    pub next_action: String,
}

impl RawResult {
    /// Extract and parse the result document from a final answer.
    ///
    /// The document may be surrounded by prose: the first balanced JSON object
    /// is used. A document that carries neither a summary nor any finding has
    /// no usable content and is rejected.
    ///
    /// # Errors
    ///
    /// Returns [`ReportError::Missing`] when no JSON object is present and
    /// [`ReportError::Invalid`] when it does not deserialize or carries no
    /// usable content.
    pub fn parse(answer: &str) -> Result<Self, ReportError> {
        let start = answer.find('{').ok_or(ReportError::Missing)?;
        let object = balanced_object(&answer[start..]).ok_or(ReportError::Missing)?;
        let parsed: Self = serde_json::from_str(object)
            .map_err(|source| ReportError::Invalid(source.to_string()))?;
        if parsed.summary.trim().is_empty() && parsed.findings.is_empty() {
            return Err(ReportError::Invalid(
                "the document had neither a summary nor a finding".to_owned(),
            ));
        }
        Ok(parsed)
    }

    /// Bound and coerce the document into a list of findings.
    #[must_use]
    pub fn findings(&self) -> Vec<Finding> {
        self.findings
            .iter()
            .take(MAX_FINDINGS)
            .map(|raw| {
                let status = FindingStatus::parse(&raw.status);
                let status_corrected = status.is_none();
                let status = status.unwrap_or(FindingStatus::CannotVerify);
                let evidence = raw
                    .evidence
                    .iter()
                    .take(MAX_EVIDENCE)
                    .map(|line| truncate(line, MAX_EVIDENCE_CHARS))
                    .filter(|line| !line.is_empty())
                    .collect();
                let cleanup_blocked = raw.cleanup_blocked || status == FindingStatus::Blocked;
                Finding {
                    title: if raw.title.trim().is_empty() {
                        "Finding".to_owned()
                    } else {
                        truncate(&raw.title, MAX_TITLE_CHARS)
                    },
                    status,
                    detail: truncate(&raw.detail, MAX_DETAIL_CHARS),
                    evidence,
                    root_cause_confidence: Confidence::parse(&raw.root_cause_confidence),
                    recommended_next_action: truncate(
                        &raw.recommended_next_action,
                        MAX_ACTION_CHARS,
                    ),
                    cleanup_blocked,
                    cleanup_blocked_reason: if cleanup_blocked {
                        Some(
                            raw.cleanup_blocked_reason
                                .as_deref()
                                .map(|reason| truncate(reason, MAX_DETAIL_CHARS))
                                .filter(|reason| !reason.is_empty())
                                .unwrap_or_else(|| {
                                    "the investigation did not give a reason".to_owned()
                                }),
                        )
                    } else {
                        None
                    },
                    status_corrected,
                }
            })
            .collect()
    }
}

/// Return the balanced object starting at the first character of `text`.
fn balanced_object(text: &str) -> Option<&str> {
    let bytes = text.as_bytes();
    let mut depth = 0usize;
    let mut in_string = false;
    let mut escaped = false;
    for (index, byte) in bytes.iter().enumerate() {
        if in_string {
            match byte {
                b'\\' if !escaped => escaped = true,
                b'"' if !escaped => in_string = false,
                _ => escaped = false,
            }
            continue;
        }
        match byte {
            b'"' => in_string = true,
            b'{' => depth = depth.saturating_add(1),
            b'}' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return text.get(..=index);
                }
            }
            _ => {}
        }
    }
    None
}

/// Truncate to `limit` characters, appending an ellipsis when cut.
fn truncate(value: &str, limit: usize) -> String {
    let trimmed = value.trim();
    if trimmed.chars().count() <= limit {
        return trimmed.to_owned();
    }
    let mut out: String = trimmed.chars().take(limit.saturating_sub(1)).collect();
    out.push('…');
    out
}

#[cfg(test)]
mod tests {
    use super::{
        AgentReport, Confidence, Finding, FindingStatus, MAX_EVIDENCE, MAX_FINDINGS, RawResult,
        ReportError, ResultStatus,
    };
    use crate::agent::RunId;

    fn finding(status: FindingStatus) -> Finding {
        Finding {
            title: "t".to_owned(),
            status,
            detail: "d".to_owned(),
            evidence: vec![],
            root_cause_confidence: Confidence::Low,
            recommended_next_action: "a".to_owned(),
            cleanup_blocked: status == FindingStatus::Blocked,
            cleanup_blocked_reason: None,
            status_corrected: false,
        }
    }

    #[test]
    fn the_model_vocabulary_contains_no_safe_status() {
        assert_eq!(
            FindingStatus::parse("needs_investigation"),
            Some(FindingStatus::NeedsInvestigation)
        );
        assert_eq!(
            FindingStatus::parse("Needs Attention"),
            Some(FindingStatus::NeedsAttention)
        );
        assert_eq!(
            FindingStatus::parse("cannot-verify"),
            Some(FindingStatus::CannotVerify)
        );
        assert_eq!(
            FindingStatus::parse("blocked"),
            Some(FindingStatus::Blocked)
        );
        for claim in [
            "safe",
            "safe to review",
            "ok",
            "healthy",
            "cleared",
            "no issues",
        ] {
            assert_eq!(
                FindingStatus::parse(claim),
                None,
                "the model must never be able to claim `{claim}`"
            );
        }
    }

    #[test]
    fn an_out_of_vocabulary_status_is_coerced_and_flagged() {
        let raw = RawResult {
            summary: "s".to_owned(),
            next_action: "n".to_owned(),
            findings: vec![super::RawFinding {
                title: "Cache".to_owned(),
                status: "safe".to_owned(),
                detail: "looks fine".to_owned(),
                evidence: vec!["a".to_owned()],
                root_cause_confidence: "high".to_owned(),
                recommended_next_action: "none".to_owned(),
                cleanup_blocked: false,
                cleanup_blocked_reason: None,
            }],
        };
        let findings = raw.findings();
        assert_eq!(findings[0].status, FindingStatus::CannotVerify);
        assert!(findings[0].status_corrected);
        assert_eq!(findings[0].root_cause_confidence, Confidence::High);
    }

    #[test]
    fn blocked_findings_always_carry_a_reason() {
        let raw = RawResult {
            summary: String::new(),
            next_action: String::new(),
            findings: vec![super::RawFinding {
                title: "OpenCode database".to_owned(),
                status: "blocked".to_owned(),
                detail: String::new(),
                evidence: vec![],
                root_cause_confidence: String::new(),
                recommended_next_action: String::new(),
                cleanup_blocked: true,
                cleanup_blocked_reason: None,
            }],
        };
        let findings = raw.findings();
        assert!(findings[0].cleanup_blocked);
        assert!(findings[0].cleanup_blocked_reason.is_some());
    }

    #[test]
    fn results_are_bounded() {
        let findings = (0..50)
            .map(|index| super::RawFinding {
                title: format!("f{index}"),
                status: "needs investigation".to_owned(),
                detail: "x".repeat(5000),
                evidence: (0..50).map(|e| format!("e{e}")).collect(),
                root_cause_confidence: "high".to_owned(),
                recommended_next_action: "y".repeat(2000),
                cleanup_blocked: false,
                cleanup_blocked_reason: None,
            })
            .collect();
        let raw = RawResult {
            summary: "s".repeat(5000),
            findings,
            next_action: "n".repeat(5000),
        };
        let parsed = raw.findings();
        assert_eq!(parsed.len(), MAX_FINDINGS);
        assert!(parsed[0].detail.chars().count() <= super::MAX_DETAIL_CHARS);
        assert!(parsed[0].evidence.len() <= MAX_EVIDENCE);
        assert!(parsed[0].recommended_next_action.chars().count() <= super::MAX_ACTION_CHARS);
    }

    #[test]
    fn a_document_is_extracted_from_surrounding_prose() {
        let answer = "Here is my result:\n```json\n{\"summary\":\"fine\",\"findings\":[],\"next_action\":\"none\"}\n```\nDone.";
        let parsed = RawResult::parse(answer).expect("document");
        assert_eq!(parsed.summary, "fine");
        assert_eq!(parsed.findings(), Vec::new());
    }

    #[test]
    fn braces_inside_strings_do_not_confuse_extraction() {
        let answer =
            "{\"summary\":\"a } brace and a \\\" quote\",\"findings\":[],\"next_action\":\"x\"}";
        let parsed = RawResult::parse(answer).expect("document");
        assert!(parsed.summary.contains('}'));
    }

    #[test]
    fn a_missing_or_invalid_document_is_reported() {
        assert!(matches!(
            RawResult::parse("no json here"),
            Err(ReportError::Missing)
        ));
        assert!(matches!(
            RawResult::parse("{\"summary\": }"),
            Err(ReportError::Invalid(_))
        ));
        assert!(matches!(
            RawResult::parse("{\"unrelated\":1}"),
            Err(ReportError::Invalid(_))
        ));
    }

    #[test]
    fn overall_status_is_derived_with_blocked_first() {
        let findings = vec![
            finding(FindingStatus::NeedsInvestigation),
            finding(FindingStatus::Blocked),
        ];
        assert_eq!(ResultStatus::derive(&findings, true), ResultStatus::Blocked);
        let findings = vec![finding(FindingStatus::NeedsAttention)];
        assert_eq!(
            ResultStatus::derive(&findings, false),
            ResultStatus::NeedsAttention
        );
        let findings = vec![finding(FindingStatus::CannotVerify)];
        assert_eq!(
            ResultStatus::derive(&findings, true),
            ResultStatus::CannotVerify
        );
    }

    #[test]
    fn safe_to_review_comes_from_the_engine_not_the_model() {
        assert_eq!(
            ResultStatus::derive(&[], true),
            ResultStatus::SafeToReview,
            "only reviewable candidates from the planner can produce this"
        );
        assert_eq!(
            ResultStatus::derive(&[], false),
            ResultStatus::CannotVerify,
            "with nothing to review there is nothing to call safe"
        );
    }

    #[test]
    fn statuses_and_confidence_render_as_labels() {
        assert_eq!(FindingStatus::Blocked.label(), "Blocked");
        assert_eq!(ResultStatus::SafeToReview.label(), "Safe to review");
        assert_eq!(ResultStatus::Cancelled.label(), "Cancelled");
        assert_eq!(Confidence::parse("MEDIUM"), Confidence::Medium);
        assert_eq!(Confidence::parse("guess"), Confidence::Low);
        assert_eq!(Confidence::High.label(), "high");
    }

    #[test]
    fn a_report_round_trips_through_json() {
        let report = AgentReport {
            run: RunId::next(),
            task: "Check the temporary files".to_owned(),
            model: "meta/muse-ember-1.1:free".to_owned(),
            summary: "Two caches are large.".to_owned(),
            findings: vec![finding(FindingStatus::NeedsInvestigation)],
            status: ResultStatus::NeedsInvestigation,
            next_action: "Review the cache entries.".to_owned(),
            stop: crate::agent::conditions::StopReason::Completed,
            steps: 3,
            usage: crate::agent::usage::RunUsage::default(),
            duration_ms: 1_500,
            started_unix_ms: 1_700_000_000_000,
            parse_ok: true,
            raw_final_text: String::new(),
            evidence: Vec::new(),
            final_diagnostics: crate::agent::report::FinalDiagnostics::default(),
        };
        let encoded = serde_json::to_string(&report).expect("encode");
        let decoded: AgentReport = serde_json::from_str(&encoded).expect("decode");
        assert_eq!(decoded, report);
        assert!(encoded.contains("Needs investigation"));
    }

    #[test]
    fn final_text_classification_matches_the_parser() {
        use super::{ContentClass, classify_final_text};
        assert_eq!(classify_final_text("  ").0, ContentClass::Empty);
        assert_eq!(
            classify_final_text("Here is what I found: prose.").0,
            ContentClass::Prose
        );
        assert_eq!(
            classify_final_text(r#"{"summary":"s","findings":[]}"#).0,
            ContentClass::Json
        );
        assert_eq!(
            classify_final_text("{broken json").0,
            ContentClass::MalformedJson
        );
        // Parsed JSON with no usable content is a semantic failure.
        let (class, parser, semantic) = classify_final_text(r#"{"summary":"","findings":[]}"#);
        assert_eq!(class, ContentClass::Json);
        assert!(parser.is_none());
        assert!(semantic.expect("semantic").contains("neither a summary"));
        // Unknown keys are ignored by serde defaults, so a document with
        // wrong field names is semantically empty, not malformed.
        let (class, _parser, semantic) = classify_final_text(r#"{"resumen":"x","hallazgos":[]}"#);
        assert_eq!(class, ContentClass::Json);
        assert!(semantic.is_some());
    }
}
