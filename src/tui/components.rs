//! Whitelisted Ratatui components for generative result screens.
//!
//! This is the component registry: a fixed set of renderers, one per
//! [`UiComponent`] variant. Components are pure functions of validated
//! spec data — they cannot execute tools, touch the filesystem, emit
//! escape sequences, or approve anything. The default (collapsed) view
//! is written for non-technical users: no tool names, no raw paths, no
//! dumps. Raw diagnostic detail appears only when expanded (the `d`
//! "Show technical details" toggle).

use std::time::Duration;

use ratatui::layout::Rect;
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};

use crate::agent::report::{FindingStatus, ResultStatus};
use crate::agent::ui_spec::{FindingCategory, PresentationStatus, UiComponent, UiSpec};
use crate::agent::usage::Cost;

use super::ui::theme;

/// Colour for an overall result status.
#[must_use]
pub fn status_color(status: ResultStatus) -> ratatui::style::Color {
    match status {
        ResultStatus::SafeToReview => theme::GREEN,
        ResultStatus::NeedsAttention => theme::RED,
        ResultStatus::Blocked | ResultStatus::NeedsInvestigation => theme::AMBER,
        ResultStatus::CannotVerify | ResultStatus::Cancelled => theme::MUTED,
    }
}

/// Colour for a user-facing presentation status.
///
/// Green marks an available action (`Ready for review`), never
/// "safe to delete"; red is reserved for attention-level findings.
#[must_use]
pub fn presentation_color(status: PresentationStatus) -> ratatui::style::Color {
    match status {
        PresentationStatus::ReadyForReview | PresentationStatus::NoIssuesFound => theme::GREEN,
        PresentationStatus::ReviewNeeded | PresentationStatus::Incomplete => theme::AMBER,
        PresentationStatus::Protected => theme::BLUE_GREY,
        PresentationStatus::UnableToVerify => theme::MUTED,
    }
}

/// Colour for one finding's severity.
#[must_use]
pub fn severity_color(severity: FindingStatus) -> ratatui::style::Color {
    match severity {
        FindingStatus::NeedsAttention => theme::RED,
        FindingStatus::Blocked | FindingStatus::NeedsInvestigation => theme::AMBER,
        FindingStatus::CannotVerify => theme::MUTED,
    }
}

/// `65s` / `1m 05s` elapsed formatting.
#[must_use]
pub fn format_elapsed(elapsed: Duration) -> String {
    let seconds = elapsed.as_secs();
    if seconds < 60 {
        format!("{seconds}s")
    } else {
        format!("{}m {:02}s", seconds / 60, seconds % 60)
    }
}

/// Cost with its provenance always attached: `$0.00 reported`,
/// `$1.25 estimated`, or `Cost unavailable`. Sub-cent amounts keep
/// four decimals so a real charge never rounds away to zero.
#[must_use]
pub fn format_cost(cost: Option<Cost>) -> String {
    match cost {
        Some(cost) if cost.is_exact() => format!("${} reported", cost_amount(cost.usd)),
        Some(cost) => format!("${} estimated", cost_amount(cost.usd)),
        None => "Cost unavailable".to_owned(),
    }
}

fn cost_amount(usd: f64) -> String {
    if usd == 0.0 || usd >= 0.01 {
        format!("{usd:.2}")
    } else {
        format!("{usd:.4}")
    }
}

/// Animation frame for the activity spinner from elapsed wall time.
/// The event loop redraws roughly every 120 ms while busy, so a
/// ~110 ms step advances on most ticks; no timer thread is involved.
#[must_use]
pub fn spinner_frame(elapsed: Duration) -> usize {
    usize::try_from(elapsed.as_millis() / 110).unwrap_or(usize::MAX) % BRAILLE_FRAMES.len()
}

/// Classic Braille spinner frames (single-cell, one terminal row).
const BRAILLE_FRAMES: [char; 10] = ['⠋', '⠙', '⠹', '⠸', '⠼', '⠴', '⠦', '⠧', '⠇', '⠏'];

/// Compact inline activity spinner: one Braille cell in amber, meant to
/// sit immediately left of the current activity heading
/// (`⠋ Checking a file…`).
///
/// Pure function of `frame` — the caller derives the frame from elapsed
/// time, so the animation is driven entirely by the existing event
/// loop's redraw cadence and stops the moment the run leaves the
/// running state. Occupies exactly one cell of the area's first row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ActivitySpinner {
    /// Animation frame (any value; taken modulo the frame count).
    pub frame: usize,
}

impl ratatui::widgets::Widget for ActivitySpinner {
    fn render(self, area: Rect, buf: &mut ratatui::buffer::Buffer) {
        if area.is_empty() {
            return;
        }
        let symbol = BRAILLE_FRAMES[self.frame % BRAILLE_FRAMES.len()];
        let cell = &mut buf[(area.x, area.y)];
        cell.set_symbol(&symbol.to_string());
        cell.set_style(
            Style::default()
                .fg(theme::AMBER)
                .add_modifier(Modifier::BOLD),
        );
    }
}

fn styled(text: impl Into<String>, color: ratatui::style::Color) -> Span<'static> {
    Span::styled(text.into(), Style::default().fg(color))
}

fn heading(text: &str) -> Line<'static> {
    Line::from(Span::styled(
        text.to_owned(),
        Style::default()
            .fg(theme::TEXT)
            .add_modifier(Modifier::BOLD),
    ))
}

/// Truncate one line to `width` characters (char-boundary safe).
fn cut(text: &str, width: usize) -> String {
    if text.chars().count() <= width {
        return text.to_owned();
    }
    let mut out: String = text.chars().take(width.saturating_sub(1)).collect();
    out.push('…');
    out
}

/// Greedy word wrap to `width`, every line prefixed by `indent` spaces and
/// coloured alike. Long words are hard-cut so no line exceeds the width.
fn wrap(
    text: &str,
    width: usize,
    indent: usize,
    color: ratatui::style::Color,
) -> Vec<Line<'static>> {
    let width = width.max(8);
    let budget = width.saturating_sub(indent).max(4);
    let mut lines = Vec::new();
    let mut current = String::new();
    let prefix = " ".repeat(indent);
    for word in text.split_whitespace() {
        let mut rest = word;
        loop {
            let room = budget.saturating_sub(current.chars().count());
            if rest.chars().count() <= room {
                if !current.is_empty() {
                    current.push(' ');
                }
                current.push_str(rest);
                break;
            }
            if current.is_empty() {
                let chunk: String = rest.chars().take(room.max(1)).collect();
                let consumed = chunk.chars().count();
                current.push_str(&chunk);
                lines.push(Line::from(styled(format!("{prefix}{current}"), color)));
                current.clear();
                rest = &rest[rest
                    .char_indices()
                    .nth(consumed)
                    .map_or(rest.len(), |(at, _)| at)..];
                if rest.is_empty() {
                    break;
                }
            } else {
                lines.push(Line::from(styled(format!("{prefix}{current}"), color)));
                current.clear();
            }
        }
    }
    if !current.is_empty() || lines.is_empty() {
        lines.push(Line::from(styled(format!("{prefix}{current}"), color)));
    }
    lines
}

/// Icon glyph per category (single-width, ASCII-terminal safe fallbacks
/// are unnecessary: these are common geometric symbols).
fn category_icon(category: FindingCategory) -> &'static str {
    match category {
        FindingCategory::DiskSpace => "◉",
        FindingCategory::ApplicationCache => "▦",
        FindingCategory::DevelopmentBuildFiles => "⚙",
        FindingCategory::TemporaryFiles => "◐",
        FindingCategory::ApplicationDatabase => "⬣",
        FindingCategory::ProtectedApplicationData => "⛨",
        FindingCategory::SystemDiagnostics => "✚",
        FindingCategory::UnverifiedStorage => "?",
        FindingCategory::StorageItem => "◆",
    }
}

/// Replace absolute paths in default-view text with friendly location
/// labels (`/home/u/.npm/_cacache` -> `npm`). Expanded (advanced)
/// rendering keeps the original text untouched.
fn scrub_paths(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut token = String::new();
    let flush = |token: &mut String, out: &mut String| {
        if token.starts_with('/') || token.starts_with("~/") {
            let cut_at = token
                .find([',', ';', ':', ')', '(', '"', '\''].as_slice())
                .unwrap_or(token.len());
            let (path, tail) = token.split_at(cut_at);
            let friendly = super::guided::friendly_location(std::path::Path::new(path));
            out.push_str(friendly);
            out.push_str(tail);
        } else {
            out.push_str(token);
        }
        token.clear();
    };
    for ch in text.chars() {
        if ch.is_whitespace() {
            flush(&mut token, &mut out);
            out.push(ch);
        } else {
            token.push(ch);
        }
    }
    flush(&mut token, &mut out);
    out
}

/// Render one full spec: title, then each component separated by a blank
/// line. Every produced line fits `width` characters.
#[must_use]
pub fn render_spec(spec: &UiSpec, width: u16, expanded: bool) -> Vec<Line<'static>> {
    let width_usize = usize::from(width.max(8));
    let mut lines = vec![Line::from(Span::styled(
        cut(&spec.title, width_usize),
        Style::default()
            .fg(theme::ACCENT)
            .add_modifier(Modifier::BOLD),
    ))];
    for component in &spec.components {
        lines.push(Line::from(""));
        lines.extend(render_component(component, width, expanded));
    }
    lines
}

/// Render a single component. `expanded` reveals finding detail/evidence
/// and the full evidence list (the `d` "Show technical details" toggle).
#[must_use]
#[allow(clippy::too_many_lines)] // the registry: one match arm-section per component
pub fn render_component(component: &UiComponent, width: u16, expanded: bool) -> Vec<Line<'static>> {
    let width = usize::from(width.max(8));
    match component {
        UiComponent::SummaryPanel {
            status,
            summary,
            confidence,
        } => {
            let mut lines = vec![Line::from(vec![
                styled("Status: ", theme::MUTED),
                styled(status.label(), presentation_color(*status)),
            ])];
            if expanded && let Some(confidence) = confidence {
                lines.push(styled_line(
                    format!("Confidence: {}", confidence.label()),
                    theme::MUTED,
                ));
            }
            let shown = if expanded {
                summary.clone()
            } else {
                scrub_paths(summary)
            };
            lines.extend(wrap(&shown, width, 0, theme::TEXT));
            lines
        }
        UiComponent::DiskUsageCard { usage } => {
            let mut lines = vec![heading("Disk space")];
            lines.push(styled_line(
                cut(&format!("{} used", usage.percent_label()), width),
                theme::TEXT,
            ));
            let bar_width = (width / 2).clamp(10, 40);
            let filled = (usize::try_from(usage.used_tenths).unwrap_or(1000) * bar_width) / 1000;
            let bar: String = "█".repeat(filled) + &"░".repeat(bar_width.saturating_sub(filled));
            lines.push(styled_line(cut(&bar, width), theme::GREEN));
            if let (Some(used), Some(available)) = (&usage.used_text, &usage.available_text) {
                lines.push(styled_line(
                    cut(&format!("Used {used} · Available {available}"), width),
                    theme::MUTED,
                ));
            }
            lines.extend(wrap(usage.explanation(), width, 0, theme::MUTED));
            if expanded {
                lines.push(styled_line(
                    cut(&format!("Drive: {}", usage.mount), width),
                    theme::DIM,
                ));
            }
            lines
        }
        UiComponent::RecoveryCard { summary } => {
            let amount = super::guided::format_size(summary.safe_bytes);
            let mut lines = vec![
                heading(&cut("SPACE YOU CAN RECOVER", width)),
                styled_line(
                    cut(&format!("{amount} available from safe cleanup"), width),
                    theme::GREEN,
                ),
            ];
            for (name, bytes) in summary.categories.iter().take(5) {
                lines.push(styled_line(
                    cut(
                        &format!("  {}  {}", name, super::guided::format_size(*bytes)),
                        width,
                    ),
                    theme::TEXT,
                ));
            }
            if summary.categories.len() > 5 {
                lines.push(styled_line(
                    format!("  … and {} more", summary.categories.len() - 5),
                    theme::MUTED,
                ));
            }
            lines.push(styled_line(
                cut(
                    &format!("Total {}", super::guided::format_size(summary.safe_bytes)),
                    width,
                ),
                theme::TEXT,
            ));
            lines.push(styled_line(
                cut(
                    "Press r to review & clean — nothing happens until you confirm.",
                    width,
                ),
                theme::MUTED,
            ));
            lines
        }
        UiComponent::FindingCard {
            category,
            status,
            title,
            detail,
            size_text,
            item_count,
            evidence,
            evidence_refs,
            protected_reason,
            next_action,
        } => {
            let icon = category_icon(*category);
            let shown_title = if expanded {
                title.clone()
            } else {
                scrub_paths(title)
            };
            let shown_detail = if expanded {
                detail.clone()
            } else {
                scrub_paths(detail)
            };
            let mut lines = vec![
                heading(&cut(&format!("{icon} {shown_title}"), width)),
                Line::from(vec![
                    styled(category.label(), theme::MUTED),
                    styled(" · ", theme::DIM),
                    styled(status.label(), presentation_color(*status)),
                ]),
            ];
            if *status == PresentationStatus::Protected
                && let Some(reason) = protected_reason
            {
                lines.extend(wrap(reason, width, 2, theme::BLUE_GREY));
            }
            if expanded {
                lines.extend(wrap(&shown_detail, width, 2, theme::TEXT));
            }
            if let Some(size) = size_text {
                lines.push(styled_line(
                    cut(&format!("Size: {size} (measured by a check)"), width),
                    theme::TEXT,
                ));
            }
            if let Some(count) = item_count {
                lines.push(styled_line(
                    cut(&format!("Items: {count}"), width),
                    theme::MUTED,
                ));
            }
            if let Some(action) = next_action {
                lines.extend(wrap(&format!("Next: {action}"), width, 2, theme::MUTED));
            }
            if expanded {
                for line in evidence {
                    lines.extend(wrap(line, width, 4, theme::MUTED));
                }
                if *status == PresentationStatus::Protected
                    && let Some(reason) = protected_reason
                    && !reason.is_empty()
                {
                    lines.extend(wrap(
                        &format!("Why protected: {reason}"),
                        width,
                        2,
                        theme::AMBER,
                    ));
                }
                if !evidence_refs.is_empty() {
                    let refs = evidence_refs
                        .iter()
                        .map(usize::to_string)
                        .collect::<Vec<_>>()
                        .join(", ");
                    lines.push(styled_line(
                        cut(&format!("Evidence entries: {refs}"), width),
                        theme::DIM,
                    ));
                }
            }
            lines
        }
        UiComponent::EvidenceList { entries } => {
            let mut lines = vec![heading("Technical evidence")];
            if expanded {
                for entry in entries {
                    lines.push(styled_line(
                        cut(
                            &format!("{}: {}", entry.tool, first_line(&entry.text)),
                            width,
                        ),
                        theme::TEXT,
                    ));
                    lines.extend(wrap(&entry.text, width, 2, theme::MUTED));
                }
            } else {
                // Default view: count only. Tool names, paths and raw
                // output are advanced detail, never the default screen.
                lines.push(styled_line(
                    cut(
                        &format!(
                            "{} check(s) recorded — press d to show technical details",
                            entries.len()
                        ),
                        width,
                    ),
                    theme::MUTED,
                ));
            }
            lines
        }
        UiComponent::ProgressPanel {
            task,
            model,
            step,
            activity,
            elapsed_ms,
            tokens,
            cost,
        } => {
            let elapsed = format_elapsed(Duration::from_millis(*elapsed_ms));
            vec![
                styled_line(cut(&format!("Task: {task}"), width), theme::TEXT),
                styled_line(cut(&format!("Model: {model}"), width), theme::TEXT),
                styled_line(cut(activity, width), theme::TEXT),
                styled_line(
                    cut(&format!("Step: {step}   ·   Elapsed: {elapsed}"), width),
                    theme::TEXT,
                ),
                styled_line(
                    cut(
                        &format!(
                            "Tokens: {} in · {} out   ·   Cost: {}",
                            super::guided::format_tokens(tokens.prompt_tokens),
                            super::guided::format_tokens(tokens.completion_tokens),
                            format_cost(*cost)
                        ),
                        width,
                    ),
                    theme::TEXT,
                ),
            ]
        }
        UiComponent::RecommendationPanel {
            action,
            rationale,
            requires_review,
        } => {
            let mut lines = vec![heading("Recommended next action")];
            lines.extend(wrap(action, width, 0, theme::TEXT));
            if let Some(rationale) = rationale {
                lines.extend(wrap(&format!("Why: {rationale}"), width, 0, theme::MUTED));
            }
            if *requires_review {
                lines.push(styled_line(
                    cut(
                        "This goes through the cleanup review — nothing happens without your approval.",
                        width,
                    ),
                    theme::DIM,
                ));
            }
            lines
        }
        UiComponent::WarningPanel { message, detail } => {
            let mut lines = wrap(&format!("Please note: {message}"), width, 0, theme::AMBER);
            if expanded && let Some(detail) = detail {
                lines.push(Line::from(""));
                lines.push(heading("The AI's final reply (not understood)"));
                lines.extend(wrap(detail, width, 0, theme::MUTED));
            }
            lines
        }
        UiComponent::UsagePanel {
            model,
            steps,
            tokens_in,
            tokens_out,
            cost,
            elapsed_ms,
        } if !expanded => Vec::new(),
        UiComponent::UsagePanel {
            model,
            steps,
            tokens_in,
            tokens_out,
            cost,
            elapsed_ms,
        } => vec![
            styled_line(
                cut(
                    &format!(
                        "{} · {steps} steps · {}",
                        model,
                        format_elapsed(Duration::from_millis(*elapsed_ms))
                    ),
                    width,
                ),
                theme::MUTED,
            ),
            styled_line(
                cut(
                    &format!(
                        "{} in · {} out · {}",
                        super::guided::format_tokens(*tokens_in),
                        super::guided::format_tokens(*tokens_out),
                        format_cost(*cost)
                    ),
                    width,
                ),
                theme::MUTED,
            ),
        ],
    }
}

fn styled_line(text: impl Into<String>, color: ratatui::style::Color) -> Line<'static> {
    Line::from(styled(text.into(), color))
}

fn first_line(text: &str) -> String {
    text.lines().next().unwrap_or_default().to_owned()
}

/// Width in characters of the widest span-bearing line (test support).
#[cfg(test)]
fn max_line_chars(lines: &[Line<'static>]) -> usize {
    lines
        .iter()
        .map(|line| {
            line.spans
                .iter()
                .map(|span| span.content.chars().count())
                .sum()
        })
        .max()
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent::report::{Confidence, EvidenceEntry};
    use crate::agent::ui_spec::DiskUsage;
    use crate::agent::usage::TokenUsage;
    use std::path::Path;

    fn joined(lines: &[Line<'static>]) -> String {
        lines
            .iter()
            .map(|line| {
                line.spans
                    .iter()
                    .map(|span| span.content.as_ref())
                    .collect::<String>()
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    fn sample_components() -> Vec<UiComponent> {
        vec![
            UiComponent::SummaryPanel {
                status: PresentationStatus::ReviewNeeded,
                summary: "A very long summary that keeps going and going with many words to wrap around narrow terminals nicely indeed.".to_owned(),
                confidence: Some(Confidence::High),
            },
            UiComponent::DiskUsageCard {
                usage: DiskUsage::from_volume(Path::new("/"), 69, 100, 31).expect("usage"),
            },
            UiComponent::RecoveryCard {
                summary: crate::agent::ui_spec::RecoverySummary {
                    safe_bytes: 2_500_000_000,
                    categories: vec![
                        ("Node.js build cache".to_owned(), 1_200_000_000),
                        ("Application caches".to_owned(), 850_000_000),
                    ],
                },
            },
            UiComponent::FindingCard {
                category: FindingCategory::DevelopmentBuildFiles,
                status: PresentationStatus::ReviewNeeded,
                title: "Large cache folder with a rather long name".to_owned(),
                detail: "It contains generated files that were rebuilt many times over.".to_owned(),
                size_text: Some("9.2 GiB".to_owned()),
                item_count: Some(42),
                evidence: vec!["type: file".to_owned(), "size: 11 bytes".to_owned()],
                evidence_refs: vec![0],
                protected_reason: None,
                next_action: Some("Open the cleanup review.".to_owned()),
            },
            UiComponent::EvidenceList {
                entries: vec![
                    EvidenceEntry {
                        tool: "fs_stat".to_owned(),
                        text: "path: /home/adi/.cache\ntype: folder".to_owned(),
                    },
                    EvidenceEntry {
                        tool: "run_diagnostic".to_owned(),
                        text: "entry 42".to_owned(),
                    },
                ],
            },
            UiComponent::ProgressPanel {
                task: "Investigate".to_owned(),
                model: "meta/muse-ember-1.1:free".to_owned(),
                step: 3,
                activity: "Checking a file".to_owned(),
                elapsed_ms: 65_000,
                tokens: TokenUsage {
                    prompt_tokens: 100,
                    completion_tokens: 40,
                    total_tokens: 140,
                },
                cost: Some(Cost {
                    usd: 0.25,
                    source: crate::agent::usage::CostSource::Estimated,
                }),
            },
            UiComponent::RecommendationPanel {
                action: "Open the review and look at the cache.".to_owned(),
                rationale: Some("It is the largest item found.".to_owned()),
                requires_review: true,
            },
            UiComponent::WarningPanel {
                message: "Nothing could be verified from the evidence collected.".to_owned(),
                detail: None,
            },
            UiComponent::UsagePanel {
                model: "meta/muse-ember-1.1:free".to_owned(),
                steps: 3,
                tokens_in: 100,
                tokens_out: 40,
                cost: None,
                elapsed_ms: 1_500,
            },
        ]
    }

    #[test]
    fn every_component_renders_within_width() {
        for component in &sample_components() {
            for expanded in [false, true] {
                let lines = render_component(component, 40, expanded);
                assert!(
                    max_line_chars(&lines) <= 40,
                    "{component:?} expanded={expanded} exceeded width: {:?}",
                    joined(&lines)
                );
                // Usage is advanced detail: collapsed renders nothing.
                let is_usage = matches!(component, UiComponent::UsagePanel { .. });
                assert!(
                    !lines.is_empty() || (is_usage && !expanded),
                    "{component:?}"
                );
            }
        }
        let text = joined(&render_component(&sample_components()[0], 40, false));
        assert!(text.contains("Needs checking"), "{text}");
        assert!(
            !text.contains("Confidence: high"),
            "confidence is advanced detail: {text}"
        );
        let expanded = joined(&render_component(&sample_components()[0], 40, true));
        assert!(expanded.contains("Confidence: high"), "{expanded}");
        let text = joined(&render_component(&sample_components()[8], 40, true));
        assert!(
            text.contains("estimated") || text.contains("Cost unavailable"),
            "{text}"
        );
    }

    #[test]
    fn technical_detail_is_hidden_by_default() {
        let components = sample_components();
        let evidence = &components[4];
        let collapsed = joined(&render_component(evidence, 80, false));
        assert!(!collapsed.contains("fs_stat"), "{collapsed}");
        assert!(!collapsed.contains(".cache"), "{collapsed}");
        assert!(collapsed.contains("press d"), "{collapsed}");
        let expanded = joined(&render_component(evidence, 80, true));
        assert!(expanded.contains("fs_stat"), "{expanded}");
        assert!(expanded.contains(".cache"), "{expanded}");

        let card = joined(&render_component(&components[3], 80, false));
        assert!(card.contains("Development Build Files"), "{card}");
        assert!(card.contains("Needs checking"), "{card}");
        assert!(card.contains("9.2 GiB"), "{card}");
    }

    #[test]
    fn unicode_and_long_words_do_not_overflow_or_panic() {
        let component = UiComponent::SummaryPanel {
            status: PresentationStatus::UnableToVerify,
            summary: format!("Ünïcödé {} café ☕ end", "x".repeat(200)),
            confidence: None,
        };
        let lines = render_component(&component, 40, false);
        assert!(max_line_chars(&lines) <= 40, "{:?}", joined(&lines));
        assert!(joined(&lines).contains("Ünïcödé"));
    }

    #[test]
    fn a_spec_renders_title_and_components_at_minimum_size() {
        let spec = UiSpec {
            title: "Investigation Results".to_owned(),
            status: Some(ResultStatus::CannotVerify),
            components: vec![UiComponent::WarningPanel {
                message: "Nothing could be verified.".to_owned(),
                detail: None,
            }],
        };
        let lines = render_spec(&spec, 40, false);
        let text = joined(&lines);
        assert!(text.contains("Investigation Results"), "{text}");
        assert!(text.contains("Please note"), "{text}");
        assert!(max_line_chars(&lines) <= 40);
    }

    #[test]
    fn warning_detail_shows_only_when_expanded() {
        let component = UiComponent::WarningPanel {
            message: "The AI could not produce a usable result: no result document found"
                .to_owned(),
            detail: Some("prose answer without json".to_owned()),
        };
        let collapsed = joined(&render_component(&component, 80, false));
        assert!(!collapsed.contains("prose answer"), "{collapsed}");
        let expanded = joined(&render_component(&component, 80, true));
        assert!(expanded.contains("prose answer without json"), "{expanded}");
        assert!(expanded.contains("final reply"), "{expanded}");
    }

    #[test]
    fn disk_card_shows_measured_values() {
        let components = sample_components();
        let text = joined(&render_component(&components[1], 80, false));
        assert!(text.contains("69.0% used"), "{text}");
        assert!(text.contains("not full"), "{text}");
        assert!(!text.contains("Drive:"), "mount is advanced detail: {text}");
        let expanded = joined(&render_component(&components[1], 80, true));
        assert!(expanded.contains("Drive:"), "{expanded}");
        // Bar fill matches the displayed percentage (690 tenths of 40 cells = 27).
        let filled = text.matches('█').count();
        assert_eq!(filled, 27, "{text}");
    }

    /// Manual baseline: `cargo test --lib bench_render -- --ignored --nocapture`
    #[test]
    #[ignore = "manual bench: cargo test --lib bench_render_spec -- --ignored --nocapture"]
    fn bench_render_spec_repeatedly() {
        let mut spec = UiSpec {
            title: "Investigation Results".to_owned(),
            status: Some(ResultStatus::NeedsInvestigation),
            components: sample_components(),
        };
        for _ in 0..24 {
            spec.components.push(UiComponent::EvidenceList {
                entries: vec![EvidenceEntry {
                    tool: "fs_stat".to_owned(),
                    text: "word ".repeat(40),
                }],
            });
        }
        let start = std::time::Instant::now();
        let mut total = 0usize;
        for _ in 0..200 {
            total += render_spec(&spec, 100, true).len();
        }
        eprintln!(
            "render_spec x200 in {:?} ({} lines total)",
            start.elapsed(),
            total
        );
    }

    #[test]
    fn spinner_frames_advance_and_wrap() {
        assert_eq!(super::spinner_frame(Duration::from_millis(0)), 0);
        assert_eq!(super::spinner_frame(Duration::from_millis(115)), 1);
        assert_eq!(super::spinner_frame(Duration::from_millis(110 * 10)), 0);
    }

    #[test]
    fn spinner_widget_renders_one_braille_cell_on_one_row() {
        fn render(frame: usize) -> String {
            let area = Rect {
                x: 0,
                y: 0,
                width: 10,
                height: 3,
            };
            let mut buf = ratatui::buffer::Buffer::empty(area);
            ratatui::widgets::Widget::render(super::ActivitySpinner { frame }, area, &mut buf);
            let mut out = String::new();
            for y in 0..3 {
                for x in 0..10 {
                    out.push_str(buf[(x, y)].symbol());
                }
                out.push('\n');
            }
            out
        }
        let first = render(0);
        let lines: Vec<&str> = first.lines().collect();
        assert_eq!(lines.len(), 3);
        assert!(lines[0].starts_with('⠋'), "{first:?}");
        assert!(
            lines[1].trim().is_empty(),
            "row 2 must stay blank: {first:?}"
        );
        assert!(
            lines[2].trim().is_empty(),
            "row 3 must stay blank: {first:?}"
        );
        assert_ne!(first, render(1), "consecutive frames must differ");
        assert_eq!(first, render(10), "frames wrap after 10");
        assert!(!first.contains('█'), "no oversized blocks: {first:?}");
    }
}
